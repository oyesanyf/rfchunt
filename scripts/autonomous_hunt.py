#!/usr/bin/env python3
"""
RFCHunt Standalone All-In-One Autonomous Defensive Hunting & Audit Runner
=========================================================================
Runs 100% independently from the CLI with ZERO `/browser` and ZERO cloud-LLM
dependencies (powered by ModelFusion + local abliterated Ollama models with
deterministic Anti-Junk & Grounding Guards).

Full Pipeline (Single Run or Scheduled Continuous Loop):
  Stage 0: Pre-flight & Safety Gate
           - <=400ms health probes for ModelFusion (:5000) & Ollama (:11434)
           - Process-scoped environment only (zero Registry / PATH mutation)
           - ProgramEligibilityDB gate (skips BLOCKED_SIGNAL / PAUSED programs)
           - Strict RoE safety invariants (read-only code auditing, no auto-submit,
             no browser launch, no CAPTCHA bypass)
  Stage 1: Freshness Watch (`revenue_cli.py freshness-watch`)
           - Polls in-scope GitHub repos for fresh <72h PRs/releases/commits
           - Optional shallow local mirror (`--clone-unlocked`) for watchlist repos
  Stage 2: Fast 3-Stage Parallel OODA Funnel (`revenue_cli.py fast-ooda`)
           - Async SQLite WAL Blackboard + ProcessPoolExecutor + ACDSO Pareto
             ranking + abliterated Stage-3 verification + Auto-PoC Gate
  Stage 3: Exhaustive Multi-Engine Audit (`revenue_cli.py ensemble-audit`)
           - `--all --ensemble --quorum 2` + SARIF 2.1.0 output
  Stage 4: Formal Verification & Safety Violation Checks
           - `revenue_cli.py lean-verify` (Lean 4 kernel proof audit)
           - Hard violation scanner across generated drafts & bundles:
             blocks unredacted secrets/keys, HTML entity corruption (`&lt;`),
             control characters, and ungrounded boilerplate
  Stage 5: Draft QA, Auto-Repair & Cooldown Check
           - `revenue_cli.py qa-drafts --strict` (verifies & auto-repairs drafts)
           - `revenue_cli.py check-drafts` (updates clickable ready-to-submit list)
  Stage 6: Summary Report + Optional Continuous Scheduling (`--watch`)
"""

from __future__ import annotations

import argparse
import atexit
import contextlib
import errno
import hashlib
import inspect
import json
import os
import random
import re
import select
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from collections.abc import Callable, Hashable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))

import shutil
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed

from engine.hackerone_porter import (
    DEFAULT_BUG_HUNT_URL,
    HackerOneComputerUsePorter,
    HackerOnePorter,
    is_valid_ready_submit_entry,
    reconcile_private_invitations,
    validate_bug_hunt_url,
    validate_hackerone_url,
)
from engine.host_containment import (
    resolve_windowless_python,
    silent_subprocess_popen,
    silent_subprocess_run,
)
from engine.hunt_dedup_db import HuntDedupDB
from engine.program_eligibility_db import ProgramEligibilityDB

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HANDLE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

# Safety & Hygiene Violation Patterns checked on every generated draft/artifact
_SECRET_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{24,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{24,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
)
_HTML_ENTITY_LEAK_RE = re.compile(r"&(?:lt|gt|amp|quot);")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffd]")

# Operational Markdown files (queues, summaries, QA dashboards, PoC transcripts, client bundles)
# that are NOT HackerOne vulnerability report drafts and must be excluded from `qa-drafts`.
NON_DRAFT_MD_NAMES: frozenset[str] = frozenset(
    {
        "latest_summary.md",
        "drafts_ready_to_submit.md",
        "qa_draft_audit.md",
        "cycle_qa_audit.md",
        "ready_to_click_submit.md",
        "fresh_hunt_queue.md",
        "ensemble_audit_report.md",
        "ensemble_summary.md",
        "executive_summary.md",
        "01_executive_summary.md",
        "02_technical_findings.md",
        "poc_transcript.md",
        "remediation_roadmap.md",
        "validation_checklist.md",
        "readme.md",
        "threat_model_stride.md",
        "threat_model.md",
        "preflight_checklist.md",
        "private_invitations_inbox.md",
        "quant_opportunity_brief.md",
        "index.md",
        "local_drafts_index.md",
    }
)
NON_DRAFT_MD_PREFIXES: tuple[str, ...] = (
    "fresh_hunt_queue",
    "poc_transcript",
    "cycle_qa_",
    "qa_draft_",
    "threat_model_",
)
NON_DRAFT_PARENT_DIRS: frozenset[str] = frozenset(
    {
        "client_audit_bundle",
        "repos_cache",
        "h1_browser_profile",
        "stride_threat_model",
        "local_drafts",
        ".git",
    }
)
NON_DRAFT_HEADING_PREFIXES: tuple[str, ...] = (
    "# rfchunt daily fresh hunt queue",
    "# rfchunt autonomous hunt summary",
    "# rfchunt ensemble security audit summary",
    "# rfchunt local triage draft",
    "# hackerone draft quality assurance",
    "# ready to review & click submit",
    "# security audit executive summary",
    "# technical security findings",
    "# stride threat model",
    "# advanced stride threat model",
)


def is_non_draft_markdown(
    md_path: Path,
    markdown_text: str | None = None,
    *,
    base_dir: Path | None = None,
) -> bool:
    """
    Returns True when a Markdown file is an operational queue, cycle summary, QA report,
    client bundle document, or PoC transcript rather than a HackerOne vulnerability draft.
    Prevents Stage 5 `qa-drafts --strict` from flagging `fresh_hunt_queue.md` (and variants)
    for missing HackerOne report headings.
    """
    name_low = md_path.name.lower()
    if name_low in NON_DRAFT_MD_NAMES:
        return True
    if any(name_low.startswith(prefix) for prefix in NON_DRAFT_MD_PREFIXES):
        return True

    parent_parts: tuple[str, ...]
    if base_dir is not None:
        try:
            parent_parts = md_path.relative_to(base_dir).parts[:-1]
        except ValueError:
            parent_parts = md_path.parts[:-1]
    else:
        parent_parts = md_path.parts[:-1]
    if any(part.lower() in NON_DRAFT_PARENT_DIRS for part in parent_parts):
        return True

    if markdown_text is not None:
        for raw_line in markdown_text.splitlines():
            stripped = raw_line.strip().lower()
            if not stripped:
                continue
            if any(stripped.startswith(h) for h in NON_DRAFT_HEADING_PREFIXES):
                return True
            break
    return False


def utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


_ACTIVE_PAUSE_SENTINEL: Path | None = None
_ACTIVE_STOP_CHECK: Callable[[], bool] | None = None


def _is_pause_or_stop_requested(
    env: Mapping[str, str] | None = None,
    *,
    is_paused_fn: Callable[[], bool] | None = None,
) -> bool:
    if is_paused_fn is not None:
        with contextlib.suppress(Exception):
            if is_paused_fn():
                return True
    if _ACTIVE_STOP_CHECK is not None:
        with contextlib.suppress(Exception):
            if _ACTIVE_STOP_CHECK():
                return True
    env_map = env if env is not None else os.environ
    if str(env_map.get("RFCHUNT_IGNORE_PAUSE") or os.environ.get("RFCHUNT_IGNORE_PAUSE") or "").strip() == "1":
        return False
    if _ACTIVE_PAUSE_SENTINEL is not None and _ACTIVE_PAUSE_SENTINEL.is_file():
        return True
    raw_sentinel = str(env_map.get("RFCHUNT_PAUSE_SENTINEL") or os.environ.get("RFCHUNT_PAUSE_SENTINEL") or "").strip()
    if raw_sentinel and Path(raw_sentinel).is_file():
        return True
    raw_out = str(env_map.get("RFCHUNT_OUT_DIR") or os.environ.get("RFCHUNT_OUT_DIR") or "").strip()
    return bool(raw_out and (Path(raw_out) / ".pause_scheduled_hunt").is_file())


def _decode_http_chunked_body(raw_body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(raw_body)
    while pos < n:
        line_end = raw_body.find(b"\r\n", pos)
        if line_end < 0:
            break
        size_tok = raw_body[pos:line_end].split(b";", 1)[0].strip()
        try:
            chunk_len = int(size_tok, 16)
        except ValueError:
            break
        pos = line_end + 2
        if chunk_len <= 0:
            break
        out.extend(raw_body[pos : pos + chunk_len])
        pos += chunk_len + 2
    return bytes(out) if out else raw_body


def _http_get_nonblocking(
    url: str,
    *,
    timeout_sec: float | None = None,
    is_paused_fn: Callable[[], bool] | None = None,
) -> tuple[int, bytes] | None:
    """
    Non-blocking HTTP/HTTPS GET using `sock.setblocking(False)` + `select.select`
    polling pause/stop sentinels every 50ms, failing fast on immediate socket errors
    with zero fixed step wall-clock timeout by default.
    """
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 80)
    path_q = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    netloc = parsed.netloc or (f"{host}:{port}" if parsed.port else host)
    eff_timeout = float(timeout_sec) if (timeout_sec is not None and float(timeout_sec) > 0) else None
    deadline = (time.monotonic() + eff_timeout) if eff_timeout is not None else None

    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None
    if not addr_infos:
        return None

    in_progress_errnos = {
        0,
        errno.EINPROGRESS,
        errno.EALREADY,
        getattr(errno, "WSAEWOULDBLOCK", 10035),
        getattr(errno, "WSAEINVAL", 10022),
    }

    sock: socket.socket | None = None
    for af, socktype, proto, _canonname, sockaddr in addr_infos:
        cand: socket.socket | None = None
        try:
            cand = socket.socket(af, socktype, proto)
            cand.setblocking(False)
            err = cand.connect_ex(sockaddr)
            if err not in in_progress_errnos:
                cand.close()
                cand = None
                continue
            connected = err == 0
            while not connected:
                if _is_pause_or_stop_requested(is_paused_fn=is_paused_fn):
                    cand.close()
                    return None
                if deadline is not None and time.monotonic() >= deadline:
                    cand.close()
                    return None
                wait_slice = 0.05 if deadline is None else min(0.05, max(0.005, deadline - time.monotonic()))
                _r, wlist, xlist = select.select([], [cand], [cand], wait_slice)
                if wlist or xlist:
                    so_err = cand.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if so_err != 0:
                        raise OSError(so_err, os.strerror(so_err))
                    connected = True
            sock = cand
            cand = None
            break
        except OSError:
            if cand is not None:
                try:
                    cand.close()
                except OSError:
                    pass
            continue

    if sock is None:
        return None

    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
            while True:
                if _is_pause_or_stop_requested(is_paused_fn=is_paused_fn):
                    return None
                if deadline is not None and time.monotonic() >= deadline:
                    return None
                try:
                    sock.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    select.select([sock], [], [], 0.05)
                except ssl.SSLWantWriteError:
                    select.select([], [sock], [], 0.05)

        req_bytes = (
            f"GET {path_q} HTTP/1.1\r\n"
            f"Host: {netloc}\r\n"
            "User-Agent: RFCHunt/1.0\r\n"
            "Accept: application/json, */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", errors="replace")
        sent = 0
        while sent < len(req_bytes):
            if _is_pause_or_stop_requested(is_paused_fn=is_paused_fn):
                return None
            if deadline is not None and time.monotonic() >= deadline:
                return None
            wait_slice = 0.05 if deadline is None else min(0.05, max(0.005, deadline - time.monotonic()))
            _r, wlist, xlist = select.select([], [sock], [sock], wait_slice)
            if xlist:
                return None
            if not wlist:
                continue
            try:
                n_sent = sock.send(req_bytes[sent:])
                if n_sent <= 0:
                    return None
                sent += n_sent
            except (BlockingIOError, ssl.SSLWantWriteError):
                continue

        chunks: list[bytes] = []
        total_len = 0
        hdr_end = -1
        content_length: int | None = None
        is_chunked = False
        buf = bytearray()
        while True:
            if _is_pause_or_stop_requested(is_paused_fn=is_paused_fn):
                return None
            if deadline is not None and time.monotonic() >= deadline:
                return None
            wait_slice = 0.05 if deadline is None else min(0.05, max(0.005, deadline - time.monotonic()))
            rlist, _w, xlist = select.select([sock], [], [sock], wait_slice)
            if xlist:
                break
            if not rlist:
                continue
            try:
                data = sock.recv(65536)
            except (BlockingIOError, ssl.SSLWantReadError):
                continue
            except (ConnectionResetError, OSError):
                break
            if not data:
                break
            chunks.append(data)
            buf.extend(data)
            total_len += len(data)
            if hdr_end < 0:
                idx_sep = buf.find(b"\r\n\r\n")
                if idx_sep >= 0:
                    hdr_end = idx_sep
                    hdr_text = bytes(buf[:hdr_end]).decode("latin-1", errors="ignore")
                    for hline in hdr_text.splitlines()[1:]:
                        if ":" in hline:
                            hk, hv = hline.split(":", 1)
                            hk_low = hk.strip().lower()
                            if hk_low == "content-length":
                                try:
                                    content_length = int(hv.strip())
                                except ValueError:
                                    content_length = None
                            elif hk_low == "transfer-encoding" and "chunked" in hv.lower():
                                is_chunked = True
            if hdr_end >= 0:
                body_len = len(buf) - (hdr_end + 4)
                if content_length is not None and body_len >= content_length:
                    break
                if is_chunked and buf.endswith(b"0\r\n\r\n"):
                    break
            if total_len >= 16 * 1024 * 1024:
                break

        raw_resp = bytes(buf) if buf else b"".join(chunks)
        if not raw_resp:
            return None
        sep_idx = raw_resp.find(b"\r\n\r\n")
        if sep_idx < 0:
            return None
        hdr_block = raw_resp[:sep_idx].decode("latin-1", errors="ignore")
        status_line = hdr_block.splitlines()[0] if hdr_block else ""
        parts = status_line.split()
        if len(parts) < 2:
            return None
        try:
            status_code = int(parts[1])
        except ValueError:
            return None
        raw_body = raw_resp[sep_idx + 4 :]
        if is_chunked:
            raw_body = _decode_http_chunked_body(raw_body)
        elif content_length is not None:
            raw_body = raw_body[:content_length]
        return status_code, raw_body
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_http_fast(url: str, timeout_sec: float | None = None) -> bool:
    """Non-blocking HTTP health probe polling pause/stop sentinels every 50ms with zero fixed step timeout by default."""
    res = _http_get_nonblocking(url, timeout_sec=timeout_sec)
    return bool(res is not None and 200 <= int(res[0]) < 500)


def discover_ollama_models(ollama_endpoint: str, timeout_sec: float | None = None) -> list[str]:
    url = f"{ollama_endpoint.rstrip('/')}/api/tags"
    res = _http_get_nonblocking(url, timeout_sec=timeout_sec)
    if res is None or int(res[0]) != 200:
        return []
    try:
        data = json.loads(res[1].decode("utf-8", errors="ignore"))
        return [
            str(m.get("name"))
            for m in (data.get("models") or [])
            if isinstance(m, dict) and m.get("name")
        ]
    except (ValueError, TypeError):
        return []


def validate_repo_slug(slug: str) -> str:
    cleaned = str(slug or "").strip()
    if not _REPO_SLUG_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid GitHub repository slug: {slug!r}")
    return cleaned


def validate_program_handle(handle: str) -> str:
    cleaned = str(handle or "").strip().lower()
    if not _HANDLE_RE.match(cleaned):
        raise ValueError(f"Invalid program handle: {handle!r}")
    return cleaned


def parse_target_spec(raw_target: str, default_program: str) -> tuple[str, Path]:
    """
    Parses a `--target` specification into `(program_handle, resolved_path)`.
    Supports Windows-safe per-target program overrides:
      - `program=C:\\path\\to\\repo` (preferred on Windows)
      - `C:\\path\\to\\repo::program`
      - Plain `C:\\path\\to\\repo` (uses `default_program`)
    """
    raw = str(raw_target or "").strip()
    prog_raw = default_program
    path_raw = raw
    if "::" in raw:
        left, right = raw.rsplit("::", 1)
        if left.strip() and right.strip() and _HANDLE_RE.match(right.strip()):
            path_raw = left.strip()
            prog_raw = right.strip()
    elif "=" in raw:
        left, right = raw.split("=", 1)
        if left.strip() and right.strip() and _HANDLE_RE.match(left.strip()) and not Path(raw).exists():
            prog_raw = left.strip()
            path_raw = right.strip()
    return validate_program_handle(prog_raw), Path(path_raw).resolve()


def scan_draft_safety_violations(markdown_text: str) -> list[dict[str, str]]:
    """
    Audits a generated Markdown draft for hard safety & formatting violations:
      - Unredacted credentials / private keys
      - Corrupted HTML entities (`&lt;`, `&gt;`)
      - Illegal ASCII control characters / `U+FFFD` replacement glyphs
    """
    violations: list[dict[str, str]] = []
    text = markdown_text or ""

    for name, pat in _SECRET_LEAK_PATTERNS:
        if pat.search(text):
            violations.append(
                {
                    "code": f"SECRET_LEAK:{name}",
                    "severity": "CRITICAL",
                    "message": f"Potential unredacted secret ({name}) detected in draft.",
                }
            )

    if _HTML_ENTITY_LEAK_RE.search(text):
        violations.append(
            {
                "code": "HTML_ENTITY_CORRUPTION",
                "severity": "HIGH",
                "message": "Literal HTML entity (&lt;/&gt;/&amp;) detected; must be repaired before staging.",
            }
        )

    if _CONTROL_CHAR_RE.search(text):
        violations.append(
            {
                "code": "CONTROL_CHAR_OR_MOJIBAKE",
                "severity": "HIGH",
                "message": "Control character or U+FFFD replacement glyph detected in draft.",
            }
        )

    return violations


def _sha256_file(path: Path) -> str:
    """Computes deterministic SHA-256 content digest of a local file without loading huge files at once."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def discover_har_targets(
    explicit_hars: Sequence[str] = (),
    har_dirs: Sequence[str] = (),
    *,
    default_program: str = "generic",
    include_default_dirs: bool = True,
    workspace_root: Path | None = None,
) -> tuple[list[tuple[str, Path]], list[str]]:
    """
    Discovers `.har` HTTP archive captures to threat-hunt during autonomous cycles.

    Supports:
      - Explicit `--har path/to/file.har` or `--har program=path/to/file.har` (Windows-drive safe)
      - Explicit `--har-dir <dir>` watch folders (shallow non-recursive, symlinks skipped)
      - Default workspace HAR watch folders (`<workspace>/reports/har` and `<workspace>/..`)
    Returns `(ordered_unique_pairs, watched_dirs)` where each pair is `(explicit_program_or_empty, Path)`.
    """
    root = workspace_root or RFCHUNT_ROOT
    discovered: list[tuple[str, Path]] = []
    seen_resolved: set[str] = set()
    watched_dirs: list[str] = []

    def _add_har(prog_hint: str, candidate: Path) -> None:
        try:
            if not candidate.is_file() or candidate.is_symlink():
                return
            if candidate.suffix.lower() != ".har":
                return
            key = str(candidate.resolve()).lower()
        except OSError:
            return
        if key in seen_resolved:
            return
        seen_resolved.add(key)
        discovered.append((prog_hint.strip().lower(), candidate.resolve()))

    for raw in explicit_hars or ():
        s = str(raw or "").strip()
        if not s:
            continue
        prog_hint = ""
        path_part = s
        if "=" in s:
            left, right = s.split("=", 1)
            if left.strip() and not (len(left.strip()) == 1 and right.startswith(("\\", "/"))):
                prog_hint = left.strip()
                path_part = right.strip()
        p = Path(path_part)
        if not p.is_absolute():
            p = (root / p).resolve()
        _add_har(prog_hint or (default_program if default_program != "generic" else ""), p)

    dir_candidates: list[Path] = []
    for raw_d in har_dirs or ():
        ds = str(raw_d or "").strip()
        if not ds:
            continue
        dp = Path(ds)
        if not dp.is_absolute():
            dp = (root / dp).resolve()
        dir_candidates.append(dp)

    if include_default_dirs:
        dir_candidates.append((root / "reports" / "har").resolve())
        if root.parent.is_dir():
            dir_candidates.append(root.parent.resolve())

    seen_dirs: set[str] = set()
    for dp in dir_candidates:
        try:
            dkey = str(dp.resolve()).lower()
        except OSError:
            continue
        if dkey in seen_dirs:
            continue
        seen_dirs.add(dkey)
        if not dp.is_dir():
            continue
        watched_dirs.append(str(dp))
        try:
            children = sorted(dp.iterdir(), key=lambda x: x.name.lower())
        except OSError:
            continue
        for child in children:
            _add_har("", child)

    return discovered, watched_dirs


def infer_har_program_handle(
    har_path: Path,
    *,
    explicit_program: str = "",
    default_program: str = "generic",
    eligibility_db: Any | None = None,
) -> str:
    """
    Infers the best matching HackerOne program handle for a `.har` file by matching
    observed request hostnames against `ProgramEligibilityDB` in-scope assets.
    """
    if explicit_program and explicit_program.strip().lower() != "generic":
        return explicit_program.strip().lower()

    if eligibility_db is not None:
        try:
            from engine.program_eligibility_db import is_host_in_scope

            raw_doc = json.loads(har_path.read_text(encoding="utf-8", errors="replace"))
            entries = (raw_doc.get("log") or {}).get("entries") if isinstance(raw_doc, dict) else None
            hosts: list[str] = []
            if isinstance(entries, list):
                for ent in entries[:200]:
                    if not isinstance(ent, dict):
                        continue
                    req_url = str(((ent.get("request") or {}).get("url")) or "").strip()
                    if not req_url:
                        continue
                    h = (urllib.parse.urlparse(req_url).hostname or "").strip().lower()
                    if h and h not in ("localhost", "127.0.0.1", "::1"):
                        hosts.append(h)
            if hosts:
                counts: dict[str, int] = {}
                for rec in eligibility_db.list_all():
                    if not rec.in_scope_assets:
                        continue
                    hits = 0
                    for h in hosts:
                        ok, _ = is_host_in_scope(h, rec.in_scope_assets, rec.out_of_scope_assets)
                        if ok:
                            hits += 1
                    if hits > 0:
                        counts[rec.handle] = hits
                if counts:
                    return min(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0]
        except Exception as _scope_err:  # noqa: BLE001
            _ = _scope_err

    return (default_program or "generic").strip().lower() or "generic"


_PROGRESS_LOG_LOCK = threading.Lock()
_CHILD_PROGRESS_PREFIXES = ("[*]", "[preflight]", "[+]", "[!]", "[RFCHunt]", "[stage", "[STAGE")


def _emit_progress(msg: str, *, enabled: bool = True) -> None:
    if not enabled:
        return
    with _PROGRESS_LOG_LOCK:
        print(f"[RFCHunt] {msg}", flush=True)


def _tail_join(chunks: deque[str], limit: int = 2000) -> str:
    joined = "".join(chunks)
    return joined[-limit:] if len(joined) > limit else joined


def _probe_free_vram_mb() -> float:
    """Safely probes runtime free VRAM in MB from `ollama_manager.get_runtime_system_resources()`."""
    try:
        from ollama_manager import get_runtime_system_resources

        res = get_runtime_system_resources()
        raw = res.get("free_vram_mb", 0.0) if isinstance(res, Mapping) else getattr(res, "free_vram_mb", 0.0)
        return max(0.0, float(raw or 0.0))
    except Exception:  # noqa: BLE001
        return 0.0


def resolve_cpu_safe_cycle_model(
    requested_model: str | None,
    ollama_tags: Sequence[str],
    *,
    free_vram_mb: float | None = None,
    force_heavy_on_cpu: bool = False,
) -> tuple[str | None, str | None]:
    """
    Selects a CPU-safe local Ollama security model for the cycle when `free_vram_mb <= 0.0`,
    downshifting >=20B/heavy MoE tags (e.g. `glm-4.7-flash`) to a compact <=9B security model
    unless `force_heavy_on_cpu=True` or `RFCHUNT_FORCE_HEAVY_CPU_MODEL=1`.
    """
    from engine.gha_llm_verifier import (
        is_compact_cpu_model,
        is_heavy_cpu_bottleneck_model,
        select_preferred_ollama_security_model,
    )

    eff_force = bool(force_heavy_on_cpu) or os.environ.get("RFCHUNT_FORCE_HEAVY_CPU_MODEL", "").strip() == "1"
    eff_vram = _probe_free_vram_mb() if free_vram_mb is None else max(0.0, float(free_vram_mb))
    req = (requested_model or "").strip() or None
    if not ollama_tags:
        return (req, None)

    if eff_vram > 0.0:
        if req:
            return (req, None)
        primary, _ = select_preferred_ollama_security_model(ollama_tags, free_vram_mb=eff_vram)
        return (primary or None, None)

    if req:
        if not eff_force and is_heavy_cpu_bottleneck_model(req):
            primary, _ = select_preferred_ollama_security_model(
                ollama_tags,
                explicit_model=req,
                free_vram_mb=0.0,
                prefer_compact_on_cpu=True,
            )
            if primary and primary != req:
                return (primary, f"cpu_only_downshift_from:{req}")
        return (req, None)

    primary, _ = select_preferred_ollama_security_model(
        ollama_tags,
        free_vram_mb=0.0,
        prefer_compact_on_cpu=True,
    )
    if primary:
        return (primary, "cpu_only_auto_selected_compact_security_model" if is_compact_cpu_model(primary) else None)
    return (None, None)


def build_process_env(
    *,
    modelfusion_endpoint: str,
    ollama_endpoint: str,
    use_modelfusion: bool,
    model_override: str | None = None,
    offline: bool = False,
) -> dict[str, str]:
    """Process-scoped environment only — never touches Windows Registry or user/system PATH."""
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    env["MODELFUSION_ENDPOINT"] = modelfusion_endpoint.rstrip("/")
    env["RFCHUNT_USE_MODELFUSION"] = "1" if use_modelfusion else "0"
    env["OLLAMA_ENDPOINT"] = ollama_endpoint.rstrip("/")
    env["LOCAL_OLLAMA_ENDPOINT"] = ollama_endpoint.rstrip("/")
    env["RFCHUNT_ENABLE_ANTI_JUNK_GUARD"] = "1"
    if offline:
        env["RFCHUNT_OFFLINE"] = "1"
    if model_override and model_override.strip():
        clean_model = model_override.strip()
        env["RFCHUNT_LLM_MODEL"] = clean_model
        env["LOCAL_MODEL"] = clean_model
        env["RFCHUNT_OLLAMA_MODEL"] = clean_model
    if ("RFCHUNT_DISABLE_FUSION" not in env or "USE_MODEL_FUSION" not in env) and _probe_free_vram_mb() <= 0.0:
        env.setdefault("RFCHUNT_DISABLE_FUSION", "1")
        env.setdefault("USE_MODEL_FUSION", "0")
    return env


def run_step(
    label: str,
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_sec: float | None = None,
    dry_run: bool = False,
    is_paused_fn: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """
    Executes one CLI stage with `shell=False`, hidden console (`CREATE_NO_WINDOW` + `SW_HIDE`),
    pause-sentinel polling every 0.25s, optional caller-supplied timeout, process-tree
    termination on pause/timeout, and structured telemetry.
    """
    started = time.monotonic()
    if dry_run:
        return {
            "label": label,
            "status": "dry_run_planned",
            "exit_code": 0,
            "duration_sec": 0.0,
            "command": list(cmd),
            "stdout_tail": "",
            "stderr_tail": "",
        }
    eff_timeout: float | None = (
        float(timeout_sec)
        if (timeout_sec is not None and float(timeout_sec) > 0)
        else None
    )
    emit_progress = str(env.get("RFCHUNT_PROGRESS_LOG") or "").strip() == "1"
    try:
        heartbeat_sec = max(1.0, float(env.get("RFCHUNT_HEARTBEAT_SEC") or "30.0"))
    except ValueError:
        heartbeat_sec = 30.0

    proc: subprocess.Popen[str] | None = None
    out_buf: deque[str] = deque()
    err_buf: deque[str] = deque()
    buf_lock = threading.Lock()
    t_out: threading.Thread | None = None
    t_err: threading.Thread | None = None
    cmd_is_json = "--json" in cmd
    try:
        if emit_progress:
            if eff_timeout is None:
                _emit_progress(f"-> starting {label} (timeout=unbounded)")
            else:
                _emit_progress(f"-> starting {label} (timeout={int(eff_timeout)}s)")
        proc = silent_subprocess_popen(
            list(cmd),
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        out_len = [0]
        err_len = [0]
        last_child_log = [0.0]

        def _drain(stream: Any, buf: deque[str], total_ref: list[int], is_err: bool) -> None:
            if stream is None:
                return
            try:
                for line in iter(stream.readline, ""):
                    with buf_lock:
                        buf.append(line)
                        total_ref[0] += len(line)
                        while total_ref[0] > 8192 and len(buf) > 1:
                            dropped = buf.popleft()
                            total_ref[0] -= len(dropped)
                    if emit_progress and (is_err or not cmd_is_json):
                        stripped = line.strip()
                        if stripped and (
                            stripped.startswith(_CHILD_PROGRESS_PREFIXES)
                            or "timed out" in stripped.lower()
                        ):
                            now_t = time.monotonic()
                            if now_t - last_child_log[0] >= 2.0:
                                last_child_log[0] = now_t
                                _emit_progress(f"   [{label}] {stripped[:200]}")
            except (OSError, ValueError):
                pass

        t_out = threading.Thread(target=_drain, args=(proc.stdout, out_buf, out_len, False), daemon=True)
        t_err = threading.Thread(target=_drain, args=(proc.stderr, err_buf, err_len, True), daemon=True)
        t_out.start()
        t_err.start()
        deadline: float | None = (started + eff_timeout) if eff_timeout is not None else None
        last_hb = started
        aborted_by_pause = False
        while proc.poll() is None:
            if _is_pause_or_stop_requested(env, is_paused_fn=is_paused_fn):
                aborted_by_pause = True
                break
            now_t = time.monotonic()
            if deadline is not None and now_t >= deadline:
                raise subprocess.TimeoutExpired(list(cmd), eff_timeout)
            if emit_progress and now_t - last_hb >= heartbeat_sec:
                last_hb = now_t
                if eff_timeout is None:
                    _emit_progress(f"... {label} still running ({int(now_t - started)}s)")
                else:
                    _emit_progress(f"... {label} still running ({int(now_t - started)}s / {int(eff_timeout)}s)")
            sleep_for = 0.25 if deadline is None else min(0.25, max(0.02, deadline - now_t))
            time.sleep(sleep_for)

        if aborted_by_pause:
            killed_tree = 0
            if proc.pid:
                try:
                    from engine.memory_reclaimer import terminate_process_tree

                    killed_tree = terminate_process_tree(proc.pid)
                except Exception:  # noqa: BLE001
                    with contextlib.suppress(Exception):
                        proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(timeout=2.0)
            for _pipe in (proc.stdout, proc.stderr):
                if _pipe is not None:
                    with contextlib.suppress(Exception):
                        _pipe.close()
            t_out.join(timeout=0.5)
            t_err.join(timeout=0.5)
            with buf_lock:
                cap_out = _tail_join(out_buf, 2000)
                cap_err = _tail_join(err_buf, 1600)
            dur = round(time.monotonic() - started, 2)
            _emit_progress(f"<- {label} paused/aborted ({dur}s, tree_killed={killed_tree})", enabled=emit_progress)
            return {
                "label": label,
                "status": "paused",
                "exit_code": 0,
                "duration_sec": dur,
                "command": list(cmd),
                "stdout_tail": cap_out,
                "stderr_tail": cap_err,
            }

        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        with buf_lock:
            out_txt = _tail_join(out_buf, 2000)
            err_txt = _tail_join(err_buf, 2000)
        rc = int(proc.returncode or 0)
        dur = round(time.monotonic() - started, 2)
        status = "ok" if rc == 0 else "failed"
        _emit_progress(f"<- {label} {status} (rc={rc}, {dur}s)", enabled=emit_progress)
        return {
            "label": label,
            "status": status,
            "exit_code": rc,
            "duration_sec": dur,
            "command": list(cmd),
            "stdout_tail": out_txt,
            "stderr_tail": err_txt,
        }
    except subprocess.TimeoutExpired as exc:
        killed_tree = 0
        if proc is not None and proc.pid:
            try:
                from engine.memory_reclaimer import terminate_process_tree

                killed_tree = terminate_process_tree(proc.pid)
            except Exception:  # noqa: BLE001
                with contextlib.suppress(Exception):
                    proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(timeout=2.0)
            for _pipe in (proc.stdout, proc.stderr):
                if _pipe is not None:
                    with contextlib.suppress(Exception):
                        _pipe.close()
            if t_out is not None:
                t_out.join(timeout=0.5)
            if t_err is not None:
                t_err.join(timeout=0.5)
        with buf_lock:
            cap_out = _tail_join(out_buf, 2000)
            cap_err = _tail_join(err_buf, 1600)
        to_note = f"Timed out after {timeout_sec}s (tree_killed={killed_tree}): {exc}"
        merged_err = f"{cap_err}\n{to_note}".strip() if cap_err else to_note
        dur = round(time.monotonic() - started, 2)
        _emit_progress(f"<- {label} timeout (rc=124, {dur}s, tree_killed={killed_tree})", enabled=emit_progress)
        return {
            "label": label,
            "status": "timeout",
            "exit_code": 124,
            "duration_sec": dur,
            "command": list(cmd),
            "stdout_tail": cap_out,
            "stderr_tail": merged_err[-2000:],
        }
    except OSError as exc:
        dur = round(time.monotonic() - started, 2)
        _emit_progress(f"<- {label} exec_error ({dur}s): {exc}", enabled=emit_progress)
        return {
            "label": label,
            "status": "exec_error",
            "exit_code": 127,
            "duration_sec": dur,
            "command": list(cmd),
            "stdout_tail": "",
            "stderr_tail": str(exc),
        }
    finally:
        if proc is not None and proc.poll() is None:
            try:
                from engine.memory_reclaimer import terminate_process_tree

                terminate_process_tree(proc.pid)
            except Exception:  # noqa: BLE001
                with contextlib.suppress(Exception):
                    proc.kill()


def _load_draft_qa_cache(cache_path: Path) -> dict[str, dict[str, Any]]:
    if not cache_path.is_file():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict) and isinstance(data.get("entries"), dict):
            return {str(k): dict(v) for k, v in data["entries"].items() if isinstance(v, dict)}
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    return {}


def _save_draft_qa_cache(cache_path: Path, entries: dict[str, dict[str, Any]]) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        # Keep cache bounded so multi-month runs stay lightweight
        if len(entries) > 500:
            items = sorted(
                entries.items(),
                key=lambda kv: str(kv[1].get("checked_utc") or ""),
                reverse=True,
            )[:500]
            entries = dict(items)
        cache_path.write_text(
            json.dumps(
                {"schema": "rfchunt.draft_qa_cache.v1", "updated_utc": utc_now_iso(), "entries": entries},
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass


def _build_isolated_worker_argv(raw_argv: Sequence[str], cycle_num: int) -> list[str]:
    """
    Constructs child worker argv from supervisor argv by stripping watch-loop flags
    and pinning `--single-cycle-worker --worker-cycle-num <N>` so each LangGraph cycle
    exits cleanly and returns 100% of its heap arenas to the OS.
    """
    strip_bool = {
        "--watch",
        "--isolate-cycle-process",
        "--no-isolate-cycle-process",
        "--single-cycle-worker",
    }
    strip_with_val = {"--interval-minutes", "--max-cycles", "--worker-cycle-num"}
    out: list[str] = []
    i = 0
    raw_list = list(raw_argv)
    while i < len(raw_list):
        tok = str(raw_list[i])
        if tok in strip_bool:
            i += 1
            continue
        if tok in strip_with_val:
            i += 2
            continue
        if any(tok.startswith(f"{flag}=") for flag in strip_with_val):
            i += 1
            continue
        out.append(tok)
        i += 1
    out.extend(["--single-cycle-worker", "--worker-cycle-num", str(max(1, int(cycle_num)))])
    return out


def compute_rfchunt_code_fingerprint(root: Path | None = None) -> dict[str, tuple[int, int]]:
    """
    Computes a lightweight `(mtime_ns, size)` fingerprint across core RFCHunt
    entrypoints and top-level `engine/*.py` modules without recursive directory walks.
    """
    base = (root or RFCHUNT_ROOT).resolve()
    candidates: list[Path] = [
        base / "hunt.py",
        base / "revenue_cli.py",
        base / "rfc_hunt_swarm.py",
        base / "scripts" / "autonomous_hunt.py",
    ]
    engine_dir = base / "engine"
    try:
        if engine_dir.is_dir():
            candidates.extend(sorted(engine_dir.glob("*.py")))
    except OSError:
        pass

    fingerprint: dict[str, tuple[int, int]] = {}
    for candidate in candidates:
        try:
            if not candidate.is_file():
                continue
            st = candidate.stat()
            rel = candidate.relative_to(base).as_posix()
            fingerprint[rel] = (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            continue
    return fingerprint


def diff_code_fingerprints(
    prev: Mapping[str, tuple[int, int]],
    curr: Mapping[str, tuple[int, int]],
) -> list[str]:
    """Returns sorted list of added, removed, or modified relative paths."""
    all_paths = set(prev.keys()) | set(curr.keys())
    return sorted(p for p in all_paths if prev.get(p) != curr.get(p))


def compute_isolated_worker_timeout_sec(args: argparse.Namespace) -> float | None:
    """
    Returns None (unbounded) by default so autonomous cycle workers are never killed by
    wall-clock deadlines. Preserves bounded watchdog scaling ONLY when explicit positive
    `ensemble_timeout_sec` or `step_timeout_sec` overrides are provided.
    """
    raw_ens = getattr(args, "ensemble_timeout_sec", None)
    raw_step = getattr(args, "step_timeout_sec", None)
    has_ens = raw_ens is not None and float(raw_ens) > 0
    has_step = raw_step is not None and float(raw_step) > 0
    if not has_ens and not has_step:
        return None
    max_repos_n = max(1, int(getattr(args, "max_repos", 2) or 2))
    ens_t = float(raw_ens) if has_ens else 1800.0
    step_t = max(float(raw_step) if has_step else 600.0, 1200.0)
    raw_retries = getattr(args, "ensemble_retries", None)
    if raw_retries is None:
        env_r = str(os.environ.get("RFCHUNT_STAGE3_ENSEMBLE_RETRIES") or "").strip()
        try:
            raw_retries = int(env_r) if env_r else 1
        except ValueError:
            raw_retries = 1
    retries_n = max(0, min(3, int(raw_retries)))
    ens_total = ens_t + (min(3600.0, ens_t * 1.5) if retries_n >= 1 else 0.0)
    per_repo = ens_total + step_t
    return max(3600.0, min(21600.0, per_repo * max_repos_n + 900.0))


def should_use_isolated_supervisor(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str] | None = None,
) -> bool:
    """
    Determines whether `--watch` runs as a thin, Windows-safe, IDE-pipe-safe
    cycle-isolated supervisor so every cycle spawns a fresh worker process and
    hot-swaps code updates at cycle boundaries without changing the supervisor PID.
    """
    if (
        not getattr(args, "watch", False)
        or getattr(args, "dry_run", False)
        or getattr(args, "single_cycle_worker", False)
        or getattr(args, "no_isolate_cycle_process", False)
    ):
        return False
    if getattr(args, "isolate_cycle_process", False):
        return True
    if getattr(args, "embedded", False):
        return False

    env_map = os.environ if env is None else env
    raw_hot_swap = str(env_map.get("RFCHUNT_HOT_SWAP", "1") or "1").strip().lower()
    if raw_hot_swap in {"0", "false", "no", "off"}:
        try:
            from ollama_manager import compute_adaptive_memory_profile

            return bool(compute_adaptive_memory_profile().get("isolate_cycle_process", False))
        except Exception:  # noqa: BLE001
            return False
    return True


def classify_hunt_step_failure(
    rc: int,
    stdout: str,
    stderr: str,
    timed_out: bool,
) -> str:
    """
    Classifies a hunt step outcome for intelligent retry routing:
      - 'ok'
      - 'timeout'
      - 'oom_or_memory'
      - 'ollama_busy'
      - 'transient'
      - 'fatal_cli_or_roe'
    """
    if int(rc) == 0 and not timed_out:
        return "ok"
    if timed_out or int(rc) == 124:
        return "timeout"

    combined = f"{stdout or ''}\n{stderr or ''}".lower()

    fatal_markers = (
        "usage:",
        "unrecognized arguments",
        "invalid choice",
        "safety_violation",
        "blocked_by_eligibility",
        "repository not found",
        "404",
        "authentication failed",
        "could not read username",
        "permission denied (publickey)",
        "not possible to fast-forward",
        "diverging branches",
        "target path does not exist",
        "does not exist",
    )
    if any(tok in combined for tok in fatal_markers) or int(rc) == 2:
        return "fatal_cli_or_roe"

    oom_markers = (
        "memoryerror",
        "out of memory",
        "cannot allocate memory",
        "winerror 1455",
        "paging file",
        "std::bad_alloc",
    )
    if any(tok in combined for tok in oom_markers):
        return "oom_or_memory"

    ollama_markers = (
        "ollamalocktimeouterror",
        "ollama lock",
        "timed out acquiring ollama",
        "model is loading",
        "11434",
    )
    if any(tok in combined for tok in ollama_markers):
        return "ollama_busy"

    transient_markers = (
        "could not resolve",
        "timed out",
        "connection reset",
        "unable to access",
        "index.lock",
        "temporary failure",
        "remote end hung up",
        "connection refused",
        "database is locked",
        "http 500",
        "http 502",
        "http 503",
        "http 504",
        "502 bad gateway",
        "503 service",
        "504 gateway",
        "5xx",
        "tls handshake",
        "ssl",
    )
    if any(tok in combined for tok in transient_markers):
        return "transient"

    if "not found" in combined:
        return "fatal_cli_or_roe"

    return "fatal_cli_or_roe"


def _set_or_replace_cli_flag(argv: list[str], flag: str, value: str) -> list[str]:
    """Replaces `--flag <val>` or `--flag=<val>` in `argv`, or appends `[flag, value]` if absent."""
    out: list[str] = []
    replaced = False
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == flag and i + 1 < len(argv):
            if not replaced:
                out.extend([flag, value])
                replaced = True
            i += 2
            continue
        if tok.startswith(f"{flag}="):
            if not replaced:
                out.extend([flag, value])
                replaced = True
            i += 1
            continue
        out.append(tok)
        i += 1
    if not replaced:
        out.extend([flag, value])
    return out


def _get_cli_flag_value(argv: Sequence[str], flag: str) -> str | None:
    i = 0
    while i < len(argv):
        tok = str(argv[i])
        if tok == flag and i + 1 < len(argv):
            return str(argv[i + 1])
        if tok.startswith(f"{flag}="):
            return tok.split("=", 1)[1]
        i += 1
    return None


def _inspect_completed_ensemble_tools(ens_out_dir: Path) -> list[str]:
    """Inspects an `ensemble_audit` output directory for tool IDs whose output artifacts already succeeded."""
    completed: list[str] = []
    if not ens_out_dir.is_dir():
        return completed

    fv_path = ens_out_dir / "formal_verification_report.json"
    if fv_path.is_file():
        try:
            fv = json.loads(fv_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(fv, dict):
                l4 = fv.get("lean4") or {}
                if isinstance(l4, dict) and str(l4.get("status") or "").startswith("executed_"):
                    completed.append("formal_lean4")
                z3_st = fv.get("z3_smt") or {}
                if isinstance(z3_st, dict) and str(z3_st.get("status") or "").startswith("executed_"):
                    completed.append("formal_z3")
        except (OSError, json.JSONDecodeError, ValueError):
            pass

    for ledger_name in ("coverage_ledger.json", "ensemble_all_findings.json"):
        lp = ens_out_dir / ledger_name
        if not lp.is_file():
            continue
        try:
            doc = json.loads(lp.read_text(encoding="utf-8", errors="ignore"))
            scanners = doc.get("scanners") if isinstance(doc, dict) else None
            if isinstance(scanners, dict):
                for tid, st in scanners.items():
                    st_str = str((st or {}).get("status") or "")
                    if st_str.startswith(("executed_", "completed")) and tid not in completed:
                        completed.append(str(tid))
        except (OSError, json.JSONDecodeError, ValueError):
            pass

    return completed


def compute_adaptive_retry_plan(
    attempt: int,
    kind: str,
    current_timeout: float | None,
    argv: Sequence[str],
    free_ram_gb: float | None = None,
    *,
    completed_tools: Sequence[str] = (),
    max_attempts: int = 2,
    is_git_sync: bool = False,
) -> dict[str, Any]:
    """
    Computes the next intelligent retry plan for a failed hunt step.
    Never blindly repeats the exact same failing call, never strips `--model`,
    and never injects `--no-llm`.
    """
    next_argv = [str(a) for a in argv]
    cur_t: float | None = (
        max(5.0, float(current_timeout))
        if (current_timeout is not None and float(current_timeout) > 0)
        else None
    )

    if attempt >= max_attempts or kind in ("ok", "fatal_cli_or_roe"):
        return {
            "should_retry": False,
            "next_attempt": attempt,
            "backoff_sec": 0.0,
            "next_timeout_sec": cur_t,
            "next_argv": next_argv,
            "env_overrides": {},
            "reason": f"no_retry:{kind}",
        }

    if is_git_sync:
        if kind not in ("transient", "timeout"):
            return {
                "should_retry": False,
                "next_attempt": attempt,
                "backoff_sec": 0.0,
                "next_timeout_sec": cur_t,
                "next_argv": next_argv,
                "env_overrides": {},
                "reason": f"no_retry_git:{kind}",
            }
        base_backoff = 1.5 * (2 ** max(0, int(attempt) - 1))
        jitter = round(random.uniform(0.0, 0.35), 2)
        next_timeout = (min(300.0, float(int(cur_t * 1.25))) if kind == "timeout" else cur_t) if cur_t is not None else None
        return {
            "should_retry": True,
            "next_attempt": attempt + 1,
            "backoff_sec": round(base_backoff + jitter, 2),
            "next_timeout_sec": next_timeout,
            "next_argv": next_argv,
            "env_overrides": {},
            "reason": f"git_retry:{kind}",
        }

    # stage3_ensemble_audit retry plan (LLM / --model ALWAYS preserved!)
    if "--resume" not in next_argv:
        next_argv.append("--resume")

    cur_sw = _get_cli_flag_value(next_argv, "--swarm-workers")
    if cur_sw is not None:
        try:
            if int(cur_sw) > 1:
                next_argv = _set_or_replace_cli_flag(next_argv, "--swarm-workers", "1")
        except ValueError:
            pass

    env_overrides: dict[str, str] = {}
    if kind in ("oom_or_memory", "ollama_busy", "transient") or (free_ram_gb is not None and float(free_ram_gb) < 12.0):
        env_overrides["RFCHUNT_SCANNER_INNER_WORKERS"] = "1"

    if kind == "timeout":
        next_timeout: float | None = float(min(3600, max(60, int(cur_t * 1.5)))) if cur_t is not None else None
        if next_timeout is not None:
            next_max_dur = max(60, int(next_timeout * 0.85))
            next_argv = _set_or_replace_cli_flag(next_argv, "--max-duration", str(next_max_dur))

        merged_disabled: list[str] = []
        existing_disabled = _get_cli_flag_value(next_argv, "--disabled-tools") or ""
        for tok in existing_disabled.split(","):
            clean_tok = tok.strip().lower()
            if clean_tok and clean_tok not in merged_disabled:
                merged_disabled.append(clean_tok)
        for tid in completed_tools:
            clean_tid = str(tid or "").strip().lower()
            if clean_tid and clean_tid not in merged_disabled:
                merged_disabled.append(clean_tid)
        if merged_disabled:
            next_argv = _set_or_replace_cli_flag(next_argv, "--disabled-tools", ",".join(merged_disabled))

        return {
            "should_retry": True,
            "next_attempt": attempt + 1,
            "backoff_sec": 2.0,
            "next_timeout_sec": next_timeout,
            "next_argv": next_argv,
            "env_overrides": env_overrides,
            "reason": "adaptive_timeout_scale_and_resume",
        }

    if kind in ("oom_or_memory", "ollama_busy", "transient"):
        next_timeout = float(min(3600, max(60, int(cur_t)))) if cur_t is not None else None
        backoff_sec = round(1.5 * attempt + random.uniform(0.0, 0.5), 2)
        return {
            "should_retry": True,
            "next_attempt": attempt + 1,
            "backoff_sec": backoff_sec,
            "next_timeout_sec": next_timeout,
            "next_argv": next_argv,
            "env_overrides": env_overrides,
            "reason": f"adaptive_{kind}_inner_workers_1",
        }

    return {
        "should_retry": False,
        "next_attempt": attempt,
        "backoff_sec": 0.0,
        "next_timeout_sec": cur_t,
        "next_argv": next_argv,
        "env_overrides": {},
        "reason": f"no_retry:{kind}",
    }


def count_repo_files_bounded(repo_dir: Path, *, limit: int = 15_001) -> int:
    """Bounded `os.walk` file counter stopping early once `limit` non-skipped files are seen."""
    if not repo_dir.is_dir() or limit <= 0:
        return 0
    skip_dirs = {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "target",
        "dist",
        "build",
        "__pycache__",
        ".next",
        ".nuxt",
        ".turbo",
        "coverage",
    }
    count = 0
    for _root, dirs, files in os.walk(repo_dir, followlinks=False):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        count += len(files)
        if count >= limit:
            return limit
    return count


def compute_stage2_fast_ooda_timeout(
    explicit_timeout_sec: float | None = None,
    *,
    base_step_timeout_sec: float | None = None,
    repo_dir: Path | None = None,
    file_count: int | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[float | None, int]:
    """
    Returns `(None, 0)` (unbounded) by default so `stage2_fast_ooda` never hits wall-clock kills.
    Honors explicit positive overrides when callers or tests pass `explicit_timeout_sec`,
    `RFCHUNT_STAGE2_FAST_OODA_TIMEOUT_SEC`, or `base_step_timeout_sec`.
    """
    env_map = env if env is not None else os.environ
    if explicit_timeout_sec is not None and float(explicit_timeout_sec) > 0:
        eff = max(60.0, min(3600.0, float(explicit_timeout_sec)))
        return eff, max(50, int(eff * 0.85))
    env_raw = str(env_map.get("RFCHUNT_STAGE2_FAST_OODA_TIMEOUT_SEC") or "").strip()
    if env_raw:
        try:
            parsed_env = float(env_raw)
            if parsed_env > 0:
                eff = max(60.0, min(3600.0, parsed_env))
                return eff, max(50, int(eff * 0.85))
        except ValueError:
            pass

    if base_step_timeout_sec is None or float(base_step_timeout_sec) <= 0:
        return None, 0

    if file_count is not None:
        fc = max(0, int(file_count))
    elif repo_dir is not None and Path(repo_dir).is_dir():
        fc = count_repo_files_bounded(Path(repo_dir), limit=15_001)
    else:
        fc = 0

    if fc > 15_000:
        recommended = 1200.0
    elif fc > 5_000:
        recommended = 900.0
    else:
        recommended = 600.0

    eff = max(60.0, min(3600.0, max(recommended, float(base_step_timeout_sec))))
    soft = max(50, int(eff * 0.85))
    return eff, soft


def compute_watchlist_sort_key(
    program: str,
    fresh_score: float,
    *,
    in_cooldown: bool,
    already_done: bool,
    orig_idx: int,
    env: Mapping[str, str] | None = None,
    repo_slug: str = "",
    offers_bounties: bool | None = None,
    is_vdp: bool | None = None,
    fast_payments: bool = False,
    is_saturated_monorepo: bool | None = None,
    never_scanned_local: bool = False,
) -> tuple[int, int, int, int, int, int, int, int, float, int]:
    """
    Ranks open, fast-paying cash BBPs (`common_codes`, `anthropic`, `crypto`, `vercel`,
    `coinbase`, `shopify`), fresh high-signal cash-BBPs (`fresh_score >= 50.0`), and
    untouched never-scanned open cash programs ahead of repeat stale targets, VDP,
    and saturated giant monorepos (`spotify/backstage`, `vercel/vercel`,
    `cloudflare/workerd`), while preserving policy-weight ordering within the same tier.
    """
    from engine.freshness_watcher import compute_target_priority_tiers
    from engine.program_eligibility_db import get_program_policy_weight

    weight = get_program_policy_weight(program, env=env)
    sat_rank, vdp_rank, is_dep, cash_tier = compute_target_priority_tiers(
        program,
        repo_slug=repo_slug,
        policy_weight=weight,
        offers_bounties=offers_bounties,
        is_vdp=is_vdp,
        fast_payments=fast_payments,
        is_saturated_monorepo=is_saturated_monorepo,
    )
    fresh_high_tier = (
        0
        if (float(fresh_score) >= 50.0 and vdp_rank == 0 and is_dep == 0 and sat_rank == 0)
        else 1
    )
    untouched_cash_tier = (
        0
        if (never_scanned_local and vdp_rank == 0 and is_dep == 0 and sat_rank == 0)
        else 1
    )
    return (
        1 if in_cooldown else 0,
        1 if already_done else 0,
        sat_rank,
        vdp_rank,
        is_dep,
        fresh_high_tier,
        untouched_cash_tier,
        cash_tier,
        -(float(fresh_score) * weight),
        orig_idx,
    )


def interleave_watchlist_by_program(
    items: Sequence[Mapping[str, Any]],
    *,
    tier_key: Callable[[Mapping[str, Any]], Hashable] | None = None,
) -> list[dict[str, Any]]:
    """
    Groups watchlist items by normalized `program` (preserving intra-program rank
    and program first-seen priority) and round-robins 1 item per distinct program
    per pass, retaining all items without truncation. When `tier_key` is provided,
    round-robin interleaving is applied strictly within each tier in first-seen
    tier order so higher-priority tiers always precede lower-priority tiers.
    """
    def _interleave_single_tier(tier_items: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        buckets: dict[str, list[dict[str, Any]]] = {}
        for raw in tier_items:
            item = dict(raw)
            prog_key = str(item.get("program") or "").strip().lower()
            buckets.setdefault(prog_key, []).append(item)
        if not buckets:
            return []
        res: list[dict[str, Any]] = []
        max_len = max(len(v) for v in buckets.values())
        for pos in range(max_len):
            for prog_items in buckets.values():
                if pos < len(prog_items):
                    res.append(prog_items[pos])
        return res

    if tier_key is None:
        return _interleave_single_tier(items)

    tiers: dict[Hashable, list[Mapping[str, Any]]] = {}
    for raw in items:
        tk = tier_key(raw)
        tiers.setdefault(tk, []).append(raw)

    out: list[dict[str, Any]] = []
    for tier_items in tiers.values():
        out.extend(_interleave_single_tier(tier_items))
    return out


def compute_stage3_ensemble_timeout(
    explicit_timeout_sec: float | None = None,
    *,
    base_step_timeout_sec: float | None = None,
    model: str | None = None,
    no_llm: bool = False,
    embedded: bool = False,
    free_vram_mb: float | None = None,
    free_ram_gb: float | None = None,
    cpu_busy_pct: float | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[float | None, int]:
    """
    Returns `(None, 0)` (unbounded) by default so `stage3_ensemble_audit` never hits
    wall-clock kills. Honors explicit positive overrides when callers or tests pass
    `explicit_timeout_sec`, `RFCHUNT_STAGE3_ENSEMBLE_TIMEOUT_SEC`, or `base_step_timeout_sec`.
    """
    env_map = env if env is not None else os.environ
    env_raw = str(env_map.get("RFCHUNT_STAGE3_ENSEMBLE_TIMEOUT_SEC") or "").strip()
    env_override: float | None = None
    if env_raw:
        try:
            parsed_env = float(env_raw)
            if parsed_env > 0:
                env_override = parsed_env
        except ValueError:
            env_override = None

    if explicit_timeout_sec is not None and float(explicit_timeout_sec) > 0:
        eff = max(60.0, min(3600.0, float(explicit_timeout_sec)))
        return eff, max(50, int(eff * 0.85))
    if env_override is not None:
        eff = max(60.0, min(3600.0, float(env_override)))
        return eff, max(50, int(eff * 0.85))
    if base_step_timeout_sec is None or float(base_step_timeout_sec) <= 0:
        return None, 0

    eff_ram = free_ram_gb
    eff_cpu = cpu_busy_pct
    if eff_ram is None or eff_cpu is None:
        try:
            from engine.concurrency_budget import get_host_pressure

            pressure = get_host_pressure()
            if eff_ram is None:
                eff_ram = float(pressure.free_ram_gb)
            if eff_cpu is None:
                eff_cpu = float(pressure.cpu_busy_pct)
        except (ImportError, OSError, RuntimeError, ValueError):
            eff_ram = 16.0 if eff_ram is None else eff_ram
            eff_cpu = 0.0 if eff_cpu is None else eff_cpu

    eff_vram = free_vram_mb
    if eff_vram is None:
        try:
            from ollama_manager import get_runtime_system_resources

            res = get_runtime_system_resources()
            eff_vram = float(getattr(res, "free_vram_mb", 0.0) or 0.0)
        except (ImportError, OSError, RuntimeError, ValueError):
            eff_vram = 0.0

    llm_enabled = (not bool(no_llm)) and (not bool(embedded))
    if llm_enabled:
        if float(eff_vram) <= 0.0:
            # CPU-only host running local Ollama + ensemble tools needs >= 1800s
            recommended = 1800.0
            if float(eff_cpu or 0.0) >= 85.0 or float(eff_ram or 0.0) < 12.0:
                recommended = 2100.0
        else:
            recommended = 1200.0
    else:
        recommended = 900.0

    eff_timeout = max(recommended, float(base_step_timeout_sec))
    eff_timeout = max(600.0, min(3600.0, eff_timeout))
    soft_max_dur = max(60, int(eff_timeout * 0.85))
    return eff_timeout, soft_max_dur


def sync_cached_git_repo(
    repo_dir: Path,
    repos_cache_dir: Path,
    *,
    label: str,
    env: dict[str, str],
    timeout_sec: float | None = None,
    max_attempts: int = 3,
    dry_run: bool = False,
) -> dict[str, Any]:
    """
    Updates an existing shallow git clone safely without console popups (`silent_subprocess_run`).
    - Strictly checks that `repo_dir.resolve()` is inside `repos_cache_dir.resolve()` before
      running `git fetch --depth 1 --no-tags origin` + `git reset --hard FETCH_HEAD`.
    - If `repo_dir` is outside `repos_cache_dir`, NEVER runs `reset --hard` (falls back to
      `git pull --ff-only --depth 1`).
    - Retries transient network/lock errors up to `max_attempts` with jittered backoff.
    """
    resolved_cache = repos_cache_dir.resolve()
    resolved_repo = repo_dir.resolve()
    inside_cache = resolved_repo != resolved_cache and resolved_repo.is_relative_to(resolved_cache)

    lp_args = ["-c", "core.longpaths=true"] if os.name == "nt" else []
    git_env = dict(os.environ)
    git_env.update(env)
    git_env["GIT_TERMINAL_PROMPT"] = "0"
    git_env["GIT_ASKPASS"] = ""

    if inside_cache:
        fetch_cmd = ["git", *lp_args, "-C", str(resolved_repo), "fetch", "--depth", "1", "--no-tags", "origin"]
        reset_cmd = ["git", *lp_args, "-C", str(resolved_repo), "reset", "--hard", "FETCH_HEAD"]
        sync_mode = "fetch_reset_cached"
    else:
        fetch_cmd = ["git", *lp_args, "-C", str(resolved_repo), "pull", "--ff-only", "--depth", "1"]
        reset_cmd = None
        sync_mode = "pull_ff_only_external"

    if dry_run:
        return {
            "label": label,
            "status": "dry_run_planned",
            "sync_mode": sync_mode,
            "inside_repos_cache": inside_cache,
            "exit_code": 0,
            "duration_sec": 0.0,
            "command": fetch_cmd,
            "attempts": 0,
            "retry_history": [],
            "stdout_tail": "",
            "stderr_tail": "",
        }

    retry_history: list[dict[str, Any]] = []
    cur_timeout: float | None = (
        float(timeout_sec)
        if (timeout_sec is not None and float(timeout_sec) > 0)
        else None
    )
    started_all = time.monotonic()

    for attempt in range(1, max(1, int(max_attempts)) + 1):
        t_att = time.monotonic()
        timed_out = False
        rc = 1
        out_txt = ""
        err_txt = ""
        try:
            proc = silent_subprocess_run(
                fetch_cmd,
                cwd=str(RFCHUNT_ROOT),
                env=git_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=(max(5.0, cur_timeout) if cur_timeout is not None else None),
                check=False,
            )
            rc = int(proc.returncode or 0)
            out_txt = proc.stdout or ""
            err_txt = proc.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = 124
            err_txt = f"Timed out after {cur_timeout}s: {exc}"
        except OSError as exc:
            rc = 127
            err_txt = str(exc)

        if rc == 0 and not timed_out and reset_cmd is not None:
            try:
                p_rst = silent_subprocess_run(
                    reset_cmd,
                    cwd=str(RFCHUNT_ROOT),
                    env=git_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=cur_timeout,
                    check=False,
                )
                rc = int(p_rst.returncode or 0)
                if p_rst.stdout:
                    out_txt = (out_txt + "\n" + p_rst.stdout).strip()
                if p_rst.stderr:
                    err_txt = (err_txt + "\n" + p_rst.stderr).strip()
                if rc == 0 and inside_cache and (resolved_repo / "reports").exists():
                    # Remove stale untracked scan artifacts written inside repos_cache (never outside)
                    silent_subprocess_run(
                        ["git", *lp_args, "-C", str(resolved_repo), "clean", "-fd", "--", "reports"],
                        cwd=str(RFCHUNT_ROOT),
                        env=git_env,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=cur_timeout,
                        check=False,
                    )
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                rc = 124
                err_txt = f"git reset timed out: {exc}"
            except OSError as exc:
                rc = 127
                err_txt = str(exc)

        att_dur = round(time.monotonic() - t_att, 2)
        if rc == 0 and not timed_out:
            retry_history.append(
                {
                    "attempt": attempt,
                    "kind": "ok",
                    "exit_code": 0,
                    "duration_sec": att_dur,
                    "timeout_sec": cur_timeout,
                    "reason": "succeeded",
                }
            )
            return {
                "label": label,
                "status": "ok",
                "sync_mode": sync_mode,
                "inside_repos_cache": inside_cache,
                "exit_code": 0,
                "duration_sec": round(time.monotonic() - started_all, 2),
                "command": fetch_cmd,
                "attempts": attempt,
                "retry_history": retry_history,
                "stdout_tail": out_txt[-2000:],
                "stderr_tail": err_txt[-2000:],
            }

        kind = classify_hunt_step_failure(rc, out_txt, err_txt, timed_out)
        plan = compute_adaptive_retry_plan(
            attempt,
            kind,
            cur_timeout,
            fetch_cmd,
            max_attempts=max_attempts,
            is_git_sync=True,
        )
        retry_history.append(
            {
                "attempt": attempt,
                "kind": kind,
                "exit_code": rc,
                "duration_sec": att_dur,
                "timeout_sec": cur_timeout,
                "reason": plan["reason"],
            }
        )
        if not plan["should_retry"]:
            return {
                "label": label,
                "status": "timeout" if timed_out else ("exec_error" if rc == 127 else "failed"),
                "sync_mode": sync_mode,
                "inside_repos_cache": inside_cache,
                "exit_code": rc,
                "duration_sec": round(time.monotonic() - started_all, 2),
                "command": fetch_cmd,
                "attempts": attempt,
                "retry_history": retry_history,
                "stdout_tail": out_txt[-2000:],
                "stderr_tail": err_txt[-2000:],
            }
        if plan["backoff_sec"] > 0:
            time.sleep(float(plan["backoff_sec"]))
        cur_timeout = float(plan["next_timeout_sec"]) if plan["next_timeout_sec"] is not None else None

    return {
        "label": label,
        "status": "failed",
        "sync_mode": sync_mode,
        "inside_repos_cache": inside_cache,
        "exit_code": 1,
        "duration_sec": round(time.monotonic() - started_all, 2),
        "command": fetch_cmd,
        "attempts": max(1, int(max_attempts)),
        "retry_history": retry_history,
        "stdout_tail": "",
        "stderr_tail": "Exhausted git sync retries.",
    }


def sync_watchlist_repo(
    repo_slug: str,
    repos_cache_dir: Path,
    *,
    env: dict[str, str],
    dry_run: bool = False,
) -> tuple[Path | None, dict[str, Any]]:
    """Shallow-clones or resets/updates an in-scope cached GitHub repo using `shell=False`."""
    clean_slug = validate_repo_slug(repo_slug)
    safe_dir = repos_cache_dir / clean_slug.replace("/", "__")
    clone_url = f"https://github.com/{clean_slug}.git"

    if dry_run:
        return safe_dir, {
            "label": f"git_sync:{clean_slug}",
            "status": "dry_run_planned",
            "repo_dir": str(safe_dir),
            "exit_code": 0,
        }

    repos_cache_dir.mkdir(parents=True, exist_ok=True)
    lp_args = ["-c", "core.longpaths=true"] if os.name == "nt" else []
    if (safe_dir / ".git").is_dir():
        res = sync_cached_git_repo(
            safe_dir,
            repos_cache_dir,
            label=f"git_pull:{clean_slug}",
            env=env,
            timeout_sec=None,
            max_attempts=3,
            dry_run=dry_run,
        )
    else:
        clone_cmd = ["git", *lp_args, "clone", "--depth", "1", clone_url, str(safe_dir)]
        git_env = dict(env)
        git_env["GIT_TERMINAL_PROMPT"] = "0"
        git_env["GIT_ASKPASS"] = ""
        res = run_step(
            f"git_clone:{clean_slug}",
            clone_cmd,
            cwd=RFCHUNT_ROOT,
            env=git_env,
            timeout_sec=None,
        )
        if res.get("status") != "ok":
            kind = classify_hunt_step_failure(
                int(res.get("exit_code") or 1),
                str(res.get("stdout_tail") or ""),
                str(res.get("stderr_tail") or ""),
                res.get("status") == "timeout",
            )
            plan = compute_adaptive_retry_plan(
                1,
                kind,
                None,
                clone_cmd,
                max_attempts=3,
                is_git_sync=True,
            )
            retry_hist: list[dict[str, Any]] = [
                {
                    "attempt": 1,
                    "kind": kind,
                    "exit_code": int(res.get("exit_code") or 1),
                    "duration_sec": res.get("duration_sec", 0.0),
                    "timeout_sec": None,
                    "reason": plan["reason"],
                }
            ]
            att = 1
            while plan["should_retry"]:
                att += 1
                if plan["backoff_sec"] > 0:
                    time.sleep(float(plan["backoff_sec"]))
                next_t = float(plan["next_timeout_sec"]) if plan["next_timeout_sec"] is not None else None
                res = run_step(
                    f"git_clone:{clean_slug}",
                    plan["next_argv"],
                    cwd=RFCHUNT_ROOT,
                    env=git_env,
                    timeout_sec=next_t,
                )
                if res.get("status") == "ok":
                    retry_hist.append(
                        {
                            "attempt": att,
                            "kind": "ok",
                            "exit_code": 0,
                            "duration_sec": res.get("duration_sec", 0.0),
                            "timeout_sec": next_t,
                            "reason": "succeeded",
                        }
                    )
                    break
                kind = classify_hunt_step_failure(
                    int(res.get("exit_code") or 1),
                    str(res.get("stdout_tail") or ""),
                    str(res.get("stderr_tail") or ""),
                    res.get("status") == "timeout",
                )
                plan = compute_adaptive_retry_plan(
                    att,
                    kind,
                    next_t,
                    plan["next_argv"],
                    max_attempts=3,
                    is_git_sync=True,
                )
                retry_hist.append(
                    {
                        "attempt": att,
                        "kind": kind,
                        "exit_code": int(res.get("exit_code") or 1),
                        "duration_sec": res.get("duration_sec", 0.0),
                        "timeout_sec": (float(plan["next_timeout_sec"]) if plan["next_timeout_sec"] is not None else None),
                        "reason": plan["reason"],
                    }
                )
            res["attempts"] = att
            res["retry_history"] = retry_hist
    return (safe_dir if safe_dir.is_dir() else None), res


def load_watchlist_targets(watchlist_path: Path) -> list[dict[str, str]]:
    if not watchlist_path.is_file():
        return []
    try:
        data = json.loads(watchlist_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, TypeError, ValueError):
        return []
    out: list[dict[str, str]] = []
    for item in data.get("targets") or []:
        if not isinstance(item, dict):
            continue
        repo = str(item.get("repo") or "").strip()
        prog = str(item.get("program") or "generic").strip().lower()
        if repo and _REPO_SLUG_RE.match(repo):
            out.append({"program": prog, "repo": repo})
    return out


def check_program_eligibility(
    program_handle: str,
    *,
    eligibility_db_path: str | None = None,
    allow_blocked: bool = False,
    signal_score: float | None = None,
) -> tuple[bool, str]:
    """
    Fail-safe Program Eligibility & Signal Gate:
      - If a program is recorded as `BLOCKED_SIGNAL`, `PAUSED`, or `NOT_FOUND`,
        skip it unless `--allow-blocked` is explicitly set OR live `signal_score`
        strictly satisfies `rec.signal_required` on a `BLOCKED_SIGNAL` record.
      - Unknown / `generic` programs are allowed for local white-box auditing.
    """
    handle = str(program_handle or "generic").strip().lower()
    if handle == "generic" or allow_blocked:
        return True, "allowed"
    try:
        db = ProgramEligibilityDB(db_path=eligibility_db_path)
        rec = db.get(handle)
        if rec is None:
            return True, "untracked_default_allowed"
        status = str(getattr(rec, "status", "UNLOCKED")).upper()
        if status == "UNLOCKED":
            return True, "unlocked"
        eff_sig = signal_score
        if eff_sig is None:
            try:
                acct = db.get_account_state()
                if acct.signal_established and acct.signal_score is not None:
                    eff_sig = float(acct.signal_score)
            except Exception:  # noqa: BLE001
                eff_sig = None
        if status == "BLOCKED_SIGNAL" and eff_sig is not None:
            req_sig = getattr(rec, "signal_required", None)
            if req_sig is not None and float(eff_sig) >= float(req_sig):
                return True, f"unlocked_by_live_signal:{float(eff_sig):.2f}>={float(req_sig):.2f}"
        return False, f"blocked_by_eligibility_db:{status}"
    except Exception as exc:  # noqa: BLE001
        return True, f"eligibility_db_unavailable:{exc}"


def _blackboard_has_recoverable_intents(bb_path: str | Path) -> bool:
    """Returns True only if `bb_path` exists and holds PENDING/IN_PROGRESS intents."""
    import sqlite3

    p = Path(str(bb_path))
    if not p.is_file():
        return False
    try:
        conn = sqlite3.connect(f"{p.resolve().as_uri()}?mode=ro", uri=True, timeout=1.0)
        try:
            row = conn.execute(
                "SELECT 1 FROM intents WHERE status IN ('PENDING', 'IN_PROGRESS') LIMIT 1"
            ).fetchone()
            return row is not None
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def _is_budget_exhausted_empty_ensemble(report_path: Path) -> bool:
    """Returns True when an ensemble report produced 0 clusters due to budget exhaustion."""
    if not report_path.is_file():
        return False
    try:
        raw = report_path.read_text(encoding="utf-8", errors="replace")
        if "budget_exhausted_partial" not in raw:
            return False
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            return False
        total_clusters = int(doc.get("total_clusters") if doc.get("total_clusters") is not None else len(doc.get("clusters") or []))
        return total_clusters == 0
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return False


_POE_LOCKFILE_NAMES = frozenset(
    {
        "go.mod",
        "go.sum",
        "pnpm-lock.yaml",
        "package-lock.json",
        "yarn.lock",
        "cargo.lock",
        "poetry.lock",
        "uv.lock",
        "gemfile.lock",
        "composer.lock",
    }
)


_POE_NON_PROD_DIR_SEGMENTS: frozenset[str] = frozenset({
    "vendors",
    "vendor",
    "_vendor",
    "third_party",
    "node_modules",
    "tests",
    "test",
    "__tests__",
    "op-tests",
    "testdata",
    "fixtures",
    "__fixtures__",
    "documents",
    "docs",
    "examples",
    "example",
    "samples",
    "benchmarks",
    "benchmark",
    "fuzz",
    "fuzzing",
    "clvm-fuzzing",
    "simulator",
    "simulators",
    "mock",
    "mocks",
    "build_scripts",
})


def _is_low_signal_poe_candidate(item: Mapping[str, Any], fp: str, rid: str) -> bool:
    """Filters low-signal workflow hygiene, lockfiles, synthetic Lean collisions, and non-production paths from Stage 3.25."""
    try:
        from engine.local_triage_drafter import (
            _is_synthetic_lean_framing_collision,
            is_low_signal_workflow_hygiene_rule,
        )
    except ImportError:
        is_low_signal_workflow_hygiene_rule = lambda _r: False
        _is_synthetic_lean_framing_collision = lambda _c: False

    if rid and is_low_signal_workflow_hygiene_rule(rid):
        return True

    collision_probe = dict(item)
    if fp and not collision_probe.get("file_path"):
        collision_probe["file_path"] = fp
    if not collision_probe.get("engines"):
        extracted_engines = _extract_candidate_engines(item)
        if extracted_engines:
            collision_probe["engines"] = extracted_engines
    if _is_synthetic_lean_framing_collision(collision_probe):
        return True

    fp_low = str(fp or "").strip().lower()
    fp_norm = fp_low.replace("\\", "/")
    while fp_norm.startswith("./"):
        fp_norm = fp_norm[2:]
    rid_low = str(rid or "").strip().lower()
    title_low = str(item.get("title") or "").strip().lower()

    if (
        fp_norm.startswith(("vendor/", "_vendor/", "docs/", "src/compiled/", ".git/", ".github/scripts/"))
        or fp_norm == ".git"
        or "/vendor/" in fp_norm
        or "/_vendor/" in fp_norm
        or "/.git/" in fp_norm
        or "/.github/scripts/" in fp_norm
        or "/docs/" in fp_norm
        or "/src/compiled/" in fp_norm
    ):
        return True

    parts = [seg for seg in fp_norm.split("/") if seg]
    dir_segments = parts[:-1]
    for seg in dir_segments:
        if seg in _POE_NON_PROD_DIR_SEGMENTS:
            return True
        if seg.endswith(("_example", "_examples", "-example", "-examples", "-tests", "_tests")):
            return True

    basename = parts[-1] if parts else ""
    if basename in (
        "setup.py",
        "conftest.py",
        "noxfile.py",
        "bump-version.py",
        "bump_version.py",
        "installhelper.py",
        "poetry-check.py",
    ):
        return True
    if basename.startswith("test_") and basename.endswith(".py"):
        return True
    if basename.endswith(("_test.py", "_test.go", ".test.ts", ".test.js", ".spec.ts", ".spec.js")):
        return True
    if basename.startswith("generate-") and basename.endswith("-tests.py"):
        return True
    if basename.startswith("generate_") and basename.endswith(("_stubs.py", "_tests.py")):
        return True

    if basename.endswith((".html", ".md", ".txt", ".rst")) and (
        "hipaa" in title_low
        or "hipaa" in rid_low
        or "phi (pan)" in title_low
        or "phi (pan)" in rid_low
        or "pan)" in title_low
        or "pan)" in rid_low
        or "http_framing" in title_low
        or "http_framing" in rid_low
        or "http-framing" in title_low
        or "http-framing" in rid_low
    ):
        return True

    if basename in ("packed-refs", "fetch_head") and ".git" in fp_norm:
        return True
    is_lockfile = basename in _POE_LOCKFILE_NAMES or basename.endswith((".lock", ".sum"))
    if is_lockfile and (
        "http_framing" in title_low
        or "differential_witness" in title_low
        or "http_framing" in rid_low
        or "differential_witness" in rid_low
    ):
        return True

    return (fp_low.startswith(".github/workflows/") or "/.github/workflows/" in fp_low) and any(
        tok in title_low
        for tok in ("missing @ref pin", "unpinned", "broad github_token write scope")
    )


def _extract_candidate_engines(item: Mapping[str, Any]) -> list[str]:
    """Extracts normalized distinct engine names from a cluster or finding dict."""
    engines: list[str] = []
    seen_e: set[str] = set()
    raw_engines = item.get("engines")
    if isinstance(raw_engines, (list, tuple, set)):
        for eng in raw_engines:
            e_low = str(eng or "").strip().lower()
            if e_low and e_low not in seen_e:
                seen_e.add(e_low)
                engines.append(e_low)
    if not engines and isinstance(item.get("corroborating_scanners"), (list, tuple, set)):
        for eng in item.get("corroborating_scanners") or ():
            e_low = str(eng or "").strip().lower()
            if e_low and e_low not in seen_e:
                seen_e.add(e_low)
                engines.append(e_low)
    if not engines and isinstance(item.get("member_findings"), list):
        for m in item.get("member_findings") or ():
            if isinstance(m, Mapping):
                e_low = str(m.get("engine") or m.get("scanner") or "").strip().lower()
                if e_low and e_low not in seen_e:
                    seen_e.add(e_low)
                    engines.append(e_low)
    if not engines:
        e_low = str(item.get("engine") or item.get("scanner") or "").strip().lower()
        if e_low:
            engines.append(e_low)
    return engines


def _resolve_target_formal_roi_metadata(
    program: str,
    *,
    repo_slug: str = "",
    target_dir: Path | None = None,
    eligibility_db: ProgramEligibilityDB | None = None,
    eligibility_db_path: str | None = None,
    ranked_by_handle: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Resolves formal-methods ROI routing metadata (`formal_roi_profile`, `formal_roi_score`,
    `preferred_provers`, `skip_heavy_provers`) via ranked selector cache, `ProgramEligibilityDB`,
    or deterministic `classify_formal_roi_profile(...)` fallback.
    """
    from engine.program_eligibility_db import (
        FORMAL_ROI_PROFILES,
        classify_formal_roi_profile,
        resolve_eligibility_db_path,
    )

    prog_low = str(program or "generic").strip().lower()
    if ranked_by_handle and prog_low in ranked_by_handle:
        row = ranked_by_handle[prog_low]
        prof = str(row.get("formal_roi_profile") or "").strip().lower()
        if prof:
            spec = FORMAL_ROI_PROFILES.get(prof, FORMAL_ROI_PROFILES["web_crud"])
            return {
                "formal_roi_profile": prof,
                "formal_roi_score": float(row.get("formal_roi_score") if row.get("formal_roi_score") is not None else spec["score"]),
                "preferred_provers": list(row.get("preferred_provers") or spec["provers"]),
                "skip_heavy_provers": False,
            }

    db_obj = eligibility_db
    if db_obj is None:
        try:
            cand_p = resolve_eligibility_db_path(eligibility_db_path)
            if cand_p.is_file():
                db_obj = ProgramEligibilityDB(db_path=cand_p)
        except (OSError, ValueError):
            db_obj = None

    if db_obj is not None and prog_low and prog_low != "generic":
        try:
            rec = db_obj.get(prog_low)
        except (OSError, ValueError):
            rec = None
        if rec is not None:
            prof = str(getattr(rec, "formal_roi_profile", "") or "").strip().lower()
            provers = list(getattr(rec, "preferred_provers", ()) or ())
            if prof and (prof != "web_crud" or provers):
                spec = FORMAL_ROI_PROFILES.get(prof, FORMAL_ROI_PROFILES["web_crud"])
                return {
                    "formal_roi_profile": prof,
                    "formal_roi_score": float(getattr(rec, "formal_roi_score", spec["score"])),
                    "preferred_provers": provers or list(spec["provers"]),
                    "skip_heavy_provers": False,
                }
            classified = classify_formal_roi_profile(
                handle=rec.handle,
                policy_text=f"{rec.scope_summary} {rec.notes}".strip(),
                scope_domains=rec.in_scope_assets,
                in_scope_repos=rec.in_scope_repos,
                repo_languages=getattr(rec, "formal_languages", ()) or (),
                platform=rec.platform,
            )
            return {
                "formal_roi_profile": str(classified["formal_roi_profile"]),
                "formal_roi_score": float(classified["formal_roi_score"]),
                "preferred_provers": list(classified["preferred_provers"]),
                "skip_heavy_provers": False,
            }

    in_repos = [f"https://github.com/{repo_slug}"] if repo_slug else ()
    classified_fb = classify_formal_roi_profile(
        handle=prog_low,
        policy_text=(target_dir.name if target_dir is not None else ""),
        in_scope_repos=in_repos,
    )
    return {
        "formal_roi_profile": str(classified_fb["formal_roi_profile"]),
        "formal_roi_score": float(classified_fb["formal_roi_score"]),
        "preferred_provers": list(classified_fb["preferred_provers"]),
        "skip_heavy_provers": False,
    }


def _run_stage3_poe_escalation(
    target_out_dir: Path,
    *,
    target_dir: Path,
    env: Mapping[str, str],
    max_candidates: int | None = None,
    time_budget_sec: float | None = None,
    fresh_changed_files: Sequence[str] = (),
    pause_sentinel: Path | str | None = None,
    formal_roi: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Bounded offline-safe PoE escalation for HIGH/CRITICAL corroborated static leads."""
    if max_candidates is not None:
        eff_max_candidates: int | None = max(1, int(max_candidates))
    else:
        raw_mc = str(env.get("RFCHUNT_STAGE3_POE_MAX_CANDIDATES") or "").strip()
        eff_max_candidates = None
        if raw_mc:
            try:
                parsed_mc = int(raw_mc)
                if parsed_mc > 0:
                    eff_max_candidates = parsed_mc
            except ValueError:
                eff_max_candidates = None

    eff_time_budget_sec: float | None = None
    if time_budget_sec is not None and float(time_budget_sec) > 0:
        eff_time_budget_sec = max(1.0, float(time_budget_sec))
    else:
        raw_tb = str(env.get("RFCHUNT_STAGE3_POE_BUDGET_SEC") or "").strip()
        if raw_tb:
            try:
                parsed_tb = float(raw_tb)
                if parsed_tb > 0:
                    eff_time_budget_sec = max(1.0, parsed_tb)
            except ValueError:
                eff_time_budget_sec = None

    fresh_changed_set: set[str] = set()
    for raw_cf in fresh_changed_files or ():
        cf_norm = str(raw_cf or "").strip().replace("\\", "/")
        while cf_norm.startswith("./"):
            cf_norm = cf_norm[2:]
        if cf_norm:
            fresh_changed_set.add(cf_norm.lower())

    indexed_candidates: list[tuple[tuple[int, int, int, int, int, int, int], dict[str, Any]]] = []
    seen: set[str] = set()
    try:
        from engine.local_triage_drafter import is_production_code_path
    except Exception:  # noqa: BLE001
        is_production_code_path = lambda _p: True

    for src_path in (
        target_out_dir / "ensemble_audit" / "ensemble_report.json",
        target_out_dir / "fast_ooda" / "fast_ooda_report.json",
    ):
        if not src_path.is_file():
            continue
        try:
            doc = json.loads(src_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError, ValueError):
            continue
        if not isinstance(doc, dict):
            continue
        for key in ("clusters", "findings", "facts"):
            arr = doc.get(key)
            if not isinstance(arr, list):
                continue
            for item in arr:
                if not isinstance(item, dict):
                    continue
                sev = str(item.get("severity") or "").strip().upper()
                if sev not in ("HIGH", "CRITICAL"):
                    continue
                if bool(item.get("non_production_noise", False)) or bool(item.get("false_positive", False)):
                    continue
                ep = str(item.get("epistemic_status") or "").strip().upper()
                if ep in ("PROVEN_RUNTIME", "REFUTED") or bool(item.get("poc_verified_runtime", False)):
                    continue
                tm = item.get("threat_model")
                if isinstance(tm, Mapping) and tm.get("passed") is False:
                    continue
                fp = str(item.get("file_path") or item.get("file") or "").strip().replace("\\", "/")
                if not fp or not is_production_code_path(fp):
                    continue
                members = item.get("member_findings") if isinstance(item.get("member_findings"), list) else []

                def _hydrate_member_field(
                    *keys: str,
                    _item: Mapping[str, Any] = item,
                    _members: Sequence[Any] = members,
                ) -> str:
                    for k in keys:
                        val = str(_item.get(k) or "").strip()
                        if val:
                            return val
                    for m in _members:
                        if not isinstance(m, Mapping):
                            continue
                        meta = m.get("metadata") if isinstance(m.get("metadata"), Mapping) else {}
                        for k in keys:
                            val = str(m.get(k) or meta.get(k) or "").strip()
                            if val:
                                return val
                    return ""

                rid = _hydrate_member_field("rule_id")
                if _is_low_signal_poe_candidate(item, fp, rid):
                    continue
                ln = int(item.get("line") or item.get("line_number") or 1)
                cwe = _hydrate_member_field("cwe", "cwe_family", "cwe_id").upper()
                func_name = _hydrate_member_field("function_name", "func_name", "symbol")
                snippet_val = _hydrate_member_field("snippet", "code_snippet", "sink_expression")
                dedup_k = f"{fp.lower()}|{ln}|{rid.lower() or cwe}"
                if dedup_k in seen:
                    continue
                seen.add(dedup_k)
                cand = dict(item)
                cand["file_path"] = fp
                cand["line"] = ln
                cand.setdefault("line_number", ln)
                if rid:
                    cand["rule_id"] = rid
                if cwe:
                    cand.setdefault("cwe", cwe)
                if func_name:
                    cand.setdefault("function_name", func_name)
                if snippet_val:
                    cand.setdefault("snippet", snippet_val)

                engines = _extract_candidate_engines(item)
                title_low = str(item.get("title") or "").strip().lower()
                is_abstract_lean_only = (
                    1
                    if ((engines and set(engines) <= {"lean4"}) or title_low.startswith("lean 4 http_framing"))
                    else 0
                )
                is_workflow = 1 if fp.lower().startswith(".github/workflows/") else 0
                fp_norm_low = fp.strip().replace("\\", "/")
                while fp_norm_low.startswith("./"):
                    fp_norm_low = fp_norm_low[2:]
                fp_norm_low = fp_norm_low.lower()
                fresh_diff_tier = (
                    0
                    if (
                        bool(item.get("changed_in_fresh_diff"))
                        or fp_norm_low in fresh_changed_set
                        or any(
                            fp_norm_low.endswith("/" + cf) or cf.endswith("/" + fp_norm_low)
                            for cf in fresh_changed_set
                        )
                    )
                    else 1
                )
                disposition_up = str(item.get("disposition") or "").strip().upper()
                corroborated_tier = (
                    0
                    if (disposition_up == "ENSEMBLE_CORROBORATED_STATIC" or len(engines) >= 2)
                    else 1
                )
                sev_tier = 0 if sev == "CRITICAL" else 1
                prio_key = (
                    is_abstract_lean_only,
                    is_workflow,
                    fresh_diff_tier,
                    corroborated_tier,
                    sev_tier,
                    -len(engines),
                    len(indexed_candidates),
                )
                indexed_candidates.append((prio_key, cand))

    if not indexed_candidates:
        return {"status": "no_candidates", "evaluated_count": 0, "promoted_runtime_count": 0, "refuted_fp_count": 0}

    indexed_candidates.sort(key=lambda pair: pair[0])
    candidates = (
        [cand for _, cand in indexed_candidates[: eff_max_candidates * 2]]
        if eff_max_candidates is not None
        else [cand for _, cand in indexed_candidates]
    )

    budget_str = f"budget={int(eff_time_budget_sec)}s" if eff_time_budget_sec is not None else "budget=unbounded"
    cand_count_str = (
        f"{min(len(candidates), eff_max_candidates)}/{len(candidates)}"
        if eff_max_candidates is not None
        else f"{len(candidates)}/{len(candidates)} (unbounded)"
    )
    _emit_progress(
        f"-> stage3.25 PoE escalation on {cand_count_str} candidate(s) ({budget_str})",
        enabled=str(env.get("RFCHUNT_PROGRESS_LOG") or "").strip() == "1",
    )
    try:
        from engine.fast_poe_escalator import escalate_candidates_fast

        eff_pause_sentinel: Path | None = None
        if pause_sentinel is not None:
            eff_pause_sentinel = Path(pause_sentinel)
        elif str(env.get("RFCHUNT_PAUSE_SENTINEL") or "").strip():
            eff_pause_sentinel = Path(str(env["RFCHUNT_PAUSE_SENTINEL"]).strip())
        elif str(env.get("RFCHUNT_OUT_DIR") or "").strip():
            eff_pause_sentinel = Path(str(env["RFCHUNT_OUT_DIR"]).strip()) / ".pause_scheduled_hunt"
        elif _ACTIVE_PAUSE_SENTINEL is not None:
            eff_pause_sentinel = _ACTIVE_PAUSE_SENTINEL

        repo_root_str = str(target_dir.resolve())
        for cand in candidates:
            cand.setdefault("repo_path", repo_root_str)
            cand.setdefault("repo_root", repo_root_str)

        poe_kwargs: dict[str, Any] = {
            "repo_path": repo_root_str,
            "scan_profile": "hackerone",
            "max_candidates": eff_max_candidates,
            "max_workers": 1,
            "time_budget_sec": eff_time_budget_sec,
            "min_free_ram_gb": 1.5,
        }
        try:
            sig = inspect.signature(escalate_candidates_fast)
            has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            accepts_pause = "pause_sentinel" in sig.parameters or has_varkw
            if accepts_pause and eff_pause_sentinel is not None:
                poe_kwargs["pause_sentinel"] = eff_pause_sentinel
            if "repo_root" in sig.parameters or has_varkw:
                poe_kwargs["repo_root"] = repo_root_str
            if "enable_formal_provers" in sig.parameters or has_varkw:
                poe_kwargs["enable_formal_provers"] = True
            if "enable_signal_shield" in sig.parameters or has_varkw:
                poe_kwargs["enable_signal_shield"] = True
            if formal_roi:
                for rk in ("formal_roi_profile", "preferred_provers", "skip_heavy_provers"):
                    if rk in formal_roi and (rk in sig.parameters or has_varkw):
                        poe_kwargs[rk] = formal_roi[rk]
                if "formal_roi" in sig.parameters or has_varkw:
                    poe_kwargs["formal_roi"] = dict(formal_roi)
        except (TypeError, ValueError):
            pass

        if formal_roi:
            for cand in candidates:
                for rk in ("formal_roi_profile", "formal_roi_score", "preferred_provers", "skip_heavy_provers"):
                    if rk in formal_roi and rk not in cand:
                        cand[rk] = formal_roi[rk]

        prev_out_env = os.environ.get("RFCHUNT_OUT_DIR")
        prev_pause_env = os.environ.get("RFCHUNT_PAUSE_SENTINEL")
        env_out = str(env.get("RFCHUNT_OUT_DIR") or "").strip()
        if env_out:
            os.environ["RFCHUNT_OUT_DIR"] = env_out
        elif eff_pause_sentinel is not None:
            os.environ["RFCHUNT_OUT_DIR"] = str(eff_pause_sentinel.parent)
        if eff_pause_sentinel is not None:
            os.environ["RFCHUNT_PAUSE_SENTINEL"] = str(eff_pause_sentinel)
        try:
            poe_rep = escalate_candidates_fast(
                candidates,
                **poe_kwargs,
            )
        finally:
            if prev_out_env is None:
                os.environ.pop("RFCHUNT_OUT_DIR", None)
            else:
                os.environ["RFCHUNT_OUT_DIR"] = prev_out_env
            if prev_pause_env is None:
                os.environ.pop("RFCHUNT_PAUSE_SENTINEL", None)
            else:
                os.environ["RFCHUNT_PAUSE_SENTINEL"] = prev_pause_env
        promoted: list[dict[str, Any]] = []
        shield_suppressed_cnt = 0
        handoff_promoted_cnt = 0
        for cand in candidates:
            if bool(cand.get("formal_signal_shield_refuted")):
                shield_suppressed_cnt += 1
            if bool(cand.get("formal_handoff_proof")):
                handoff_promoted_cnt += 1
            ep = str(cand.get("epistemic_status") or "").strip().upper()
            if ep == "PROVEN_RUNTIME" and bool(cand.get("poc_verified_runtime", False)):
                rec = dict(cand)
                rec["poc_verified"] = True
                rec.setdefault("repo_path", repo_root_str)
                rec.setdefault("repo_root", repo_root_str)
                promoted.append(rec)
        if promoted:
            out_file = target_out_dir / "poe_escalated_findings.json"
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(
                json.dumps({"verified_findings": promoted}, indent=2, default=str),
                encoding="utf-8",
            )
        rep_dict = poe_rep.to_dict() if hasattr(poe_rep, "to_dict") else dict(poe_rep)
        rep_dict["signal_shield_suppressed_fp"] = max(
            int(rep_dict.get("signal_shield_suppressed_fp") or 0),
            shield_suppressed_cnt,
        )
        rep_dict["formal_handoff_promoted"] = max(
            int(rep_dict.get("formal_handoff_promoted") or 0),
            handoff_promoted_cnt,
        )
        rep_dict["repo_root"] = repo_root_str
        rep_dict.setdefault("persisted_promoted_count", len(promoted))
        return rep_dict
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "warning",
            "warning": str(exc)[:300],
            "evaluated_count": 0,
            "promoted_runtime_count": 0,
            "refuted_fp_count": 0,
        }


def extract_verified_findings_from_cycle(target_out_dir: Path) -> list[dict[str, Any]]:
    """
    Collects verified, PoC-backed or corroborated findings from `fast_ooda_report.json`,
    `READY_TO_SUBMIT.json`, and `ensemble_audit` JSON outputs inside `target_out_dir`.
    Strictly drops speculative/unverified items so only high-signal findings reach draft staging.
    """
    collected: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    def _add_candidate(item: dict[str, Any]) -> None:
        if not isinstance(item, dict):
            return
        ep_status = str(item.get("epistemic_status") or "").strip().upper()
        if ep_status == "REFUTED" or bool(item.get("false_positive", False)):
            return
        disp = str(item.get("disposition") or "").upper()
        lane = str(item.get("evidence_lane") or "").upper()
        rt_ok = bool(item.get("poc_verified_runtime", False) or item.get("runtime_poe_verified", False))
        poc_ok = bool(item.get("poc_verified", False) or rt_ok)
        confirmed = bool(item.get("confirmed", False))
        poe_lvl = int(item.get("poe_level", 0) or 0)
        if not (
            poc_ok
            or confirmed
            or ep_status == "PROVEN_RUNTIME"
            or disp in ("CONFIRMED", "LIKELY_VALID")
            or lane in ("LANE_1_POC", "LANE_2_CORROBORATED", "VERIFIED_EXPLOIT")
            or poe_lvl >= 2
        ):
            return
        fp = str(item.get("file_path") or item.get("file") or "")
        ln = int(item.get("line") or item.get("line_number") or 1)
        rid = str(item.get("rule_id") or item.get("cwe") or item.get("cwe_family") or item.get("title") or "finding")
        dedup_k = f"{fp}:{ln}:{rid}".lower()
        if dedup_k in seen_keys:
            return
        seen_keys.add(dedup_k)
        # Normalize shape for HackerOnePorter.port_findings
        norm = dict(item)
        norm.setdefault("file_path", fp)
        norm.setdefault("line", ln)
        norm.setdefault("rule_id", rid)
        norm.setdefault("severity", str(item.get("severity") or "MEDIUM").upper())
        if poc_ok:
            norm["poc_verified"] = True
            if rt_ok:
                norm["poc_verified_runtime"] = True
            norm["poe_level"] = max(poe_lvl, 3)
            if not norm.get("evidence_lane"):
                norm["evidence_lane"] = "LANE_1_POC"
        elif not norm.get("evidence_lane"):
            norm["evidence_lane"] = "LANE_2_CORROBORATED"
            norm["poe_level"] = max(poe_lvl, 2)
        collected.append(norm)

    if not target_out_dir.is_dir():
        return collected

    json_paths = sorted(
        target_out_dir.rglob("*.json"),
        key=lambda p: (0 if p.name == "poe_escalated_findings.json" else 1, str(p)),
    )
    for json_path in json_paths:
        if json_path.name in ("summary.json", "latest_summary.json", "submission_ledger.json"):
            continue
        try:
            data = json.loads(json_path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:  # noqa: BLE001, S112
            continue
        if isinstance(data, list):
            for entry in data:
                if isinstance(entry, dict):
                    _add_candidate(entry)
        elif isinstance(data, dict):
            for key in ("ready_findings", "verified_findings", "findings", "clusters", "staged_submissions"):
                arr = data.get(key)
                if isinstance(arr, list):
                    for entry in arr:
                        if isinstance(entry, dict):
                            _add_candidate(entry)
            if data.get("poc_verified") or data.get("disposition") in ("CONFIRMED", "LIKELY_VALID"):
                _add_candidate(data)
    return collected


def find_chrome_executable() -> str | None:
    """Locates Google Chrome (`chrome.exe`) across standard Windows/Linux/macOS install paths."""
    candidates: list[str] = []
    if os.name == "nt":
        for base in (
            os.environ.get("PROGRAMFILES", r"C:\Program Files"),
            os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
            os.environ.get("LOCALAPPDATA", ""),
        ):
            if base:
                candidates.append(str(Path(base) / "Google" / "Chrome" / "Application" / "chrome.exe"))
        for name in ("chrome.exe", "chrome"):
            found = shutil.which(name)
            if found:
                candidates.append(found)
    else:
        for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
            found = shutil.which(name)
            if found:
                candidates.append(found)
        mac_chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        if Path(mac_chrome).is_file():
            candidates.append(mac_chrome)

    for cand in candidates:
        if cand and Path(cand).is_file():
            return str(Path(cand))
    return None


def open_urls_in_chrome(urls: Sequence[str], *, dry_run: bool = False) -> dict[str, Any]:
    """
    Validates every URL strictly against `https://hackerone.com/...` and opens them
    in Google Chrome (`shell=False`) so the user can review and manually click Submit.
    """
    validated: list[str] = []
    seen: set[str] = set()
    for raw in urls:
        clean = validate_hackerone_url(str(raw or "").strip())
        if clean not in seen:
            seen.add(clean)
            validated.append(clean)

    chrome_exe = find_chrome_executable()
    if not validated:
        return {"status": "skipped_no_urls", "chrome_exe": chrome_exe, "opened_urls": []}
    if dry_run:
        return {"status": "dry_run_chrome_planned", "chrome_exe": chrome_exe, "opened_urls": validated}

    if chrome_exe:
        try:
            win_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
            subprocess.Popen(
                [chrome_exe, "--new-tab", *validated],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
                creationflags=win_flags,
            )
            return {"status": "opened_in_chrome", "chrome_exe": chrome_exe, "opened_urls": validated}
        except OSError:
            pass

    for u in validated:
        webbrowser.open_new_tab(u)
    return {"status": "opened_in_default_browser", "chrome_exe": chrome_exe, "opened_urls": validated}


def maybe_start_modelfusion_server(
    cli_path: Path,
    db_path: Path,
    port: int,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Optionally starts ModelFusion's local HTTP server (`--server --port 5000`) detached."""
    endpoint = f"http://127.0.0.1:{port}"
    if probe_http_fast(f"{endpoint}/health") or probe_http_fast(f"{endpoint}/api/health"):
        return {"started": False, "reachable": True, "endpoint": endpoint, "note": "already_running"}
    if dry_run:
        return {"started": False, "reachable": False, "endpoint": endpoint, "note": "dry_run_skipped"}
    if not cli_path.is_file():
        return {"started": False, "reachable": False, "endpoint": endpoint, "note": f"cli_not_found:{cli_path}"}

    cmd = [str(cli_path), "--server", "--port", str(port)]
    if db_path.is_file():
        cmd.extend(["--db-path", str(db_path)])

    try:
        from engine.host_containment import silent_subprocess_popen

        silent_subprocess_popen(
            cmd,
            cwd=str(cli_path.parent),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        return {"started": False, "reachable": False, "endpoint": endpoint, "note": f"spawn_failed:{exc}"}

    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if probe_http_fast(f"{endpoint}/health") or probe_http_fast(f"{endpoint}/api/health"):
            return {"started": True, "reachable": True, "endpoint": endpoint, "note": "started_and_healthy"}
        time.sleep(0.4)
    return {"started": True, "reachable": False, "endpoint": endpoint, "note": "spawned_warming_up"}


def _has_h1_api_credentials(env: Mapping[str, str]) -> bool:
    """Checks process `env` and `RFCHUNT_ROOT / '.env.local'` for HackerOne API credentials."""
    user = str(
        env.get("H1_USERNAME")
        or env.get("HACKERONE_API_USERNAME")
        or env.get("HACKERONE_USERNAME")
        or ""
    ).strip()
    token = str(
        env.get("H1_API_TOKEN")
        or env.get("HACKERONE_API_TOKEN")
        or env.get("HACKERONE_API_KEY")
        or ""
    ).strip()
    if user and token:
        return True

    env_local = RFCHUNT_ROOT / ".env.local"
    if not env_local.is_file():
        return False
    try:
        for raw_line in env_local.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if not v:
                continue
            if k in ("H1_USERNAME", "HACKERONE_API_USERNAME", "HACKERONE_USERNAME") and not user:
                user = v
            elif k in ("H1_API_TOKEN", "HACKERONE_API_TOKEN", "HACKERONE_API_KEY") and not token:
                token = v
            if user and token:
                return True
    except OSError:
        return False
    return bool(user and token)


def _find_expiring_private_invites(
    invites: Sequence[Mapping[str, Any]],
    *,
    within_days: int = 7,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Returns pending private invites whose `expires_at` falls within `0..within_days` days."""
    from email.utils import parsedate_to_datetime

    ref_now = now if now is not None else datetime.now(UTC)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=UTC)
    max_secs = max(1, int(within_days)) * 86400.0
    expiring: list[dict[str, Any]] = []

    for inv in invites or ():
        if not isinstance(inv, Mapping):
            continue
        status_low = str(inv.get("status") or "pending_review").strip().lower()
        if status_low not in ("", "pending", "pending_review", "unread"):
            continue
        raw_exp = str(inv.get("expires_at") or "").strip()
        if not raw_exp:
            continue
        exp_dt: datetime | None = None
        try:
            exp_dt = datetime.fromisoformat(raw_exp)
        except ValueError:
            exp_dt = None
        if exp_dt is None:
            try:
                exp_dt = parsedate_to_datetime(raw_exp)
            except (TypeError, ValueError):
                exp_dt = None
        if exp_dt is None:
            for fmt in ("%Y-%m-%d", "%B %d, %Y", "%b %d, %Y", "%Y-%m-%d %H:%M:%S", "%m/%d/%Y"):
                try:
                    exp_dt = datetime.strptime(raw_exp, fmt)
                    break
                except ValueError:
                    continue
        if exp_dt is None:
            continue
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=UTC)
        delta_sec = (exp_dt.astimezone(UTC) - ref_now).total_seconds()
        if 0.0 <= delta_sec <= max_secs:
            expiring.append(dict(inv))
    return expiring


def _extract_scope_hosts_for_har(rec: Any) -> list[str]:
    """Extracts deduplicated hostname/wildcard scope patterns from a `ProgramEligibilityRecord`."""
    if rec is None:
        return []
    hosts: list[str] = []
    seen: set[str] = set()

    def _add_host(raw_val: str) -> None:
        tok = str(raw_val or "").strip()
        if not tok:
            return
        if "://" in tok:
            try:
                parsed = urllib.parse.urlparse(tok)
                tok = (parsed.hostname or "").strip()
            except ValueError:
                tok = ""
        else:
            tok = tok.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()
            if ":" in tok and not tok.startswith("["):
                tok = tok.split(":", 1)[0].strip()
        tok_low = tok.strip(".").lower()
        if not tok_low or tok_low in ("github.com", "gitlab.com", "bitbucket.org", "hackerone.com"):
            return
        if tok_low not in seen:
            seen.add(tok_low)
            hosts.append(tok_low)

    for attr_name in ("in_scope_assets", "in_scope_domains"):
        vals = getattr(rec, attr_name, None)
        if isinstance(vals, (list, tuple, set)):
            for item in vals:
                _add_host(str(item))

    summary_txt = str(getattr(rec, "scope_summary", "") or "").strip()
    if summary_txt:
        for m in re.finditer(r"(?:https?://)?((?:\*\.)?(?:[a-z0-9-]+\.)+[a-z]{2,})", summary_txt, re.IGNORECASE):
            _add_host(m.group(1))
    return hosts


def _remap_slice_workspace_paths(
    ens_out_dir: Path,
    slice_workspace: Path,
    real_repo_root: Path,
) -> None:
    """
    Rewrites any absolute `slice_workspace` path references in Stage 3 outputs
    (`ensemble_report.json`, `results.sarif`) back to `real_repo_root` so downstream
    PoE escalation, Signal Shield, and QA always reference real repository files.
    """
    ws_str = str(slice_workspace.resolve())
    ws_posix = ws_str.replace("\\", "/")
    real_str = str(real_repo_root.resolve())
    real_posix = real_str.replace("\\", "/")
    for rel_name in ("ensemble_report.json", "results.sarif"):
        out_p = ens_out_dir / rel_name
        if not out_p.is_file():
            continue
        try:
            raw = out_p.read_text(encoding="utf-8", errors="replace")
            updated = raw.replace(ws_str, real_str).replace(ws_posix, real_posix)
            if updated != raw:
                out_p.write_text(updated, encoding="utf-8")
        except OSError:
            continue


def _stage_sync_mail_and_programs(ctx: dict[str, Any]) -> dict[str, Any]:
    args = ctx["args"]
    out_root: Path = ctx["out_root"]
    cycle_dir: Path = ctx["cycle_dir"]
    env: dict[str, str] = ctx["env"]
    dedup_db_path: Path = ctx["dedup_db_path"]
    steps: list[dict[str, Any]] = ctx["steps"]
    targets_to_audit: list[tuple[str, Path]] = ctx["targets_to_audit"]
    target_repo_slug_by_path: dict[str, str] = ctx["target_repo_slug_by_path"]

    # Hydrate established account Signal/Reputation from ProgramEligibilityDB when
    # `--signal-score` was not explicitly supplied so defaults never clobber live Signal.
    explicit_sig_arg = getattr(args, "signal_score", None)
    ctx["signal_score_authoritative"] = bool(
        explicit_sig_arg is not None and abs(float(explicit_sig_arg)) > 1e-9
    )
    persisted_acct_snapshot: dict[str, Any] = {
        "signal_score": float(explicit_sig_arg) if explicit_sig_arg is not None else None,
        "signal_established": False,
        "reputation_score": None,
    }
    try:
        from engine.program_eligibility_db import (
            resolve_eligibility_db_path as _s0_res_elig,
        )

        _s0_elig_p = _s0_res_elig(getattr(args, "eligibility_db", None))
        if _s0_elig_p.is_file():
            _s0_db = ProgramEligibilityDB(db_path=_s0_elig_p)
            _s0_acct = _s0_db.get_account_state()
            persisted_acct_snapshot = {
                "signal_score": _s0_acct.signal_score,
                "signal_established": bool(_s0_acct.signal_established),
                "reputation_score": _s0_acct.reputation_score,
            }
            if (explicit_sig_arg is None and _s0_acct.signal_score is not None) or (
                explicit_sig_arg is not None
                and abs(float(explicit_sig_arg)) <= 1e-9
                and _s0_acct.signal_established
                and _s0_acct.signal_score is not None
                and abs(float(_s0_acct.signal_score)) > 1e-6
            ):
                args.signal_score = float(_s0_acct.signal_score)
    except Exception as _s0_err:  # noqa: BLE001
        _ = _s0_err
    ctx["account_state_snapshot"] = persisted_acct_snapshot

    # Stage 0A: Interactive Browser Hunt Session (opens --hunt-url, waits for human login/2FA/CAPTCHA,
    # syncs inbox/cooldown `can_submit_draft?`/Signal, discovers unlocked programs & GitHub repos)
    raw_hunt_url = str(getattr(args, "hunt_url", None) or DEFAULT_BUG_HUNT_URL).strip()
    browser_hunt_active = (
        bool(getattr(args, "browser_hunt", False))
        and not bool(getattr(args, "no_browser_hunt", False))
        and not args.embedded
    )
    if browser_hunt_active or raw_hunt_url != DEFAULT_BUG_HUNT_URL:
        # Fail closed on untrusted/non-bounty URLs even in --dry-run
        validate_bug_hunt_url(raw_hunt_url)

    browser_hunt_session: dict[str, Any] = {
        "status": "disabled",
        "browser_launched": False,
        "hunt_url": raw_hunt_url,
        "auto_submit_forbidden": True,
        "captcha_bypass_forbidden": True,
        "final_submit_blocked_for_hitl": True,
        "discovered_repos": [],
        "unlocked_programs": [],
    }
    if browser_hunt_active:
        browser_hunt_session = HackerOneComputerUsePorter().run_interactive_browser_hunt_session(
            hunt_url=raw_hunt_url,
            cdp_url=getattr(args, "cdp_url", None),
            profile_dir=getattr(args, "browser_profile", None),
            login_timeout_sec=float(getattr(args, "login_timeout", 300.0) or 300.0),
            max_programs=max(4, int(getattr(args, "portfolio_capacity", 6) or 6) * 2),
            probe_report_id=int(getattr(args, "probe_report_id", 4243972) or 4243972),
            eligibility_db_path=args.eligibility_db,
            draft_tracker_db_path=(out_root / "draft_submit_tracker.sqlite3" if not args.dry_run else None),
            dedup_db_path=(dedup_db_path if not args.dry_run else None),
            dry_run=args.dry_run,
        )
        b_status = str(browser_hunt_session.get("status") or "")
        steps.append(
            {
                "label": "stage0_interactive_browser_hunt",
                "status": "dry_run_planned"
                if args.dry_run
                else (
                    "ok"
                    if b_status
                    in (
                        "browser_hunt_session_completed",
                        "playwright_not_installed_manual_ready",
                        "login_timeout_hitl_required",
                    )
                    else "error"
                ),
                "exit_code": 0,
                "hunt_url": browser_hunt_session.get("hunt_url", raw_hunt_url),
                "browser_status": b_status,
                "discovered_repos_count": int(browser_hunt_session.get("discovered_repos_count") or 0),
                "unlocked_programs_count": int(browser_hunt_session.get("unlocked_programs_count") or 0),
            }
        )
        live_sig = browser_hunt_session.get("signal_score")
        if live_sig is not None and not isinstance(live_sig, bool):
            try:
                parsed_live_sig = float(live_sig)
                prev_sig = getattr(args, "signal_score", None)
                prev_est = bool((ctx.get("account_state_snapshot") or {}).get("signal_established", False))
                if not (
                    abs(parsed_live_sig) <= 1e-9
                    and prev_est
                    and prev_sig is not None
                    and abs(float(prev_sig)) > 1e-6
                ):
                    args.signal_score = parsed_live_sig
                    ctx["signal_score_authoritative"] = True
                    ctx["account_state_snapshot"]["signal_score"] = parsed_live_sig
                    if parsed_live_sig >= 0.0:
                        ctx["account_state_snapshot"]["signal_established"] = True
            except (TypeError, ValueError):
                pass
        live_rep = browser_hunt_session.get("reputation_score")
        if live_rep is not None and not isinstance(live_rep, bool):
            try:
                parsed_live_rep = float(live_rep)
                if abs(parsed_live_rep) > 1e-9 or ctx["account_state_snapshot"].get("reputation_score") is None:
                    ctx["account_state_snapshot"]["reputation_score"] = parsed_live_rep
            except (TypeError, ValueError):
                pass

    # Stage 0.1: Periodic Read-Only Gmail Private-Invite & HackerOne RL Sync
    # Checks Gmail strictly read-only for new private HackerOne program / GitHub repo invitations
    # and refreshes HackerOne triage RL priors before scanning begins.
    email_sync_summary: dict[str, Any] = {
        "status": "skipped",
        "read_only": True,
        "private_invitations": [],
        "private_invitations_count": 0,
        "new_private_invitations": [],
        "new_private_invitations_count": 0,
        "events_parsed": 0,
        "new_events_ingested": 0,
    }
    if not getattr(args, "skip_email_sync", False) and not args.embedded:
        try:
            from engine.gmail_h1_rl_ingester import run_pre_hunt_h1_email_rl_sync

            email_sync_summary = run_pre_hunt_h1_email_rl_sync(
                reports_dir=RFCHUNT_ROOT / "reports",
                dry_run=bool(args.dry_run),
                max_messages=30,
            )
            e_status = str(email_sync_summary.get("status") or "ok")
            steps.append(
                {
                    "label": "stage0_email_rl_and_invite_sync",
                    "status": "dry_run_planned" if args.dry_run else "ok",
                    "exit_code": 0,
                    "sync_status": e_status,
                    "source_mode": str(email_sync_summary.get("source_mode") or "auto"),
                    "private_invitations_count": int(email_sync_summary.get("private_invitations_count", 0) or 0),
                    "new_private_invitations_count": int(email_sync_summary.get("new_private_invitations_count", 0) or 0),
                    "new_events_ingested": int(email_sync_summary.get("new_events_ingested", 0) or 0),
                }
            )
        except Exception as exc:  # noqa: BLE001
            email_sync_summary["status"] = "error_non_fatal"
            email_sync_summary["error"] = str(exc)

    # Stage 0.2: Optional Public HackerOne Program Directory Sync (newest launches, >=min_efficiency%)
    if getattr(args, "sync_public_directory", False) and not args.embedded:
        sync_cmd = [
            sys.executable,
            str(RFCHUNT_ROOT / "rfc_hunt_swarm.py"),
            "sync-directory",
            "--public-directory",
            "--min-efficiency",
            str(getattr(args, "min_efficiency", 80.0)),
            "--limit",
            "25",
            "--json",
        ]
        if args.eligibility_db:
            sync_cmd.extend(["--db", args.eligibility_db])
        if _has_h1_api_credentials(env):
            sync_cmd.append("--sync-api-programs")
        steps.append(
            run_step(
                "stage0_sync_public_directory",
                sync_cmd,
                cwd=RFCHUNT_ROOT,
                env=env,
                timeout_sec=getattr(args, "step_timeout_sec", None),
                dry_run=args.dry_run,
            )
        )

    # Stage 0.5: ACDSO-Adapted ML Public HackerOne Program Selection & Two-Lane Portfolio
    ml_program_selection: dict[str, Any] = {"status": "skipped"}
    if not getattr(args, "skip_ml_ranking", False):
        if args.dry_run:
            rank_cmd = [
                sys.executable,
                str(RFCHUNT_ROOT / "rfc_hunt_swarm.py"),
                "rank-programs",
                "--min-efficiency",
                str(getattr(args, "min_efficiency", 80.0)),
                "--capacity",
                str(max(1, int(getattr(args, "portfolio_capacity", 6)))),
                "--json",
            ]
            if args.eligibility_db:
                rank_cmd.extend(["--db", args.eligibility_db])
            steps.append(
                run_step(
                    "stage0_ml_program_ranking",
                    rank_cmd,
                    cwd=RFCHUNT_ROOT,
                    env=env,
                    timeout_sec=getattr(args, "step_timeout_sec", None),
                    dry_run=True,
                )
            )
            ml_program_selection = {"status": "dry_run_planned", "min_efficiency_pct": float(getattr(args, "min_efficiency", 80.0))}
        else:
            try:
                from engine.ml_program_selector import rank_hackerone_programs

                ml_program_selection = rank_hackerone_programs(
                    db_path=args.eligibility_db,
                    min_efficiency_pct=float(getattr(args, "min_efficiency", 80.0)),
                    capacity=max(1, int(getattr(args, "portfolio_capacity", 6))),
                )
            except Exception as exc:  # noqa: BLE001
                ml_program_selection = {"status": "error", "error": str(exc)}

    # Collect explicit local targets (`--target [PROGRAM=]PATH` or `--target PATH::PROGRAM`)
    for raw_t in args.targets or []:
        prog, t_path = parse_target_spec(raw_t, args.program)
        targets_to_audit.append((prog, t_path))

    # Stage 1: Freshness Watch across watchlist (or dynamically from UNLOCKED Eligibility DB)
    watchlist_path = Path(args.watchlist)
    if not watchlist_path.is_absolute():
        watchlist_path = (RFCHUNT_ROOT / watchlist_path).resolve()

    if not args.skip_freshness and not args.embedded:
        fresh_cmd = [
            sys.executable,
            str(RFCHUNT_ROOT / "rfc_hunt_swarm.py"),
            "freshness-watch",
            "--hours",
            str(args.freshness_hours),
            "--min-score",
            str(args.min_score),
            "--out",
            str(cycle_dir / "fresh_hunt_queue"),
            "--ml-rank",
        ]
        if getattr(args, "from_eligibility_db", False):
            fresh_cmd.extend(
                [
                    "--from-eligibility-db",
                    "--min-efficiency",
                    str(getattr(args, "min_efficiency", 80.0)),
                ]
            )
            if args.eligibility_db:
                fresh_cmd.extend(["--eligibility-db", args.eligibility_db])
        else:
            fresh_cmd.extend(["--watchlist", str(watchlist_path)])
        for r in args.repos or []:
            fresh_cmd.extend(["--repo", validate_repo_slug(r)])
        if args.mark_seen:
            fresh_cmd.append("--mark-seen")
        steps.append(
            run_step(
                "stage1_freshness_watch",
                fresh_cmd,
                cwd=RFCHUNT_ROOT,
                env=env,
                timeout_sec=getattr(args, "step_timeout_sec", None),
                dry_run=args.dry_run,
            )
        )

    # Shallow-clone explicit `--repo owner/repo` slugs, browser-discovered unlocked repos,
    # and (when `--clone-unlocked`) unlocked watchlist repos
    explicit_repo_items = [
        {"program": validate_program_handle(args.program), "repo": validate_repo_slug(r)}
        for r in (args.repos or [])
    ]
    for disc in browser_hunt_session.get("discovered_repos") or []:
        if not isinstance(disc, dict):
            continue
        d_repo = str(disc.get("repo") or "").strip()
        d_prog = str(disc.get("program") or args.program or "generic").strip()
        if not d_repo:
            continue
        try:
            explicit_repo_items.append(
                {"program": validate_program_handle(d_prog), "repo": validate_repo_slug(d_repo)}
            )
        except ValueError:
            continue
    # Expand `--clone [URL_OR_SLUG]` specs: bare `--clone` enables `clone_unlocked`,
    # explicit `--clone <url|owner/repo>` shallow-clones via fail-closed `engine/repo_cloner.py`.
    explicit_clone_targets: list[str] = []
    if getattr(args, "clone_specs", None):
        from engine.repo_cloner import (
            clone_or_update_repo,
            parse_clone_spec,
            split_clone_specs,
        )

        want_unlk, explicit_clone_targets = split_clone_specs(args.clone_specs)
        if want_unlk:
            args.clone_unlocked = True
        if explicit_clone_targets:
            repos_cache_direct = out_root / "repos_cache"
            seen_tpaths_direct = {t_path.resolve() for _, t_path in targets_to_audit}
            for raw_c in explicit_clone_targets:
                spec = parse_clone_spec(raw_c, default_program=str(args.program or "generic"))
                c_elig, c_reason = check_program_eligibility(
                    spec.program_handle,
                    eligibility_db_path=args.eligibility_db,
                    allow_blocked=args.allow_blocked,
                    signal_score=getattr(args, "signal_score", None),
                )
                if not c_elig:
                    steps.append(
                        {
                            "label": f"stage2_clone:{spec.slug}",
                            "status": "skipped_ineligible",
                            "exit_code": 0,
                            "duration_sec": 0.0,
                            "command": ["git", *(["-c", "core.longpaths=true"] if os.name == "nt" else []), "clone", spec.https_url],
                            "stdout_tail": c_reason,
                        }
                    )
                    continue
                cres = clone_or_update_repo(
                    spec,
                    repos_cache_direct,
                    dry_run=args.dry_run,
                    offline=bool(args.embedded),
                )
                steps.append(
                    {
                        "label": f"stage2_clone:{spec.slug}",
                        "status": (
                            "dry_run_planned"
                            if cres.status == "dry_run_planned"
                            else ("ok" if cres.status in ("cloned", "updated", "cached_offline") else "failed")
                        ),
                        "exit_code": 0 if cres.status != "failed" else 1,
                        "duration_sec": 0.0,
                        "command": ["git", *(["-c", "core.longpaths=true"] if os.name == "nt" else []), "clone", "--depth", "1", spec.https_url, cres.local_path],
                        "stdout_tail": cres.status,
                        "stderr_tail": cres.error,
                    }
                )
                if cres.status != "failed":
                    c_path = Path(cres.local_path).resolve()
                    if c_path not in seen_tpaths_direct:
                        seen_tpaths_direct.add(c_path)
                        targets_to_audit.append((spec.program_handle, c_path))
                        target_repo_slug_by_path[str(c_path)] = spec.slug

    fresh_scores: dict[str, float] = {}
    fresh_changed_files_by_repo: dict[str, list[str]] = {}
    fq_path = cycle_dir / "fresh_hunt_queue.json"
    if not args.dry_run and fq_path.is_file():
        try:
            fq_doc = json.loads(fq_path.read_text(encoding="utf-8", errors="replace"))
            fq_cands = fq_doc.get("candidates") if isinstance(fq_doc, dict) else (fq_doc if isinstance(fq_doc, list) else [])
            for fc in fq_cands or []:
                if not isinstance(fc, dict):
                    continue
                fc_repo = str(fc.get("repo") or fc.get("repository") or "").strip().lower()
                if not fc_repo:
                    continue
                try:
                    fc_score = float(
                        fc.get("surface_score")
                        if fc.get("surface_score") is not None
                        else (fc.get("ml_score") if fc.get("ml_score") is not None else (fc.get("score") or 0.0))
                    )
                except (TypeError, ValueError):
                    fc_score = 0.0
                if fc_score > fresh_scores.get(fc_repo, -1.0):
                    fresh_scores[fc_repo] = fc_score
                raw_cf = fc.get("changed_files")
                if isinstance(raw_cf, list):
                    bucket = fresh_changed_files_by_repo.setdefault(fc_repo, [])
                    seen_cf = set(bucket)
                    for rel_cf in raw_cf:
                        if len(bucket) >= 80:
                            break
                        cf_norm = str(rel_cf or "").strip().replace("\\", "/")
                        while cf_norm.startswith("./"):
                            cf_norm = cf_norm[2:]
                        if cf_norm and not os.path.isabs(cf_norm) and not Path(cf_norm).is_absolute() and cf_norm not in seen_cf:
                            seen_cf.add(cf_norm)
                            bucket.append(cf_norm)
        except (OSError, json.JSONDecodeError, ValueError):
            fresh_scores = {}
            fresh_changed_files_by_repo = {}
    ctx["fresh_changed_files_by_repo"] = fresh_changed_files_by_repo

    non_deprioritized_remaining_watchlist = 0
    wl_items_for_remaining: list[dict[str, str]] = []

    if (args.clone_unlocked or explicit_repo_items) and not args.embedded:
        repos_cache = out_root / "repos_cache"
        wl_items: list[dict[str, str]] = []
        if args.clone_unlocked:
            if getattr(args, "from_eligibility_db", False) and (
                not args.dry_run
                or args.eligibility_db is None
                or Path(args.eligibility_db).exists()
            ):
                from engine.ml_diff_and_recon_ranker import (
                    build_unlocked_watchlist_from_db,
                )

                wl_items = [
                    {"program": t["program"], "repo": t["repo"]}
                    for t in build_unlocked_watchlist_from_db(
                        db_path=args.eligibility_db,
                        min_efficiency_pct=float(getattr(args, "min_efficiency", 80.0)),
                    )
                ]
            else:
                wl_items = load_watchlist_targets(watchlist_path)

        # Reorder unlocked watchlist items by freshness-watch score while demoting
        # already-processed revisions (at cached HEAD) and targets in timeout cooldown
        # so fresh, unscanned, highest-scoring repos are picked before truncating to max_repos.
        if wl_items and not args.dry_run:
            timeout_map: dict[str, Any] = {}
            rep_state_path = out_root / "replenished_targets.json"
            if rep_state_path.is_file():
                try:
                    rep_doc = json.loads(rep_state_path.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(rep_doc, dict) and isinstance(rep_doc.get("timed_out_targets"), dict):
                        timeout_map = rep_doc["timed_out_targets"]
                except (OSError, json.JSONDecodeError, ValueError):
                    timeout_map = {}

            dedup_db_obj = ctx.get("dedup_db")
            processed_repo_ids: set[str] | None = None
            if dedup_db_obj is not None:
                try:
                    processed_repo_ids = {
                        str(x).strip().lower()
                        for x in dedup_db_obj.list_processed_repo_identifiers()
                        if str(x).strip()
                    }
                except Exception:  # noqa: BLE001
                    processed_repo_ids = None
            force_rescan_flag = bool(getattr(args, "force_rescan", False))
            now_dt = datetime.now(UTC)
            wl_elig_meta: dict[str, Any] = {}
            try:
                from engine.program_eligibility_db import (
                    resolve_eligibility_db_path as _wl_res_elig,
                )

                _wl_ep = _wl_res_elig(args.eligibility_db)
                if _wl_ep.is_file():
                    for _rec in ProgramEligibilityDB(db_path=_wl_ep).list_all():
                        wl_elig_meta[str(_rec.handle or "").strip().lower()] = _rec
            except Exception:  # noqa: BLE001
                wl_elig_meta = {}

            def _wl_sort_key(pair: tuple[int, dict[str, str]]) -> tuple[int, int, int, int, int, int, int, int, float, int]:
                orig_idx, item = pair
                prog_raw = str(item.get("program") or "")
                prog_low = prog_raw.strip().lower()
                slug = str(item.get("repo") or "").strip()
                slug_low = slug.lower()
                in_cd = 0
                if timeout_map:
                    try:
                        from engine.queue_replenisher import _is_in_timeout_cooldown

                        if _is_in_timeout_cooldown(slug_low, timeout_map, now=now_dt):
                            in_cd = 1
                    except Exception:  # noqa: BLE001
                        in_cd = 0
                already_done = 0
                cached_dir = (repos_cache / slug.replace("/", "__")) if slug else None
                if processed_repo_ids is not None:
                    never_scanned_local = bool(
                        slug_low
                        and slug_low not in processed_repo_ids
                        and slug.replace("/", "__").lower() not in processed_repo_ids
                    )
                else:
                    never_scanned_local = bool(cached_dir is not None and not cached_dir.is_dir())
                if (
                    dedup_db_obj is not None
                    and not force_rescan_flag
                    and cached_dir is not None
                    and cached_dir.is_dir()
                ):
                    try:
                        done_flag, _, _, _ = dedup_db_obj.is_target_processed(
                            prog_raw or "generic",
                            cached_dir,
                            repo_slug=slug,
                        )
                        if done_flag:
                            already_done = 1
                    except Exception:  # noqa: BLE001
                        already_done = 0
                rec_meta = wl_elig_meta.get(prog_low)
                return compute_watchlist_sort_key(
                    prog_raw,
                    fresh_scores.get(slug_low, 0.0),
                    in_cooldown=bool(in_cd),
                    already_done=bool(already_done),
                    orig_idx=orig_idx,
                    env=env,
                    repo_slug=slug,
                    offers_bounties=(getattr(rec_meta, "offers_bounties", None) if rec_meta is not None else None),
                    is_vdp=(getattr(rec_meta, "is_vdp", None) if rec_meta is not None else None),
                    fast_payments=(bool(getattr(rec_meta, "fast_payments", False)) if rec_meta is not None else False),
                    never_scanned_local=(never_scanned_local and not already_done),
                )

            key_cache: dict[int, tuple[int, int, int, int, int, int, int, int, float, int]] = {}

            def _wl_sort_key_cached(
                pair: tuple[int, dict[str, str]],
            ) -> tuple[int, int, int, int, int, int, int, int, float, int]:
                k = _wl_sort_key(pair)
                key_cache[id(pair[1])] = k
                return k

            wl_items = [it for _, it in sorted(enumerate(wl_items), key=_wl_sort_key_cached)]
            wl_items = interleave_watchlist_by_program(
                wl_items,
                tier_key=lambda it: key_cache[id(it)][:5],
            )

        # Prioritize explicit `--repo owner/repo` slugs first so they are never truncated by max_repos
        seen_slugs: set[str] = set()
        combined_clone_items: list[dict[str, str]] = []
        for item in explicit_repo_items:
            slug_low = item["repo"].lower()
            if slug_low not in seen_slugs:
                seen_slugs.add(slug_low)
                combined_clone_items.append(item)
        wl_budget = max(1, int(args.max_repos))
        wl_added = 0
        for item in wl_items:
            if wl_added >= wl_budget:
                break
            slug_low = item["repo"].lower()
            if slug_low not in seen_slugs:
                seen_slugs.add(slug_low)
                combined_clone_items.append(item)
                wl_added += 1

        def _resolve_schema_reports_dir(base_out: Path) -> Path:
            if (base_out / "program_schemas").is_dir() or (base_out / "rl_calibration").is_dir():
                return base_out
            if (
                base_out.name == "autonomous_hunt"
                and (
                    (base_out.parent / "program_schemas").is_dir()
                    or (base_out.parent / "rl_calibration").is_dir()
                )
            ):
                return base_out.parent
            return base_out

        seen_target_paths = {t_path.resolve() for _, t_path in targets_to_audit}
        pending_clone_items: list[dict[str, Any]] = []
        for item in combined_clone_items:
            eligible, reason = check_program_eligibility(
                item["program"],
                eligibility_db_path=args.eligibility_db,
                allow_blocked=args.allow_blocked,
                signal_score=getattr(args, "signal_score", None),
            )
            if not eligible:
                steps.append(
                    {
                        "label": f"eligibility_skip:{item['program']}:{item['repo']}",
                        "status": "skipped_ineligible",
                        "exit_code": 0,
                        "reason": reason,
                    }
                )
                continue
            # Mandatory Pre-Clone Program Scope & Acceptable-Rules Schema Gate (never bypassed by --allow-blocked)
            if str(item.get("program") or "").strip().lower() not in ("", "generic"):
                from engine.program_scope_schema import (
                    enforce_program_schema_before_testing,
                )

                _, clone_schema_chk = enforce_program_schema_before_testing(
                    item["program"],
                    target_repo=item["repo"],
                    mode="static",
                    eligibility_db_path=args.eligibility_db,
                    reports_dir=_resolve_schema_reports_dir(out_root),
                    allow_network=False,
                    dry_run=bool(args.dry_run),
                    persist=not bool(args.dry_run),
                )
                if not clone_schema_chk.allowed:
                    steps.append(
                        {
                            "label": f"program_scope_schema_preclone_block:{item['program']}:{item['repo']}",
                            "status": "skipped_program_scope_schema",
                            "exit_code": 0,
                            "reason": clone_schema_chk.status,
                            "violated_rules": list(clone_schema_chk.violated_rules),
                        }
                    )
                    continue
            if not args.dry_run and len(targets_to_audit) > 0:
                pending_clone_items.append(
                    {
                        "program": item["program"],
                        "repo": item["repo"],
                        "repos_cache": repos_cache,
                    }
                )
                continue
            _emit_progress(
                f"-> syncing {item['repo']} ({item['program']})",
                enabled=str(env.get("RFCHUNT_PROGRESS_LOG") or "").strip() == "1",
            )
            repo_dir, sync_res = sync_watchlist_repo(item["repo"], repos_cache, env=env, dry_run=args.dry_run)
            steps.append(sync_res)
            if repo_dir is not None and repo_dir.resolve() not in seen_target_paths:
                seen_target_paths.add(repo_dir.resolve())
                target_repo_slug_by_path[str(repo_dir.resolve())] = item["repo"]
                targets_to_audit.append((item["program"], repo_dir))
        ctx["pending_clone_items"] = pending_clone_items
        wl_items_for_remaining = list(wl_items)

    if wl_items_for_remaining:
        try:
            from engine.program_eligibility_db import is_program_deprioritized

            queued_slugs_low = {str(s or "").strip().lower() for s in target_repo_slug_by_path.values() if s} | {
                str(p.get("repo") or "").strip().lower()
                for p in (ctx.get("pending_clone_items") or [])
                if isinstance(p, Mapping) and p.get("repo")
            }
            dedup_db_rem = ctx.get("dedup_db")
            force_rescan_rem = bool(getattr(args, "force_rescan", False))
            repos_cache_rem = out_root / "repos_cache"
            for rem_item in wl_items_for_remaining:
                rem_slug = str(rem_item.get("repo") or "").strip()
                rem_slug_low = rem_slug.lower()
                rem_prog = str(rem_item.get("program") or "").strip().lower()
                if not rem_slug_low or rem_slug_low in queued_slugs_low:
                    continue
                if is_program_deprioritized(rem_prog, env=env):
                    continue
                elig_ok, _ = check_program_eligibility(
                    rem_prog,
                    eligibility_db_path=args.eligibility_db,
                    allow_blocked=args.allow_blocked,
                    signal_score=getattr(args, "signal_score", None),
                )
                if not elig_ok:
                    continue
                if dedup_db_rem is not None and not force_rescan_rem:
                    cached_rem_dir = repos_cache_rem / rem_slug.replace("/", "__")
                    if cached_rem_dir.is_dir():
                        try:
                            done_rem, _, _, _ = dedup_db_rem.is_target_processed(
                                rem_prog,
                                cached_rem_dir,
                                repo_slug=rem_slug,
                            )
                            if done_rem:
                                continue
                        except Exception as _rem_dedup_err:  # noqa: BLE001
                            _ = _rem_dedup_err
                non_deprioritized_remaining_watchlist += 1
        except Exception:  # noqa: BLE001
            non_deprioritized_remaining_watchlist = 0
    ctx["non_deprioritized_remaining_watchlist"] = non_deprioritized_remaining_watchlist

    # Fallback: auto-discover local unlocked target repos under `--targets-dir` (or sibling `targets/`)
    # when no explicit `--target`/`--repo`/`--clone-unlocked` targets were provided so scheduled or
    # standalone runs never spin with `targets_audited: []`.
    if not targets_to_audit and not args.embedded:
        raw_tdir = getattr(args, "targets_dir", None)
        cand_tdir = Path(raw_tdir).resolve() if raw_tdir else (RFCHUNT_ROOT.parent / "targets").resolve()
        if cand_tdir.is_dir():
            rl_demoted_programs: set[str] = set()
            try:
                from engine.gmail_h1_rl_ingester import load_live_gmail_rl_priors

                priors = load_live_gmail_rl_priors(RFCHUNT_ROOT / "reports")
                for pk, pv in (priors.get("program_stats") or {}).items():
                    if (
                        isinstance(pv, dict)
                        and int(pv.get("informative", 0) or 0) >= 3
                        and int(pv.get("positive", 0) or 0) == 0
                        and int(pv.get("duplicate", 0) or 0) == 0
                    ):
                        rl_demoted_programs.add(str(pk).strip().lower())
            except (ImportError, OSError, ValueError):
                rl_demoted_programs = set()

            from engine.freshness_watcher import compute_target_priority_tiers
            from engine.program_eligibility_db import (
                get_program_policy_weight as _loc_policy_w,
            )
            from engine.program_eligibility_db import (
                resolve_eligibility_db_path as _loc_res_elig,
            )

            loc_elig_meta: dict[str, Any] = {}
            try:
                _loc_ep = _loc_res_elig(args.eligibility_db)
                if _loc_ep.is_file():
                    for _rec in ProgramEligibilityDB(db_path=_loc_ep).list_all():
                        loc_elig_meta[str(_rec.handle or "").strip().lower()] = _rec
            except Exception:  # noqa: BLE001
                loc_elig_meta = {}

            discovered_local: list[tuple[tuple[int, int, int, int, int], str, Path]] = []
            for prog_dir in sorted(cand_tdir.iterdir()):
                if not prog_dir.is_dir() or prog_dir.name.startswith("."):
                    continue
                prog_name = prog_dir.name.strip().lower()
                if not _HANDLE_RE.match(prog_name):
                    continue
                eligible, _elig_r = check_program_eligibility(
                    prog_name,
                    eligibility_db_path=args.eligibility_db,
                    allow_blocked=args.allow_blocked,
                    signal_score=getattr(args, "signal_score", None),
                )
                if not eligible:
                    continue
                rl_dem = 1 if prog_name in rl_demoted_programs else 0
                rec_m = loc_elig_meta.get(prog_name)
                pw = _loc_policy_w(prog_name, env=env)
                if (prog_dir / ".git").exists():
                    tiers = compute_target_priority_tiers(
                        prog_name,
                        repo_slug=prog_dir.name.replace("__", "/"),
                        policy_weight=pw,
                        offers_bounties=(getattr(rec_m, "offers_bounties", None) if rec_m is not None else None),
                        is_vdp=(getattr(rec_m, "is_vdp", None) if rec_m is not None else None),
                        fast_payments=(bool(getattr(rec_m, "fast_payments", False)) if rec_m is not None else False),
                    )
                    discovered_local.append(((rl_dem, *tiers), prog_name, prog_dir.resolve()))
                else:
                    for sub_repo in sorted(prog_dir.iterdir()):
                        if sub_repo.is_dir() and not sub_repo.name.startswith(".") and (sub_repo / ".git").exists():
                            tiers = compute_target_priority_tiers(
                                prog_name,
                                repo_slug=f"{prog_name}/{sub_repo.name}",
                                policy_weight=pw,
                                offers_bounties=(getattr(rec_m, "offers_bounties", None) if rec_m is not None else None),
                                is_vdp=(getattr(rec_m, "is_vdp", None) if rec_m is not None else None),
                                fast_payments=(bool(getattr(rec_m, "fast_payments", False)) if rec_m is not None else False),
                            )
                            discovered_local.append(((rl_dem, *tiers), prog_name, sub_repo.resolve()))

            discovered_local.sort(key=lambda item: (item[0], item[1], item[2].name.lower()))
            local_budget = max(1, int(args.max_repos))
            for _prio, prog_name, repo_path in discovered_local[:local_budget]:
                targets_to_audit.append((prog_name, repo_path))

    ctx["browser_hunt_active"] = browser_hunt_active
    ctx["browser_hunt_session"] = browser_hunt_session
    ctx["email_sync_summary"] = email_sync_summary
    ctx["ml_program_selection"] = ml_program_selection
    ctx["watchlist_path"] = watchlist_path

    ranked_roi_by_handle: dict[str, Mapping[str, Any]] = {}
    for rp in ml_program_selection.get("ranked_programs") or []:
        if isinstance(rp, Mapping) and rp.get("handle"):
            ranked_roi_by_handle[str(rp["handle"]).strip().lower()] = rp
    ctx["ranked_roi_by_handle"] = ranked_roi_by_handle

    roi_elig_db: ProgramEligibilityDB | None = None
    try:
        from engine.program_eligibility_db import (
            resolve_eligibility_db_path as _res_elig_p,
        )

        _cand_elig_p = _res_elig_p(args.eligibility_db)
        if _cand_elig_p.is_file():
            roi_elig_db = ProgramEligibilityDB(db_path=_cand_elig_p)
    except (OSError, ValueError):
        roi_elig_db = None

    queued_targets: list[dict[str, Any]] = []
    for prog, tp in targets_to_audit:
        slug_val = target_repo_slug_by_path.get(str(tp.resolve()), "")
        roi_meta = _resolve_target_formal_roi_metadata(
            prog,
            repo_slug=slug_val,
            target_dir=tp,
            eligibility_db=roi_elig_db,
            eligibility_db_path=args.eligibility_db,
            ranked_by_handle=ranked_roi_by_handle,
        )
        queued_targets.append(
            {
                "kind": "ready",
                "program": prog,
                "target": str(tp),
                "repo_slug": slug_val,
                **roi_meta,
            }
        )
    for p_item in ctx.get("pending_clone_items") or []:
        if not isinstance(p_item, dict):
            continue
        p_prog = str(p_item.get("program") or "generic")
        p_repo = str(p_item.get("repo") or "")
        roi_meta = _resolve_target_formal_roi_metadata(
            p_prog,
            repo_slug=p_repo,
            eligibility_db=roi_elig_db,
            eligibility_db_path=args.eligibility_db,
            ranked_by_handle=ranked_roi_by_handle,
        )
        p_item.update(roi_meta)
        queued_targets.append(
            {
                "kind": "pending_clone",
                "program": p_prog,
                "repo": p_repo,
                **roi_meta,
            }
        )
    ctx["queued_targets"] = queued_targets
    _prog_on = str(env.get("RFCHUNT_PROGRESS_LOG") or "").strip() == "1"
    if _prog_on:
        selected_labels = [f"{p}:{target_repo_slug_by_path.get(str(tp.resolve()), tp.name)}" for p, tp in targets_to_audit]
        _emit_progress(
            f"Discovery complete | queued={len(targets_to_audit)} | targets={', '.join(selected_labels) or 'none'} "
            f"| invites={int(email_sync_summary.get('private_invitations_count', 0) or 0)} "
            f"| browser={browser_hunt_session.get('status', 'disabled')}"
        )
    return {"targets_audited_count": len(targets_to_audit)}


def _stage_audit_targets(ctx: dict[str, Any]) -> dict[str, Any]:
    args = ctx["args"]
    cycle_id: str = ctx["cycle_id"]
    out_root: Path = ctx["out_root"]
    cycle_dir: Path = ctx["cycle_dir"]
    env: dict[str, str] = ctx["env"]
    dedup_db: HuntDedupDB | None = ctx["dedup_db"]
    shared_ledger_path: Path = ctx["shared_ledger_path"]
    blackboard_db: str = ctx["blackboard_db"]
    steps: list[dict[str, Any]] = ctx["steps"]
    targets_to_audit: list[tuple[str, Path]] = ctx["targets_to_audit"]
    target_repo_slug_by_path: dict[str, str] = ctx["target_repo_slug_by_path"]
    per_target_results: list[dict[str, Any]] = ctx["per_target_results"]
    cycle_reclaimer = ctx.get("cycle_reclaimer")
    cycle_sql_paths = ctx["cycle_sql_paths"]

    # Stage 2 & Stage 3: Fast 3-Stage OODA + Exhaustive Multi-Engine Ensemble Audit per eligible target
    swarm_enabled = bool(getattr(args, "swarm", False))
    raw_sw = getattr(args, "swarm_workers", None)
    eff_swarm_workers = (
        max(1, min(8, int(raw_sw)))
        if raw_sw is not None
        else min(4, max(2, (os.cpu_count() or 2) // 2))
    )

    def _prepare_target_artifacts(
        idx: int,
        prog: str,
        target_dir: Path,
        repo_slug_hint: str,
    ) -> dict[str, Any]:
        from engine.freshness_watcher import (
            build_diff_dependency_slice,
            materialize_diff_slice_workspace,
        )

        t_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{idx}_{prog}_{target_dir.name}")[:64]
        t_out = cycle_dir / t_slug
        target_bb = blackboard_db if getattr(args, "blackboard_db", None) else str(t_out / "blackboard.sqlite3")
        ooda_should_resume = (not args.dry_run) and _blackboard_has_recoverable_intents(target_bb)

        fresh_cf_map: dict[str, list[str]] = ctx.get("fresh_changed_files_by_repo") or {}
        slug_low = (repo_slug_hint or target_dir.name.replace("__", "/")).strip().lower()
        target_changed_files: list[str] = []
        seen_tcf: set[str] = set()
        target_dir_resolved = target_dir.resolve()
        for rel_cf in fresh_cf_map.get(slug_low, []):
            cf_norm = str(rel_cf or "").strip().replace("\\", "/")
            while cf_norm.startswith("./"):
                cf_norm = cf_norm[2:]
            if not cf_norm or cf_norm in seen_tcf:
                continue
            try:
                cand_p = (target_dir_resolved / cf_norm).resolve()
                if cand_p.is_relative_to(target_dir_resolved) and cand_p.is_file():
                    seen_tcf.add(cf_norm)
                    target_changed_files.append(cf_norm)
            except (OSError, ValueError):
                continue

        diff_slice = build_diff_dependency_slice(
            target_dir_resolved,
            target_changed_files,
            repo_slug=slug_low,
            max_hops=1,
            collect_git_if_empty=(not args.dry_run and not args.embedded),
        )
        effective_changed_files = list(diff_slice.get("changed_files") or target_changed_files)
        priority_files = list(diff_slice.get("priority_files") or effective_changed_files)
        is_giant_monorepo = bool(diff_slice.get("is_giant_monorepo", False))
        use_monorepo_diff_first = (
            bool(diff_slice.get("diff_scope_recommended", False))
            and not bool(getattr(args, "no_monorepo_diff_first", False))
            and not args.embedded
        )

        changed_files_path: Path | None = None
        if priority_files and not args.dry_run:
            changed_files_path = t_out / "fresh_changed_files.json"
            changed_files_path.parent.mkdir(parents=True, exist_ok=True)
            changed_files_path.write_text(
                json.dumps(
                    {
                        "repo": slug_low,
                        "changed_files": effective_changed_files,
                        "dependency_files": list(diff_slice.get("dependency_files") or []),
                        "sibling_files": list(diff_slice.get("sibling_files") or []),
                        "priority_files": priority_files,
                        "is_giant_monorepo": is_giant_monorepo,
                        "diff_scope_first": use_monorepo_diff_first,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

        diff_slice_workspace: Path | None = None
        slice_mat_meta: dict[str, Any] = {}
        if use_monorepo_diff_first and priority_files and not args.dry_run:
            cand_ws = t_out / "diff_slice_workspace"
            slice_mat_meta = materialize_diff_slice_workspace(target_dir_resolved, priority_files, cand_ws)
            if int(slice_mat_meta.get("files_copied") or 0) > 0:
                diff_slice_workspace = cand_ws
            else:
                use_monorepo_diff_first = False

        monorepo_diff_scope: dict[str, Any] = {
            "is_giant_monorepo": is_giant_monorepo,
            "mode": (
                "diff_slice_first"
                if use_monorepo_diff_first
                else ("full_tree_fallback_no_fresh_diff" if is_giant_monorepo else "standard_full_tree")
            ),
            "changed_files_count": len(effective_changed_files),
            "dependency_files_count": len(diff_slice.get("dependency_files") or []),
            "sibling_files_count": len(diff_slice.get("sibling_files") or []),
            "priority_files_count": len(priority_files),
            "full_tree_fallback_executed": (not use_monorepo_diff_first) and (not bool(args.dry_run)),
        }

        return {
            "t_slug": t_slug,
            "t_out": t_out,
            "target_bb": target_bb,
            "ooda_should_resume": ooda_should_resume,
            "target_changed_files": effective_changed_files,
            "priority_files": priority_files,
            "changed_files_path": changed_files_path,
            "diff_slice_workspace": diff_slice_workspace,
            "monorepo_diff_scope": monorepo_diff_scope,
        }

    def _audit_single_target(
        idx: int,
        prog: str,
        target_dir: Path,
        *,
        prefetched: dict[str, Any] | None = None,
        repo_slug_override: str = "",
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        local_steps: list[dict[str, Any]] = []
        eligible, elig_reason = check_program_eligibility(
            prog,
            eligibility_db_path=args.eligibility_db,
            allow_blocked=args.allow_blocked,
            signal_score=getattr(args, "signal_score", None),
        )
        if not eligible:
            return local_steps, {
                "program": prog,
                "target": str(target_dir),
                "status": "skipped_ineligible",
                "reason": elig_reason,
            }

        repo_slug_hint = repo_slug_override or target_repo_slug_by_path.get(str(target_dir.resolve()), "")

        # Mandatory Pre-Testing Program Scope & Acceptable-Rules Schema Gate (runs BEFORE any scanner; never bypassed by --allow-blocked)
        if str(prog or "").strip().lower() not in ("", "generic"):
            from engine.program_scope_schema import (
                enforce_program_schema_before_testing,
            )

            schema_reports_root = (
                out_root.parent
                if (
                    not (out_root / "program_schemas").is_dir()
                    and not (out_root / "rl_calibration").is_dir()
                    and out_root.name == "autonomous_hunt"
                    and (
                        (out_root.parent / "program_schemas").is_dir()
                        or (out_root.parent / "rl_calibration").is_dir()
                    )
                )
                else out_root
            )
            prog_schema, pre_schema_check = enforce_program_schema_before_testing(
                prog,
                repo_path=target_dir if target_dir.exists() else None,
                target_repo=repo_slug_hint,
                mode="static",
                eligibility_db_path=args.eligibility_db,
                reports_dir=schema_reports_root,
                allow_network=False,
                dry_run=bool(getattr(args, "dry_run", False)),
                persist=not bool(getattr(args, "dry_run", False)),
            )
            if not pre_schema_check.allowed:
                local_steps.append(
                    {
                        "label": f"program_scope_schema_block:{prog}:{repo_slug_hint or target_dir.name}",
                        "status": "skipped_program_scope_schema",
                        "exit_code": 0,
                        "reason": pre_schema_check.status,
                        "violated_rules": list(pre_schema_check.violated_rules),
                    }
                )
                return local_steps, {
                    "program": prog,
                    "target": str(target_dir),
                    "repo_slug": repo_slug_hint,
                    "status": "skipped_program_scope_schema",
                    "reason": pre_schema_check.status,
                    "program_scope_schema": prog_schema.to_summary_dict(),
                    "pre_test_schema_check": pre_schema_check.to_dict(),
                }

        roi_meta = _resolve_target_formal_roi_metadata(
            prog,
            repo_slug=repo_slug_hint,
            target_dir=target_dir,
            eligibility_db_path=args.eligibility_db,
            ranked_by_handle=ctx.get("ranked_roi_by_handle"),
        )
        cur_sha = ""
        cur_digest = ""
        if dedup_db is not None and not bool(getattr(args, "force_rescan", False)):
            already_done, prev_rec, cur_sha, cur_digest = dedup_db.is_target_processed(
                prog,
                target_dir,
                repo_slug=repo_slug_hint,
            )
            if already_done:
                rev_id = cur_sha or cur_digest
                dedup_db.record_dedup_event(
                    "target_skipped",
                    prog,
                    repo_slug_hint or str(target_dir),
                    matched_id=rev_id,
                    reason="unchanged_revision",
                )
                local_steps.append(
                    {
                        "label": f"dedup_skip:{prog}:{repo_slug_hint or target_dir.name}",
                        "status": "skipped_already_processed",
                        "exit_code": 0,
                        "revision": rev_id,
                        "previous_scanned_utc": (prev_rec or {}).get("last_scanned_utc", ""),
                    }
                )
                return local_steps, {
                    "program": prog,
                    "target": str(target_dir),
                    "repo_slug": repo_slug_hint,
                    "status": "skipped_already_processed",
                    "revision": rev_id,
                    "previous_scanned_utc": (prev_rec or {}).get("last_scanned_utc", ""),
                    "swarm_parallel": swarm_enabled,
                }

        prep = prefetched or _prepare_target_artifacts(idx, prog, target_dir, repo_slug_hint)
        t_slug = prep["t_slug"]
        t_out = prep["t_out"]
        target_bb = prep["target_bb"]
        ooda_should_resume = prep["ooda_should_resume"]
        target_changed_files = prep["target_changed_files"]
        changed_files_path = prep["changed_files_path"]
        diff_slice_workspace: Path | None = prep.get("diff_slice_workspace")
        monorepo_diff_scope: dict[str, Any] = dict(
            prep.get("monorepo_diff_scope")
            or {
                "is_giant_monorepo": False,
                "mode": "standard_full_tree",
                "changed_files_count": len(target_changed_files),
                "dependency_files_count": 0,
                "sibling_files_count": 0,
                "priority_files_count": len(target_changed_files),
                "full_tree_fallback_executed": True,
            }
        )
        eff_sig_cli = getattr(args, "signal_score", None)
        eff_sig_str = str(float(eff_sig_cli) if eff_sig_cli is not None else 0.0)

        # Stage 2: Fast 3-Stage OODA Funnel (Loop 3 + Loop 4 Auto-PoC Gate)
        ooda_timeout_sec, ooda_max_dur_sec = compute_stage2_fast_ooda_timeout(
            None,
            base_step_timeout_sec=getattr(args, "step_timeout_sec", None),
            repo_dir=target_dir,
            env=env,
        )
        ooda_cmd = [
            sys.executable,
            str(RFCHUNT_ROOT / "rfc_hunt_swarm.py"),
            "fast-ooda",
            "--target",
            str(target_dir),
            "--program",
            prog,
            "--blackboard-db",
            target_bb,
            "--signal-score",
            eff_sig_str,
            "--max-duration",
            str(ooda_max_dur_sec),
            "--out",
            str(t_out / "fast_ooda"),
            "--json",
        ]
        if changed_files_path is not None and not args.dry_run:
            ooda_cmd.extend(["--changed-files-file", str(changed_files_path)])
        if ooda_should_resume:
            ooda_cmd.append("--resume")
        if args.cpu_workers:
            ooda_cmd.extend(["--cpu-workers", str(args.cpu_workers)])
        if args.eligibility_db:
            ooda_cmd.extend(["--eligibility-db", args.eligibility_db])
        if args.embedded:
            ooda_cmd.append("--embedded")
        eff_model = ctx.get("effective_model", getattr(args, "model", None))
        if args.no_llm:
            ooda_cmd.append("--no-llm")
        if eff_model:
            ooda_cmd.extend(["--model", eff_model])

        ooda_res = run_step(
            f"stage2_fast_ooda:{t_slug}",
            ooda_cmd,
            cwd=RFCHUNT_ROOT,
            env=env,
            timeout_sec=ooda_timeout_sec,
            dry_run=args.dry_run,
        )
        local_steps.append(ooda_res)

        # Stage 3: Exhaustive Multi-Engine Violation & Security Audit (`--all --ensemble` + SARIF)
        # For giant monorepos with fresh commits, scans recently changed files + their dependency
        # slice FIRST (all tools/provers enabled, zero timeouts/skips) before optional full-tree fallback.
        ens_res: dict[str, Any] | None = None
        if not args.skip_ensemble:
            ens_out_dir = t_out / "ensemble_audit"
            sarif_path = ens_out_dir / "results.sarif"
            ens_timeout_sec, ens_max_dur_sec = compute_stage3_ensemble_timeout(
                getattr(args, "ensemble_timeout_sec", None),
                base_step_timeout_sec=getattr(args, "step_timeout_sec", None),
                model=eff_model,
                no_llm=bool(args.no_llm),
                embedded=bool(args.embedded),
                env=env,
            )
            ens_scan_target = (
                diff_slice_workspace
                if (diff_slice_workspace is not None and diff_slice_workspace.is_dir())
                else target_dir
            )
            ens_cmd = [
                sys.executable,
                str(RFCHUNT_ROOT / "rfc_hunt_swarm.py"),
                "ensemble-audit",
                "--target",
                str(ens_scan_target),
                "--program",
                prog,
                "--all",
                "--ensemble",
                "--quorum",
                str(args.quorum),
                "--freshness-hours",
                str(args.freshness_hours),
                "--blackboard-db",
                target_bb,
                "--resume",
                "--skip-completed-blackboard",
                "--no-stride-diagrams",
                "--out",
                str(ens_out_dir),
                "--sarif-out",
                str(sarif_path),
                "--max-duration",
                str(ens_max_dur_sec),
                "--json",
            ]
            if changed_files_path is not None and not args.dry_run:
                ens_cmd.extend(["--changed-files-file", str(changed_files_path)])
            if args.cpu_workers:
                ens_cmd.extend(["--cpu-workers", str(args.cpu_workers)])
            if args.embedded:
                ens_cmd.append("--embedded")
            if args.no_llm:
                ens_cmd.append("--no-llm")
            if args.no_external_scanners:
                ens_cmd.append("--no-external-scanners")
            if eff_model:
                ens_cmd.extend(["--model", eff_model])

            env_retries_raw = str(env.get("RFCHUNT_STAGE3_ENSEMBLE_RETRIES") or "").strip()
            raw_ens_retries = getattr(args, "ensemble_retries", None)
            if raw_ens_retries is not None:
                max_ens_attempts = max(1, int(raw_ens_retries))
            elif env_retries_raw.isdigit():
                max_ens_attempts = max(1, int(env_retries_raw))
            else:
                max_ens_attempts = 2

            ens_step_label = f"stage3_ensemble_audit:{t_slug}"
            cur_ens_cmd = list(ens_cmd)
            cur_ens_timeout: float | None = float(ens_timeout_sec) if ens_timeout_sec is not None else None
            cur_ens_env = dict(env)
            ens_retry_history: list[dict[str, Any]] = []
            cur_free_ram: float | None = None
            try:
                from engine.concurrency_budget import get_host_pressure

                cur_free_ram = float(get_host_pressure().free_ram_gb)
            except (ImportError, OSError, RuntimeError, ValueError):
                cur_free_ram = None

            for attempt_num in range(1, max_ens_attempts + 1):
                ens_res = run_step(
                    ens_step_label,
                    cur_ens_cmd,
                    cwd=RFCHUNT_ROOT,
                    env=cur_ens_env,
                    timeout_sec=cur_ens_timeout,
                    dry_run=args.dry_run,
                )
                if args.dry_run or ens_res.get("status") == "ok":
                    if not args.dry_run:
                        ens_retry_history.append(
                            {
                                "attempt": attempt_num,
                                "kind": "ok",
                                "exit_code": 0,
                                "duration_sec": ens_res.get("duration_sec", 0.0),
                                "timeout_sec": cur_ens_timeout,
                                "reason": "succeeded",
                            }
                        )
                    break

                fail_kind = classify_hunt_step_failure(
                    int(ens_res.get("exit_code") or 1),
                    str(ens_res.get("stdout_tail") or ""),
                    str(ens_res.get("stderr_tail") or ""),
                    ens_res.get("status") == "timeout",
                )
                completed_tools = _inspect_completed_ensemble_tools(ens_out_dir)
                plan = compute_adaptive_retry_plan(
                    attempt_num,
                    fail_kind,
                    cur_ens_timeout,
                    cur_ens_cmd,
                    free_ram_gb=cur_free_ram,
                    completed_tools=completed_tools,
                    max_attempts=max_ens_attempts,
                    is_git_sync=False,
                )
                ens_retry_history.append(
                    {
                        "attempt": attempt_num,
                        "kind": fail_kind,
                        "exit_code": int(ens_res.get("exit_code") or 1),
                        "duration_sec": ens_res.get("duration_sec", 0.0),
                        "timeout_sec": cur_ens_timeout,
                        "reason": plan["reason"],
                    }
                )
                if not plan["should_retry"]:
                    break
                next_t_str = (
                    f"{int(plan['next_timeout_sec'])}s"
                    if plan["next_timeout_sec"] is not None
                    else "unbounded"
                )
                _emit_progress(
                    f"retrying {ens_step_label} attempt {plan['next_attempt']}/{max_ens_attempts} "
                    f"(reason={plan['reason']}, timeout={next_t_str}, "
                    f"skipped_tools={len(completed_tools)})",
                    enabled=str(env.get("RFCHUNT_PROGRESS_LOG") or "").strip() == "1",
                )
                if plan["backoff_sec"] > 0:
                    time.sleep(float(plan["backoff_sec"]))
                cur_ens_cmd = list(plan["next_argv"])
                cur_ens_timeout = float(plan["next_timeout_sec"]) if plan["next_timeout_sec"] is not None else None
                if plan["env_overrides"]:
                    cur_ens_env.update(plan["env_overrides"])

            if ens_res is not None:
                ens_res["attempts"] = len(ens_retry_history) if ens_retry_history else 1
                ens_res["retry_history"] = ens_retry_history
            local_steps.append(ens_res)

            if diff_slice_workspace is not None and not args.dry_run:
                _remap_slice_workspace_paths(ens_out_dir, diff_slice_workspace, target_dir)
                shutil.rmtree(diff_slice_workspace, ignore_errors=True)
                if bool(getattr(args, "monorepo_full_tree_fallback", False)):
                    fallback_cmd = [
                        str(target_dir) if tok == str(diff_slice_workspace) else tok
                        for tok in ens_cmd
                    ]
                    fb_res = run_step(
                        f"stage3_ensemble_audit_full_tree_fallback:{t_slug}",
                        fallback_cmd,
                        cwd=RFCHUNT_ROOT,
                        env=env,
                        timeout_sec=(float(ens_timeout_sec) if ens_timeout_sec is not None else None),
                        dry_run=args.dry_run,
                    )
                    local_steps.append(fb_res)
                    monorepo_diff_scope["full_tree_fallback_executed"] = True
                    monorepo_diff_scope["mode"] = "diff_slice_then_full_tree"

        real_repo_root_str = str(target_dir.resolve())
        t_res: dict[str, Any] = {
            "program": prog,
            "target": str(target_dir),
            "repo_root": real_repo_root_str,
            "eligibility": elig_reason,
            "fast_ooda_status": ooda_res["status"],
            "ensemble_audit_status": ens_res["status"] if ens_res else "skipped",
            "output_dir": str(t_out),
            "swarm_parallel": swarm_enabled,
            "formal_roi_profile": roi_meta["formal_roi_profile"],
            "formal_roi_score": roi_meta["formal_roi_score"],
            "preferred_provers": list(roi_meta["preferred_provers"]),
            "skip_heavy_provers": bool(roi_meta["skip_heavy_provers"]),
            "monorepo_diff_scope": monorepo_diff_scope,
            "signal_shield_suppressed_fp": 0,
            "formal_handoff_promoted": 0,
            "formal_diff_fuzzer_discrepancies": 0,
            "formal_diff_fuzzer_patch_delta_certified": 0,
        }

        # Stage 3.25: Fast Behavioral + Multi-Prover PoE Escalation (offline-safe, non-destructive, unbounded)
        # Promotes corroborated static HIGH/CRITICAL production-code leads to PROVEN_RUNTIME
        # when genuinely reproducible so Stage 3.5 / 3.6 can draft them under strict R3 HITL gates.
        if not args.dry_run and not args.embedded and not bool(getattr(args, "no_poe_escalation", False)):
            poe_esc = _run_stage3_poe_escalation(
                t_out,
                target_dir=target_dir.resolve(),
                env=env,
                fresh_changed_files=target_changed_files,
                pause_sentinel=(ctx.get("pause_sentinel") or (out_root / ".pause_scheduled_hunt")),
                formal_roi=roi_meta,
            )
            t_res["poe_escalation"] = poe_esc
            t_res["signal_shield_suppressed_fp"] = int(poe_esc.get("signal_shield_suppressed_fp") or 0)
            t_res["formal_handoff_promoted"] = int(
                poe_esc.get("formal_handoff_promoted") or poe_esc.get("handoff_promoted_count") or 0
            )

        # Stage 3.3: Formal-Spec Differential Fuzzer (offline-only, zero-timeout, PatchDelta certified)
        # Replays formal-spec rejected inputs against local parsers/verifiers and emits
        # PROVEN_RUNTIME discrepancies for Stage 3.5 drafting when found.
        if not args.dry_run and not args.embedded and target_dir.exists():
            try:
                from engine.formal_diff_fuzzer import run_formal_diff_fuzzer

                diff_rep = run_formal_diff_fuzzer(
                    target_dir.resolve(),
                    suite="all",
                    verify_patch_delta=True,
                    authorized=False,
                    allowed_root=real_repo_root_str,
                    timeout=None,
                )
                diff_findings = []
                for disc in diff_rep.discrepancies:
                    df = disc.to_finding()
                    df.setdefault("repo_path", real_repo_root_str)
                    df.setdefault("repo_root", real_repo_root_str)
                    diff_findings.append(df)
                pd_certified_cnt = sum(
                    1
                    for disc in diff_rep.discrepancies
                    if bool(getattr(disc, "patch_delta_certified", False))
                )
                t_res["formal_diff_fuzzer"] = {
                    "status": diff_rep.status,
                    "repo_root": real_repo_root_str,
                    "suite": "all",
                    "verify_patch_delta": True,
                    "cases_executed": int(diff_rep.cases_executed),
                    "discrepancies_count": len(diff_findings),
                    "patch_delta_certified_count": pd_certified_cnt,
                }
                t_res["formal_diff_fuzzer_discrepancies"] = len(diff_findings)
                t_res["formal_diff_fuzzer_patch_delta_certified"] = pd_certified_cnt
                if diff_findings:
                    (t_out / "formal_diff_fuzzer_findings.json").write_text(
                        json.dumps({"findings": diff_findings, "report": diff_rep.to_dict()}, indent=2, default=str),
                        encoding="utf-8",
                    )
            except Exception as exc:  # noqa: BLE001
                t_res["formal_diff_fuzzer"] = {
                    "status": f"warning:{str(exc)[:200]}",
                    "repo_root": real_repo_root_str,
                    "discrepancies_count": 0,
                    "patch_delta_certified_count": 0,
                }

        # Stage 3.5: Auto-Port verified findings into QA-checked, secret/PHI-redacted HackerOne drafts
        # Uses shared persistent `submission_ledger.json` + SQLite `HuntDedupDB` to prevent duplicate drafts!
        ported_count = 0
        verified_count = 0
        duplicates_skipped_in_port = 0
        if not args.dry_run:
            verified_findings = extract_verified_findings_from_cycle(t_out)
            for vf in verified_findings:
                if isinstance(vf, dict):
                    vf.setdefault("repo_path", real_repo_root_str)
                    vf.setdefault("repo_root", real_repo_root_str)
            verified_count = len(verified_findings)
            handoff_vf_count = sum(
                1
                for vf in verified_findings
                if isinstance(vf, Mapping) and (vf.get("formal_handoff_proof") or vf.get("patch_delta_certified"))
            )
            t_res["formal_handoff_promoted"] = max(t_res["formal_handoff_promoted"], handoff_vf_count)
            if verified_findings:
                porter = HackerOnePorter(
                    output_dir=str(t_out / "hackerone_drafts"),
                    workspace_root=RFCHUNT_ROOT,
                    ledger_path=shared_ledger_path,
                    dedup_db=dedup_db,
                )
                port_res = porter.port_findings(
                    verified_findings,
                    program_handle=prog,
                    use_api=False,
                    use_browser=False,
                    submit_api=False,
                    dry_run=False,
                    repo_path=target_dir.resolve(),
                    enforce_eligibility=(not args.allow_blocked and prog != "generic"),
                )
                ported_count = int(port_res.get("eligible_drafts_count") or 0)
                port_shield_cnt = int(port_res.get("signal_shield_suppressed_count") or 0)
                t_res["signal_shield_suppressed_fp"] = max(t_res["signal_shield_suppressed_fp"], port_shield_cnt)
                duplicates_skipped_in_port = sum(
                    1
                    for rj in (port_res.get("rejected") or [])
                    if isinstance(rj, dict) and "duplicate" in str(rj.get("reason") or "").lower()
                )
                t_res["ported_drafts_count"] = ported_count
                ported_list = list(port_res.get("drafts") or [])
                for pd_item in ported_list:
                    if isinstance(pd_item, dict):
                        pd_item.setdefault("repo_path", real_repo_root_str)
                        pd_item.setdefault("repo_root", real_repo_root_str)
                t_res["ported_drafts"] = ported_list
                t_res["duplicates_skipped"] = duplicates_skipped_in_port

            # Stage 3.6: Tier-1 Local Candidate Triage Drafts (strictly local, zero HackerOne API / Signal risk)
            if not bool(getattr(args, "no_local_drafts", False)):
                try:
                    from engine.local_triage_drafter import generate_local_triage_drafts

                    ld_res = generate_local_triage_drafts(
                        t_out,
                        local_drafts_dir=out_root / "local_drafts",
                        program=prog,
                        repo_name=repo_slug_hint or target_dir.name.replace("__", "/"),
                        target_dir=target_dir,
                        cycle_id=cycle_id,
                        max_drafts_per_target=int(getattr(args, "max_local_drafts_per_target", 8) or 8),
                        dry_run=False,
                        require_taint_and_runtime_poc=True,
                    )
                    ld_shield_cnt = int(ld_res.get("signal_shield_suppressed_count") or 0)
                    t_res["signal_shield_suppressed_fp"] = max(t_res["signal_shield_suppressed_fp"], ld_shield_cnt)
                    t_res["local_triage_drafts_created"] = int(ld_res.get("created_count") or 0)
                    t_res["local_triage_drafts_total"] = int(ld_res.get("total_local_drafts") or 0)
                    t_res["local_triage_drafts"] = list(ld_res.get("created_drafts") or [])
                except Exception as exc:  # noqa: BLE001
                    t_res["local_triage_drafts_error"] = str(exc)[:200]

            # Stage 3.7: Strictly Local-Only High-Signal Researcher Leads (never auto-staged to H1)
            try:
                from engine.local_leads_brief import extract_high_signal_local_leads

                t_res["local_high_signal_leads"] = extract_high_signal_local_leads(
                    t_out / "ensemble_audit" / "ensemble_report.json",
                    fast_ooda_report_path=t_out / "fast_ooda" / "fast_ooda_report.json",
                    repo_path=target_dir,
                    program=prog,
                    repo_slug=repo_slug_hint or target_dir.name.replace("__", "/"),
                    fresh_changed_files=target_changed_files,
                    max_leads=3,
                )
            except Exception as exc:  # noqa: BLE001
                t_res["local_high_signal_leads"] = []
                t_res["local_high_signal_leads_error"] = str(exc)[:200]

            timed_out_steps = [st for st in local_steps if st.get("status") == "timeout"]
            if timed_out_steps:
                try:
                    from engine.queue_replenisher import record_timed_out_target

                    to_reason = ",".join(str(st.get("label") or "timeout") for st in timed_out_steps)
                    cd_res = record_timed_out_target(
                        out_root,
                        program=prog,
                        repo_slug=repo_slug_hint or None,
                        target_path=target_dir,
                        reason=to_reason,
                        dry_run=False,
                    )
                    t_res["timeout_cooldown_recorded"] = bool(cd_res.get("recorded"))
                except Exception:  # noqa: BLE001
                    t_res["timeout_cooldown_recorded"] = False

            if dedup_db is not None:
                step_failed = any(
                    st.get("status")
                    not in (
                        "ok",
                        "dry_run_planned",
                        "skipped_ineligible",
                        "skipped_already_processed",
                        "skipped_program_scope_schema",
                    )
                    for st in local_steps
                )
                if not step_failed:
                    ens_report_path = t_out / "ensemble_audit" / "ensemble_report.json"
                    rec_status = "partial" if _is_budget_exhausted_empty_ensemble(ens_report_path) else "completed"
                    dedup_db.record_processed_target(
                        prog,
                        target_dir,
                        repo_slug=repo_slug_hint,
                        commit_sha=(cur_sha or None),
                        content_digest=(cur_digest or None),
                        status=rec_status,
                        findings_count=verified_count,
                        drafts_created=ported_count,
                        cycle_id=cycle_id,
                    )

        return local_steps, t_res

    pending_clone_items: list[dict[str, Any]] = list(ctx.get("pending_clone_items") or [])
    work_items: list[dict[str, Any]] = [
        {
            "kind": "ready",
            "program": prog,
            "target_dir": target_dir,
            "repo_slug": target_repo_slug_by_path.get(str(target_dir.resolve()), ""),
            **_resolve_target_formal_roi_metadata(
                prog,
                repo_slug=target_repo_slug_by_path.get(str(target_dir.resolve()), ""),
                target_dir=target_dir,
                eligibility_db_path=args.eligibility_db,
                ranked_by_handle=ctx.get("ranked_roi_by_handle"),
            ),
        }
        for prog, target_dir in targets_to_audit
    ] + [
        {
            "kind": "pending_clone",
            "program": item["program"],
            "repo": item["repo"],
            "repos_cache": item["repos_cache"],
            **(
                {
                    "formal_roi_profile": item["formal_roi_profile"],
                    "formal_roi_score": item["formal_roi_score"],
                    "preferred_provers": list(item.get("preferred_provers") or []),
                    "skip_heavy_provers": False,
                }
                if "formal_roi_profile" in item
                else _resolve_target_formal_roi_metadata(
                    item["program"],
                    repo_slug=item["repo"],
                    eligibility_db_path=args.eligibility_db,
                    ranked_by_handle=ctx.get("ranked_roi_by_handle"),
                )
            ),
        }
        for item in pending_clone_items
    ]
    ctx["work_items"] = work_items

    def _prefetch_work_item(idx: int, item: dict[str, Any]) -> dict[str, Any]:
        if item["kind"] == "pending_clone":
            _emit_progress(
                f"-> prefetching {item['repo']} ({item['program']})",
                enabled=str(env.get("RFCHUNT_PROGRESS_LOG") or "").strip() == "1",
            )
            repo_dir, sync_res = sync_watchlist_repo(
                item["repo"],
                item["repos_cache"],
                env=env,
                dry_run=args.dry_run,
            )
            if repo_dir is None:
                return {
                    "ok": False,
                    "sync_res": sync_res,
                    "program": item["program"],
                    "repo_slug": item["repo"],
                }
            prep = _prepare_target_artifacts(idx, item["program"], repo_dir, item["repo"])
            return {
                "ok": True,
                "sync_res": sync_res,
                "program": item["program"],
                "target_dir": repo_dir,
                "repo_slug": item["repo"],
                "prep": prep,
            }
        prep = _prepare_target_artifacts(idx, item["program"], item["target_dir"], item.get("repo_slug") or "")
        return {
            "ok": True,
            "sync_res": None,
            "program": item["program"],
            "target_dir": item["target_dir"],
            "repo_slug": item.get("repo_slug") or "",
            "prep": prep,
        }

    if swarm_enabled and len(work_items) > 1 and not args.dry_run:
        # Pre-initialize shared SQLite WAL blackboard once before concurrent worker fan-out
        try:
            from engine.async_blackboard_runtime import SqliteBlackboard

            _pre_bb = SqliteBlackboard(blackboard_db)
            _pre_bb.close()
        except Exception:  # noqa: BLE001, S110
            pass

        def _run_worker_item(idx: int, item: dict[str, Any]) -> tuple[dict[str, Any] | None, str, list[dict[str, Any]], dict[str, Any] | None]:
            if item["kind"] == "pending_clone":
                pf = _prefetch_work_item(idx, item)
                if not pf.get("ok") or pf.get("target_dir") is None:
                    return pf.get("sync_res"), "", [], None
                l_steps, t_res = _audit_single_target(
                    idx,
                    pf["program"],
                    pf["target_dir"],
                    prefetched=pf.get("prep"),
                    repo_slug_override=str(pf.get("repo_slug") or ""),
                )
                return pf.get("sync_res"), str(pf.get("repo_slug") or ""), l_steps, t_res
            l_steps, t_res = _audit_single_target(idx, item["program"], item["target_dir"])
            return None, str(item.get("repo_slug") or ""), l_steps, t_res

        indexed_out: dict[int, tuple[dict[str, Any] | None, str, list[dict[str, Any]], dict[str, Any] | None]] = {}
        max_w = min(eff_swarm_workers, len(work_items))
        with ThreadPoolExecutor(max_workers=max_w) as pool:
            futs = {
                pool.submit(_run_worker_item, idx, item): idx
                for idx, item in enumerate(work_items, start=1)
            }
            for fut in as_completed(futs):
                orig_idx = futs[fut]
                indexed_out[orig_idx] = fut.result()
        seen_audited_paths = {t_path.resolve() for _, t_path in targets_to_audit}
        for orig_idx in sorted(indexed_out):
            sync_res, slug_val, l_steps, t_res = indexed_out[orig_idx]
            if sync_res is not None:
                steps.append(sync_res)
            if t_res is None:
                continue
            t_p = Path(str(t_res.get("target") or "")).resolve()
            if work_items[orig_idx - 1]["kind"] == "pending_clone":
                if t_p in seen_audited_paths:
                    continue
                seen_audited_paths.add(t_p)
                if slug_val:
                    target_repo_slug_by_path[str(t_p)] = slug_val
                targets_to_audit.append((work_items[orig_idx - 1]["program"], t_p))
            steps.extend(l_steps)
            per_target_results.append(t_res)
    elif work_items:
        seen_audited_paths = {t_path.resolve() for _, t_path in targets_to_audit}
        with ThreadPoolExecutor(max_workers=1) as prefetch_pool:
            pending_fut = None
            for pos, item in enumerate(work_items):
                idx = pos + 1
                pf: dict[str, Any] | None = pending_fut.result() if pending_fut is not None else None
                pending_fut = None
                if pos + 1 < len(work_items) and not args.dry_run:
                    pending_fut = prefetch_pool.submit(_prefetch_work_item, pos + 2, work_items[pos + 1])

                prep_data: dict[str, Any] | None = None
                slug_override = str(item.get("repo_slug") or "")
                if pf is not None:
                    if pf.get("sync_res") is not None:
                        steps.append(pf["sync_res"])
                    if not pf.get("ok") or pf.get("target_dir") is None:
                        continue
                    t_dir = Path(pf["target_dir"])
                    t_res_p = t_dir.resolve()
                    slug_override = str(pf.get("repo_slug") or slug_override)
                    if item["kind"] == "pending_clone":
                        if t_res_p in seen_audited_paths:
                            continue
                        seen_audited_paths.add(t_res_p)
                        if slug_override:
                            target_repo_slug_by_path[str(t_res_p)] = slug_override
                        targets_to_audit.append((item["program"], t_dir))
                    prep_data = pf.get("prep")
                elif item["kind"] == "pending_clone":
                    pf_now = _prefetch_work_item(idx, item)
                    if pf_now.get("sync_res") is not None:
                        steps.append(pf_now["sync_res"])
                    if not pf_now.get("ok") or pf_now.get("target_dir") is None:
                        continue
                    t_dir = Path(pf_now["target_dir"])
                    t_res_p = t_dir.resolve()
                    slug_override = str(pf_now.get("repo_slug") or "")
                    if t_res_p in seen_audited_paths:
                        continue
                    seen_audited_paths.add(t_res_p)
                    if slug_override:
                        target_repo_slug_by_path[str(t_res_p)] = slug_override
                    targets_to_audit.append((item["program"], t_dir))
                    prep_data = pf_now.get("prep")
                else:
                    t_dir = item["target_dir"]

                l_steps, t_res = _audit_single_target(
                    idx,
                    item["program"],
                    t_dir,
                    prefetched=prep_data,
                    repo_slug_override=slug_override,
                )
                steps.extend(l_steps)
                per_target_results.append(t_res)
                if cycle_reclaimer is not None and not args.dry_run and t_res.get("status") not in ("skipped_ineligible", "skipped_already_processed"):
                    with contextlib.suppress(Exception):
                        cycle_reclaimer.reclaim_node_boundary(
                            f"target_{idx}_{item['program']}",
                            sqlite_paths=cycle_sql_paths(),
                            dry_run=False,
                        )

    ctx["_audit_single_target"] = _audit_single_target
    ctx["swarm_enabled"] = swarm_enabled
    ctx["eff_swarm_workers"] = eff_swarm_workers
    return {"targets_audited_count": len(per_target_results)}


def _stage_har_hunt(ctx: dict[str, Any]) -> dict[str, Any]:
    args = ctx["args"]
    cycle_id: str = ctx["cycle_id"]
    cycle_dir: Path = ctx["cycle_dir"]
    dedup_db: HuntDedupDB | None = ctx["dedup_db"]
    shared_ledger_path: Path = ctx["shared_ledger_path"]
    steps: list[dict[str, Any]] = ctx["steps"]
    per_target_results: list[dict[str, Any]] = ctx["per_target_results"]

    # Stage 3B: HAR File Threat Hunting (Module 21 REA + Deterministic HAR Detectors + HackerOne Porting)
    har_hunt_summary: dict[str, Any] = {
        "enabled": not bool(getattr(args, "skip_har_hunt", False)),
        "watch_dirs": [],
        "discovered_count": 0,
        "hunted_count": 0,
        "skipped_count": 0,
        "findings_count": 0,
        "ported_drafts_count": 0,
        "files": [],
    }
    if not bool(getattr(args, "skip_har_hunt", False)):
        explicit_hars = list(getattr(args, "har_files", None) or [])
        explicit_har_dirs = list(getattr(args, "har_dirs", None) or [])
        include_defaults = not bool(getattr(args, "embedded", False))
        har_targets, har_watch_dirs = discover_har_targets(
            explicit_hars,
            explicit_har_dirs,
            default_program=str(getattr(args, "program", "generic") or "generic"),
            include_default_dirs=include_defaults,
            workspace_root=RFCHUNT_ROOT,
        )
        har_hunt_summary["watch_dirs"] = har_watch_dirs
        har_hunt_summary["discovered_count"] = len(har_targets)

        har_elig_db: Any = None
        try:
            from engine.program_eligibility_db import (
                ProgramEligibilityDB,
                resolve_eligibility_db_path,
            )

            ep = resolve_eligibility_db_path(getattr(args, "eligibility_db", None))
            if ep.is_file():
                har_elig_db = ProgramEligibilityDB(db_path=ep)
        except Exception:  # noqa: BLE001
            har_elig_db = None

        for h_idx, (exp_prog, har_path) in enumerate(har_targets, start=1):
            har_prog = infer_har_program_handle(
                har_path,
                explicit_program=exp_prog,
                default_program=str(getattr(args, "program", "generic") or "generic"),
                eligibility_db=har_elig_db,
            )
            har_digest = _sha256_file(har_path)
            har_label = f"stage3b_har_hunt:{h_idx}_{har_prog}_{har_path.stem}"
            har_rec: dict[str, Any] = {
                "program": har_prog,
                "target": str(har_path),
                "target_kind": "har_capture",
                "har_file": str(har_path),
                "content_digest": har_digest,
                "status": "ok",
                "findings_count": 0,
                "ported_drafts_count": 0,
                "ported_drafts": [],
            }
            har_already_done = False
            if (
                dedup_db is not None
                and not bool(getattr(args, "force_rescan", False))
                and not args.dry_run
            ):
                har_already_done, _, _, _ = dedup_db.is_target_processed(
                    har_prog,
                    har_path,
                    repo_slug=har_path.name,
                    content_digest_override=har_digest,
                )
            if har_already_done:
                har_rec["status"] = "skipped_already_processed"
                har_hunt_summary["skipped_count"] += 1
                har_hunt_summary["files"].append(har_rec)
                steps.append(
                    {
                        "label": har_label,
                        "status": "skipped_already_processed",
                        "exit_code": 0,
                        "duration_sec": 0.0,
                        "command": ["har_threat_hunt", str(har_path)],
                    }
                )
                continue

            if args.dry_run:
                har_rec["status"] = "dry_run_planned"
                har_hunt_summary["files"].append(har_rec)
                steps.append(
                    {
                        "label": har_label,
                        "status": "dry_run_planned",
                        "exit_code": 0,
                        "duration_sec": 0.0,
                        "command": ["har_threat_hunt", str(har_path)],
                    }
                )
                continue

            t_har0 = time.monotonic()
            try:
                from engine.har_threat_hunter import HarThreatHunter

                har_out_dir = cycle_dir / f"har_{h_idx:02d}_{re.sub(r'[^A-Za-z0-9._-]+', '_', har_path.stem)[:40]}"
                har_out_dir.mkdir(parents=True, exist_ok=True)
                har_in_scope_hosts: list[str] = []
                if har_elig_db is not None and har_prog and har_prog != "generic":
                    try:
                        har_rec_db = har_elig_db.get(har_prog)
                        har_in_scope_hosts = _extract_scope_hosts_for_har(har_rec_db)
                    except Exception:  # noqa: BLE001
                        har_in_scope_hosts = []
                har_hunter = HarThreatHunter(
                    reports_dir=str(har_out_dir),
                    scan_profile="hackerone",
                    program_meta={"handle": har_prog},
                    enable_rea=True,
                    enable_llm=not bool(getattr(args, "no_llm", False)) and not bool(getattr(args, "embedded", False)),
                )
                har_res = har_hunter.analyze_har(
                    har_path,
                    write_reports=True,
                    program=har_prog,
                    in_scope_hosts=har_in_scope_hosts or None,
                )
                har_findings = list(har_res.get("findings") or [])
                har_rec["findings_count"] = len(har_findings)
                har_rec["entries_analyzed"] = int(har_res.get("entries_analyzed") or 0)
                har_rec["json_report"] = str(har_res.get("json_report") or "")
                har_hunt_summary["hunted_count"] += 1
                har_hunt_summary["findings_count"] += len(har_findings)

                if har_findings and har_prog != "generic":
                    porter_har = HackerOnePorter(
                        output_dir=str(cycle_dir / "hackerone_drafts"),
                        workspace_root=RFCHUNT_ROOT,
                        ledger_path=shared_ledger_path,
                        dedup_db=dedup_db,
                    )
                    port_res = porter_har.port_findings(
                        har_findings,
                        program_handle=har_prog,
                        use_api=False,
                        use_browser=False,
                        submit_api=False,
                        dry_run=False,
                        enforce_eligibility=(not bool(getattr(args, "allow_blocked", False)) and har_prog != "generic"),
                    )
                    ported_list = list(port_res.get("drafts") or [])
                    har_rec["ported_drafts"] = ported_list
                    har_rec["ported_drafts_count"] = len(ported_list)
                    har_hunt_summary["ported_drafts_count"] += len(ported_list)
                    if ported_list:
                        per_target_results.append(
                            {
                                "program": har_prog,
                                "target": str(har_path),
                                "target_kind": "har_capture",
                                "status": "ok",
                                "fast_ooda_status": "har_hunt_ok",
                                "ensemble_audit_status": f"har_findings={len(har_findings)}",
                                "ported_drafts": ported_list,
                            }
                        )

                if dedup_db is not None:
                    dedup_db.record_processed_target(
                        har_prog,
                        str(har_path),
                        repo_slug=har_path.name,
                        content_digest=har_digest,
                        status="completed",
                        findings_count=len(har_findings),
                        drafts_created=har_rec["ported_drafts_count"],
                        cycle_id=cycle_id,
                    )
                steps.append(
                    {
                        "label": har_label,
                        "status": "ok",
                        "exit_code": 0,
                        "duration_sec": round(time.monotonic() - t_har0, 2),
                        "command": ["har_threat_hunt", str(har_path)],
                    }
                )
            except Exception as exc:  # noqa: BLE001
                har_rec["status"] = f"error:{exc}"
                steps.append(
                    {
                        "label": har_label,
                        "status": "failed",
                        "exit_code": 1,
                        "duration_sec": round(time.monotonic() - t_har0, 2),
                        "command": ["har_threat_hunt", str(har_path)],
                        "stderr_tail": str(exc)[:300],
                    }
                )
            har_hunt_summary["files"].append(har_rec)

    ctx["har_hunt_summary"] = har_hunt_summary

    # Compute queue-starvation verdict to drive LangGraph conditional edge into Stage 3C
    queue_starvation_summary: dict[str, Any] = {
        "starvation_detected": False,
        "reason": "fresh_work_present",
        "auto_replenish_enabled": False,
        "fresh_audited_before_replenish": 0,
        "skipped_ineligible_count": 0,
        "skipped_already_processed_count": 0,
        "replenish_status": "not_needed",
        "replenished_count": 0,
        "replenished_targets": [],
        "planned_candidates": [],
    }
    should_replenish = False
    try:
        from engine.queue_replenisher import assess_queue_starvation

        audited_targets = [
            t
            for t in per_target_results
            if str(t.get("status") or "").strip().lower()
            not in ("skipped_ineligible", "skipped_already_processed", "skipped_program_scope_schema")
        ]
        non_deprioritized_remaining = int(ctx.get("non_deprioritized_remaining_watchlist", 0) or 0)
        starv = assess_queue_starvation(
            per_target_results,
            har_hunted_count=int(har_hunt_summary.get("hunted_count") or 0),
            target_programs=[str(t.get("program") or "") for t in audited_targets],
            non_deprioritized_remaining=non_deprioritized_remaining,
        )
        auto_rep_enabled = (
            bool(getattr(args, "auto_replenish", False)) or bool(getattr(args, "watch", False))
        ) and not bool(getattr(args, "no_auto_replenish", False))
        queue_starvation_summary.update(
            {
                "starvation_detected": starv.starvation_detected,
                "low_roi_starvation": starv.low_roi_starvation,
                "reason": starv.reason,
                "auto_replenish_enabled": auto_rep_enabled,
                "fresh_audited_before_replenish": starv.fresh_audited_count,
                "skipped_ineligible_count": starv.skipped_ineligible_count,
                "skipped_already_processed_count": starv.skipped_already_processed_count,
                "replenish_status": (
                    "skipped_embedded_offline"
                    if (starv.starvation_detected and args.embedded)
                    else ("not_needed" if not starv.starvation_detected else "disabled")
                ),
            }
        )
        ctx["starvation_assessment"] = starv
        should_replenish = bool(starv.starvation_detected and auto_rep_enabled and not args.embedded)
    except Exception as exc:  # noqa: BLE001
        queue_starvation_summary["replenish_status"] = f"error:{exc}"
    ctx["queue_starvation_summary"] = queue_starvation_summary
    return {
        "starvation_detected": bool(queue_starvation_summary.get("starvation_detected")),
        "should_replenish": should_replenish,
    }


def _stage_starvation_replenish(ctx: dict[str, Any]) -> dict[str, Any]:
    args = ctx["args"]
    out_root: Path = ctx["out_root"]
    dedup_db: HuntDedupDB | None = ctx["dedup_db"]
    watchlist_path: Path = ctx["watchlist_path"]
    steps: list[dict[str, Any]] = ctx["steps"]
    targets_to_audit: list[tuple[str, Path]] = ctx["targets_to_audit"]
    target_repo_slug_by_path: dict[str, str] = ctx["target_repo_slug_by_path"]
    per_target_results: list[dict[str, Any]] = ctx["per_target_results"]
    _audit_single_target = ctx["_audit_single_target"]
    queue_starvation_summary: dict[str, Any] = ctx["queue_starvation_summary"]
    starv = ctx.get("starvation_assessment")
    cycle_reclaimer = ctx.get("cycle_reclaimer")
    cycle_sql_paths = ctx["cycle_sql_paths"]

    # Stage 3C: Automatic Queue-Starvation Detection & Hawkes/Gittins Fresh-Target Replenishment
    try:
        from engine.queue_replenisher import QueueStarvationReplenisher

        if starv is not None and starv.starvation_detected and not args.embedded:
            max_rep = max(1, min(6, int(getattr(args, "auto_replenish_max", 2) or 2)))
            replenisher = QueueStarvationReplenisher(
                eligibility_db_path=args.eligibility_db,
                dedup_db=dedup_db,
                watchlist_path=watchlist_path,
            )
            rep_res = replenisher.replenish(
                out_root=out_root,
                max_replenish=max_rep,
                signal_score=(float(args.signal_score) if getattr(args, "signal_score", None) is not None else None),
                allow_blocked=bool(getattr(args, "allow_blocked", False)),
                existing_targets=targets_to_audit,
                offline=bool(args.embedded),
                dry_run=bool(args.dry_run),
            )
            queue_starvation_summary["replenish_status"] = str(rep_res.get("status") or "unknown")
            queue_starvation_summary["replenished_count"] = int(rep_res.get("replenished_count") or 0)
            queue_starvation_summary["replenished_targets"] = list(rep_res.get("replenished_targets") or [])
            queue_starvation_summary["planned_candidates"] = list(rep_res.get("planned_candidates") or [])
            queue_starvation_summary["candidates_evaluated"] = int(rep_res.get("candidates_evaluated") or 0)
            queue_starvation_summary["programs_considered"] = list(rep_res.get("programs_considered") or [])
            steps.append(
                {
                    "label": "stage3c_queue_starvation_replenish",
                    "status": (
                        "dry_run_planned"
                        if args.dry_run
                        else ("ok" if rep_res.get("status") in ("replenished", "no_unscanned_candidates", "deferred_low_ram") else "failed")
                    ),
                    "exit_code": 0,
                    "duration_sec": 0.0,
                    "command": ["queue_starvation_replenish", f"--max={max_rep}"],
                    "stdout_tail": (
                        f"reason={starv.reason} status={rep_res.get('status')} "
                        f"replenished={rep_res.get('replenished_count', 0)}"
                    ),
                }
            )
            if not args.dry_run and rep_res.get("replenished_targets"):
                next_idx = len(targets_to_audit) + 1
                for rep_item in rep_res["replenished_targets"]:
                    r_prog = str(rep_item.get("program") or "generic").strip().lower()
                    r_path = Path(str(rep_item.get("local_path") or "")).resolve()
                    r_slug = str(rep_item.get("repo_slug") or "").strip()
                    if not r_path.is_dir():
                        continue
                    target_repo_slug_by_path[str(r_path)] = r_slug
                    targets_to_audit.append((r_prog, r_path))
                    l_steps, t_res = _audit_single_target(next_idx, r_prog, r_path)
                    t_res["replenished_auto"] = True
                    t_res["hawkes_p_win"] = rep_item.get("p_win")
                    steps.extend(l_steps)
                    per_target_results.append(t_res)
                    if cycle_reclaimer is not None:
                        with contextlib.suppress(Exception):
                            cycle_reclaimer.reclaim_node_boundary(
                                f"replenish_target_{next_idx}_{r_prog}",
                                sqlite_paths=cycle_sql_paths(),
                                dry_run=False,
                            )
                    next_idx += 1
    except Exception as exc:  # noqa: BLE001
        queue_starvation_summary["replenish_status"] = f"error:{exc}"
    return {"targets_audited_count": len(per_target_results)}


def _stage_triage_and_verify(ctx: dict[str, Any]) -> dict[str, Any]:
    """Deterministic anti-FP screening over newly created Tier-1 local triage drafts."""
    per_target_results: list[dict[str, Any]] = ctx["per_target_results"]
    new_local_drafts: list[dict[str, Any]] = []
    for tr in per_target_results:
        for ld_item in tr.get("local_triage_drafts") or []:
            if isinstance(ld_item, dict):
                new_local_drafts.append(ld_item)
    try:
        from engine.autohunt_langgraph import verify_local_triage_drafts_deterministic

        triage_res = verify_local_triage_drafts_deterministic(new_local_drafts)
    except Exception as exc:  # noqa: BLE001
        triage_res = {"evaluated_count": 0, "kept_count": 0, "refuted_count": 0, "error": str(exc)}
    ctx["triage_screening_summary"] = triage_res
    return {
        "local_drafts_created": len(new_local_drafts),
        "triage_kept_count": int(triage_res.get("kept_count") or 0),
        "triage_refuted_count": int(triage_res.get("refuted_count") or 0),
    }


def _stage_lean_verify(ctx: dict[str, Any]) -> dict[str, Any]:
    args = ctx["args"]
    env: dict[str, str] = ctx["env"]
    steps: list[dict[str, Any]] = ctx["steps"]

    # Stage 4: Lean 4 Formal Proof Kernel Verification
    if not args.skip_lean:
        lean_cmd = [sys.executable, str(RFCHUNT_ROOT / "rfc_hunt_swarm.py"), "lean-verify"]
        steps.append(
            run_step(
                "stage4_lean_verify",
                lean_cmd,
                cwd=RFCHUNT_ROOT,
                env=env,
                timeout_sec=getattr(args, "step_timeout_sec", None),
                dry_run=args.dry_run,
            )
        )
    return {}


def _stage_qa_and_stage_drafts(ctx: dict[str, Any]) -> dict[str, Any]:
    args = ctx["args"]
    out_root: Path = ctx["out_root"]
    cycle_dir: Path = ctx["cycle_dir"]
    env: dict[str, str] = ctx["env"]
    dedup_db: HuntDedupDB | None = ctx["dedup_db"]
    shared_ledger_path: Path = ctx["shared_ledger_path"]
    steps: list[dict[str, Any]] = ctx["steps"]
    per_target_results: list[dict[str, Any]] = ctx["per_target_results"]
    email_sync_summary: dict[str, Any] = ctx["email_sync_summary"]
    har_hunt_summary: dict[str, Any] = ctx["har_hunt_summary"]

    # Stage 5: Hard Safety Violation Check + Strict QA Audit (`qa-drafts --strict`) + Optional Draft-Only Staging
    draft_violations: list[dict[str, Any]] = []
    ready_to_click_submit: list[dict[str, Any]] = []
    staged_browser_drafts: list[dict[str, Any]] = []

    draft_dirs = (
        [cycle_dir]
        if getattr(args, "embedded", False)
        else [cycle_dir, RFCHUNT_ROOT / "reports" / "hackerone"]
    )
    program_by_draft_path: dict[str, str] = {}
    repo_root_by_draft_path: dict[str, str] = {}
    for tr in per_target_results:
        prog_h = str(tr.get("program") or "").strip()
        tr_repo_root = str(tr.get("repo_root") or tr.get("target") or "").strip()
        for d_item in tr.get("ported_drafts") or []:
            if isinstance(d_item, dict):
                mp = str(d_item.get("markdown_path") or "").strip()
                if mp and not mp.startswith("[dry-run]"):
                    resolved_mp = str(Path(mp).resolve())
                    if prog_h:
                        program_by_draft_path[resolved_mp] = prog_h
                    eff_rr = str(d_item.get("repo_root") or d_item.get("repo_path") or tr_repo_root).strip()
                    if eff_rr:
                        repo_root_by_draft_path[resolved_mp] = eff_rr

    seen_md: set[Path] = set()
    qa_status_by_path: dict[str, str] = {}
    qa_cache_path = out_root / "draft_qa_cache.json"
    draft_qa_cache = (
        _load_draft_qa_cache(qa_cache_path)
        if (not args.dry_run and not getattr(args, "force_qa_rescan", False))
        else {}
    )
    qa_cache_hits = 0
    qa_cache_audited = 0
    qa_cache_dirty = False
    qa_checker = None
    if not args.dry_run and not args.skip_qa_drafts:
        from engine.draft_qa_checker import DraftQAChecker, DraftQATrackerDB

        qa_db = DraftQATrackerDB(cycle_dir / "cycle_qa_tracker.sqlite3")
        qa_checker = DraftQAChecker(db=qa_db)

    cycle_dir_resolved = cycle_dir.resolve()
    for d_root in draft_dirs:
        if not d_root.is_dir():
            continue
        for md_idx, md_path in enumerate(sorted(d_root.rglob("*.md"))):
            if is_non_draft_markdown(md_path, base_dir=d_root):
                continue
            if md_path in seen_md:
                continue
            seen_md.add(md_path)
            if args.dry_run:
                continue
            try:
                md_text = md_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if is_non_draft_markdown(md_path, md_text, base_dir=d_root):
                continue
            v_list = scan_draft_safety_violations(md_text)
            if v_list:
                draft_violations.append({"file": str(md_path), "violations": v_list})

            resolved_md_str = str(md_path.resolve())
            md_sha = hashlib.sha256(md_text.encode("utf-8", errors="replace")).hexdigest()
            try:
                is_in_current_cycle = md_path.resolve().is_relative_to(cycle_dir_resolved)
            except ValueError:
                is_in_current_cycle = False

            # Skip re-parsing unchanged historical legacy drafts outside `cycle_dir`
            # (cuts Stage 5 RAM allocations & eliminates repeat legacy-draft noise)
            if (
                not is_in_current_cycle
                and not getattr(args, "force_qa_rescan", False)
                and not v_list
                and resolved_md_str in draft_qa_cache
                and draft_qa_cache[resolved_md_str].get("sha256") == md_sha
            ):
                qa_status_by_path[resolved_md_str] = str(draft_qa_cache[resolved_md_str].get("status") or "FAIL")
                qa_cache_hits += 1
                continue

            qa_passed = len(v_list) == 0
            if not args.skip_qa_drafts and qa_checker is not None:
                qa_cache_audited += 1
                eff_prog = validate_program_handle(
                    program_by_draft_path.get(resolved_md_str, args.program)
                )
                qa_cmd = [
                    sys.executable,
                    str(RFCHUNT_ROOT / "rfc_hunt_swarm.py"),
                    "qa-drafts",
                    "--markdown-file",
                    str(md_path),
                    "--program",
                    eff_prog,
                    "--db",
                    str(cycle_dir / "cycle_qa_tracker.sqlite3"),
                    "--submit-db",
                    "",
                    "--out-md",
                    str(cycle_dir / "cycle_qa_audit.md"),
                    "--out-edit-queue",
                    str(cycle_dir / "cycle_qa_edit_queue.json"),
                    "--write-repaired",
                    str(md_path),
                    "--strict",
                ]
                if args.embedded:
                    qa_cmd.append("--no-verify-sources")
                t_qa = time.monotonic()
                try:
                    qa_snap: dict[str, Any] = {
                        "id": md_idx + 1,
                        "title": md_path.stem,
                        "team_handle": eff_prog,
                        "state": "Draft",
                        "vulnerability_information": md_text,
                    }
                    draft_rr = repo_root_by_draft_path.get(resolved_md_str, "")
                    if draft_rr:
                        qa_snap["repo_root"] = draft_rr
                    qa_summary_res = qa_checker.audit_snapshots(
                        [qa_snap],
                        verify_sources=not bool(args.embedded),
                        out_md=str(cycle_dir / "cycle_qa_audit.md"),
                        out_edit_queue=str(cycle_dir / "cycle_qa_edit_queue.json"),
                    )
                    if qa_summary_res.results:
                        md_path.write_text(qa_summary_res.results[0].repaired_body, encoding="utf-8")
                    qa_rc = 0 if qa_summary_res.passed_count == qa_summary_res.total_audited else 1
                    qa_step = {
                        "label": f"stage5_qa_draft:{md_path.name}",
                        "status": "ok" if qa_rc == 0 else "failed",
                        "exit_code": qa_rc,
                        "duration_sec": round(time.monotonic() - t_qa, 2),
                        "command": qa_cmd,
                        "stdout_tail": (
                            f"audited={qa_summary_res.total_audited} pass={qa_summary_res.passed_count} "
                            f"defects={qa_summary_res.total_defects}"
                        ),
                        "stderr_tail": "",
                    }
                except Exception as exc:  # noqa: BLE001
                    qa_rc = 1
                    qa_step = {
                        "label": f"stage5_qa_draft:{md_path.name}",
                        "status": "failed",
                        "exit_code": 1,
                        "duration_sec": round(time.monotonic() - t_qa, 2),
                        "command": qa_cmd,
                        "stdout_tail": "",
                        "stderr_tail": str(exc)[-2000:],
                    }
                steps.append(qa_step)
                # Re-scan after auto-repair so repaired HTML entities are cleared
                try:
                    repaired_text = md_path.read_text(encoding="utf-8", errors="replace")
                    v_after = scan_draft_safety_violations(repaired_text)
                    post_sha = hashlib.sha256(repaired_text.encode("utf-8", errors="replace")).hexdigest()
                except OSError:
                    v_after = v_list
                    post_sha = md_sha
                qa_passed = (qa_step["exit_code"] == 0) and (len(v_after) == 0)
                if not is_in_current_cycle:
                    draft_qa_cache[resolved_md_str] = {
                        "sha256": post_sha,
                        "status": "PASS" if qa_passed else "FAIL",
                        "checked_utc": utc_now_iso(),
                    }
                    qa_cache_dirty = True
            qa_status_by_path[resolved_md_str] = "PASS" if qa_passed else "FAIL"

    if qa_cache_dirty and not args.dry_run:
        _save_draft_qa_cache(qa_cache_path, draft_qa_cache)

    # Stage 5C: Signal-Drop Recovery Picker & Staging (zero-violation, QA-PASS ported drafts only)
    browser_stager = HackerOneComputerUsePorter()
    staged_api_drafts: list[dict[str, Any]] = []
    api_stager_client: Any = None
    want_api_drafts = bool(getattr(args, "stage_drafts_api", False)) and not bool(getattr(args, "no_stage_drafts", False))
    if want_api_drafts and not args.embedded:
        from engine.hackerone_porter import HackerOneApiClient

        api_stager_client = HackerOneApiClient(workspace_root=RFCHUNT_ROOT)

    # Collect QA-passing candidate drafts and evaluate Signal-recovery priority
    candidate_stage_pairs: list[tuple[str, dict[str, Any], str]] = []
    for tr in per_target_results:
        prog_handle = str(tr.get("program") or "generic")
        for d_item in tr.get("ported_drafts") or []:
            if not isinstance(d_item, dict):
                continue
            md_p = str(d_item.get("markdown_path") or "")
            resolved_md = str(Path(md_p).resolve()) if md_p and not md_p.startswith("[dry-run]") else ""
            if resolved_md and qa_status_by_path.get(resolved_md) == "FAIL":
                continue
            candidate_stage_pairs.append((prog_handle, d_item, resolved_md))

    signal_recovery_plan_dict: dict[str, Any] = {
        "recovery_active": False,
        "trigger_reasons": [],
        "picked_count": 0,
        "held_count": 0,
        "dropped_count": 0,
    }
    signal_pick_by_id: dict[str, dict[str, Any]] = {}
    try:
        from engine.program_eligibility_db import (
            ProgramEligibilityDB,
            load_gmail_h1_rl_state,
            resolve_eligibility_db_path,
        )
        from engine.signal_optimizer import SignalOptimizer

        elig_p = resolve_eligibility_db_path(getattr(args, "eligibility_db", None))
        elig_db_live = ProgramEligibilityDB(db_path=elig_p) if (elig_p.is_file() or not args.dry_run) else None
        raw_sig_arg = getattr(args, "signal_score", None)
        sig_is_auth = bool(ctx.get("signal_score_authoritative", False))
        if (
            elig_db_live is not None
            and raw_sig_arg is not None
            and not args.dry_run
            and (sig_is_auth or abs(float(raw_sig_arg)) > 1e-9)
        ):
            elig_db_live.update_account_state(
                signal_score=float(raw_sig_arg),
                source="autonomous_hunt",
                allow_zero_overwrite=False,
                reevaluate_programs=True,
            )
        rl_state_live = load_gmail_h1_rl_state()
        acct_sig_live = SignalOptimizer.build_account_state_from_sources(
            signal_score=float(raw_sig_arg) if raw_sig_arg is not None else None,
            eligibility_db=elig_db_live,
            rl_state=rl_state_live if rl_state_live.get("available") else None,
        )
        priv_handles_live = [
            str(inv.get("program_handle") or "").strip().lower()
            for inv in (
                list(email_sync_summary.get("private_invitations") or [])
                + list(rl_state_live.get("private_invitations") or [])
            )
            if isinstance(inv, dict) and str(inv.get("program_handle") or "").strip()
        ]
        elig_rows_live = elig_db_live.list_all() if elig_db_live is not None else []
        cand_tickets = [
            {
                **d_item,
                "program_handle": p_h,
                "draft_id": str(d_item.get("draft_id") or f"DRAFT-{i}"),
                "severity_rating": str(d_item.get("severity_rating") or "medium"),
                "qa_status": qa_status_by_path.get(r_md, "PASS"),
                "state": "ready_to_submit",
            }
            for i, (p_h, d_item, r_md) in enumerate(candidate_stage_pairs)
        ]
        sr_plan = SignalOptimizer.pick_tickets_for_signal_recovery(
            cand_tickets,
            acct_sig_live,
            program_stats=rl_state_live.get("program_stats") if isinstance(rl_state_live.get("program_stats"), dict) else None,
            program_eligibility=elig_rows_live,
            private_program_handles=priv_handles_live,
        )
        signal_recovery_plan_dict = sr_plan.to_dict()
        for pk in sr_plan.all_evaluated:
            signal_pick_by_id[pk.draft_id] = pk.to_dict()
        if sr_plan.recovery_active and candidate_stage_pairs:
            rank_by_id = {pk.draft_id: pk.recovery_rank for pk in sr_plan.all_evaluated}
            candidate_stage_pairs.sort(
                key=lambda tup: rank_by_id.get(str(tup[1].get("draft_id") or ""), 999999)
            )
    except Exception as _sr_err:  # noqa: BLE001
        _ = _sr_err

    held_signal_recovery_drafts: list[dict[str, Any]] = []
    for prog_handle, d_item, resolved_md in candidate_stage_pairs:
            md_p = str(d_item.get("markdown_path") or "")
            did_str = str(d_item.get("draft_id") or "")
            sig_pick = signal_pick_by_id.get(did_str)
            entry = {
                "program": prog_handle,
                "draft_id": did_str,
                "title": str(d_item.get("title") or ""),
                "severity": str(d_item.get("severity_rating") or "medium"),
                "submit_url": str(d_item.get("submit_url") or f"https://hackerone.com/{prog_handle}/reports/new"),
                "draft_url": str(d_item.get("submit_url") or f"https://hackerone.com/{prog_handle}/reports/new"),
                "markdown_path": md_p,
                "qa_status": qa_status_by_path.get(resolved_md, "PASS"),
                "auto_submitted": False,
                "signal_recovery_decision": (sig_pick or {}).get("decision", "PICK_STANDARD"),
                "expected_signal_delta": (sig_pick or {}).get("expected_signal_delta"),
                "projected_signal_lift": (sig_pick or {}).get("projected_signal_lift"),
                "recovery_priority_score": (sig_pick or {}).get("recovery_priority_score"),
            }
            if (
                signal_recovery_plan_dict.get("recovery_active")
                and sig_pick is not None
                and not sig_pick.get("signal_protection_passed", True)
            ):
                hold_txt = "; ".join(sig_pick.get("hold_reasons") or ["signal_protection_hold"])
                entry["stage_status"] = f"held_signal_recovery:{hold_txt}"
                held_signal_recovery_drafts.append(entry)
                continue
            effective_stage_drafts = bool(args.stage_drafts) and not bool(getattr(args, "no_stage_drafts", False))
            if (want_api_drafts or effective_stage_drafts) and prog_handle != "generic":
                dup_remote = (
                    dedup_db.find_duplicate(
                        prog_handle,
                        fingerprint=str(d_item.get("fingerprint") or ""),
                        title=entry["title"],
                        file_path=str(d_item.get("file_path") or ""),
                        rule_id=str(d_item.get("source_rule_id") or ""),
                        cwe=str(d_item.get("weakness_cwe") or ""),
                        asset_identifier=str(d_item.get("asset_identifier") or ""),
                        staged_or_remote_only=True,
                    )
                    if dedup_db is not None
                    else None
                )
                if dup_remote is not None:
                    matched_ref = str(
                        dup_remote.get("matched_remote_report_id")
                        or dup_remote.get("matched_draft_id")
                        or dup_remote.get("matched_fingerprint")
                        or ""
                    )
                    if dedup_db is not None:
                        dedup_db.record_dedup_event(
                            "stage_skipped",
                            prog_handle,
                            entry["title"],
                            matched_id=matched_ref,
                            reason=str(dup_remote.get("reason") or ""),
                        )
                    entry["stage_status"] = f"skipped_duplicate:{dup_remote['reason']}:{matched_ref}"
                    if dup_remote.get("matched_url"):
                        entry["draft_url"] = str(dup_remote["matched_url"])
                    continue

                porter = HackerOnePorter(
                    output_dir=str(cycle_dir / "hackerone_drafts"),
                    workspace_root=RFCHUNT_ROOT,
                    ledger_path=shared_ledger_path,
                    dedup_db=dedup_db,
                )
                from engine.hackerone_porter import HackerOneReportDraft

                draft_obj = HackerOneReportDraft(
                    draft_id=entry["draft_id"],
                    fingerprint=str(d_item.get("fingerprint") or ""),
                    program_handle=prog_handle,
                    submit_url=entry["submit_url"],
                    title=entry["title"],
                    weakness_cwe=str(d_item.get("weakness_cwe") or "CWE-20"),
                    severity_rating=entry["severity"],
                    asset_identifier=str(d_item.get("asset_identifier") or ""),
                    evidence_lane=str(d_item.get("evidence_lane") or "LANE_1_POC"),
                    poe_level=int(d_item.get("poe_level") or 2),
                    vulnerability_information=str(d_item.get("vulnerability_information") or ""),
                    impact=str(d_item.get("impact") or ""),
                    source_rule_id=str(d_item.get("source_rule_id") or ""),
                    source_scanner=str(d_item.get("source_scanner") or ""),
                    epistemic_status=str(
                        d_item.get("epistemic_status") or "PROVEN_STATIC_INVARIANT"
                    ),
                    poc_verified_runtime=bool(d_item.get("poc_verified_runtime", False)),
                    scope_match_status=str(d_item.get("scope_match_status") or "in_scope"),
                    markdown_path=md_p,
                    verification_backend=str(d_item.get("verification_backend") or ""),
                    poc_transcript=str(d_item.get("poc_transcript") or ""),
                    taint_slice=d_item.get("taint_slice"),
                    taint_path=str(d_item.get("taint_path") or ""),
                    attacker_entry_point=str(d_item.get("attacker_entry_point") or ""),
                    trust_boundary=str(d_item.get("trust_boundary") or ""),
                    sink_expression=str(d_item.get("sink_expression") or ""),
                    repo_path=str(d_item.get("repo_path") or ""),
                    file_path=str(d_item.get("file_path") or ""),
                    line_number=int(d_item.get("line_number") or 0),
                )
                if want_api_drafts and api_stager_client is not None and (args.dry_run or api_stager_client.has_credentials):
                    try:
                        api_stage_res = api_stager_client.stage_draft_via_api(
                            draft_obj,
                            dry_run=args.dry_run,
                        )
                    except Exception as exc:  # noqa: BLE001
                        api_stage_res = {
                            "status": f"api_draft_stage_error:{exc}",
                            "staged": False,
                            "auto_submitted": False,
                            "program_handle": prog_handle,
                            "draft_id": draft_obj.draft_id,
                        }
                    staged_api_drafts.append(api_stage_res)
                    entry["stage_status"] = str(api_stage_res.get("status") or "")
                    if api_stage_res.get("draft_url"):
                        entry["draft_url"] = str(api_stage_res["draft_url"])
                    if api_stage_res.get("report_intent_id"):
                        entry["report_intent_id"] = str(api_stage_res["report_intent_id"])
                    api_blocked = (
                        entry["stage_status"].startswith("blocked")
                        or entry["stage_status"].startswith("api_draft_stage_error:")
                        or entry["stage_status"] == "skipped_duplicate_submitted_report"
                        or (not args.dry_run and not bool(api_stage_res.get("staged")))
                    )
                    if api_blocked:
                        entry["blocked_reason"] = str(api_stage_res.get("reason") or entry["stage_status"])
                        continue
                    if not args.dry_run and entry["stage_status"] == "api_draft_staged":
                        porter._save_ledger_record(
                            draft_obj,
                            delivery_mode="hackerone_api_report_intent",
                            remote_id=str(api_stage_res.get("report_intent_id") or ""),
                        )
                        if dedup_db is not None:
                            dedup_db.record_drafted_finding(
                                fingerprint=draft_obj.fingerprint,
                                program=prog_handle,
                                draft_id=draft_obj.draft_id,
                                title=draft_obj.title,
                                asset_identifier=draft_obj.asset_identifier,
                                file_path=str(d_item.get("file_path") or ""),
                                rule_id=draft_obj.source_rule_id,
                                cwe=draft_obj.weakness_cwe,
                                severity=draft_obj.severity_rating,
                                delivery_mode="hackerone_api_report_intent",
                                draft_url=entry["draft_url"],
                                markdown_path=md_p,
                            )
                elif effective_stage_drafts:
                    camp, _ = porter.resolve_campaign(program_handle=prog_handle, dry_run=args.dry_run)
                    stage_res = browser_stager.stage_draft_ready_to_submit(
                        camp,
                        draft_obj,
                        cdp_url=args.cdp_url,
                        profile_dir=args.browser_profile,
                        dry_run=args.dry_run,
                    )
                    staged_browser_drafts.append(stage_res)
                    entry["draft_url"] = str(stage_res.get("draft_url") or entry["submit_url"])
                    entry["stage_status"] = str(stage_res.get("status") or "")
                    browser_blocked = (
                        entry["stage_status"].startswith("blocked")
                        or stage_res.get("staged") is False
                    )
                    if browser_blocked:
                        entry["blocked_reason"] = str(stage_res.get("reason") or entry["stage_status"])
                        continue
                    if not args.dry_run and entry["stage_status"] in (
                        "draft_saved_ready_for_submit_click",
                        "form_prefilled_ready_for_submit_click",
                    ):
                        porter._save_ledger_record(draft_obj, delivery_mode="browser_staged")
                        if dedup_db is not None:
                            dedup_db.record_drafted_finding(
                                fingerprint=draft_obj.fingerprint,
                                program=prog_handle,
                                draft_id=draft_obj.draft_id,
                                title=draft_obj.title,
                                asset_identifier=draft_obj.asset_identifier,
                                file_path=str(d_item.get("file_path") or ""),
                                rule_id=draft_obj.source_rule_id,
                                cwe=draft_obj.weakness_cwe,
                                severity=draft_obj.severity_rating,
                                delivery_mode="browser_staged",
                                draft_url=entry["draft_url"],
                                markdown_path=md_p,
                            )
            from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

            eff_repo_p = d_item.get("repo_path") or d_item.get("repo_root") or repo_root_by_draft_path.get(resolved_md) or None
            r3_ready_chk = evaluate_taint_and_runtime_poc_gate(
                d_item,
                repo_path=eff_repo_p,
                file_path=str(d_item.get("file_path") or ""),
                line_number=int(d_item.get("line_number") or 0),
                poc_transcript=str(d_item.get("poc_transcript") or ""),
            )
            if not r3_ready_chk["passed"]:
                entry["stage_status"] = str(r3_ready_chk["rejection_code"])
                entry["blocked_reason"] = str(r3_ready_chk["reason"])
                continue
            if not args.dry_run:
                art_ok, art_reason = is_valid_ready_submit_entry(
                    entry,
                    ready_md_path=out_root / "READY_TO_CLICK_SUBMIT.md",
                    allow_same_temp_workspace=True,
                )
                if not art_ok:
                    entry["stage_status"] = f"blocked_invalid_artifact:{art_reason}"
                    entry["blocked_reason"] = art_reason
                    continue
            ready_to_click_submit.append(entry)

    # Stage 5C.2: Quant Economics (Bellman/Kelly Signal-Barrier Control + Dual-Track Brief)
    quant_economics_summary: dict[str, Any] = {"status": "skipped", "draft_controls": []}
    try:
        from engine.program_eligibility_db import (
            ProgramEligibilityDB as _QEligDB,
        )
        from engine.program_eligibility_db import (
            load_gmail_h1_rl_state as _q_load_rl,
        )
        from engine.program_eligibility_db import (
            resolve_eligibility_db_path as _q_resolve_elig_path,
        )
        from engine.quant_bounty_economics import (
            build_quant_opportunity_brief,
            evaluate_submission_control,
            render_quant_opportunity_brief_markdown,
        )

        q_elig_p = _q_resolve_elig_path(getattr(args, "eligibility_db", None))
        q_elig_db = _QEligDB(db_path=q_elig_p) if (q_elig_p.is_file() or not args.dry_run) else None
        q_rl_state = _q_load_rl()
        _q_raw_sig = getattr(args, "signal_score", None)
        if _q_raw_sig is None and q_elig_db is not None:
            try:
                _q_acct = q_elig_db.get_account_state()
                if _q_acct.signal_score is not None:
                    _q_raw_sig = float(_q_acct.signal_score)
            except Exception:  # noqa: BLE001
                _q_raw_sig = None
        q_sig_val = float(_q_raw_sig) if _q_raw_sig is not None else 0.0
        q_stats_all = q_rl_state.get("program_stats") if isinstance(q_rl_state.get("program_stats"), dict) else {}
        q_priv_handles = [
            str(inv.get("program_handle") or "").strip().lower()
            for inv in (
                list(email_sync_summary.get("private_invitations") or [])
                + list(q_rl_state.get("private_invitations") or [])
            )
            if isinstance(inv, dict) and str(inv.get("program_handle") or "").strip()
        ]
        q_controls: list[dict[str, Any]] = []
        for entry in ready_to_click_submit:
            ph = str(entry.get("program") or "generic").strip().lower()
            rec_row = q_elig_db.get(ph) if q_elig_db is not None else None
            ctrl = evaluate_submission_control(
                draft_id=str(entry.get("draft_id") or "DRAFT"),
                program_handle=ph,
                severity_rating=str(entry.get("severity") or "medium"),
                poe_level=int(entry.get("poe_level") or 2),
                bounty_max_usd=float(getattr(rec_row, "bounty_max_usd", 0) or 0),
                is_private=(ph in set(q_priv_handles)),
                is_vdp=bool(getattr(rec_row, "is_vdp", False)) if rec_row is not None else False,
                current_signal=q_sig_val,
                program_stats=q_stats_all.get(ph) if isinstance(q_stats_all, dict) else None,
            )
            entry["quant_control_action"] = ctrl.action
            entry["quant_cvar_95_signal"] = ctrl.cvar_95_signal_delta
            entry["quant_expected_cash_usd"] = ctrl.expected_cash_usd
            q_controls.append(ctrl.to_dict())

        q_brief = build_quant_opportunity_brief(
            eligibility_db=q_elig_db,
            rl_state=q_rl_state,
            current_signal=q_sig_val,
            private_program_handles=q_priv_handles,
            draft_controls=q_controls,
            har_watch_dirs=list(har_hunt_summary.get("watch_dirs") or []),
        )
        quant_economics_summary = {
            "status": "ok",
            "signal_state": q_brief.get("signal_state"),
            "track_a_top_programs": [p["handle"] for p in (q_brief.get("track_a_automated_oss") or [])[:5]],
            "track_b_private_har_programs": [p["program_handle"] for p in (q_brief.get("track_b_private_har_manual") or [])[:5]],
            "draft_controls_count": len(q_controls),
            "draft_controls": q_controls,
        }
        if not args.dry_run:
            out_root.mkdir(parents=True, exist_ok=True)
            (out_root / "quant_opportunity_brief.json").write_text(json.dumps(q_brief, indent=2) + "\n", encoding="utf-8")
            (out_root / "QUANT_OPPORTUNITY_BRIEF.md").write_text(
                render_quant_opportunity_brief_markdown(q_brief), encoding="utf-8"
            )
    except Exception as exc:  # noqa: BLE001
        quant_economics_summary = {"status": f"error_non_fatal:{exc}", "draft_controls": []}

    # Stage 5B: Headless Cooldown / Draft Submission Readiness Check (`check-drafts`)
    if not args.skip_check_drafts:
        chk_cmd = [
            sys.executable,
            str(RFCHUNT_ROOT / "rfc_hunt_swarm.py"),
            "check-drafts",
            "--out-md",
            str(out_root / "drafts_ready_to_submit.md"),
        ]
        if args.embedded or not os.environ.get("HACKERONE_SESSION_COOKIE"):
            chk_cmd.append("--seed-only")
        steps.append(
            run_step(
                "stage5_check_drafts",
                chk_cmd,
                cwd=RFCHUNT_ROOT,
                env=env,
                timeout_sec=getattr(args, "step_timeout_sec", None),
                dry_run=args.dry_run,
            )
        )

    # Stage 5D: Open every verified ready-to-submit HackerOne URL in Google Chrome for manual Submit click
    urls_to_submit: list[str] = [
        str(item["draft_url"])
        for item in ready_to_click_submit
        if str(item.get("draft_url") or "").startswith("https://hackerone.com/")
    ]
    chrome_launch: dict[str, Any] = {"status": "disabled", "opened_urls": []}
    if args.open_chrome and urls_to_submit:
        chrome_launch = open_urls_in_chrome(urls_to_submit, dry_run=args.dry_run)

    ctx["draft_violations"] = draft_violations
    ctx["ready_to_click_submit"] = ready_to_click_submit
    ctx["staged_api_drafts"] = staged_api_drafts
    ctx["staged_browser_drafts"] = staged_browser_drafts
    ctx["held_signal_recovery_drafts"] = held_signal_recovery_drafts
    ctx["signal_recovery_plan_dict"] = signal_recovery_plan_dict
    ctx["quant_economics_summary"] = quant_economics_summary
    ctx["urls_to_submit"] = urls_to_submit
    ctx["chrome_launch"] = chrome_launch
    ctx["qa_cache_summary"] = {
        "cache_path": str(qa_cache_path),
        "cache_hits": qa_cache_hits,
        "audited_count": qa_cache_audited,
    }
    return {"ready_to_click_submit_count": len(ready_to_click_submit)}


def _stage_reclaim_and_persist(ctx: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    args = ctx["args"]
    cycle_num: int = ctx["cycle_num"]
    cycle_started: str = ctx["cycle_started"]
    out_root: Path = ctx["out_root"]
    cycle_dir: Path = ctx["cycle_dir"]
    mf_endpoint: str = ctx["mf_endpoint"]
    ollama_endpoint: str = ctx["ollama_endpoint"]
    mf_reachable: bool = ctx["mf_reachable"]
    ollama_tags: list[str] = ctx["ollama_tags"]
    abliterated_tags: list[str] = ctx["abliterated_tags"]
    dedup_db_path: Path = ctx["dedup_db_path"]
    dedup_db: HuntDedupDB | None = ctx["dedup_db"]
    cycle_reclaimer = ctx.get("cycle_reclaimer")
    cycle_sql_paths = ctx["cycle_sql_paths"]
    pinned_target_paths: list[Path] = ctx["pinned_target_paths"]
    per_target_results: list[dict[str, Any]] = ctx.get("per_target_results") or []
    steps: list[dict[str, Any]] = ctx["steps"]
    per_target_results: list[dict[str, Any]] = ctx["per_target_results"]
    browser_hunt_active: bool = bool(ctx.get("browser_hunt_active", False))
    browser_hunt_session: dict[str, Any] = ctx.get("browser_hunt_session") or {}
    email_sync_summary: dict[str, Any] = ctx.get("email_sync_summary") or {}
    ml_program_selection: dict[str, Any] = ctx.get("ml_program_selection") or {"status": "skipped"}
    swarm_enabled: bool = bool(ctx.get("swarm_enabled", False))
    eff_swarm_workers: int = int(ctx.get("eff_swarm_workers", 1) or 1)
    har_hunt_summary: dict[str, Any] = ctx.get("har_hunt_summary") or {}
    queue_starvation_summary: dict[str, Any] = ctx.get("queue_starvation_summary") or {}
    triage_screening_summary: dict[str, Any] = ctx.get("triage_screening_summary") or {}
    draft_violations: list[dict[str, Any]] = ctx.get("draft_violations") or []
    ready_to_click_submit: list[dict[str, Any]] = ctx.get("ready_to_click_submit") or []
    staged_api_drafts: list[dict[str, Any]] = ctx.get("staged_api_drafts") or []
    staged_browser_drafts: list[dict[str, Any]] = ctx.get("staged_browser_drafts") or []
    held_signal_recovery_drafts: list[dict[str, Any]] = ctx.get("held_signal_recovery_drafts") or []
    signal_recovery_plan_dict: dict[str, Any] = ctx.get("signal_recovery_plan_dict") or {}
    quant_economics_summary: dict[str, Any] = ctx.get("quant_economics_summary") or {}
    urls_to_submit: list[str] = ctx.get("urls_to_submit") or []
    chrome_launch: dict[str, Any] = ctx.get("chrome_launch") or {"status": "disabled", "opened_urls": []}
    qa_cache_summary: dict[str, Any] = ctx.get("qa_cache_summary") or {}

    critical_violations = [
        v for item in draft_violations for v in item["violations"] if v.get("severity") == "CRITICAL"
    ]
    failed_steps = [
        s["label"]
        for s in steps
        if s.get("status")
        not in (
            "ok",
            "dry_run_planned",
            "skipped_ineligible",
            "skipped_already_processed",
            "skipped_program_scope_schema",
        )
    ]

    dedup_summary = (
        dedup_db.summary_counts()
        if dedup_db is not None
        else {"db_path": str(dedup_db_path), "dry_run": True}
    )

    local_drafts_created_list: list[dict[str, Any]] = []
    for tr in per_target_results:
        for ld_item in tr.get("local_triage_drafts") or []:
            if isinstance(ld_item, dict):
                local_drafts_created_list.append(ld_item)
    local_drafts_total = len(local_drafts_created_list)
    local_manifest_p = out_root / "local_drafts" / "local_drafts_manifest.json"
    if not args.dry_run and local_manifest_p.is_file():
        try:
            _lm = json.loads(local_manifest_p.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(_lm, dict) and isinstance(_lm.get("drafts"), dict):
                local_drafts_total = len(_lm["drafts"])
        except (OSError, json.JSONDecodeError, ValueError):
            pass
    local_triage_drafts_summary: dict[str, Any] = {
        "enabled": not bool(getattr(args, "no_local_drafts", False)),
        "new_count": len(local_drafts_created_list),
        "total_count": local_drafts_total,
        "hackerone_staged": False,
        "auto_submitted": False,
        "dir": str(out_root / "local_drafts"),
        "index_path": str(out_root / "local_drafts" / "INDEX.md"),
        "new_drafts": local_drafts_created_list,
    }

    all_cycle_leads: list[dict[str, Any]] = []
    for tr in per_target_results:
        for lead_item in tr.get("local_high_signal_leads") or []:
            if isinstance(lead_item, dict):
                all_cycle_leads.append(lead_item)

    local_leads_summary: dict[str, Any] = {
        "count": len(all_cycle_leads),
        "markdown_path": str(out_root / "local_leads" / "HIGH_SIGNAL_LEADS.md"),
        "json_path": str(out_root / "local_leads" / "high_signal_leads.json"),
        "hackerone_staged": False,
        "auto_submitted": False,
    }
    if not args.dry_run:
        try:
            from engine.local_leads_brief import write_local_high_signal_leads

            w_leads = write_local_high_signal_leads(
                out_root,
                all_cycle_leads,
                cycle_label=cycle_dir.name,
            )
            local_leads_summary["count"] = int(w_leads.get("lead_count", len(all_cycle_leads)) or 0)
            local_leads_summary["markdown_path"] = str(
                w_leads.get("markdown_path") or local_leads_summary["markdown_path"]
            )
            local_leads_summary["json_path"] = str(
                w_leads.get("json_path") or local_leads_summary["json_path"]
            )
        except Exception as exc:  # noqa: BLE001
            local_leads_summary["error"] = str(exc)[:200]

    all_priv_invites_raw = list(email_sync_summary.get("private_invitations") or [])
    if (
        not all_priv_invites_raw
        and str(email_sync_summary.get("status") or "") == "skipped"
        and (out_root / "private_invitations_inbox.json").is_file()
    ):
        try:
            _existing_inbox = json.loads(
                (out_root / "private_invitations_inbox.json").read_text(encoding="utf-8", errors="replace")
            )
            if isinstance(_existing_inbox, dict) and isinstance(_existing_inbox.get("private_invitations"), list):
                all_priv_invites_raw = [
                    x for x in _existing_inbox["private_invitations"] if isinstance(x, dict)
                ]
        except (OSError, json.JSONDecodeError, ValueError):
            pass

    live_inv_verified = bool(browser_hunt_session.get("live_pending_invitations_verified", False))
    live_inv_list = (
        list(browser_hunt_session.get("live_pending_invitations") or [])
        if live_inv_verified
        else None
    )
    invite_reconcile = reconcile_private_invitations(
        all_priv_invites_raw,
        live_pending_invites=live_inv_list,
        live_verified=live_inv_verified,
    )
    all_priv_invites_for_summary = list(invite_reconcile["private_invitations"])
    active_invite_keys = {
        str(inv.get("invitation_url") or inv.get("message_id") or inv.get("program_handle") or "").strip().lower()
        for inv in all_priv_invites_for_summary
    }
    new_priv_invites_reconciled = [
        inv
        for inv in (email_sync_summary.get("new_private_invitations") or [])
        if isinstance(inv, dict)
        and str(inv.get("invitation_url") or inv.get("message_id") or inv.get("program_handle") or "").strip().lower()
        in active_invite_keys
    ]
    expiring_priv_invites = _find_expiring_private_invites(all_priv_invites_for_summary, within_days=7)

    signal_shield_suppressed_fp_total = sum(
        int(
            tr.get("signal_shield_suppressed_fp")
            or (tr.get("poe_escalation") or {}).get("signal_shield_suppressed_fp")
            or 0
        )
        for tr in per_target_results
        if isinstance(tr, Mapping)
    )
    formal_handoff_promoted_total = sum(
        int(
            tr.get("formal_handoff_promoted")
            or (tr.get("poe_escalation") or {}).get("formal_handoff_promoted")
            or (tr.get("poe_escalation") or {}).get("handoff_promoted_count")
            or 0
        )
        for tr in per_target_results
        if isinstance(tr, Mapping)
    )
    formal_diff_fuzzer_discrepancies_total = sum(
        int(
            tr.get("formal_diff_fuzzer_discrepancies")
            or (tr.get("formal_diff_fuzzer") or {}).get("discrepancies_count")
            or 0
        )
        for tr in per_target_results
        if isinstance(tr, Mapping)
    )
    formal_diff_fuzzer_patch_delta_total = sum(
        int(
            tr.get("formal_diff_fuzzer_patch_delta_certified")
            or (tr.get("formal_diff_fuzzer") or {}).get("patch_delta_certified_count")
            or 0
        )
        for tr in per_target_results
        if isinstance(tr, Mapping)
    )

    ready_md_target_path = out_root / "READY_TO_CLICK_SUBMIT.md"
    if not args.dry_run:
        ready_to_click_submit = [
            item
            for item in ready_to_click_submit
            if is_valid_ready_submit_entry(
                item,
                ready_md_path=ready_md_target_path,
                allow_same_temp_workspace=True,
            )[0]
        ]

    acct_state_out = dict(ctx.get("account_state_snapshot") or {})
    if getattr(args, "signal_score", None) is not None and acct_state_out.get("signal_score") is None:
        acct_state_out["signal_score"] = float(args.signal_score)

    summary: dict[str, Any] = {
        "schema": "rfchunt.autonomous_hunt_cycle.v1",
        "cycle_number": cycle_num,
        "started_utc": cycle_started,
        "finished_utc": utc_now_iso(),
        "dry_run": bool(args.dry_run),
        "account_state": acct_state_out,
        "signal_shield_suppressed_fp": signal_shield_suppressed_fp_total,
        "formal_handoff_promoted": formal_handoff_promoted_total,
        "formal_diff_fuzzer_discrepancies": formal_diff_fuzzer_discrepancies_total,
        "formal_diff_fuzzer_patch_delta_certified": formal_diff_fuzzer_patch_delta_total,
        "queued_targets": list(ctx.get("queued_targets") or []),
        "langgraph": {
            "engine": str(state.get("graph_engine") or "langgraph"),
            "nodes_executed": list(state.get("node_events") or []),
            "node_reclaims_count": len(state.get("reclaim_events") or []),
            "pressure_deferred": False,
        },
        "browser_used": bool(staged_browser_drafts) or bool(browser_hunt_session.get("browser_launched")),
        "browser_hunt_enabled": bool(browser_hunt_active),
        "browser_hunt_session": browser_hunt_session,
        "dedup_db": dedup_summary,
        "swarm_enabled": swarm_enabled,
        "swarm_workers": eff_swarm_workers,
        "auto_submit_forbidden": True,
        "auto_accept_forbidden": True,
        "captcha_bypass_forbidden": True,
        "anti_junk_guard_enabled": True,
        "modelfusion_endpoint": mf_endpoint,
        "modelfusion_reachable": mf_reachable,
        "ollama_endpoint": ollama_endpoint,
        "ollama_models_count": len(ollama_tags),
        "installed_abliterated_models": abliterated_tags,
        "effective_model": ctx.get("effective_model", getattr(args, "model", None)),
        "model_downshift_reason": ctx.get("model_downshift_reason"),
        "ml_program_selection": {
            "pareto_knee_winner": ml_program_selection.get("pareto_knee_winner"),
            "preset": ml_program_selection.get("preset"),
            "ranked_count": len(ml_program_selection.get("ranked_programs") or []),
            "daily_hunt_portfolio": ml_program_selection.get("daily_hunt_portfolio"),
            "ai_in_scope_programs": ml_program_selection.get("ai_in_scope_programs") or [],
            "status": ml_program_selection.get("status", "ok"),
        },
        "targets_audited": per_target_results,
        "har_hunt": har_hunt_summary,
        "queue_starvation": queue_starvation_summary,
        "triage_screening": triage_screening_summary,
        "draft_qa_cache": qa_cache_summary,
        "quant_economics": quant_economics_summary,
        "ready_to_click_submit_count": len(ready_to_click_submit),
        "ready_to_click_submit": ready_to_click_submit,
        "local_triage_drafts": local_triage_drafts_summary,
        "local_high_signal_leads": local_leads_summary,
        "held_signal_recovery_drafts": held_signal_recovery_drafts,
        "signal_recovery_plan": signal_recovery_plan_dict,
        "ready_urls": urls_to_submit,
        "staged_api_drafts": staged_api_drafts,
        "staged_browser_drafts": staged_browser_drafts,
        "chrome_launch": chrome_launch,
        "safety_violations_count": len(draft_violations),
        "critical_safety_violations": critical_violations,
        "draft_violations": draft_violations,
        "email_sync": {
            "status": email_sync_summary.get("status", "skipped"),
            "source_mode": email_sync_summary.get("source_mode", "skipped"),
            "read_only": True,
            "events_parsed": int(email_sync_summary.get("events_parsed", 0) or 0),
            "new_events_ingested": int(email_sync_summary.get("new_events_ingested", 0) or 0),
            "private_invitations_count": len(all_priv_invites_for_summary),
            "new_private_invitations_count": len(new_priv_invites_reconciled),
            "new_private_invitations": new_priv_invites_reconciled,
            "private_invitations": all_priv_invites_for_summary,
            "live_reconciled": bool(invite_reconcile["live_reconciled"]),
            "reconciled_absent_count": int(invite_reconcile["reconciled_absent_count"]),
            "expired_pruned_count": int(invite_reconcile["expired_pruned_count"]),
            "expiring_soon_count": len(expiring_priv_invites),
            "expiring_soon_invites": expiring_priv_invites,
        },
        "failed_steps": failed_steps,
        "steps": steps,
    }

    # Stage 6: Automatic Adaptive Memory Reclamation (GC, Win32 working-set trim,
    # SQLite WAL shrink, Ollama eviction on constrained hosts, old cycle-dir & repos_cache LRU pruning)
    memory_reclaim_summary: dict[str, Any] = {"status": "disabled"}
    if cycle_reclaimer is not None:
        try:
            sql_paths = cycle_sql_paths()
            allow_disk_prune = not args.dry_run and not getattr(args, "embedded", False)
            want_cooldown_ollama_evict = bool(
                getattr(args, "watch", False) or getattr(args, "single_cycle_worker", False)
            )
            if want_cooldown_ollama_evict:
                with contextlib.suppress(Exception):
                    mem_snap = cycle_reclaimer.inspect_memory(allow_in_tests=True)
                    total_ram = float(getattr(mem_snap, "total_ram_gb", 0.0) or 0.0)
                    free_ram = float(getattr(mem_snap, "free_ram_gb", 0.0) or 0.0)
                    pol_tier = str(getattr(getattr(cycle_reclaimer, "policy", None), "tier", "") or "").lower()
                    if (pol_tier == "workstation" or total_ram >= 48.0) and free_ram >= 12.0:
                        want_cooldown_ollama_evict = False
            rep = cycle_reclaimer.reclaim(
                reason=f"autonomous_hunt_cycle_{cycle_num}",
                entering_cooldown=want_cooldown_ollama_evict,
                sqlite_paths=sql_paths,
                cycle_output_dir=out_root if allow_disk_prune else None,
                repos_cache_dir=(out_root / "repos_cache") if (not getattr(args, "embedded", False)) else None,
                protected_repo_paths=pinned_target_paths,
                dry_run=bool(args.dry_run),
            )
            memory_reclaim_summary = rep.to_dict()
        except Exception as exc:  # noqa: BLE001
            memory_reclaim_summary = {"status": f"reclaim_error:{exc}"}
    summary["memory_reclaim"] = memory_reclaim_summary

    if not args.dry_run:
        out_root.mkdir(parents=True, exist_ok=True)
        (cycle_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        (out_root / "latest_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

        all_priv_invites = list(all_priv_invites_for_summary)
        new_priv_invites = list(new_priv_invites_reconciled)
        (out_root / "private_invitations_inbox.json").write_text(
            json.dumps(
                {
                    "updated_utc": summary["finished_utc"],
                    "cycle_number": cycle_num,
                    "nda_local_only": True,
                    "auto_accept_forbidden": True,
                    "live_reconciled": bool(invite_reconcile["live_reconciled"]),
                    "reconciled_absent_count": int(invite_reconcile["reconciled_absent_count"]),
                    "expired_pruned_count": int(invite_reconcile["expired_pruned_count"]),
                    "new_count": len(new_priv_invites),
                    "total_count": len(all_priv_invites),
                    "new_private_invitations": new_priv_invites,
                    "private_invitations": all_priv_invites,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        inv_md_lines = [
            f"# Private Program & Repo Invitations Inbox (Cycle #{cycle_num} — {summary['finished_utc']})",
            "",
            "> Read-only local ledger (`nda_local_only=True`). Review manually and accept in HackerOne/GitHub before auditing.",
            "",
        ]
        if all_priv_invites:
            for inv in all_priv_invites:
                is_new_tag = " **[NEW]**" if any(
                    str(n.get("message_id") or "") == str(inv.get("message_id") or "")
                    and str(inv.get("message_id") or "")
                    for n in new_priv_invites
                ) else ""
                exp_str = f" | expires: `{inv.get('expires_at')}`" if inv.get("expires_at") else ""
                url_str = f" | [View invitation]({inv.get('invitation_url')})" if inv.get("invitation_url") else ""
                gh_str = f" | repos: `{', '.join(inv.get('github_repos') or [])}`" if inv.get("github_repos") else ""
                inv_md_lines.append(
                    f"- `{inv.get('source_platform', 'hackerone')}` | **{inv.get('program_name')}** (`/{inv.get('program_handle')}`){is_new_tag}{exp_str}{gh_str}{url_str}"
                )
        else:
            inv_md_lines.append("- *(No private program or repo invitations detected yet.)*")
        (out_root / "private_invitations_inbox.md").write_text("\n".join(inv_md_lines) + "\n", encoding="utf-8")

        ready_lines = [
            f"# Ready To Review & Click Submit (Cycle #{cycle_num} — {summary['finished_utc']})",
            "",
            "> Every item below passed PoC/corroboration gating, secret/PHI redaction, and strict QA checks.",
            "> Final submission is **always manual** — open each link, review, and click **Submit report**.",
            "",
        ]
        if ready_to_click_submit:
            for item in ready_to_click_submit:
                ready_lines.append(
                    f"- **[{item['program']} | {item['severity'].upper()} | QA={item['qa_status']}]** "
                    f"[{item['title']}]({item['draft_url']})  "
                    f"(`{item.get('stage_status', 'local_md_ready')}` | draft: `{item['markdown_path']}`)"
                )
        else:
            ready_lines.append("- *(No new QA-verified findings ready to submit in this cycle.)*")
        (out_root / "READY_TO_CLICK_SUBMIT.md").write_text("\n".join(ready_lines) + "\n", encoding="utf-8")

        md_lines = [
            f"# RFCHunt Autonomous Hunt Summary (Cycle #{cycle_num})",
            "",
            f"- **Started (UTC)**: `{summary['started_utc']}`",
            f"- **Finished (UTC)**: `{summary['finished_utc']}`",
            "- **Headless / Zero `/browser`**: `True` (`auto_submit_forbidden=True`)",
            f"- **ModelFusion HTTP (`:5000`)**: `{'ONLINE' if mf_reachable else 'FALLBACK_TO_OLLAMA'}`",
            f"- **Ollama Abliterated Models**: `{', '.join(abliterated_tags) or 'none detected'}`",
            "- **Anti-Junk & Grounding Guard**: `ENABLED`",
            f"- **Safety Violations Detected**: `{len(draft_violations)}` (critical: `{len(critical_violations)}`)",
            f"- **Signal Recovery Mode**: `{'ACTIVE' if signal_recovery_plan_dict.get('recovery_active') else 'STANDBY'}` (signal=`{signal_recovery_plan_dict.get('current_signal')}`, picked=`{signal_recovery_plan_dict.get('picked_count', 0)}`, held=`{signal_recovery_plan_dict.get('held_count', 0)}`)",
            f"- **HAR Files Hunted**: discovered=`{har_hunt_summary.get('discovered_count', 0)}`, hunted=`{har_hunt_summary.get('hunted_count', 0)}`, skipped=`{har_hunt_summary.get('skipped_count', 0)}`, findings=`{har_hunt_summary.get('findings_count', 0)}`, drafts=`{har_hunt_summary.get('ported_drafts_count', 0)}`",
            f"- **Queue Starvation & Auto-Replenish**: starved=`{queue_starvation_summary.get('starvation_detected')}`, reason=`{queue_starvation_summary.get('reason')}`, status=`{queue_starvation_summary.get('replenish_status')}`, replenished=`{queue_starvation_summary.get('replenished_count', 0)}`",
            f"- **Local Triage Drafts (`local_drafts/`, zero H1 staging)**: new=`{local_triage_drafts_summary.get('new_count', 0)}`, total=`{local_triage_drafts_summary.get('total_count', 0)}`, index=`{local_triage_drafts_summary.get('index_path')}`",
            f"- **Local High-Signal Leads (`local_leads/`, never H1-staged)**: count=`{local_leads_summary.get('count', 0)}`, path=`{local_leads_summary.get('markdown_path')}`",
            f"- **Quant Economics Brief**: status=`{quant_economics_summary.get('status')}`, oss_top=`{', '.join(quant_economics_summary.get('track_a_top_programs') or []) or 'none'}`, private_har=`{', '.join(quant_economics_summary.get('track_b_private_har_programs') or []) or 'none'}`",
            f"- **Auto Memory Clean**: status=`{memory_reclaim_summary.get('status')}`, graph=`{(summary.get('langgraph') or {}).get('engine', 'linear')}`, rss_reclaimed=`{memory_reclaim_summary.get('reclaimed_rss_mb', 0.0)}MB`, free_ram=`{(memory_reclaim_summary.get('after') or {}).get('free_ram_gb', 'n/a')}GB`, cycle_dirs_pruned=`{memory_reclaim_summary.get('cycle_dirs_pruned', 0)}`, repos_cache_pruned=`{memory_reclaim_summary.get('repos_cache_pruned', 0)}` (`{memory_reclaim_summary.get('repos_cache_mb_freed', 0.0)}MB`), qa_cache_hits=`{qa_cache_summary.get('cache_hits', 0)}`",
            f"- **Failed Steps**: `{', '.join(failed_steps) or 'none'}`",
            "",
            "## Targets Audited",
        ]
        if per_target_results:
            for tr in per_target_results:
                md_lines.append(
                    f"- `{tr['program']}` | `{tr['target']}` | fast-ooda=`{tr.get('fast_ooda_status', tr.get('status'))}` | ensemble=`{tr.get('ensemble_audit_status', 'n/a')}` | local_drafts=`{tr.get('local_triage_drafts_created', 0)}`"
                )
        else:
            md_lines.append("- *(No local repo targets passed; pass `--target <dir>` or `--clone-unlocked`)*")
        if local_drafts_created_list:
            md_lines.append("")
            md_lines.append("## New Local Candidate Triage Drafts (Strictly Local — Zero H1 Staging)")
            for ld in local_drafts_created_list[:15]:
                md_lines.append(
                    f"- **[{ld.get('program')} | {ld.get('severity')} | {ld.get('cwe')}]** "
                    f"`{ld.get('repo_name')}` — `{ld.get('file_path')}:{ld.get('line')}` "
                    f"(engines=`{', '.join(ld.get('engines') or ())}`) -> `{Path(str(ld.get('markdown_path') or '')).name}`"
                )
        md_lines.append("")
        md_lines.append("## HAR Files Hunted")
        har_files_list = list(har_hunt_summary.get("files") or [])
        if har_files_list:
            for hf in har_files_list[:20]:
                md_lines.append(
                    f"- `{hf.get('program', 'generic')}` | `{hf.get('har_file')}` | status=`{hf.get('status')}` | findings=`{hf.get('findings_count', 0)}` | drafts=`{hf.get('ported_drafts_count', 0)}`"
                )
        else:
            md_lines.append(
                f"- *(No `.har` captures found in watched dirs: `{', '.join(har_hunt_summary.get('watch_dirs') or []) or 'none'}`)*"
            )
        md_lines.append("")
        md_lines.append("## Private Program / Repo Invitations (Read-Only Mail Sync)")
        if all_priv_invites:
            for inv in all_priv_invites[:15]:
                exp_str = f" (expires `{inv.get('expires_at')}`)" if inv.get("expires_at") else ""
                md_lines.append(
                    f"- `{inv.get('source_platform', 'hackerone')}` | **{inv.get('program_name')}** (`/{inv.get('program_handle')}`){exp_str}"
                )
        else:
            md_lines.append("- *(None detected in this sync.)*")
        if expiring_priv_invites:
            exp_handles = ", ".join(
                f"`/{inv.get('program_handle') or inv.get('program_name')}` (expires `{inv.get('expires_at')}`)"
                for inv in expiring_priv_invites[:5]
            )
            md_lines.append(
                f"- **Expiring Private Invites (<=7d, manual review only)**: {len(expiring_priv_invites)} invite(s) — {exp_handles}"
            )
        (out_root / "latest_summary.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    ctx["summary"] = summary
    return {"summary_path": str(out_root / "latest_summary.json")}


def _stage_reclaim_and_defer(ctx: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    """Circuit-breaker terminal node when host physical RAM remains critically low."""
    args = ctx["args"]
    cycle_num: int = ctx["cycle_num"]
    cycle_started: str = ctx["cycle_started"]
    out_root: Path = ctx["out_root"]
    cycle_dir: Path = ctx["cycle_dir"]
    cycle_reclaimer = ctx.get("cycle_reclaimer")
    cycle_sql_paths = ctx["cycle_sql_paths"]
    pinned_target_paths: list[Path] = ctx["pinned_target_paths"]
    per_target_results: list[dict[str, Any]] = ctx.get("per_target_results") or []

    reclaim_summary: dict[str, Any] = ctx.get("preflight_reclaim_report") or {"status": "pressure_critical"}
    if cycle_reclaimer is not None and not args.dry_run:
        try:
            rep = cycle_reclaimer.reclaim(
                reason=f"autonomous_hunt_cycle_{cycle_num}_pressure_defer",
                entering_cooldown=True,
                force_unload_ollama=True,
                sqlite_paths=cycle_sql_paths(),
                cycle_output_dir=out_root if not getattr(args, "embedded", False) else None,
                repos_cache_dir=(out_root / "repos_cache") if not getattr(args, "embedded", False) else None,
                protected_repo_paths=pinned_target_paths,
                dry_run=False,
            )
            reclaim_summary = rep.to_dict()
        except Exception as exc:  # noqa: BLE001
            reclaim_summary = {"status": f"defer_reclaim_error:{exc}"}

    signal_shield_suppressed_fp_total = sum(
        int(
            tr.get("signal_shield_suppressed_fp")
            or (tr.get("poe_escalation") or {}).get("signal_shield_suppressed_fp")
            or 0
        )
        for tr in per_target_results
        if isinstance(tr, Mapping)
    )
    formal_handoff_promoted_total = sum(
        int(
            tr.get("formal_handoff_promoted")
            or (tr.get("poe_escalation") or {}).get("formal_handoff_promoted")
            or (tr.get("poe_escalation") or {}).get("handoff_promoted_count")
            or 0
        )
        for tr in per_target_results
        if isinstance(tr, Mapping)
    )

    summary: dict[str, Any] = {
        "schema": "rfchunt.autonomous_hunt_cycle.v1",
        "cycle_number": cycle_num,
        "started_utc": cycle_started,
        "finished_utc": utc_now_iso(),
        "dry_run": bool(args.dry_run),
        "signal_shield_suppressed_fp": signal_shield_suppressed_fp_total,
        "formal_handoff_promoted": formal_handoff_promoted_total,
        "formal_diff_fuzzer_discrepancies": 0,
        "formal_diff_fuzzer_patch_delta_certified": 0,
        "queued_targets": list(ctx.get("queued_targets") or []),
        "deferred_memory_pressure": True,
        "pressure_reason": str(state.get("pressure_reason") or "critical_ram_pressure"),
        "langgraph": {
            "engine": str(state.get("graph_engine") or "langgraph"),
            "nodes_executed": list(state.get("node_events") or []),
            "node_reclaims_count": len(state.get("reclaim_events") or []),
            "pressure_deferred": True,
        },
        "browser_used": False,
        "browser_hunt_enabled": False,
        "auto_submit_forbidden": True,
        "auto_accept_forbidden": True,
        "captcha_bypass_forbidden": True,
        "anti_junk_guard_enabled": True,
        "modelfusion_reachable": False,
        "targets_audited": [],
        "ready_to_click_submit_count": 0,
        "ready_to_click_submit": [],
        "local_triage_drafts": {"enabled": not bool(getattr(args, "no_local_drafts", False)), "new_count": 0, "total_count": 0},
        "queue_starvation": {"starvation_detected": False, "replenish_status": "deferred_memory_pressure", "replenished_count": 0},
        "safety_violations_count": 0,
        "critical_safety_violations": [],
        "draft_violations": [],
        "email_sync": {"status": "deferred_memory_pressure", "read_only": True, "private_invitations_count": 0, "new_private_invitations_count": 0, "new_private_invitations": [], "private_invitations": []},
        "failed_steps": [],
        "steps": [{"label": "stage0_memory_preflight", "status": "deferred_memory_pressure", "exit_code": 0}],
        "memory_reclaim": reclaim_summary,
    }
    if not args.dry_run:
        out_root.mkdir(parents=True, exist_ok=True)
        (cycle_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        (out_root / "latest_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    ctx["summary"] = summary
    return {"summary_path": str(out_root / "latest_summary.json")}


def execute_hunt_cycle(args: argparse.Namespace, cycle_num: int) -> dict[str, Any]:
    """
    Executes one complete 24/7 memory-bounded LangGraph AutoHunt cycle
    (`preflight_memory_node` -> `sync_mail_and_programs_node` -> `audit_targets_node` ->
    `har_hunt_node` -> [`starvation_replenish_node`] -> `triage_and_verify_node` ->
    `lean_verify_node` -> `qa_and_stage_drafts_node` -> `reclaim_and_persist_node`).
    """
    global _ACTIVE_PAUSE_SENTINEL
    cycle_started = utc_now_iso()
    out_root = Path(args.out).resolve()
    pause_sentinel_path = out_root / ".pause_scheduled_hunt"
    prev_active_pause_sentinel = _ACTIVE_PAUSE_SENTINEL
    prev_out_dir_env = os.environ.get("RFCHUNT_OUT_DIR")
    prev_pause_sentinel_env = os.environ.get("RFCHUNT_PAUSE_SENTINEL")
    _ACTIVE_PAUSE_SENTINEL = pause_sentinel_path
    os.environ["RFCHUNT_OUT_DIR"] = str(out_root)
    os.environ["RFCHUNT_PAUSE_SENTINEL"] = str(pause_sentinel_path)
    cycle_id = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    cycle_dir = out_root / f"cycle_{cycle_id}_n{cycle_num}"
    if not args.dry_run:
        cycle_dir.mkdir(parents=True, exist_ok=True)

    # Stage 0: Fast <=400ms Pre-Flight Probes
    mf_endpoint = args.modelfusion_endpoint.rstrip("/")
    ollama_endpoint = args.ollama_endpoint.rstrip("/")
    mf_start_info: dict[str, Any] = {"started": False, "reachable": False, "endpoint": mf_endpoint}
    if args.start_modelfusion and not args.embedded:
        mf_start_info = maybe_start_modelfusion_server(
            Path(args.modelfusion_cli),
            Path(args.modelfusion_db),
            args.modelfusion_port,
            dry_run=args.dry_run,
        )

    mf_reachable = (
        False
        if args.embedded or args.dry_run
        else (
            bool(mf_start_info.get("reachable"))
            or probe_http_fast(f"{mf_endpoint}/health")
            or probe_http_fast(f"{mf_endpoint}/api/health")
        )
    )
    ollama_tags = [] if (args.embedded or args.dry_run) else discover_ollama_models(ollama_endpoint)
    abliterated_tags = [
        t for t in ollama_tags
        if any(k in t.lower() for k in ("abliterat", "obliterat", "foundation-sec"))
    ]
    req_model = getattr(args, "model", None)
    effective_model, model_downshift_reason = (
        (req_model, None)
        if (args.embedded or args.dry_run)
        else resolve_cpu_safe_cycle_model(req_model, ollama_tags)
    )

    env = build_process_env(
        modelfusion_endpoint=mf_endpoint,
        ollama_endpoint=ollama_endpoint,
        use_modelfusion=mf_reachable and not args.no_modelfusion,
        model_override=effective_model,
        offline=args.embedded,
    )
    env["RFCHUNT_OUT_DIR"] = str(out_root)
    env["RFCHUNT_PAUSE_SENTINEL"] = str(pause_sentinel_path)
    env["RFCHUNT_PROGRESS_LOG"] = "0" if (args.json_out or args.dry_run) else "1"
    model_banner = (
        f"{effective_model} (cpu-only from {req_model or 'auto'})"
        if model_downshift_reason
        else (effective_model or "auto")
    )
    _emit_progress(
        f"=== Cycle #{cycle_num} started | modelfusion={'UP' if mf_reachable else 'OLLAMA_DIRECT'} "
        f"| model={model_banner} | max_repos={args.max_repos} "
        f"| fusion={'off' if env.get('RFCHUNT_DISABLE_FUSION') == '1' else 'on'} ===",
        enabled=env["RFCHUNT_PROGRESS_LOG"] == "1",
    )

    dedup_db_path = (
        Path(str(args.dedup_db)).resolve()
        if getattr(args, "dedup_db", None)
        else (out_root / "hunt_state.sqlite3")
    )
    shared_ledger_path = out_root / "submission_ledger.json"
    blackboard_db = str(Path(args.blackboard_db).resolve()) if args.blackboard_db else str(out_root / "blackboard.sqlite3")
    dedup_db: HuntDedupDB | None = None
    if not args.dry_run:
        dedup_db = HuntDedupDB(dedup_db_path)
        dedup_db.sync_from_draft_tracker(
            out_root / "draft_submit_tracker.sqlite3",
            seed_defaults=True,
        )

    pinned_target_paths: list[Path] = []
    for raw_t in args.targets or []:
        try:
            _, p_path = parse_target_spec(raw_t, args.program)
            pinned_target_paths.append(p_path.resolve())
        except ValueError:
            pass

    def _cycle_sql_paths() -> list[Path]:
        return [
            Path(p)
            for p in (
                blackboard_db,
                dedup_db_path,
                out_root / "draft_submit_tracker.sqlite3",
                RFCHUNT_ROOT / "reports" / "hackerone" / "hackerone_tickets.db",
                RFCHUNT_ROOT / "reports" / "ensemble_hunt" / "program_eligibility.sqlite3",
            )
            if p is not None and Path(p).is_file()
        ]

    cycle_reclaimer = None
    if not bool(getattr(args, "no_auto_reclaim_memory", False)):
        try:
            from engine.memory_reclaimer import MemoryReclaimer, ReclaimPolicy

            pol = ReclaimPolicy.for_hardware(
                max_retained_repos_cache=getattr(args, "max_repos_cache_count", None),
                max_repos_cache_mb=getattr(args, "max_repos_cache_mb", None),
            )
            cycle_reclaimer = MemoryReclaimer(
                policy=pol,
                ollama_endpoint=ollama_endpoint,
                sqlite_paths=_cycle_sql_paths(),
                cycle_output_dir=out_root if (not args.dry_run and not getattr(args, "embedded", False)) else None,
                repos_cache_dir=(out_root / "repos_cache") if not getattr(args, "embedded", False) else None,
                protected_repo_paths=pinned_target_paths,
            )
        except Exception:  # noqa: BLE001
            cycle_reclaimer = None

    ctx: dict[str, Any] = {
        "args": args,
        "cycle_num": cycle_num,
        "cycle_id": cycle_id,
        "cycle_started": cycle_started,
        "out_root": out_root,
        "pause_sentinel": pause_sentinel_path,
        "cycle_dir": cycle_dir,
        "env": env,
        "mf_endpoint": mf_endpoint,
        "ollama_endpoint": ollama_endpoint,
        "mf_reachable": mf_reachable,
        "ollama_tags": ollama_tags,
        "abliterated_tags": abliterated_tags,
        "effective_model": effective_model,
        "model_downshift_reason": model_downshift_reason,
        "dedup_db_path": dedup_db_path,
        "dedup_db": dedup_db,
        "shared_ledger_path": shared_ledger_path,
        "blackboard_db": blackboard_db,
        "pinned_target_paths": pinned_target_paths,
        "cycle_reclaimer": cycle_reclaimer,
        "cycle_sql_paths": _cycle_sql_paths,
        "steps": [],
        "targets_to_audit": [],
        "target_repo_slug_by_path": {},
        "per_target_results": [],
        "fresh_changed_files_by_repo": {},
        "non_deprioritized_remaining_watchlist": 0,
    }

    def _preflight_memory_node(_state: dict[str, Any]) -> dict[str, Any]:
        if cycle_reclaimer is None or args.dry_run or args.embedded:
            return {"pressure_deferred": False}
        try:
            pre = cycle_reclaimer.preflight_check(
                sqlite_paths=_cycle_sql_paths(),
                cycle_output_dir=out_root,
                dry_run=False,
            )
            if not pre.get("can_proceed", True):
                ctx["preflight_reclaim_report"] = pre.get("reclaim_report")
                snap = pre.get("snapshot") or {}
                return {
                    "pressure_deferred": True,
                    "pressure_reason": f"critical_ram_pressure(free_ram_gb={snap.get('free_ram_gb')})",
                }
        except Exception as _pre_err:  # noqa: BLE001
            _ = _pre_err
        return {"pressure_deferred": False}

    from engine.autohunt_langgraph import run_autohunt_graph

    handlers = {
        "preflight_memory_node": _preflight_memory_node,
        "sync_mail_and_programs_node": lambda _st: _stage_sync_mail_and_programs(ctx),
        "audit_targets_node": lambda _st: _stage_audit_targets(ctx),
        "har_hunt_node": lambda _st: _stage_har_hunt(ctx),
        "starvation_replenish_node": lambda _st: _stage_starvation_replenish(ctx),
        "triage_and_verify_node": lambda _st: _stage_triage_and_verify(ctx),
        "lean_verify_node": lambda _st: _stage_lean_verify(ctx),
        "qa_and_stage_drafts_node": lambda _st: _stage_qa_and_stage_drafts(ctx),
        "reclaim_and_persist_node": lambda st: _stage_reclaim_and_persist(ctx, st),
        "reclaim_and_defer_node": lambda st: _stage_reclaim_and_defer(ctx, st),
    }

    try:
        run_autohunt_graph(
            handlers,
            initial_state={"cycle_num": cycle_num, "cycle_id": cycle_id, "dry_run": bool(args.dry_run)},
            reclaimer=cycle_reclaimer,
            dry_run=bool(args.dry_run),
            prefer_langgraph=not bool(getattr(args, "no_langgraph", False)),
            sqlite_paths_fn=_cycle_sql_paths,
        )
        summary_out = ctx.get("summary") or {}
        return summary_out
    finally:
        _ACTIVE_PAUSE_SENTINEL = prev_active_pause_sentinel
        if prev_out_dir_env is None:
            os.environ.pop("RFCHUNT_OUT_DIR", None)
        else:
            os.environ["RFCHUNT_OUT_DIR"] = prev_out_dir_env
        if prev_pause_sentinel_env is None:
            os.environ.pop("RFCHUNT_PAUSE_SENTINEL", None)
        else:
            os.environ["RFCHUNT_PAUSE_SENTINEL"] = prev_pause_sentinel_env
        if dedup_db is not None:
            with contextlib.suppress(Exception):
                close_fn = getattr(dedup_db, "close", None)
                if callable(close_fn):
                    close_fn()
        ctx.clear()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="autonomous_hunt.py",
        description="Standalone headless RFCHunt + ModelFusion all-checks defensive hunting & scheduling runner.",
    )
    p.add_argument(
        "--target",
        dest="targets",
        action="append",
        default=[],
        help="Local target repository directory to audit (repeatable).",
    )
    p.add_argument(
        "--har",
        dest="har_files",
        action="append",
        default=[],
        help="Local `.har` capture file to threat-hunt (accepts `file.har` or `program=file.har`, repeatable).",
    )
    p.add_argument(
        "--har-dir",
        "--har-watch-dir",
        dest="har_dirs",
        action="append",
        default=[],
        help="Directory watched for `.har` capture files each cycle (repeatable; defaults also scan `reports/har` and workspace parent).",
    )
    p.add_argument(
        "--skip-har-hunt",
        action="store_true",
        default=False,
        help="Skip Stage 3B `.har` file discovery and threat hunting.",
    )
    p.add_argument(
        "--targets-dir",
        dest="targets_dir",
        default=None,
        help="Root directory of `<program>/<repo>` local clones to auto-discover unlocked targets from (defaults to sibling `targets/` when no --target/--repo is passed).",
    )
    p.add_argument(
        "--program",
        default="generic",
        help="HackerOne program handle for eligibility/RoE gating (default: generic).",
    )
    p.add_argument(
        "--watchlist",
        default="config/freshness_watchlist.example.json",
        help="Watchlist JSON path for freshness-watch & optional --clone-unlocked.",
    )
    p.add_argument(
        "--repo",
        dest="repos",
        action="append",
        default=[],
        help="Additional 'owner/repo' slug to include in freshness-watch / --clone-unlocked.",
    )
    p.add_argument(
        "--clone",
        dest="clone_specs",
        nargs="?",
        const="__AUTO_UNLOCKED__",
        action="append",
        default=[],
        help="Shallow-clone an HTTPS GitHub/GitLab/Bitbucket URL or 'owner/repo' slug locally into repos_cache and audit it (repeatable), or pass bare `--clone` as an alias for `--clone-unlocked`.",
    )
    p.add_argument(
        "--clone-unlocked",
        action="store_true",
        default=False,
        help="Shallow-clone/pull unlocked watchlist repos locally and audit them automatically.",
    )
    p.add_argument("--max-repos", type=int, default=4, help="Max watchlist repos per cycle when --clone-unlocked is set.")
    p.add_argument("--freshness-hours", type=int, default=72, help="Freshness lookback window in hours (default: 72).")
    p.add_argument("--min-score", type=int, default=20, help="Minimum attack-surface risk score (default: 20).")
    p.add_argument("--mark-seen", action="store_true", default=False, help="Mark polled commit SHAs as seen in SQLite.")
    p.add_argument("--quorum", type=int, default=2, help="Minimum corroborating engines for ensemble-audit (default: 2).")
    p.add_argument("--cpu-workers", type=int, default=None, help="Bounded ProcessPoolExecutor worker count (2..8).")
    p.add_argument(
        "--signal-score",
        type=float,
        default=None,
        help="Optional explicit HackerOne Signal score override (default: hydrate established live Signal from ProgramEligibilityDB without 0.0 clobber).",
    )
    p.add_argument(
        "--no-monorepo-diff-first",
        action="store_true",
        default=False,
        help="Disable fresh-commit diff+dependency-slice-first prioritization for giant monorepos and scan the full tree immediately.",
    )
    p.add_argument(
        "--monorepo-full-tree-fallback",
        action="store_true",
        default=False,
        help="After running the Pass 1 diff+dependency-slice scan on a giant monorepo, also run full-tree fallback in the same cycle (always automatic when diff slice is empty).",
    )
    p.add_argument("--eligibility-db", default=None, help="Optional ProgramEligibilityDB SQLite path.")
    p.add_argument("--sync-public-directory", action="store_true", default=False, help="Sync public HackerOne Directory (sorted newest-first) before ML ranking.")
    p.add_argument("--from-eligibility-db", action="store_true", default=False, help="Derive freshness-watch & clone targets dynamically from UNLOCKED programs in ProgramEligibilityDB.")
    p.add_argument("--min-efficiency", type=float, default=80.0, help="Minimum HackerOne response efficiency %% for ML program ranking & watchlist filtering (default: 80).")
    p.add_argument("--portfolio-capacity", type=int, default=6, help="Daily Two-Phase Knapsack portfolio capacity (default: 6).")
    p.add_argument("--skip-ml-ranking", action="store_true", default=False, help="Skip Stage 0.5 ML HackerOne program ranking.")
    p.add_argument("--allow-blocked", action="store_true", default=False, help="Override eligibility DB skip for local research.")
    p.add_argument("--blackboard-db", default=None, help="SQLite WAL Blackboard DB path for crash-safe resume.")
    p.add_argument("--out", default="out/autonomous_hunt", help="Output directory for summaries, SARIF, and logs.")
    p.add_argument("--model", default=None, help="Explicit abliterated Ollama model override.")
    p.add_argument("--modelfusion-endpoint", default=os.environ.get("MODELFUSION_ENDPOINT", "http://127.0.0.1:5000"))
    p.add_argument("--ollama-endpoint", default=os.environ.get("LOCAL_OLLAMA_ENDPOINT", "http://127.0.0.1:11434"))
    p.add_argument("--no-modelfusion", action="store_true", default=False, help="Bypass ModelFusion :5000 and call local Ollama directly.")
    p.add_argument("--start-modelfusion", action="store_true", default=False, help="Auto-start ModelFusion cli.exe --server if not running.")
    p.add_argument("--modelfusion-cli", default=r"d:\harfile\ModelFusion\target\release\cli.exe")
    p.add_argument("--modelfusion-db", default=r"d:\harfile\ModelFusion\IDE\db\hf_models.db")
    p.add_argument("--modelfusion-port", type=int, default=5000)
    p.add_argument("--embedded", action="store_true", default=False, help="100%% offline in-process deterministic mode (zero network/LLM).")
    p.add_argument("--no-llm", action="store_true", default=False, help="Skip Stage-3 LLM triage.")
    p.add_argument("--no-external-scanners", action="store_true", default=False, help="Use in-process engines only in ensemble-audit.")
    p.add_argument("--skip-freshness", action="store_true", default=False)
    p.add_argument("--skip-ensemble", action="store_true", default=False)
    p.add_argument("--skip-lean", action="store_true", default=False)
    p.add_argument("--skip-qa-drafts", action="store_true", default=False)
    p.add_argument("--skip-check-drafts", action="store_true", default=False)
    p.add_argument("--skip-email-sync", action="store_true", default=False, help="Skip periodic read-only Gmail private-invite & HackerOne RL sync.")
    p.add_argument("--no-auto-reclaim-memory", action="store_true", default=False, help="Disable automatic per-cycle MemoryReclaimer cleanup (GC, OS heap trim, SQLite shrink, Ollama eviction, cycle dir pruning).")
    p.add_argument("--auto-replenish", action="store_true", default=False, help="Automatically detect zero-fresh-work queue starvation and shallow-clone fresh unlocked repos using Hawkes/Gittins ranking (enabled by default in --watch mode).")
    p.add_argument("--no-auto-replenish", action="store_true", default=False, help="Disable automatic queue-starvation detection and fresh-repo auto-replenishment.")
    p.add_argument("--auto-replenish-max", type=int, default=2, help="Max fresh unlocked repositories cloned per starved cycle (1..6, default: 2 for 8 GB RAM safety).")
    p.add_argument("--no-local-drafts", action="store_true", default=False, help="Disable automatic Tier-1 local Markdown triage drafts (`<out>/local_drafts/`) for corroborated static findings.")
    p.add_argument("--max-local-drafts-per-target", type=int, default=8, help="Max local candidate triage drafts generated per target repo per cycle (1..25, default: 8).")
    p.add_argument("--no-langgraph", action="store_true", default=False, help="Disable LangGraph StateGraph orchestration and run deterministic fallback graph instead.")
    p.add_argument("--isolate-cycle-process", action="store_true", default=False, help="Run each --watch cycle inside an isolated worker process so the OS reclaims 100%% of LangGraph/Pydantic heap after every cycle (auto-enabled on <=12 GB RAM hosts).")
    p.add_argument("--no-isolate-cycle-process", action="store_true", default=False, help="Keep all --watch cycles in-process instead of spawning per-cycle isolated workers.")
    p.add_argument("--max-repos-cache-count", type=int, default=None, help="Max retained shallow clones in `<out>/repos_cache/` before LRU pruning (default: tier-scaled, 12 on <=12 GB RAM).")
    p.add_argument("--max-repos-cache-mb", type=float, default=None, help="Max total size in MB for `<out>/repos_cache/` before LRU pruning (default: tier-scaled, 350 MB on <=12 GB RAM).")
    p.add_argument("--force-qa-rescan", action="store_true", default=False, help="Bypass Stage 5 SHA-256 unchanged-draft QA cache and re-audit all historical drafts.")
    p.add_argument("--single-cycle-worker", action="store_true", default=False, help=argparse.SUPPRESS)
    p.add_argument("--worker-cycle-num", type=int, default=0, help=argparse.SUPPRESS)
    p.add_argument(
        "--browser-hunt",
        action="store_true",
        default=False,
        help="Open --hunt-url in visible Chromium, wait for human login/2FA/CAPTCHA, sync inbox/cooldown/Signal, discover unlocked scopes & GitHub repos, and stage verified drafts (NEVER clicks Submit).",
    )
    p.add_argument(
        "--no-browser-hunt",
        action="store_true",
        default=False,
        help="Disable opening --hunt-url in interactive browser mode.",
    )
    p.add_argument(
        "--hunt-url",
        "--bug-hunt-url",
        dest="hunt_url",
        default=DEFAULT_BUG_HUNT_URL,
        help=f"Official bug bounty directory or program URL opened by --browser-hunt (default: {DEFAULT_BUG_HUNT_URL}).",
    )
    p.add_argument(
        "--login-timeout",
        type=float,
        default=300.0,
        help="Seconds to wait for human login/2FA/CAPTCHA during --browser-hunt (default: 300).",
    )
    p.add_argument(
        "--probe-report-id",
        type=int,
        default=4243972,
        help="HackerOne draft report ID probed read-only for cooldown `can_submit_draft?` status (default: 4243972).",
    )
    p.add_argument(
        "--swarm",
        action="store_true",
        default=False,
        help="Enable parallel multi-agent swarm auditing across discovered and local targets.",
    )
    p.add_argument(
        "--swarm-workers",
        type=int,
        default=None,
        help="Bounded concurrent target swarm workers when --swarm is active (1..8).",
    )
    p.add_argument(
        "--stage-drafts-api",
        action="store_true",
        default=False,
        help="Stage QA-verified HIGH/CRITICAL drafts server-side via HackerOne Hacker API v1 (`POST/PATCH /v1/hackers/report_intents`) with zero browser/CAPTCHA and zero live submission.",
    )
    p.add_argument(
        "--stage-drafts",
        action="store_true",
        default=False,
        help="Prefill & save QA-verified drafts in HugOS Browser CDP (:9222) or persistent Chromium profile (NEVER clicks Submit).",
    )
    p.add_argument(
        "--no-stage-drafts",
        action="store_true",
        default=False,
        help="Do not open /reports/new or save drafts on HackerOne; write local Markdown & SQLite dedup records only.",
    )
    p.add_argument(
        "--dedup-db",
        default=None,
        help="SQLite WAL database path storing processed target commit SHAs and drafted/submitted findings to prevent duplicates (default: <out>/hunt_state.sqlite3).",
    )
    p.add_argument(
        "--force-rescan",
        action="store_true",
        default=False,
        help="Re-scan targets even if their current git commit SHA / folder digest is already recorded in SQLite (duplicate drafts remain blocked).",
    )
    p.add_argument(
        "--cdp-url",
        default=os.environ.get("RFCHUNT_HUGOS_CDP_URL", "http://127.0.0.1:9222"),
        help="Chromium / HugOS Browser CDP endpoint used when --stage-drafts is set (default: http://127.0.0.1:9222).",
    )
    p.add_argument(
        "--browser-profile",
        default="out/autonomous_hunt/h1_browser_profile",
        help="Persistent local browser profile directory so you only sign into HackerOne once.",
    )
    p.add_argument(
        "--open-chrome",
        action="store_true",
        default=False,
        help="Automatically open every verified ready-to-submit HackerOne URL in Google Chrome for your manual Submit click.",
    )
    p.add_argument("--step-timeout-sec", type=float, default=None, help="Optional per-stage timeout in seconds (default: None / unbounded).")
    p.add_argument(
        "--ensemble-timeout-sec",
        type=float,
        default=None,
        help="Optional explicit timeout override in seconds for stage3_ensemble_audit (default: None / unbounded).",
    )
    p.add_argument(
        "--ensemble-retries",
        type=int,
        default=None,
        help="Maximum adaptive retry attempts for stage3_ensemble_audit (default: 2).",
    )
    p.add_argument("--dry-run", action="store_true", default=False, help="Print full execution plan with zero disk/network side effects.")
    p.add_argument("--watch", action="store_true", default=False, help="Run continuously on a repeating schedule.")
    p.add_argument("--interval-minutes", type=float, default=60.0, help="Minutes between scheduled cycles in --watch mode (default: 60).")
    p.add_argument("--max-cycles", type=int, default=0, help="Max cycles in --watch mode (0 = run until Ctrl+C).")
    p.add_argument("--json", dest="json_out", action="store_true", default=False, help="Print full JSON summary to stdout.")
    return p


_WINDOWLESS_STDIO_STACK = contextlib.ExitStack()
atexit.register(_WINDOWLESS_STDIO_STACK.close)


def _open_persistent_stdio(path: Path, mode: str, *, buffering: int = -1) -> Any:
    """Open a process-lifetime stdio replacement handle tracked by ``atexit``."""
    return _WINDOWLESS_STDIO_STACK.enter_context(
        path.open(mode, encoding="utf-8", errors="replace", buffering=buffering)
    )


def _hide_standalone_console_if_owned(out_dir: Path) -> bool:
    """Hide and detach a standalone Windows console window owned solely by this process.

    When Windows Task Scheduler launches bare ``python.exe`` non-interactively, Windows
    allocates a brand-new console window whose process list contains only this PID
    (``GetConsoleProcessList == 1``). Interactive invocations inside PowerShell/CMD have
    ``>= 2`` attached processes and are left untouched.
    """
    if sys.platform != "win32" or os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("RFCHUNT_KEEP_CONSOLE") == "1":
        return False
    try:
        import ctypes

        k32 = ctypes.windll.kernel32
        u32 = ctypes.windll.user32
        pids = (ctypes.c_uint32 * 4)()
        count = int(k32.GetConsoleProcessList(pids, 4))
        if count != 1:
            return False
        hwnd = int(k32.GetConsoleWindow() or 0)
        if hwnd:
            u32.ShowWindow(hwnd, 0)  # SW_HIDE
        # Redirect stdio to scheduled log before freeing the console handle
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            log_path = out_dir / "autonomous_hunt_scheduled.log"
            fh = _open_persistent_stdio(log_path, "a", buffering=1)
        except OSError:
            fh = _open_persistent_stdio(Path(os.devnull), "a")
        sys.stdout = fh
        sys.stderr = fh
        with contextlib.suppress(OSError):
            sys.stdin = _open_persistent_stdio(Path(os.devnull), "r")
        k32.FreeConsole()
        return True
    except Exception:  # noqa: BLE001
        return False


def _ensure_windowless_stdio(out_dir: Path) -> Path | None:
    """Bind missing stdout/stderr/stdin when launched under Windows ``pythonw.exe`` (GUI subsystem).

    Under ``pythonw.exe``, ``sys.stdout`` and ``sys.stderr`` are ``None``; binding them to a
    UTF-8 log file under ``out_dir`` prevents ``AttributeError`` on ``.flush()`` and retains
    complete scheduled-task diagnostics without ever allocating a console window.
    """
    if sys.stdout is not None and sys.stderr is not None and sys.stdin is not None:
        return None
    log_path: Path | None = None
    if sys.stdout is None or sys.stderr is None:
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            log_path = out_dir / "autonomous_hunt_scheduled.log"
            fh = _open_persistent_stdio(log_path, "a", buffering=1)
        except OSError:
            fh = _open_persistent_stdio(Path(os.devnull), "a")
        if sys.stdout is None:
            sys.stdout = fh
        if sys.stderr is None:
            sys.stderr = fh
    if sys.stdin is None:
        with contextlib.suppress(OSError):
            sys.stdin = _open_persistent_stdio(Path(os.devnull), "r")
    return log_path


def main(argv: Sequence[str] | None = None) -> int:
    global _ACTIVE_PAUSE_SENTINEL, _ACTIVE_STOP_CHECK
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    out_dir_init = Path(str(args.out or "out/autonomous_hunt"))
    _hide_standalone_console_if_owned(out_dir_init)
    _ensure_windowless_stdio(out_dir_init)

    pause_sentinel = Path(str(args.out or "out/autonomous_hunt")) / ".pause_scheduled_hunt"
    _ACTIVE_PAUSE_SENTINEL = pause_sentinel
    if (
        not args.dry_run
        and os.environ.get("RFCHUNT_IGNORE_PAUSE", "").strip() != "1"
        and pause_sentinel.is_file()
    ):
        if args.json_out:
            print(json.dumps({"status": "paused_by_sentinel", "sentinel": str(pause_sentinel)}))
        return 0

    stop_requested = False
    _ACTIVE_STOP_CHECK = lambda: stop_requested

    def _handle_sig(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    for sig_name in ("SIGINT", "SIGTERM"):
        sig_val = getattr(signal, sig_name, None)
        if sig_val is not None:
            try:
                signal.signal(sig_val, _handle_sig)
            except Exception:  # noqa: BLE001, S110
                pass

    # Determine whether `--watch` runs as a thin (<25 MB RSS) process-isolated supervisor
    # (enabled by default for non-embedded `--watch` hot-swap unless disabled via flag/env)
    use_isolated_supervisor = should_use_isolated_supervisor(args)
    last_code_fp: dict[str, tuple[int, int]] | None = None
    reload_sentinel = Path(str(args.out or "out/autonomous_hunt")) / ".reload_now"

    cycle_num = max(1, int(getattr(args, "worker_cycle_num", 0) or 0)) - 1 if getattr(args, "single_cycle_worker", False) else 0
    last_exit = 0
    while True:
        cycle_num += 1
        if use_isolated_supervisor:
            curr_fp = compute_rfchunt_code_fingerprint(RFCHUNT_ROOT)
            if last_code_fp is not None:
                changed = diff_code_fingerprints(last_code_fp, curr_fp)
                if changed and not args.json_out:
                    print(
                        f"[RFCHunt Supervisor] Hot-swap detected ({len(changed)} file(s) updated: {', '.join(changed[:4])}{'...' if len(changed) > 4 else ''}) — launching Cycle #{cycle_num} worker with updated code (supervisor PID={os.getpid()} unchanged).",
                        flush=True,
                    )
            last_code_fp = curr_fp
            if cycle_num == 1 and not args.json_out:
                print(
                    f"[RFCHunt Supervisor] Cycle-isolated hot-swap mode active (supervisor PID={os.getpid()}); code updates apply automatically on the next cycle.",
                    flush=True,
                )
            worker_argv = _build_isolated_worker_argv(raw_argv, cycle_num)
            worker_py = resolve_windowless_python(sys.executable) if os.name == "nt" else sys.executable
            worker_cmd = [worker_py, "-u", str(Path(__file__).resolve()), *worker_argv]
            worker_timeout = compute_isolated_worker_timeout_sec(args)
            worker_proc: subprocess.Popen[bytes] | None = None
            try:
                worker_proc = silent_subprocess_popen(
                    worker_cmd,
                    cwd=str(RFCHUNT_ROOT),
                )
                deadline_w = (time.monotonic() + worker_timeout) if worker_timeout is not None else None
                while worker_proc.poll() is None:
                    if stop_requested or (deadline_w is not None and time.monotonic() >= deadline_w):
                        from engine.memory_reclaimer import terminate_process_tree

                        terminate_process_tree(worker_proc.pid)
                        if not stop_requested and worker_timeout is not None:
                            print(
                                f"[RFCHunt Supervisor] Cycle #{cycle_num} worker exceeded {int(worker_timeout)}s guard; process tree terminated cleanly.",
                                file=sys.stderr,
                                flush=True,
                            )
                        last_exit = 124 if not stop_requested else 0
                        break
                    time.sleep(0.5)
                if worker_proc.poll() is not None:
                    last_exit = int(worker_proc.returncode or 0)
            except OSError as exc:
                print(f"[RFCHunt Supervisor] Worker launch failed: {exc}", file=sys.stderr, flush=True)
                last_exit = 1
            finally:
                if worker_proc is not None and worker_proc.poll() is None:
                    with contextlib.suppress(Exception):
                        from engine.memory_reclaimer import terminate_process_tree

                        terminate_process_tree(worker_proc.pid)
            if stop_requested:
                break
            if args.max_cycles > 0 and cycle_num >= args.max_cycles:
                break
            sleep_sec = max(5.0, float(args.interval_minutes) * 60.0)
            if not args.json_out:
                print(
                    f"[RFCHunt Supervisor] Sleeping {sleep_sec / 60.0:.1f}m until Cycle #{cycle_num + 1} (touch {reload_sentinel.name} to start early with updated code)...",
                    flush=True,
                )
            deadline = time.monotonic() + sleep_sec
            while time.monotonic() < deadline and not stop_requested:
                if reload_sentinel.is_file():
                    try:
                        reload_sentinel.unlink()
                    except OSError:
                        pass
                    if not args.json_out:
                        print(
                            "[RFCHunt Supervisor] Reload sentinel detected during cooldown — starting next cycle immediately with updated code.",
                            flush=True,
                        )
                    break
                time.sleep(min(2.0, max(0.1, deadline - time.monotonic())))
            if stop_requested:
                break
            continue

        try:
            summary = execute_hunt_cycle(args, cycle_num)
        except (PermissionError, ValueError) as exc:
            print(f"[SAFETY BLOCK] {exc}", file=sys.stderr)
            return 1
        if args.json_out:
            print(json.dumps(summary, indent=2))
        else:
            mode_tag = " [DRY-RUN]" if summary.get("dry_run") else ""
            mem_rec = summary.get("memory_reclaim") or {}
            mem_after_gb = (mem_rec.get("after") or {}).get("free_ram_gb")
            mem_tag = f" | free_ram={mem_after_gb}GB" if mem_after_gb is not None else ""
            rc_pruned = int(mem_rec.get("repos_cache_pruned") or 0)
            rc_mb = float(mem_rec.get("repos_cache_mb_freed") or 0.0)
            rc_tag = f" | repos_pruned={rc_pruned}({rc_mb}MB)" if rc_pruned > 0 else ""
            lg_info = summary.get("langgraph") or {}
            lg_tag = f" | graph={lg_info.get('engine', 'linear')}" if lg_info else ""
            q_starv = summary.get("queue_starvation") or {}
            starv_tag = (
                f" | replenished={q_starv.get('replenished_count', 0)}({q_starv.get('replenish_status')})"
                if q_starv.get("starvation_detected")
                else ""
            )
            ld_sum = summary.get("local_triage_drafts") or {}
            ld_tag = (
                f" | local_drafts={ld_sum.get('new_count', 0)}(total={ld_sum.get('total_count', 0)})"
                if ld_sum.get("enabled", True)
                else ""
            )
            shield_fp_n = int(summary.get("signal_shield_suppressed_fp") or 0)
            handoff_n = int(summary.get("formal_handoff_promoted") or 0)
            shield_tag = f" | shield_fp={shield_fp_n}" if shield_fp_n > 0 else ""
            handoff_tag = f" | handoff={handoff_n}" if handoff_n > 0 else ""
            print(
                f"[RFCHunt] Cycle #{cycle_num}{mode_tag} complete | targets={len(summary['targets_audited'])} "
                f"| steps_planned={len(summary['steps'])} "
                f"| ready_to_click_submit={summary['ready_to_click_submit_count']} "
                f"| private_invites={summary['email_sync']['private_invitations_count']} (new={summary['email_sync']['new_private_invitations_count']}) "
                f"| safety_violations={summary['safety_violations_count']} "
                f"| failed_steps={len(summary['failed_steps'])} "
                f"| modelfusion={'UP' if summary['modelfusion_reachable'] else 'OLLAMA_DIRECT'}"
                f"{lg_tag}"
                f"{starv_tag}"
                f"{ld_tag}"
                f"{shield_tag}"
                f"{handoff_tag}"
                f"{rc_tag}"
                f"{mem_tag}",
                flush=True,
            )
            for inv in summary["email_sync"].get("new_private_invitations") or []:
                print(
                    f"  [NEW PRIVATE INVITE] {inv.get('program_name')} (/{inv.get('program_handle')}) "
                    f"| expires={inv.get('expires_at') or 'n/a'} | {inv.get('invitation_url') or ''}"
                )
            if summary.get("dry_run"):
                for st in summary.get("steps") or []:
                    cmd_preview = " ".join(str(x) for x in (st.get("command") or []))
                    print(f"  [DRY-RUN STEP] {st.get('label')}: {cmd_preview or st.get('status')}")
            for item in summary.get("ready_to_click_submit") or []:
                print(
                    f"  [READY FOR YOUR SUBMIT CLICK] {item['draft_url']} "
                    f"({item['program']} | {item['severity'].upper()}) — {item['title']}"
                )
            if (summary.get("chrome_launch") or {}).get("opened_urls"):
                print(
                    f"  [CHROME OPENED] {summary['chrome_launch']['status']}: "
                    + ", ".join(summary["chrome_launch"]["opened_urls"])
                )
            if summary["critical_safety_violations"]:
                print(
                    f"[SAFETY BLOCK] Critical secret leak(s) detected: {summary['critical_safety_violations']}",
                    file=sys.stderr,
                )

        if summary["critical_safety_violations"]:
            last_exit = 2
        elif summary["failed_steps"]:
            last_exit = 1
        else:
            last_exit = 0

        if getattr(args, "single_cycle_worker", False) or not args.watch or stop_requested:
            break
        if args.max_cycles > 0 and cycle_num >= args.max_cycles:
            break

        sleep_sec = max(5.0, float(args.interval_minutes) * 60.0)
        if not args.json_out:
            next_utc = (datetime.now(UTC) + timedelta(seconds=sleep_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
            _emit_progress(f"Sleeping {sleep_sec / 60.0:.1f}m until Cycle #{cycle_num + 1} (next ~{next_utc})...")
        deadline = time.monotonic() + sleep_sec
        while time.monotonic() < deadline and not stop_requested:
            time.sleep(min(2.0, max(0.1, deadline - time.monotonic())))
        if stop_requested:
            break

    return last_exit


if __name__ == "__main__":
    raise SystemExit(main())
