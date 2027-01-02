"""
HTTP Terminator MCP (Model Context Protocol) Server:
Exposes autonomous protocol research tools over standard JSON-RPC 2.0 stdio.
Allows AI coding harnesses and agents (Antigravity, Claude, Cursor) to orchestrate
continuous RFC fetching, micro-inspiration generation with local Google Gemma,
deterministic evaluation, anomaly cascades, and dangling-byte weaponization.
"""

import contextlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import queue
import re
import secrets
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union
from urllib.parse import parse_qs, urlparse


_STDOUT_REDIRECT_LOCK = threading.Lock()
_STDOUT_REDIRECT_DEPTH = 0
_STDOUT_ORIG = None


@contextlib.contextmanager
def _suppress_stdout_to_stderr():
    """Thread-safe stdout->stderr redirection so MCP JSON-RPC stdio never receives stray banners."""
    global _STDOUT_REDIRECT_DEPTH, _STDOUT_ORIG
    with _STDOUT_REDIRECT_LOCK:
        if _STDOUT_REDIRECT_DEPTH == 0:
            _STDOUT_ORIG = sys.stdout
            sys.stdout = sys.stderr
        _STDOUT_REDIRECT_DEPTH += 1
    try:
        yield
    finally:
        with _STDOUT_REDIRECT_LOCK:
            _STDOUT_REDIRECT_DEPTH -= 1
            if _STDOUT_REDIRECT_DEPTH == 0 and _STDOUT_ORIG is not None:
                sys.stdout = _STDOUT_ORIG
                _STDOUT_ORIG = None


class TargetAuthorizationGate:
    """
    Decoupled Security Gate:
    Enforces independent, non-bypassable controls for destination target validation,
    payload size boundaries, durable per-identity sliding-window rate limiting,
    and mandatory supervisor approvals for high-risk actions.
    """
    ALLOWED_TARGETS: Set[str] = {"127.0.0.1", "localhost", "::1", "[::1]"}
    MAX_PAYLOAD_BYTES: int = 64 * 1024  # 64 KB strict upper limit
    RATE_LIMIT_PER_MINUTE: int = 60

    _request_history: Dict[str, List[float]] = {}
    _rate_limit_db_path: Optional[Union[str, Path]] = None
    _lock = threading.RLock()
    _tls = threading.local()

    @classmethod
    def _tls_scope_depth(cls) -> int:
        return int(getattr(cls._tls, "scope_depth", 0) or 0)

    @classmethod
    def _tls_transient_targets(cls) -> Dict[str, int]:
        bag = getattr(cls._tls, "transient_targets", None)
        if bag is None:
            bag = {}
            cls._tls.transient_targets = bag
        return bag

    @classmethod
    @contextlib.contextmanager
    def mcp_request_scope(cls, *, authorized_request: bool = True):
        """
        Isolate per-request `authorized=True` target grants per thread so they never
        permanently mutate `ALLOWED_TARGETS` or leak into subsequent/concurrent requests.
        """
        prev_depth = cls._tls_scope_depth()
        prev_ignore = getattr(cls._tls, "ignore_transient", False)
        prev_bag = getattr(cls._tls, "scope_bag", None)
        my_bag: List[str] = []
        cls._tls.scope_depth = prev_depth + 1
        cls._tls.scope_bag = my_bag
        cls._tls.ignore_transient = not bool(authorized_request)
        transient = cls._tls_transient_targets()
        try:
            yield
        finally:
            cls._tls.ignore_transient = prev_ignore
            cls._tls.scope_bag = prev_bag
            for host in my_bag:
                cnt = transient.get(host, 0) - 1
                if cnt <= 0:
                    transient.pop(host, None)
                else:
                    transient[host] = cnt
            new_depth = max(0, prev_depth)
            cls._tls.scope_depth = new_depth
            if new_depth == 0:
                transient.clear()

    @classmethod
    def get_allowed_targets(cls, *, include_transient: Optional[bool] = None) -> Set[str]:
        if include_transient is None:
            include_transient = (
                cls._tls_scope_depth() > 0
                and not bool(getattr(cls._tls, "ignore_transient", False))
            )
        with cls._lock:
            targets = set(cls.ALLOWED_TARGETS)
        if include_transient:
            transient = getattr(cls._tls, "transient_targets", None) or {}
            targets.update(h for h, cnt in transient.items() if cnt > 0)
        extra = os.environ.get("RFCHUNT_AUTHORIZED_TARGETS", "")
        if extra:
            for t in extra.split(","):
                t_clean = t.strip().lower()
                # Disallow wildcards from bypassing target controls
                if t_clean and t_clean not in ("*", "all"):
                    try:
                        from engine.safe_network_validator import validate_target_host, is_explicit_loopback_host
                        is_safe, _ = validate_target_host(t_clean, allow_private=is_explicit_loopback_host(t_clean))
                        if is_safe:
                            targets.add(t_clean)
                    except ImportError:
                        targets.add(t_clean)
        return targets

    @classmethod
    def authorize_target(cls, host: str) -> None:
        cleaned = host.strip().lower()
        if cleaned in ("0.0.0.0", "::"):
            raise ValueError("Cannot authorize 0.0.0.0 or :: (INADDR_ANY listening address). Specify a valid host or loopback.")
        if cleaned in ("*", "all"):
            raise ValueError("Wildcard authorization is disallowed. Specify explicit target hostnames or IPs.")
        try:
            from engine.safe_network_validator import validate_target_host, is_explicit_loopback_host
            is_safe, reason = validate_target_host(cleaned, allow_private=is_explicit_loopback_host(cleaned))
            if not is_safe:
                is_dns_offline = "DNS resolution failed for target hostname" in reason
                has_domain_label = any(c.isalpha() for c in cleaned) and "." in cleaned and not cleaned.startswith("0x")
                if is_dns_offline and has_domain_label:
                    pass
                else:
                    raise ValueError(f"Cannot authorize target '{host}': {reason}")
        except ImportError:
            pass
        if cls._tls_scope_depth() > 0:
            transient = cls._tls_transient_targets()
            transient[cleaned] = transient.get(cleaned, 0) + 1
            scope_bag = getattr(cls._tls, "scope_bag", None)
            if scope_bag is not None:
                scope_bag.append(cleaned)
        else:
            with cls._lock:
                cls.ALLOWED_TARGETS.add(cleaned)

    @classmethod
    def check_target(cls, host: str) -> None:
        cleaned = host.strip().lower()
        if cleaned in ("0.0.0.0", "::"):
            raise ValueError(f"Target '{host}' is an invalid destination address (INADDR_ANY bind address). Specify 127.0.0.1 or localhost.")
        allowed = cls.get_allowed_targets()
        if cleaned not in allowed:
            raise PermissionError(
                f"Target '{host}' is not in the authorized targets whitelist ({sorted(list(allowed))}). "
                f"Active protocol research against external services requires explicit authorization "
                f"(set RFCHUNT_AUTHORIZED_TARGETS={host})."
            )
        try:
            from engine.safe_network_validator import validate_target_host
            is_local = cleaned in ("127.0.0.1", "localhost", "::1", "[::1]") or cleaned.startswith("127.")
            is_safe, reason = validate_target_host(cleaned, allow_private=is_local)
            if not is_safe:
                if "DNS resolution failed for target hostname" in reason:
                    pass
                else:
                    raise PermissionError(f"Target '{host}' failed security boundary validation: {reason}")
        except ImportError:
            pass

    @classmethod
    def validate_target(cls, host: str) -> Tuple[bool, str]:
        try:
            cls.check_target(host)
            return True, f"Target '{host}' is authorized."
        except (ValueError, PermissionError) as e:
            return False, str(e)

    @classmethod
    def check_payload(cls, payload_len: int) -> None:
        if payload_len > cls.MAX_PAYLOAD_BYTES:
            raise ValueError(
                f"Payload size {payload_len} bytes exceeds maximum allowed boundary of {cls.MAX_PAYLOAD_BYTES} bytes (64 KB)."
            )

    @classmethod
    def _resolve_rate_limit_db_path(cls) -> Optional[Path]:
        if cls._rate_limit_db_path is not None:
            raw = str(cls._rate_limit_db_path).strip()
            if not raw or raw == ":memory:":
                return None
            return Path(raw)
        env_raw = os.environ.get("RFCHUNT_RATE_LIMIT_DB", "").strip()
        if env_raw:
            if env_raw == ":memory:":
                return None
            return Path(env_raw)
        if "PYTEST_CURRENT_TEST" in os.environ:
            return None
        return Path(__file__).resolve().parent / "reports" / ".rate_limit.sqlite3"

    @classmethod
    def check_rate_limit(cls, client_id: str = "default") -> None:
        now = time.time()
        with cls._lock:
            db_path = cls._resolve_rate_limit_db_path()
            if db_path is not None:
                import sqlite3
                from engine.sqlite_utils import open_sqlite_wal

                db_path.parent.mkdir(parents=True, exist_ok=True)
                conn = open_sqlite_wal(db_path, timeout=30.0, busy_timeout_ms=30000, check_same_thread=False)
                try:
                    for attempt in range(8):
                        try:
                            conn.execute(
                                "CREATE TABLE IF NOT EXISTS rate_limit_events ("
                                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                                "client_id TEXT NOT NULL, "
                                "ts REAL NOT NULL)"
                            )
                            conn.execute(
                                "CREATE INDEX IF NOT EXISTS idx_rate_limit_client_ts "
                                "ON rate_limit_events(client_id, ts)"
                            )
                            conn.execute("BEGIN IMMEDIATE")
                            try:
                                conn.execute(
                                    "DELETE FROM rate_limit_events WHERE client_id = ? AND ts < ?",
                                    (client_id, now - 60.0),
                                )
                                row = conn.execute(
                                    "SELECT COUNT(*) FROM rate_limit_events WHERE client_id = ? AND ts >= ?",
                                    (client_id, now - 60.0),
                                ).fetchone()
                                count = int(row[0]) if row is not None else 0
                                if count >= cls.RATE_LIMIT_PER_MINUTE:
                                    conn.rollback()
                                    raise RuntimeError(
                                        f"Rate limit exceeded: maximum {cls.RATE_LIMIT_PER_MINUTE} requests/minute allowed for client '{client_id}'."
                                    )
                                conn.execute(
                                    "INSERT INTO rate_limit_events (client_id, ts) VALUES (?, ?)",
                                    (client_id, now),
                                )
                                conn.commit()
                                break
                            except Exception:
                                if conn.in_transaction:
                                    conn.rollback()
                                raise
                        except sqlite3.OperationalError as exc:
                            msg = str(exc).lower()
                            if ("locked" in msg or "busy" in msg) and attempt < 7:
                                time.sleep(0.01 * (attempt + 1))
                                continue
                            raise
                finally:
                    conn.close()

            history = cls._request_history.setdefault(client_id, [])
            cls._request_history[client_id] = [t for t in history if now - t < 60.0]
            if db_path is None and len(cls._request_history[client_id]) >= cls.RATE_LIMIT_PER_MINUTE:
                raise RuntimeError(
                    f"Rate limit exceeded: maximum {cls.RATE_LIMIT_PER_MINUTE} requests/minute allowed for client '{client_id}'."
                )
            cls._request_history[client_id].append(now)

    @classmethod
    def check_supervisor_approval(cls, supervisor_token: Optional[str], action_name: str) -> None:
        expected_token = os.environ.get("RFCHUNT_SUPERVISOR_TOKEN")
        if not expected_token:
            raise PermissionError(
                f"Autonomous {action_name} is suspended: RFCHUNT_SUPERVISOR_TOKEN is not configured in the host environment. "
                f"Human supervisor authorization is mandatory."
            )
        if not supervisor_token or supervisor_token.strip() != expected_token.strip():
            raise PermissionError(
                f"Invalid or missing supervisor approval token for high-risk action '{action_name}'. Operation rejected."
            )

    @classmethod
    def check_auth(
        cls,
        host: str,
        payload_len: int = 0,
        is_weaponization: bool = False,
        is_heavy_hunt: bool = False,
        supervisor_token: Optional[str] = None,
        client_id: str = "default",
    ) -> None:
        """
        Executes decoupled security checks in strict non-bypassable sequence:
        1. Destination Target Validation (Rejects 0.0.0.0 & unlisted targets)
        2. Payload Size Enforcement (Strict 64KB boundary)
        3. Durable Sliding-Window Rate Limiting
        4. Cryptographic/Configured Supervisor Approval Verification
        """
        cls.check_target(host)
        cls.check_payload(payload_len)
        cls.check_rate_limit(client_id)
        if is_weaponization:
            cls.check_supervisor_approval(supervisor_token, "weaponization")
        elif is_heavy_hunt:
            cls.check_supervisor_approval(supervisor_token, "heavy_continuous_hunt")


from cascade import DiscoveryCascade
from continuous_scanner import ContinuousFlawHunter
from database import Database
from deterministic_harness import DeterministicHarness
from permutator import VectorPermutator
from probe_generator import ProbeGenerator
from rfc_chunker import RFCChunker
from rfc_fetcher import RFCFetcher
from weaponizer import RQPWeaponizer
from engine.raptor_integrator import (
    RaptorIntegrator,
    RAPTOR_PROJECT_TITLE,
    RAPTOR_AUTHORS,
    RAPTOR_REPO_URL,
    RAPTOR_DOCKER_IMAGE,
)


class TerminatorMCPServer:
    def __init__(self, db_path: str = "terminator.db", workspace_root: Optional[Union[str, Path]] = None):
        self._explicit_init_workspace_root: bool = workspace_root is not None
        raw_ws = (
            workspace_root
            if workspace_root is not None
            else (os.environ.get("RFCHUNT_MCP_WORKSPACE_ROOT") or os.environ.get("RFCHUNT_WORKSPACE_ROOT"))
        )
        self.workspace_root: Optional[Path] = self._normalize_mcp_workspace_root(raw_ws)
        self.base_dir: Path = Path(__file__).resolve().parent
        self.db_path = db_path
        self.db = Database(db_path)
        self.fetcher = RFCFetcher(db=self.db)
        self.permutator = VectorPermutator(db=self.db)
        self.raptor = RaptorIntegrator(db=self.db)
        self._autohunt_lock = threading.RLock()
        self._autohunt_daemon: Optional[Any] = None
        self._autohunt_output_dir: str = ""
        self._autohunt_factory: Optional[Any] = None
        self._resume_autohunt_session_if_active()

    def _autohunt_session_file(self) -> Path:
        return self.base_dir / "reports" / "autohunt_mcp_session.json"

    def _save_autohunt_session(self, args: Dict[str, Any], norm_out: str) -> None:
        try:
            session_path = self._autohunt_session_file()
            session_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "active": True,
                "args": dict(args),
                "output_dir": norm_out,
                "saved_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            session_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except Exception:
            pass

    def _clear_autohunt_session(self) -> None:
        try:
            session_path = self._autohunt_session_file()
            if session_path.exists():
                session_path.write_text(
                    json.dumps({"active": False, "stopped_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, indent=2),
                    encoding="utf-8",
                )
        except Exception:
            pass

    def _resume_autohunt_session_if_active(self) -> None:
        if os.environ.get("RFCHUNT_DISABLE_AUTOHUNT_RESUME", "").strip().lower() in ("1", "true", "yes"):
            return
        try:
            session_path = self._autohunt_session_file()
            if not session_path.exists():
                return
            data = json.loads(session_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not data.get("active"):
                return
            saved_args = data.get("args")
            if not isinstance(saved_args, dict):
                return
            from engine.autonomous_24x7_hunter import Autonomous24x7Hunter
            cfg, norm_out = self._build_autohunt_config(saved_args, daemon_mode=True)
            if cfg.dry_run:
                return
            with self._autohunt_lock:
                if self._autohunt_daemon is not None and self._autohunt_daemon.is_running():
                    return
                with _suppress_stdout_to_stderr():
                    hunter = (
                        self._autohunt_factory(cfg)
                        if self._autohunt_factory is not None
                        else Autonomous24x7Hunter(cfg)
                    )
                    hunter.start_background()
                self._autohunt_daemon = hunter
                self._autohunt_output_dir = norm_out
        except Exception:
            pass

    @staticmethod
    def _normalize_mcp_workspace_root(workspace_root: Optional[Union[str, Path]]) -> Optional[Path]:
        if workspace_root is None:
            return None
        ws_raw = os.fspath(workspace_root) if isinstance(workspace_root, os.PathLike) else workspace_root
        if not isinstance(ws_raw, str):
            raise ValueError("MCP workspace_root must be a string or Path.")
        ws_stripped = ws_raw.strip()
        if not ws_stripped:
            raise PermissionError("Unsafe MCP workspace_root rejected (empty or whitespace-only).")
        from engine.execution_policy import (
            _is_drive_relative_or_colon_unsafe,
            _is_unc_path,
            _validate_canonical_path_syntax,
        )

        if ws_raw != ws_stripped or any(ord(ch) < 32 or ord(ch) == 127 for ch in ws_raw):
            raise PermissionError("Unsafe MCP workspace_root rejected (whitespace or control characters).")
        if _is_unc_path(ws_stripped) or _is_drive_relative_or_colon_unsafe(ws_stripped):
            raise PermissionError("Unsafe MCP workspace_root rejected (UNC, NT-device, or drive-relative/ADS path).")
        ws_err = _validate_canonical_path_syntax(ws_stripped, allow_trailing_slash=True)
        if ws_err is not None and ws_stripped != ".":
            raise PermissionError(f"Unsafe MCP workspace_root rejected: {ws_err}")
        ws_resolved = Path(ws_stripped).resolve(strict=False)
        if _is_unc_path(str(ws_resolved)) or _is_drive_relative_or_colon_unsafe(str(ws_resolved)):
            raise PermissionError("Unsafe resolved MCP workspace_root rejected.")
        if ws_resolved.exists() and not ws_resolved.is_dir():
            raise PermissionError("MCP workspace_root must be a directory.")
        TerminatorMCPServer._check_sensitive_host_path(ws_raw, str(ws_resolved), label="MCP workspace_root")
        return ws_resolved

    def _resolve_mcp_workspace_root(self, args: Optional[Dict[str, Any]] = None) -> Optional[Path]:
        if self.workspace_root is None:
            if isinstance(args, dict) and args.get("workspace_root") is not None:
                norm_ws = self._normalize_mcp_workspace_root(args.get("workspace_root"))
                if norm_ws is not None and norm_ws.exists() and not norm_ws.is_dir():
                    raise PermissionError("MCP workspace_root must be a directory.")
                return norm_ws
            return None
        if isinstance(args, dict) and args.get("workspace_root") is not None:
            from engine.execution_policy import ExecutionPolicy

            raw_arg_ws = args.get("workspace_root")
            if isinstance(raw_arg_ws, str) and not raw_arg_ws.strip():
                raise PermissionError("Unsafe MCP workspace_root rejected (empty or whitespace-only).")
            if isinstance(raw_arg_ws, (str, os.PathLike)):
                self._check_sensitive_host_path(os.fspath(raw_arg_ws), None, label="MCP workspace_root")
            ok, detail = ExecutionPolicy.get_instance().validate_file_path(
                raw_arg_ws,
                workspace_root=self.workspace_root,
                allow_directory=True,
            )
            if not ok:
                raise PermissionError(f"MCP workspace_root cannot exceed configured server root: {detail}")
            narrowed_ws = Path(detail).resolve(strict=False)
            if narrowed_ws.exists() and not narrowed_ws.is_dir():
                raise PermissionError("MCP workspace_root must be a directory.")
            self._check_sensitive_host_path(os.fspath(raw_arg_ws) if isinstance(raw_arg_ws, (str, os.PathLike)) else str(raw_arg_ws), str(narrowed_ws), label="MCP workspace_root")
            return narrowed_ws
        return self.workspace_root

    def _has_explicit_output_confinement(self, args: Optional[Dict[str, Any]] = None) -> bool:
        """
        True when workspace_root was explicitly configured on TerminatorMCPServer(...)
        or explicitly provided in per-call tool args['workspace_root'] (as opposed to
        ambient RFCHUNT_WORKSPACE_ROOT env fallback or repo-inferred root).
        """
        return bool(
            getattr(self, "_explicit_init_workspace_root", False)
            or (isinstance(args, dict) and args.get("workspace_root") is not None)
        )

    @staticmethod
    def _check_sensitive_host_path(
        raw_str: str,
        resolved_str: Optional[str] = None,
        *,
        label: str = "MCP path",
    ) -> None:
        candidates: List[str] = []
        if raw_str:
            candidates.append(raw_str)
            if raw_str.startswith("~"):
                try:
                    expanded = os.path.expanduser(raw_str)
                    candidates.append(expanded)
                    candidates.append(str(Path(expanded).resolve(strict=False)))
                except Exception:
                    pass
        if resolved_str:
            candidates.append(resolved_str)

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
        win_roots: List[str] = []
        for env_k in ("SystemRoot", "WINDIR"):
            val = os.environ.get(env_k)
            if val:
                try:
                    win_roots.append(str(Path(val).resolve(strict=False)).replace("\\", "/").lower().rstrip("/"))
                except Exception:
                    win_roots.append(val.replace("\\", "/").lower().rstrip("/"))
        home_cred_dirs: List[str] = []
        try:
            home_base = Path.home().resolve(strict=False)
            for cred_sub in (".ssh", ".aws", ".gnupg", ".kube"):
                home_cred_dirs.append(str(home_base / cred_sub).replace("\\", "/").lower().rstrip("/"))
        except Exception:
            pass

        for cand in candidates:
            cand_low = cand.replace("\\", "/").lower()
            cand_trimmed = cand_low.rstrip("/") or "/"
            if any(
                cand_trimmed == m
                or cand_trimmed.startswith(m + "/")
                or cand_trimmed.endswith(m)
                or (m + "/" in cand_trimmed)
                for m in sensitive_markers
            ):
                raise PermissionError(f"Unsafe {label} rejected: sensitive host path '{raw_str}' is forbidden.")
            if re.match(r"^[a-z]:/windows(?:/|$)", cand_trimmed) or re.match(
                r"^[a-z]:/(?:system32|syswow64)(?:/|$)", cand_trimmed
            ):
                raise PermissionError(f"Unsafe {label} rejected: Windows system directory '{raw_str}' is forbidden.")
            for wr in win_roots:
                if wr and (cand_trimmed == wr or cand_trimmed.startswith(wr + "/")):
                    raise PermissionError(f"Unsafe {label} rejected: Windows system directory '{raw_str}' is forbidden.")
            for hc in home_cred_dirs:
                if hc and (cand_trimmed == hc or cand_trimmed.startswith(hc + "/")):
                    raise PermissionError(f"Unsafe {label} rejected: user credential directory '{raw_str}' is forbidden.")

    def _validate_mcp_scan_path(
        self,
        raw_path: Any,
        *,
        workspace_root: Optional[Union[str, Path]] = None,
        allow_directory: bool = True,
        allow_nonexistent: bool = True,
        enforce_workspace_root: bool = True,
    ) -> str:
        from engine.execution_policy import (
            ExecutionPolicy,
            _collect_intermediate_reparse_hops,
            _is_drive_relative_or_colon_unsafe,
            _is_symlink_or_reparse,
            _is_unc_path,
            _normalize_win_readlink_target,
            _validate_canonical_path_syntax,
        )

        eff_ws = (self.workspace_root if self.workspace_root is not None else workspace_root) if enforce_workspace_root else None
        if isinstance(raw_path, (str, os.PathLike)):
            self._check_sensitive_host_path(os.fspath(raw_path), None, label="MCP path")
        if eff_ws is not None:
            ok, detail = ExecutionPolicy.get_instance().validate_file_path(
                raw_path,
                workspace_root=eff_ws,
                allow_directory=allow_directory,
                allow_nonexistent=allow_nonexistent,
            )
            if not ok:
                raise PermissionError(f"MCP path rejected outside workspace_root: {detail}")
            self._check_sensitive_host_path(
                os.fspath(raw_path) if isinstance(raw_path, (str, os.PathLike)) else str(raw_path),
                detail,
                label="MCP path",
            )
            return detail

        if raw_path is None:
            raise ValueError("Path parameter is required.")
        raw_str = os.fspath(raw_path) if isinstance(raw_path, os.PathLike) else raw_path
        if not isinstance(raw_str, str) or not raw_str.strip():
            raise ValueError("Path parameter must be a non-empty string.")
        if raw_str != raw_str.strip():
            raise PermissionError("Unsafe MCP path rejected: leading/trailing whitespace obfuscation forbidden.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_str):
            raise PermissionError("Unsafe MCP path rejected: control/NUL character forbidden.")
        if _is_unc_path(raw_str) or _is_drive_relative_or_colon_unsafe(raw_str):
            raise PermissionError("Unsafe MCP path rejected: UNC, NT-device, or drive-relative/ADS path forbidden.")
        p_err = _validate_canonical_path_syntax(raw_str, allow_trailing_slash=allow_directory)
        if p_err is not None and not (allow_directory and raw_str == "."):
            raise PermissionError(f"Unsafe MCP path rejected: {p_err}")
        norm = raw_str.replace("\\", "/")
        if os.name == "nt" and norm.startswith("/") and not (len(norm) >= 2 and norm[1] == ":"):
            raise PermissionError(f"Unsafe MCP path rejected: single-slash POSIX path '{raw_str}' forbidden on Windows.")
        cand_raw = Path(raw_str)
        raw_abs = Path(os.path.abspath(raw_str))
        cur_anc: Optional[Path] = raw_abs
        seen_anc: set = set()
        while cur_anc is not None:
            cur_key = os.path.normcase(str(cur_anc))
            if cur_key in seen_anc or cur_anc.parent == cur_anc:
                break
            seen_anc.add(cur_key)
            try:
                if cur_anc.exists():
                    anc_real = Path(os.path.normcase(os.path.realpath(str(cur_anc))))
                    parent_real = Path(os.path.normcase(os.path.realpath(str(cur_anc.parent))))
                    if anc_real != parent_real and not anc_real.is_relative_to(parent_real):
                        raise PermissionError(
                            f"Unsafe MCP path rejected: path '{raw_str}' escapes parent directory."
                        )
                pending_hops: List[Path] = [cur_anc]
                seen_hops: set = {cur_key}
                for _ in range(16):
                    if not pending_hops:
                        break
                    hop_p = pending_hops.pop(0)
                    if not _is_symlink_or_reparse(hop_p):
                        continue
                    raw_parent_cmp = Path(os.path.normcase(str(hop_p.parent)))
                    raw_parent = hop_p.parent.resolve(strict=False)
                    parent_cmp = Path(os.path.normcase(str(raw_parent)))
                    try:
                        norm_link = _normalize_win_readlink_target(os.readlink(hop_p))
                    except OSError as exc:
                        raise PermissionError(
                            f"Unsafe MCP path rejected: cannot inspect symlink/reparse point '{hop_p}': {exc}"
                        ) from exc
                    if _is_unc_path(norm_link) or _is_drive_relative_or_colon_unsafe(norm_link):
                        raise PermissionError(f"Unsafe MCP path rejected: symlink target '{norm_link}' is unsafe.")
                    link_t = Path(norm_link)
                    if not link_t.is_absolute():
                        link_t = hop_p.parent / link_t
                    link_res = link_t.resolve(strict=False)
                    if _is_unc_path(str(link_res)) or _is_drive_relative_or_colon_unsafe(str(link_res)):
                        raise PermissionError(f"Unsafe MCP path rejected: symlink target '{link_res}' is unsafe.")
                    res_cmp = Path(os.path.normcase(str(link_res)))
                    if res_cmp != parent_cmp and not res_cmp.is_relative_to(parent_cmp):
                        raise PermissionError(f"Unsafe MCP path rejected: symlink '{raw_str}' escapes parent directory.")
                    cand_hops = _collect_intermediate_reparse_hops(link_t, raw_parent_cmp, seen_hops)
                    if link_res != link_t:
                        cand_hops.extend(_collect_intermediate_reparse_hops(link_res, parent_cmp, seen_hops))
                    for ch_p in cand_hops:
                        ch_key = os.path.normcase(str(ch_p))
                        if ch_key not in seen_hops:
                            seen_hops.add(ch_key)
                            pending_hops.append(ch_p)
                if pending_hops:
                    raise PermissionError(
                        f"Unsafe MCP path rejected: symlink chain '{raw_str}' exceeded max resolution depth."
                    )
            except PermissionError:
                raise
            except OSError as exc:
                raise PermissionError(
                    f"Unsafe MCP path rejected: symlink/reparse inspection failed for '{raw_str}': {exc}"
                ) from exc
            cur_anc = cur_anc.parent
        resolved = cand_raw.resolve(strict=False)
        res_str = str(resolved)
        if _is_unc_path(res_str) or _is_drive_relative_or_colon_unsafe(res_str):
            raise PermissionError(f"Unsafe resolved MCP path rejected: '{res_str}'.")
        self._check_sensitive_host_path(raw_str, res_str, label="MCP path")
        if not allow_directory and resolved.exists() and resolved.is_dir():
            raise PermissionError(f"Directory target '{raw_str}' forbidden.")
        if not allow_nonexistent and not resolved.exists():
            raise ValueError(f"Target path does not exist: {resolved}")
        return res_str

    def _validate_mcp_output_dir(
        self,
        raw_path: Any,
        *,
        workspace_root: Optional[Union[str, Path]] = None,
        enforce_explicit_ws: Optional[bool] = None,
        allow_directory: bool = True,
    ) -> str:
        """
        Validates report output_dir / archive_path:
        - When workspace_root was explicitly supplied (`TerminatorMCPServer(..., workspace_root=...)`
          or `args["workspace_root"]`), fails closed with `PermissionError` for any path outside it.
        - Otherwise (when workspace_root is None, env-inherited, or repo-inferred), allows paths inside
          `workspace_root` as well as designated report subdirectories (`reports`, `out`, `runs`, ...)
          and strict `%TEMP%` subdirectories, while always rejecting traversal, UNC/ADS/NUL,
          symlink/junction escapes, and sensitive host directories.
        """
        from engine.execution_policy import ExecutionPolicy

        eff_ws = workspace_root if workspace_root is not None else self.workspace_root
        explicit_ws = (
            bool(enforce_explicit_ws)
            if enforce_explicit_ws is not None
            else bool(getattr(self, "_explicit_init_workspace_root", False))
        )
        if isinstance(raw_path, (str, os.PathLike)):
            self._check_sensitive_host_path(os.fspath(raw_path), None, label="MCP output_dir")
        if eff_ws is not None:
            ok_ws, detail_ws = ExecutionPolicy.get_instance().validate_file_path(
                raw_path,
                workspace_root=eff_ws,
                allow_directory=allow_directory,
                allow_nonexistent=True,
            )
            if ok_ws:
                self._check_sensitive_host_path(
                    os.fspath(raw_path) if isinstance(raw_path, (str, os.PathLike)) else str(raw_path),
                    detail_ws,
                    label="MCP output_dir",
                )
                return detail_ws
            if explicit_ws:
                raise PermissionError(
                    f"Unsafe MCP output path rejected outside workspace_root '{eff_ws}': {detail_ws}"
                )

        safe_res = self._validate_mcp_scan_path(
            raw_path,
            workspace_root=None,
            allow_directory=allow_directory,
            allow_nonexistent=True,
            enforce_workspace_root=False,
        )

        resolved_out = Path(safe_res).resolve(strict=False)
        self._check_sensitive_host_path(
            os.fspath(raw_path) if isinstance(raw_path, (str, os.PathLike)) else str(raw_path),
            str(resolved_out),
            label="MCP output_dir",
        )
        out_cmp = Path(os.path.normcase(str(resolved_out)))
        temp_root = Path(os.path.normcase(str(Path(tempfile.gettempdir()).resolve(strict=False))))
        if out_cmp != temp_root and out_cmp.is_relative_to(temp_root):
            return safe_res

        rfchunt_root = Path(__file__).resolve().parent
        if os.environ.get("PYTEST_CURRENT_TEST"):
            for pytest_temp_cand in (rfchunt_root / ".pytest_temp", rfchunt_root.parent / ".pytest_temp"):
                pytest_temp_root = Path(os.path.normcase(str(pytest_temp_cand.resolve(strict=False))))
                if out_cmp != pytest_temp_root and out_cmp.is_relative_to(pytest_temp_root):
                    return safe_res

        for allowed_sub in ExecutionPolicy.ALLOWED_WRITE_SUBDIRS:
            allowed_dir = Path(os.path.normcase(str((rfchunt_root / allowed_sub).resolve(strict=False))))
            if out_cmp == allowed_dir or out_cmp.is_relative_to(allowed_dir):
                return safe_res

        raise PermissionError(
            f"MCP output_dir rejected outside workspace_root and designated report/temp directories: '{raw_path}'"
        )

    def close(self) -> None:
        """Closes managed background autohunt daemon, internal HTTP client, and database handle cleanly."""
        daemon = None
        if hasattr(self, "_autohunt_lock"):
            with self._autohunt_lock:
                daemon = getattr(self, "_autohunt_daemon", None)
                self._autohunt_daemon = None
                self._autohunt_output_dir = ""
        if daemon is not None:
            try:
                daemon.stop(timeout=3.0)
            except Exception:
                pass
        if hasattr(self, "fetcher") and self.fetcher is not None and hasattr(self.fetcher, "client"):
            try:
                self.fetcher.client.close()
            except Exception:
                pass
        if hasattr(self, "db") and self.db is not None:
            self.db.close()

    def __enter__(self) -> "TerminatorMCPServer":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def handle_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(request, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
            }
        method = request.get("method")
        msg_id = request.get("id")
        raw_params = request.get("params")
        if raw_params is None:
            params: Dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
            }

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {
                        "name": "http-terminator-mcp",
                        "version": "1.0.0",
                    },
                    "capabilities": {
                        "tools": {},
                    },
                },
            }

        elif method == "ping":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {},
            }

        elif method == "notifications/initialized" or (isinstance(method, str) and method.startswith("notifications/")):
            return {}

        elif method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": self._get_tool_definitions(),
                },
            }

        elif method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            try:
                if not isinstance(tool_name, str) or not tool_name.strip():
                    raise ValueError("Tool 'name' must be a non-empty string.")
                if not isinstance(arguments, dict):
                    raise ValueError("Tool 'arguments' must be a JSON object.")
                with _suppress_stdout_to_stderr():
                    with TargetAuthorizationGate.mcp_request_scope(
                        authorized_request=(arguments.get("authorized") is True)
                    ):
                        res = self._execute_tool(tool_name, arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                    },
                }
            except PermissionError as pe:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32001,
                        "message": f"Authorization error: {pe}",
                    },
                }
            except ValueError as ve:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32602,
                        "message": f"Invalid parameter: {ve}",
                    },
                }
            except RuntimeError as re:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32029,
                        "message": f"Rate limit or runtime constraint: {re}",
                    },
                }
            except Exception as e:
                # Sanitize technical traceback and prevent leaking internal implementation
                sys.stderr.write(f"[MCP-ERROR] Internal exception in {tool_name}: {e}\n")
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32000,
                        "message": "Internal request processing error. Diagnostics logged to secure server console.",
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method {method} not found"},
        }

    def _get_tool_definitions(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "run_continuous_hunt",
                "description": "Continuously fetches successive RFCs from the RFC Editor index, chunks into micro-inspiration fragments, generates probes using local Google Gemma / ModelFusion (at zero cost 24/7), permutes, and evaluates until a breakthrough desync flaw or anomaly is discovered.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_host": {"type": "string", "default": "127.0.0.1"},
                        "target_port": {"type": "integer", "default": 8080},
                        "use_tls": {"type": "boolean", "default": False},
                        "model": {"type": "string", "default": "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"},
                        "use_fusion": {"type": "boolean", "default": True},
                        "max_rfcs": {"type": "integer", "default": 10},
                        "stop_on_first_flaw": {"type": "boolean", "default": True},
                        "supervisor_token": {"type": "string", "description": "Mandatory supervisor approval token for heavy research hunts"},
                    },
                },
            },
            {
                "name": "fetch_rfc",
                "description": "Fetches a protocol RFC by number or scans the RFC Editor index for the most recent specifications.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "rfc_number": {"type": "integer", "description": "e.g. 9112 or 8446"},
                        "discover_recent": {"type": "integer", "description": "Number of recent RFCs to discover"},
                    },
                },
            },
            {
                "name": "chunk_and_inspire",
                "description": "Slices an RFC document or text into 1-2 sentence micro-inspiration fragments, stripping headers and filtering for operative keywords.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "rfc_text": {"type": "string"},
                        "sentences_per_chunk": {"type": "integer", "default": 2},
                    },
                    "required": ["rfc_text"],
                },
            },
            {
                "name": "generate_probes",
                "description": "Generates novel raw HTTP candidate probes from a micro-inspiration fragment using 100% local refusal-free abliterated ModelFusion models (Abliterated Gemma-4-12B, Cisco Foundation-Sec-8B, GLM-4; no safety filtering) without buzzword contamination.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "rfc_fragment": {"type": "string"},
                        "model": {"type": "string", "default": "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"},
                        "use_fusion": {"type": "boolean", "default": True},
                    },
                    "required": ["rfc_fragment"],
                },
            },
            {
                "name": "evaluate_probe",
                "description": "Evaluates a raw HTTP probe using Connection A/B state contamination testing and scans for anomalies (text/binary blend, double HTML, inline headers).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "raw_request": {"type": "string"},
                        "target_host": {"type": "string", "default": "127.0.0.1"},
                        "target_port": {"type": "integer", "default": 8080},
                        "use_tls": {"type": "boolean", "default": False},
                    },
                    "required": ["raw_request"],
                },
            },
            {
                "name": "weaponize_dangling_byte",
                "description": "Executes autonomous Response Queue Poisoning (RQP) using the Dangling-Byte Technique (withholding 1 byte to eliminate front-end stacked response race conditions).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "base_trigger": {"type": "string"},
                        "target_host": {"type": "string", "default": "127.0.0.1"},
                        "target_port": {"type": "integer", "default": 8080},
                        "use_tls": {"type": "boolean", "default": False},
                        "supervisor_token": {"type": "string", "description": "Mandatory supervisor approval token for RQP weaponization"},
                    },
                    "required": ["base_trigger"],
                },
            },
            {
                "name": "cascade_extrapolate",
                "description": "Feeds an observed flaw into the Discovery Cascade loop ('You are not thinking big enough') to extrapolate Shared-Parser Confusion, Range Cache Poisoning, and Status-Line Injection.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "details": {"type": "string"},
                        "rationale": {"type": "string"},
                        "rfc_fragment": {"type": "string"},
                        "raw_evidence": {"type": "string"},
                        "model": {"type": "string", "default": "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"},
                    },
                    "required": ["details", "rationale"],
                },
            },
            {
                "name": "get_database_stats",
                "description": "Retrieves real-time counts of ingested RFCs, micro-fragments, generated probes, confirmed vulnerabilities, and anomaly detections.",
                "inputSchema": {"type": "object"},
            },
            {
                "name": "raptor_status",
                "description": "[RAPTOR Framework Integration by Gadi Evron, Daniel Cuthbert & Halvar Flake] Verifies Docker container readiness (danielcuthbert/raptor:latest), RAPTOR status, and local Ollama security models.",
                "inputSchema": {"type": "object"},
            },
            {
                "name": "raptor_describe_target",
                "description": "[RAPTOR Framework Integration by Gadi Evron, Daniel Cuthbert & Halvar Flake] Profiles a local codebase repository: language distribution, lines of code, build systems, and attack surface.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for target_path)"},
                        "target_path": {"type": "string", "description": "Absolute path to repository on host"},
                    },
                },
            },
            {
                "name": "raptor_scan_project",
                "description": "[RAPTOR Framework Integration by Gadi Evron, Daniel Cuthbert & Halvar Flake] Executes autonomous source code security analysis (Semgrep, Coccinelle, CodeQL, LLM exploitability triage, crypto/PQC readiness, and SCA). Automatically ingests SARIF findings into terminator.db.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for target_path)"},
                        "target_path": {"type": "string", "description": "Absolute path to repository on host"},
                        "mode": {"type": "string", "enum": ["scan", "agentic", "crypto", "sca"], "default": "scan"},
                        "model": {"type": "string", "default": "fenkohq/foundation-sec-8b:latest"},
                        "policy_groups": {"type": "string", "default": ""},
                        "include_codeql": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "raptor_list_findings",
                "description": "[RAPTOR Framework Integration by Gadi Evron, Daniel Cuthbert & Halvar Flake] Lists and summarizes SARIF vulnerability findings from previous RAPTOR scans in out/.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "max_items": {"type": "integer", "default": 50},
                    },
                },
            },
            {
                "name": "run_all_scans",
                "description": "[Unified --all Multi-Scanner + Google Mantis] Runs ALL integrated security scanners (Google Mantis, haasonsaas/aiscan, ARTEX Dual-Graph, RAPTOR SAST/PQC/SCA + web DAST, Prompt Smuggling, Protocol Ruler & TLS/HTTP framing) against --repo/--path and/or remote --host with mandatory ModelFusion and Abliterated models.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local code folder or repository path to audit (alias for repo)"},
                        "repo": {"type": "string", "description": "Repository directory path to audit"},
                        "path": {"type": "string", "description": "Specific file or folder path to audit"},
                        "host": {"type": "string", "description": "Optional remote hostname or URL to review (e.g. target.example.com)"},
                        "port": {"type": "integer", "description": "Target port for remote --host audit (defaults to 443 for HTTPS / 80 for HTTP)"},
                        "tls": {"type": "boolean", "description": "Enable TLS/HTTPS inspection for remote --host"},
                        "authorized": {"type": "boolean", "default": False, "description": "Explicit authorization flag for public/remote host (SSRF checks always enforced)"},
                        "depth": {"type": "integer", "default": 30, "description": "Mantis audit depth (1..100)"},
                        "mantis_mode": {
                            "type": "string",
                            "enum": ["full", "fast", "threat-model", "scan", "reproduce", "patch"],
                            "default": "full",
                        },
                        "use_fusion": {"type": "boolean", "default": True, "description": "Enable multi-model LLM fusion (set false on CPU-only hosts for fast deterministic scan)."},
                        "artex_rounds": {"type": "integer", "default": 1, "minimum": 0},
                        "artex_url": {"type": "string", "description": "Optional headless BaaRai/ARTEX REST+SSE server URL (e.g. http://127.0.0.1:8787)"},
                        "artex_token": {"type": "string", "description": "Optional Bearer JWT token for headless ARTEX REST API"},
                        "artex_proxy": {"type": "string", "description": "Optional ARTEX recording MITM proxy URL (e.g. http://127.0.0.1:8788)"},
                        "artex_noise_profile": {"type": "string", "enum": ["off", "quiet", "balanced", "aggressive"], "default": "off"},
                        "artex_llm_profiles": {"type": "array", "items": {"type": "string"}, "description": "Ordered LLM profile IDs for ARTEX worker rotation"},
                        "artex_llm_rotate": {"type": "boolean", "default": False},
                        "artex_wait_sse": {"type": "boolean", "default": False},
                        "artex_budget_turns": {"type": "integer", "default": 0},
                        "artex_retest": {"type": "boolean", "default": False},
                        "output_dir": {"type": "string", "default": "reports"},
                        "enable_external_scanners": {"type": "boolean", "default": False},
                        "httpx_scan": {"type": "boolean"},
                        "katana_scan": {"type": "boolean"},
                        "nuclei_scan": {"type": "boolean"},
                        "nuclei_tags": {"type": "array", "items": {"type": "string"}},
                        "scanner_isolation": {"type": "string", "enum": ["host", "docker"], "default": "host"},
                        "docker_image": {"type": "string"},
                        "docker_network": {"type": "string", "enum": ["bridge", "none"]},
                        "artex_live": {"type": "boolean"},
                        "artex_multiturn": {"type": "boolean", "default": False},
                        "artex_intent_turns": {"type": "integer", "default": 0},
                        "artex_intent_tokens": {"type": "integer", "default": 0},
                        "approval_mode": {"type": "string", "enum": ["policy", "deny"], "default": "policy"},
                        "enable_ensemble": {"type": "boolean", "default": True, "description": "Run the free OSS zero-skip security ensemble (Trivy, TruffleHog --no-verification, Infisical CLI, Semgrep OSS, SkillSpector, Cloudflare Coverage Ledger, Compliance Control Mapper)"},
                        "ensemble_tools": {"type": "array", "items": {"type": "string"}, "description": "Optional subset of free ensemble tools"},
                        "enable_diff_review": {"type": "boolean", "default": False, "description": "Opt-in free local-Ollama git diff security review"},
                        "enable_compliance_map": {"type": "boolean", "default": True, "description": "Export SOC2/ISO27001/HIPAA/GDPR compliance evidence JSON"},
                        "enable_pqc_cbom": {"type": "boolean", "default": True, "description": "Run Module 24 Quantum-Ready CBOM (CycloneDX 1.6) & Hybrid PQC Scanner (Python AST + Semgrep Crypto AST + X.509 + IBM CBOMkit/PQShield + Live TLS 1.3 ML-KEM probe)"},
                        "panel_models": {"type": "array", "items": {"type": "string"}, "description": "Optional N-model panel for ModelFusion voting"},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "general", "description": "Scan gating profile: 'general' (default, zero HackerOne bounty gates) or 'hackerone' (enforces all 5 HackerOne gates + HIGH/CRITICAL floor + pre-hunt email RL ingestion)"},
                        "program_meta": {"type": "object", "description": "Optional HackerOne program metadata (used when scan_profile='hackerone')"},
                        "policy_text": {"type": "string", "description": "Optional HackerOne program RoE/policy text (used when scan_profile='hackerone')"},
                        "kitesurf_cdp_url": {"type": "string", "description": "Optional Kitesurf CDP WebSocket/HTTP endpoint for stateless JS-rendered crawl"},
                        "har_path": {"type": "string", "description": "Optional existing HAR 1.2 file path to threat-hunt"},
                        "har_output_path": {"type": "string", "description": "Optional output path for captured HAR 1.2 archive"},
                        "enable_har_hunt": {"type": "boolean", "default": True, "description": "Run HarThreatHunter on captured/supplied HAR archives"},

                        "enable_pe_audit": {"type": "boolean", "default": True, "description": "Run PE & .NET Code Integrity Anomaly Auditor during --all"},
                        "pe_include_host_audit": {"type": "boolean", "default": False, "description": "Include Windows KB5127694 and VirtualBox 7.2.18+ host patch audit during --all"},
                        "pe_include_yara": {"type": "boolean", "default": True, "description": "Evaluate defensive PE/.NET YARA rules during --all"},
                        "hybrid": {"type": "boolean", "default": False, "description": "Enable unified --hybrid local codebase + live remote mode (auto-enables ARTEX multi-turn, strict POE=3, live retester, embedded MITM proxy, REA static+live drift, GHSA/CSV/encrypted .rfca archive)"},
                        "export_archive": {"type": "boolean", "default": False, "description": "Export AES-256-GCM encrypted .rfca task archive with SHA-256 verification"},
                        "archive_key_file": {"type": "string", "description": "Optional encryption key file path for encrypted .rfca archive (confined to workspace_root)"},
                        "enable_stride": {"type": "boolean", "description": "Enable/force Module 26 STRIDE threat modeling (default: auto-generate when repo has no threat model)"},
                        "stride_diagrams": {"type": "array", "items": {"type": "string"}, "description": "Optional architecture diagram paths to ingest into STRIDE analysis"},
                        "stride_write_repo": {"type": "boolean", "default": False, "description": "Also write generated THREAT_MODEL.md into target repository root"},
                        "enable_money_toolkit": {"type": "boolean", "default": False, "description": "Enable M7 8-tool money-making bug bounty toolkit on authorized remote hosts"},
                        "money_tools": {"type": "array", "items": {"type": "string"}, "description": "Optional subset of M7 toolkit adapter names"},
                        "zap_intensity": {"type": "string", "enum": ["baseline", "passive", "full", "intense"], "default": "intense"},
                        "enable_exhaustive_local": {"type": "boolean", "default": True, "description": "Run exhaustive passive/offline local engines (Zizmor, Actionlint, GHA Agent, WebLLM+ATLAS, Mobile/MobSF, API/JWT/SD-JWT, AI Infra Guard, Parity Auditor, Physics Code Field, JS Bundle Analyzer)"},
                        "enable_codex_review": {"type": "boolean", "default": False, "description": "Opt-in OpenAI Codex / OpenAI-compatible security review adapter"},
                        "enable_strix": {"type": "boolean", "default": False, "description": "Opt-in resource-gated Strix agent (requires Docker + >=12GB RAM + >=4GB free RAM + >=4 CPUs + >=10GB free disk)"},
                        "strix_mode": {"type": "string", "enum": ["quick", "standard", "deep"], "default": "quick"},
                        "enable_cyberstrike_ai": {"type": "boolean", "default": True, "description": "Enable defensive read-only CyberStrikeAI (Sycun/CyberStrikeAI) bridge, config/recipe auditor & full-clone auto-provisioning (zero C2/webshell)"},
                        "cyberstrike_url": {"type": "string", "description": "Optional loopback or authorized CyberStrikeAI base URL for strictly read-only GET /api/health + /api/vulnerabilities ingestion"},
                        "cyberstrike_token": {"type": "string", "description": "Optional Bearer token for read-only CyberStrikeAI API access"},
                        "cyberstrike_mode": {"type": "string", "enum": ["auto", "audit", "api"], "default": "auto"},
                        "enable_leangate_path_accuracy": {"type": "boolean", "default": True, "description": "Enable LeanGate mathematical explorable-path accuracy verifier (formal/lean4/ExplorablePathAccuracyInvariants.lean)"},
                        "max_duration_sec": {"type": "number", "description": "Optional cooperative scan time budget in seconds for ensemble and exhaustive local stages"},
                    },
                },
            },
            {
                "name": "run_ensemble_scan",
                "description": "[Intelligent Zero-Skip Free OSS Ensemble (--ensemble)] Runs all 100% free local OSS scanners (Trivy, TruffleHog --no-verification, Infisical CLI, Semgrep OSS, NVIDIA SkillSpector, Cloudflare Coverage Ledger, Comp-AI Compliance Control Mapper, M1 Semantic Boundaries, M4 GraphQL/JS-Delta, M5 Three-Engine PHI, M7 Money Toolkit) with mathematical zero-dropped-findings accounting proof.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local code folder or cloned repository path to audit (alias for repo)"},
                        "repo": {"type": "string", "description": "Repository or directory path to audit"},
                        "path": {"type": "string", "description": "Specific file or folder path to audit"},
                        "host": {"type": "string", "description": "Optional authorized remote target host/URL for M7 live adapters"},
                        "har_path": {"type": "string", "description": "Optional HAR 1.2 file path for Two-Account BOLA HAR replay"},
                        "ensemble_tools": {"type": "array", "items": {"type": "string"}, "description": "Optional subset of free ensemble tools"},
                        "disabled_tools": {"type": "array", "items": {"type": "string"}, "description": "Optional list of ensemble tool IDs to disable/skip"},
                        "max_duration_sec": {"type": "number", "description": "Optional cooperative scan time budget in seconds (defaults to 165.0 when embedded=true)"},
                        "enable_diff_review": {"type": "boolean", "default": False},
                        "enable_strix": {"type": "boolean", "default": False, "description": "Opt-in resource-gated Strix agent (requires Docker + >=12GB RAM + >=4GB free RAM + >=4 CPUs + >=10GB free disk)"},
                        "strix_mode": {"type": "string", "enum": ["quick", "standard", "deep"], "default": "quick"},
                        "enable_cyberstrike_ai": {"type": "boolean", "default": True, "description": "Enable defensive read-only CyberStrikeAI (Sycun/CyberStrikeAI) bridge, config/recipe auditor & full-clone auto-provisioning (zero C2/webshell)"},
                        "cyberstrike_url": {"type": "string", "description": "Optional loopback or authorized CyberStrikeAI base URL for strictly read-only GET /api/health + /api/vulnerabilities ingestion"},
                        "cyberstrike_token": {"type": "string", "description": "Optional Bearer token for read-only CyberStrikeAI API access"},
                        "cyberstrike_mode": {"type": "string", "enum": ["auto", "audit", "api"], "default": "auto"},
                        "enable_leangate_path_accuracy": {"type": "boolean", "default": True, "description": "Enable LeanGate mathematical explorable-path accuracy verifier (formal/lean4/ExplorablePathAccuracyInvariants.lean)"},
                        "enable_droid_llm_hunter": {"type": "boolean", "description": "Optional override for conditional Droid-LLM-Hunter Android APK/Manifest scanning (omitted = auto-conditional on Android targets)"},
                        "apk_path": {"type": "string", "description": "Optional explicit path to an Android .apk/.xapk/.apks/.aab file"},
                        "android_package": {"type": "string", "description": "Optional Android package name to pull from an authorized USB ADB device"},
                        "authorized": {"type": "boolean", "default": False},
                        "enable_money_toolkit": {"type": "boolean", "default": False},
                        "money_tools": {"type": "array", "items": {"type": "string"}},
                        "zap_intensity": {"type": "string", "enum": ["baseline", "passive", "full", "intense"], "default": "intense"},
                        "enable_compliance_map": {"type": "boolean", "default": True},
                        "embedded": {"type": "boolean", "default": False, "description": "Use zero-subprocess embedded Python fallback adapters instead of slow external CLI binaries."},
                        "enable_llm_verify": {"type": "boolean", "default": True, "description": "Enable optional LLM verification passes inside ensemble adapters."},
                        "enable_codeql": {"type": "boolean", "default": True, "description": "Enable native CodeQL adapter when installed."},
                        "output_dir": {"type": "string", "default": "reports"},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "general", "description": "Scan gating profile: 'general' (default) or 'hackerone'"},
                        "program_meta": {"type": "object", "description": "Optional HackerOne program metadata"},
                        "policy_text": {"type": "string", "description": "Optional HackerOne program RoE/policy text"},
                    },
                },
            },
            {
                "name": "run_formal_verification",
                "description": "[Z3 SMT + Lean 4 Formal Verification] Runs automated Z3 SMT constraint proofs (RBAC, RFC 9112 framing, numeric bounds, SSRF CIDR bitvectors, meet-semilattice) and machine-checked Lean 4 proofs (`formal/lean4/*.lean` + target obligations).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local code folder or repository path to verify"},
                        "repo": {"type": "string"},
                        "path": {"type": "string"},
                        "output_dir": {"type": "string", "default": "reports"},
                    },
                },
            },
            {
                "name": "run_multi_prover_validation",
                "description": (
                    "[Multi-Prover Formal Verification Suite] Validates a security or protocol finding across "
                    "Lean 4 ecosystem (SciLean/mathlib), Rocq + MathComp, Isabelle/HOL, F* + HACL*, Dafny, "
                    "Verus, Kani, and Aeneas + Charon, or reports multi-prover availability status."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "finding": {
                            "type": "object",
                            "default": {},
                            "description": "Finding dictionary to formally validate",
                        },
                        "repo_path": {
                            "type": "string",
                            "default": "",
                            "description": "Optional repository path for context/source resolution",
                        },
                        "provers": {
                            "type": "array",
                            "items": {
                                "type": "string",
                                "enum": [
                                    "lean4_ecosystem",
                                    "rocq_mathcomp",
                                    "isabelle_hol",
                                    "fstar_hacl",
                                    "dafny",
                                    "verus",
                                    "kani",
                                    "aeneas_charon",
                                ],
                            },
                            "description": "Optional explicit subset of formal provers to execute",
                        },
                        "status_only": {
                            "type": "boolean",
                            "default": False,
                            "description": "If true, report multi-prover installation and readiness status without running proofs",
                        },
                    },
                },
            },
            {
                "name": "run_formal_diff_fuzzer",
                "description": (
                    "[Formal-Spec Differential Fuzzer] Generates spec-rejected inputs from formal oracles "
                    "(Lean 4 strictRfc9112, Z3+AFP JWT/OIDC, F*/HACL* crypto bounds, Dafny/Lean 4 path confinement) "
                    "and replays them against local targets or loopback endpoints."
                ),
                "inputSchema": {
                    "type": "object",
                    "required": ["target_path"],
                    "properties": {
                        "target_path": {
                            "type": "string",
                            "description": "Local repository/file path or loopback URL to fuzz (remote hosts blocked unless authorized=True)",
                        },
                        "suite": {
                            "type": "string",
                            "default": "all",
                            "enum": [
                                "all",
                                "rfc9112_http_framing",
                                "jwt_oidc_protocol",
                                "crypto_hacl_bounds",
                                "path_uri_normalization",
                            ],
                            "description": "Differential oracle suite to execute",
                        },
                        "verify_patch_delta": {
                            "type": "boolean",
                            "default": False,
                            "description": "If true, certify discrepancies with PatchDeltaReproducerVerifier in an isolated temp workspace",
                        },
                        "authorized": {
                            "type": "boolean",
                            "default": False,
                            "description": "Must be true to allow non-loopback remote targets",
                        },
                    },
                },
            },
            {
                "name": "run_formal_signal_shield",
                "description": (
                    "[Formal Signal Shield] Runs prover-backed false-positive suppression & anti-cheat verification "
                    "over candidate findings (accepts JSON string or path to JSON file)."
                ),
                "inputSchema": {
                    "type": "object",
                    "required": ["findings_json"],
                    "properties": {
                        "findings_json": {
                            "type": "string",
                            "description": "JSON string (list or {'findings': [...]}) or path to a JSON file of candidate findings",
                        },
                        "repo_root": {
                            "type": "string",
                            "default": "",
                            "description": "Optional repository root path for source slice & guard checks",
                        },
                        "run_live_prover": {
                            "type": "boolean",
                            "default": True,
                            "description": "Whether to invoke live formal provers when cached prover results are absent",
                        },
                        "audit_output_path": {
                            "type": "string",
                            "default": "",
                            "description": "Optional file path to write Signal Shield audit telemetry JSON",
                        },
                    },
                },
            },
            {
                "name": "run_stride_threat_model",
                "description": "[Dynamic Per-Component STRIDE, MITRE ATT&CK, Zero Trust & Attack Trees] Generates component-grounded STRIDE scenarios, MITRE ATT&CK mappings, Zero Trust recommendations, Security Requirements, Attack Trees, SVG/Mermaid diagrams, and 5-section Markdown/HTML/JSON reports.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local code folder or repository path to threat-model"},
                        "repo": {"type": "string"},
                        "path": {"type": "string"},
                        "output_dir": {"type": "string", "default": "reports"},
                    },
                },
            },
            {
                "name": "run_pqc_cbom_scan",
                "description": "[Module 24: Quantum-Ready CBOM & Hybrid PQC Scanner] Generates a CycloneDX 1.6 Cryptography Bill of Materials (cbom.cdx.json), runs Python AST + custom Semgrep cryptographic AST rules + X.509 certificate horizon checks + native IBM Quantum Safe/CBOMkit & PQShield wrappers + live RFC 8446 / FIPS 203 TLS 1.3 ML-KEM hybrid key-exchange wire probing, and correlates static-vs.-live PQC drift.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local code folder or repository path to inspect (alias for repo)"},
                        "repo": {"type": "string", "description": "Repository directory path to inspect"},
                        "path": {"type": "string", "description": "Specific file or folder path to inspect"},
                        "host": {"type": "string", "description": "Optional live TLS host to probe for NIST FIPS 203 hybrid key exchange (X25519MLKEM768) & X.509 cert horizon"},
                        "port": {"type": "integer", "default": 443, "description": "Target TLS port (default: 443)"},
                        "authorized": {"type": "boolean", "default": False, "description": "Explicit authorization flag for live non-loopback TLS hosts (SSRF/metadata blocks always enforced)"},
                        "enable_semgrep_crypto": {"type": "boolean", "default": True, "description": "Run custom multi-language Semgrep cryptographic AST rules"},
                        "enable_live_tls": {"type": "boolean", "default": True, "description": "Probe live TLS handshake key-exchange when host is provided"},
                        "enable_external_cbom": {"type": "boolean", "default": True, "description": "Auto-discover native IBM Quantum Safe/CBOMkit & PQShield CLIs if installed"},
                        "max_duration_sec": {"type": "number", "default": 35.0, "description": "Optional cooperative scan time budget in seconds (defaults to 35.0)"},
                        "output_dir": {"type": "string", "default": "reports"},
                    },
                },
            },
            {
                "name": "mantis_scan_all",
                "description": "[Alias for run_all_scans] Runs all RFCHunt + Google Mantis scanners against repo/path and/or remote host with mandatory ModelFusion + Abliterated models.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local code folder or repository path to audit (alias for repo)"},
                        "repo": {"type": "string"},
                        "path": {"type": "string"},
                        "host": {"type": "string"},
                        "port": {"type": "integer"},
                        "tls": {"type": "boolean"},
                        "authorized": {"type": "boolean", "default": False},
                        "depth": {"type": "integer", "default": 30},
                        "mantis_mode": {
                            "type": "string",
                            "enum": ["full", "fast", "threat-model", "scan", "reproduce", "patch"],
                            "default": "full",
                        },
                        "use_fusion": {"type": "boolean", "default": True, "description": "Enable multi-model LLM fusion (set false on CPU-only hosts for fast deterministic scan)."},
                        "artex_rounds": {"type": "integer", "default": 1, "minimum": 0},
                        "artex_url": {"type": "string"},
                        "artex_token": {"type": "string"},
                        "artex_proxy": {"type": "string"},
                        "artex_noise_profile": {"type": "string", "enum": ["off", "quiet", "balanced", "aggressive"], "default": "off"},
                        "artex_llm_profiles": {"type": "array", "items": {"type": "string"}},
                        "artex_llm_rotate": {"type": "boolean", "default": False},
                        "artex_wait_sse": {"type": "boolean", "default": False},
                        "artex_budget_turns": {"type": "integer", "default": 0},
                        "artex_retest": {"type": "boolean", "default": False},
                        "output_dir": {"type": "string", "default": "reports"},
                        "enable_external_scanners": {"type": "boolean", "default": False},
                        "httpx_scan": {"type": "boolean"},
                        "katana_scan": {"type": "boolean"},
                        "nuclei_scan": {"type": "boolean"},
                        "nuclei_tags": {"type": "array", "items": {"type": "string"}},
                        "scanner_isolation": {"type": "string", "enum": ["host", "docker"], "default": "host"},
                        "docker_image": {"type": "string"},
                        "docker_network": {"type": "string", "enum": ["bridge", "none"]},
                        "artex_live": {"type": "boolean"},
                        "artex_multiturn": {"type": "boolean", "default": False},
                        "artex_intent_turns": {"type": "integer", "default": 0},
                        "artex_intent_tokens": {"type": "integer", "default": 0},
                        "approval_mode": {"type": "string", "enum": ["policy", "deny"], "default": "policy"},
                        "enable_ensemble": {"type": "boolean", "default": True, "description": "Run the free OSS zero-skip security ensemble (Trivy, TruffleHog --no-verification, Infisical CLI, Semgrep OSS, SkillSpector, Cloudflare Coverage Ledger, Compliance Control Mapper)"},
                        "ensemble_tools": {"type": "array", "items": {"type": "string"}, "description": "Optional subset of free ensemble tools"},
                        "enable_diff_review": {"type": "boolean", "default": False, "description": "Opt-in free local-Ollama git diff security review"},
                        "enable_compliance_map": {"type": "boolean", "default": True, "description": "Export SOC2/ISO27001/HIPAA/GDPR compliance evidence JSON"},
                        "enable_pqc_cbom": {"type": "boolean", "default": True, "description": "Run Module 24 Quantum-Ready CBOM (CycloneDX 1.6) & Hybrid PQC Scanner (Python AST + Semgrep Crypto AST + X.509 + IBM CBOMkit/PQShield + Live TLS 1.3 ML-KEM probe)"},
                        "panel_models": {"type": "array", "items": {"type": "string"}, "description": "Optional N-model panel for ModelFusion voting"},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "general", "description": "Scan gating profile: 'general' (default) or 'hackerone'"},
                        "program_meta": {"type": "object", "description": "Optional HackerOne program metadata"},
                        "policy_text": {"type": "string", "description": "Optional HackerOne program RoE/policy text"},
                        "enable_pe_audit": {"type": "boolean", "default": True},
                        "pe_include_host_audit": {"type": "boolean", "default": False},
                        "pe_include_yara": {"type": "boolean", "default": True},
                        "hybrid": {"type": "boolean", "default": False},
                        "export_archive": {"type": "boolean", "default": False},
                        "archive_key_file": {"type": "string"},
                        "enable_stride": {"type": "boolean"},
                        "stride_diagrams": {"type": "array", "items": {"type": "string"}},
                        "stride_write_repo": {"type": "boolean", "default": False},
                        "enable_exhaustive_local": {"type": "boolean", "default": True, "description": "Run exhaustive passive/offline local engines (Zizmor, Actionlint, GHA Agent, WebLLM+ATLAS, Mobile/MobSF, API/JWT/SD-JWT, AI Infra Guard, Parity Auditor, Physics Code Field, JS Bundle Analyzer)"},
                        "enable_codex_review": {"type": "boolean", "default": False, "description": "Opt-in OpenAI Codex / OpenAI-compatible security review adapter"},
                        "enable_strix": {"type": "boolean", "default": False, "description": "Opt-in resource-gated Strix agent (requires Docker + >=12GB RAM + >=4GB free RAM + >=4 CPUs + >=10GB free disk)"},
                        "strix_mode": {"type": "string", "enum": ["quick", "standard", "deep"], "default": "quick"},
                        "enable_cyberstrike_ai": {"type": "boolean", "default": True, "description": "Enable defensive read-only CyberStrikeAI (Sycun/CyberStrikeAI) bridge, config/recipe auditor & full-clone auto-provisioning (zero C2/webshell)"},
                        "cyberstrike_url": {"type": "string", "description": "Optional loopback or authorized CyberStrikeAI base URL for strictly read-only GET /api/health + /api/vulnerabilities ingestion"},
                        "cyberstrike_token": {"type": "string", "description": "Optional Bearer token for read-only CyberStrikeAI API access"},
                        "cyberstrike_mode": {"type": "string", "enum": ["auto", "audit", "api"], "default": "auto"},
                        "enable_leangate_path_accuracy": {"type": "boolean", "default": True, "description": "Enable LeanGate mathematical explorable-path accuracy verifier (formal/lean4/ExplorablePathAccuracyInvariants.lean)"},
                        "max_duration_sec": {"type": "number", "description": "Optional cooperative scan time budget in seconds for ensemble and exhaustive local stages"},
                    },
                },
            },
            {
                "name": "artex_run_attack_chain",
                "description": "[Module 17: BaaRai/ARTEX Dual-Graph Attack Chainer] Runs durable multi-step attack chaining (1-hop to 4-hop) with PlannerTodolist prerequisite gating, shared worker execution traces, POE verification, and optional headless ARTEX REST+SSE sync.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string", "default": "127.0.0.1"},
                        "port": {"type": "integer", "default": 8080},
                        "use_tls": {"type": "boolean", "default": False},
                        "authorized": {"type": "boolean", "default": False},
                        "endpoints": {"type": "array", "items": {"type": "string"}},
                        "ai_sinks": {"type": "array", "items": {"type": "string"}},
                        "findings": {"type": "array", "items": {"type": "object"}},
                        "hydrate_db": {"type": "boolean", "default": True},
                        "rounds": {"type": "integer", "default": 2},
                        "noise_profile": {"type": "string", "enum": ["off", "quiet", "balanced", "aggressive"], "default": "off"},
                        "budget_turns": {"type": "integer", "default": 0},
                        "artex_url": {"type": "string"},
                        "artex_token": {"type": "string"},
                        "artex_proxy": {"type": "string"},
                        "artex_wait_sse": {"type": "boolean", "default": False},
                        "retest": {"type": "boolean", "default": False},
                        "multiturn": {"type": "boolean", "default": False},
                        "artex_multiturn": {"type": "boolean", "default": False},
                        "max_intent_turns": {"type": "integer", "default": 0},
                        "max_intent_tokens": {"type": "integer", "default": 0},
                        "use_fusion": {"type": "boolean", "default": True, "description": "Enable FusionArbiter LLM chaining (set false on CPU-only hosts for fast deterministic DB-hydrated chaining)."},
                        "approval_mode": {"type": "string", "enum": ["policy", "deny"], "default": "policy"},
                    },
                },
            },
            {
                "name": "artex_run_multiturn_worker",
                "description": "[Module 17: Bounded Multi-Turn ArtexWorker] Executes a bounded adaptive multi-turn tool loop (hypothesis -> probe -> trace -> refine) over typed JSON tools with RunBudgetLedger, ApprovalGate, and UntrustedOutputBoundary.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string", "default": "127.0.0.1"},
                        "port": {"type": "integer", "default": 8080},
                        "use_tls": {"type": "boolean", "default": False},
                        "authorized": {"type": "boolean", "default": False},
                        "target_route": {"type": "string", "default": "/"},
                        "attack_type": {"type": "string", "default": "AUTH_BOUNDARY"},
                        "method": {"type": "string", "default": "GET"},
                        "max_intent_turns": {"type": "integer", "default": 4},
                        "max_turns": {"type": "integer"},
                        "max_intent_tokens": {"type": "integer", "default": 0},
                        "max_task_turns": {"type": "integer", "default": 0},
                        "max_task_tokens": {"type": "integer", "default": 0},
                        "noise_profile": {"type": "string", "enum": ["off", "quiet", "balanced", "aggressive"], "default": "off"},
                        "approval_mode": {"type": "string", "enum": ["policy", "deny"], "default": "policy"},
                        "approval_rules": {"type": "string"},
                        "strict_poe": {"type": "boolean", "default": False},
                        "auth_profile": {"type": "string"},
                        "endpoints": {"type": "array", "items": {"type": "string"}},
                        "ai_sinks": {"type": "array", "items": {"type": "string"}},
                        "findings": {"type": "array", "items": {"type": "object"}},
                        "task_id": {"type": "string"},
                        "worker_id": {"type": "string", "default": "artex-mcp-worker-1"},
                        "reports_dir": {"type": "string", "default": "reports"},
                        "artex_proxy": {"type": "string"},
                    },
                },
            },
            {
                "name": "external_httpx_discover",
                "description": "[Opt-In External Scanner] Runs ProjectDiscovery httpx probe discovery (disabled by default; enabled=True required) and populates AssetGraph.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string", "default": "127.0.0.1"},
                        "port": {"type": "integer"},
                        "use_tls": {"type": "boolean", "default": False},
                        "authorized": {"type": "boolean", "default": False},
                        "enabled": {"type": "boolean", "default": False},
                        "execution_mode": {"type": "string", "enum": ["host", "docker"], "default": "host"},
                        "docker_image": {"type": "string"},
                        "docker_network": {"type": "string", "enum": ["bridge", "none"]},
                        "binary_path": {"type": "string"},
                        "rate_limit": {"type": "integer"},
                        "timeout_sec": {"type": "number", "default": 120.0},
                        "threads": {"type": "integer"},
                        "noise_profile": {"type": "string", "enum": ["off", "quiet", "balanced", "aggressive"], "default": "off"},
                        "approval_mode": {"type": "string", "enum": ["policy", "deny"], "default": "policy"},
                        "approval_rules": {"type": "string"},
                        "extra_flags": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
            {
                "name": "external_katana_crawl",
                "description": "[Opt-In External Scanner] Runs ProjectDiscovery katana crawl (disabled by default; enabled=True required) to discover endpoints and JS routes into AssetGraph.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string", "default": "127.0.0.1"},
                        "port": {"type": "integer"},
                        "use_tls": {"type": "boolean", "default": False},
                        "authorized": {"type": "boolean", "default": False},
                        "enabled": {"type": "boolean", "default": False},
                        "execution_mode": {"type": "string", "enum": ["host", "docker"], "default": "host"},
                        "docker_image": {"type": "string"},
                        "docker_network": {"type": "string", "enum": ["bridge", "none"]},
                        "binary_path": {"type": "string"},
                        "rate_limit": {"type": "integer"},
                        "timeout_sec": {"type": "number", "default": 120.0},
                        "threads": {"type": "integer"},
                        "max_depth": {"type": "integer", "default": 2},
                        "crawl_duration_sec": {"type": "integer", "default": 30},
                        "js_crawl": {"type": "boolean", "default": True},
                        "noise_profile": {"type": "string", "enum": ["off", "quiet", "balanced", "aggressive"], "default": "off"},
                        "approval_mode": {"type": "string", "enum": ["policy", "deny"], "default": "policy"},
                        "approval_rules": {"type": "string"},
                        "extra_flags": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
            {
                "name": "external_nuclei_scan",
                "description": "[Opt-In External Scanner] Runs ProjectDiscovery nuclei -jsonl with strictly non-destructive tags (disabled by default; enabled=True required) and ingests findings into DualGraphAttackEngine.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string", "default": "127.0.0.1"},
                        "port": {"type": "integer"},
                        "use_tls": {"type": "boolean", "default": False},
                        "authorized": {"type": "boolean", "default": False},
                        "enabled": {"type": "boolean", "default": False},
                        "execution_mode": {"type": "string", "enum": ["host", "docker"], "default": "host"},
                        "docker_image": {"type": "string"},
                        "docker_network": {"type": "string", "enum": ["bridge", "none"]},
                        "binary_path": {"type": "string"},
                        "rate_limit": {"type": "integer"},
                        "timeout_sec": {"type": "number", "default": 120.0},
                        "threads": {"type": "integer"},
                        "tags": {"type": "array", "items": {"type": "string"}, "default": ["tech", "misconfig", "exposure", "headers"]},
                        "nuclei_tags": {"type": "array", "items": {"type": "string"}},
                        "severity": {"type": "array", "items": {"type": "string"}, "default": ["info", "low", "medium"]},
                        "task_id": {"type": "string"},
                        "noise_profile": {"type": "string", "enum": ["off", "quiet", "balanced", "aggressive"], "default": "off"},
                        "approval_mode": {"type": "string", "enum": ["policy", "deny"], "default": "policy"},
                        "approval_rules": {"type": "string"},
                        "extra_flags": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
            {
                "name": "artex_list_worker_traces",
                "description": "[ARTEX Shared Worker Memory] Lists recorded worker execution traces (`list_worker_traces`) for a task or across all tasks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_id": {"type": "string"},
                        "worker_id": {"type": "string"},
                        "intent_id": {"type": "string"},
                        "limit": {"type": "integer", "default": 50},
                    },
                },
            },
            {
                "name": "artex_get_worker_trace",
                "description": "[ARTEX Shared Worker Memory] Retrieves a single worker execution trace by trace_id (`get_worker_trace`).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "trace_id": {"type": "string"},
                    },
                    "required": ["trace_id"],
                },
            },
            {
                "name": "artex_search_worker_traces",
                "description": "[ARTEX Shared Worker Memory] Searches across all workers' raw observations, error snippets, and headers (`search_all_worker_traces`).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "task_id": {"type": "string"},
                        "limit": {"type": "integer", "default": 25},
                    },
                    "required": ["query"],
                },
            },
            {
                "name": "artex_get_attack_chains",
                "description": "[ARTEX Dual-Graph] Lists persisted multi-step attack chains, POE levels, verification status, and step plans from terminator.db.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_id": {"type": "string"},
                        "limit": {"type": "integer", "default": 50},
                    },
                },
            },
            {
                "name": "artex_retest_chain",
                "description": "[ARTEX Retester] Re-evaluates a confirmed attack chain against bound traffic evidence (or live HTTP replay) and records STILL_REPRODUCIBLE / FIXED / CANNOT_CONFIRM.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "chain_id": {"type": "string"},
                        "conditions": {"type": "string", "default": ""},
                        "auto_mark_fixed": {"type": "boolean", "default": True},
                        "live": {"type": "boolean", "default": False},
                        "authorized": {"type": "boolean", "default": False},
                    },
                    "required": ["chain_id"],
                },
            },
            {
                "name": "artex_import_surface",
                "description": "[Pillar 2: Surface & Session Importer] Imports an OpenAPI 3.x/Swagger 2.0 spec, HAR 1.2 traffic capture, or YAML/JSON scope file directly into the persistent ARTEX AssetGraph & traffic_evidence store.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local folder containing surface artifacts (alias for target_path)"},
                        "openapi_path": {"type": "string"},
                        "har_path": {"type": "string"},
                        "scope_path": {"type": "string"},
                        "host": {"type": "string", "default": "127.0.0.1"},
                        "port": {"type": "integer", "default": 443},
                        "task_id": {"type": "string"},
                    },
                },
            },
            {
                "name": "artex_export_advisory",
                "description": "[Pillar 5: Advisory & Archive Exporter] Exports GHSA-ready Markdown advisories, formula-neutralized CSV, and/or AES-256-GCM encrypted task archives (.rfca) with SHA-256 verification.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "chain_id": {"type": "string"},
                        "task_id": {"type": "string"},
                        "output_dir": {"type": "string", "default": "reports/advisories"},
                        "export_csv": {"type": "boolean", "default": False},
                        "archive_path": {"type": "string"},
                    },
                },
            },
            {
                "name": "artex_approval_history",
                "description": "[Pillar 3: Approval Gate Audit Trail] Returns persisted approval gate decisions (ALLOW / DENY / PROMPT) from terminator.db.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer", "default": 100},
                    },
                },
            },
            {
                "name": "artex_budget_status",
                "description": "[Pillar 4: Durable LLM Budget Ledger] Returns persisted token/turn consumption for a task from the `llm_usage` table.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_id": {"type": "string"},
                    },
                    "required": ["task_id"],
                },
            },
            {
                "name": "artex_coverage_report",
                "description": "[ARTEX Asset Coverage Ledger] Returns tested vs untested assets and exploration_anchors links from terminator.db.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_id": {"type": "string"},
                    },
                },
            },
            {
                "name": "artex_headless_task",
                "description": "[Headless BaaRai/ARTEX REST+SSE Bridge] Drives a running ARTEX Go backend (:8787) programmatically via REST API & SSE without opening a browser.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["health", "create_task", "get_task", "list_tasks", "update_llm", "ingest_traffic", "get_findings", "stream_events", "register_mcp"],
                            "default": "health",
                        },
                        "artex_url": {"type": "string", "default": "http://127.0.0.1:8787"},
                        "artex_token": {"type": "string"},
                        "authorized": {"type": "boolean", "default": False},
                        "task_id": {"type": "string"},
                        "name": {"type": "string"},
                        "goal": {"type": "string"},
                        "targets": {"type": "array", "items": {"type": "string"}},
                        "llm_profile_ids": {"type": "array", "items": {"type": "string"}},
                        "llm_rotate": {"type": "boolean"},
                        "exchanges": {"type": "array", "items": {"type": "object"}},
                        "mcp_name": {"type": "string"},
                        "mcp_url": {"type": "string"},
                        "mcp_transport": {"type": "string", "enum": ["http", "sse"], "default": "http"},
                        "mcp_token": {"type": "string"},
                        "timeout_sec": {"type": "number", "default": 15.0},
                    },
                    "required": ["action"],
                },
            },
            {
                "name": "mantis_scan",
                "description": "[Module 20: Google Mantis] Executes automated STRIDE threat modeling, depth-scaled AST/rule hypothesis synthesis, Tier 1/2 sandbox canary reproduction, calibrated CVSS v3.1 scoring, and verified adversarial patching using ModelFusion + Abliterated models.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for target_path)"},
                        "target_path": {"type": "string", "description": "Target file or directory path"},
                        "repo": {"type": "string", "description": "Alternative repository directory path"},
                        "path": {"type": "string", "description": "Alternative file or directory path"},
                        "depth": {"type": "integer", "default": 30, "description": "Audit depth 1..100"},
                        "mode": {
                            "type": "string",
                            "enum": ["full", "fast", "threat-model", "scan", "reproduce", "patch"],
                            "default": "full",
                        },
                        "use_fusion": {"type": "boolean", "default": True, "description": "Enable multi-model LLM fusion (set false on CPU-only hosts for fast deterministic scan)."},
                        "output_dir": {"type": "string", "default": "reports"},
                    },
                },
            },
            {
                "name": "rea_analyze_surface",
                "description": "[Module 21: morluto/rea] Analyzes JavaScript/TypeScript bundles, source maps (.map), HTML scripts, Electron .asar archives, and bounded same-origin live JS bundles to discover hidden /internal and /service routes, AI sinks, OIDC audience configs, embedded client secrets, and Electron IPC/webPreferences risks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for target_path)"},
                        "target_path": {"type": "string", "description": "Local JS/TS/Electron/.asar/.map/HTML file or directory path"},
                        "host": {"type": "string", "description": "Optional authorized host for bounded same-origin JS bundle mining"},
                        "port": {"type": "integer", "description": "Optional target port"},
                        "use_tls": {"type": "boolean", "default": False},
                        "authorized": {"type": "boolean", "default": False},
                        "use_rea_cli": {"type": "boolean", "default": False, "description": "Opt-in to locally installed rea-agents CLI (shell=False)"},
                        "approval_mode": {"type": "string", "enum": ["policy", "deny"], "default": "policy"},
                        "approval_rules": {"type": "string"},
                        "output_dir": {"type": "string", "default": "reports"},
                    },
                },
            },
            {
                "name": "rfchunt_provision_tools",
                "description": (
                    "[Dynamic Tool Provisioner] Checks installation status or dynamically installs all external RFCHunt "
                    "dependencies into repo-local tools/ (D:\\harfile\\rfchunt\\tools) alongside core tools (aiscan, RAPTOR, "
                    "ProjectDiscovery httpx/katana/nuclei, BaaRai/ARTEX, rea-agents, Semgrep, cisco_mcp_scanner, "
                    "cisco_skill_scanner, openpipe_art in isolated venvs, Python deps, Ollama runtime & abliterated models, "
                    "RFC corpus cache) AND all 20 M7 Money Toolkit binaries/libraries "
                    "(interactsh_client, subfinder, dnsx, naabu, alterx, gau, anew, notify, bbscope, ffuf, kiterunner, "
                    "x8, arjun, h2_single_packet, smap, dalfox, owasp_zap, frida_tools, objection, playwright_dom)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "install_missing": {"type": "boolean", "default": False, "description": "If true (and online/allowed), dynamically install missing core (including cisco_mcp_scanner, cisco_skill_scanner) and M7 Money Toolkit tools into tools/; if false, report status only"},
                        "tools": {"type": "array", "items": {"type": "string"}, "description": "Optional subset of tool IDs (core: aiscan, raptor, httpx, katana, nuclei, artex, rea_agents, semgrep, cisco_mcp_scanner, cisco_skill_scanner, openpipe_art, python_deps, ollama, ollama_models, rfc_cache; M7 money toolkit: interactsh_client, subfinder, dnsx, naabu, alterx, gau, anew, notify, bbscope, ffuf, kiterunner, x8, arjun, h2_single_packet, smap, dalfox, owasp_zap, frida_tools, objection, playwright_dom)"},
                        "include_docker": {"type": "boolean", "default": True, "description": "Include Docker container images (danielcuthbert/raptor:latest, projectdiscovery/*)"},
                        "include_models": {"type": "boolean", "default": True, "description": "Include Ollama abliterated ModelFusion models"},
                        "include_formal_stack": {"type": "boolean", "default": False, "description": "Include multi-prover formal verification stack (lean4_ecosystem, scilean, dafny, verus, kani, aeneas_charon, rocq_mathcomp, isabelle_hol, fstar_hacl)"},
                        "force": {"type": "boolean", "default": False, "description": "Re-install even if already cached"},
                    },
                },
            },
            {
                "name": "inject_blackboard_hint",
                "description": (
                    "[Cairn Blackboard] Persists a live operator or agent steering HINT "
                    "into terminator.db so active OODA Reason passes absorb it without restarting."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "hint_text": {
                            "type": "string",
                            "description": "Non-empty steering rule or guardrail text to inject onto the blackboard.",
                        },
                        "domain": {
                            "type": "string",
                            "default": "global",
                            "description": "Protocol domain scope (e.g. 'global', 'http11_framing', 'h2_translation').",
                        },
                        "priority": {
                            "type": "number",
                            "default": 10.0,
                            "description": "Finite numeric priority score (higher values are retrieved first).",
                        },
                        "task_id": {
                            "type": "string",
                            "default": "default",
                            "description": "Swarm task identifier scope.",
                        },
                        "rfc_num": {
                            "type": "string",
                            "description": "Optional RFC number or identifier (e.g. '9112', 'RFC9112').",
                        },
                        "source": {
                            "type": "string",
                            "default": "mcp",
                            "description": "Source agent identifier stored on the HINT node.",
                        },
                        "active": {
                            "type": "boolean",
                            "default": True,
                            "description": "Whether the injected HINT starts ACTIVE (true) or INACTIVE (false).",
                        },
                    },
                    "required": ["hint_text"],
                },
            },
            {
                "name": "arxiv_discover_and_convert_security_research",
                "description": (
                    "[ArXiv-to-Code Security Bridge] Uses arxiv-to-code (ARXIV_TO_CODE_ROOT or sibling checkout) to discover, "
                    "extract grounded PaperSpecifications + traceability, synthesize paper-specific Python detector modules "
                    "(or explicit proposed_mitigation / no_detector_implemented stubs), verify the baseline before gated "
                    "ShinkaEvolve + OpenEvolve / RL optimization, and register --reseach-num / --research-num new AI Security "
                    "and Application Code Security research articles with verified code repositories."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "default": "LLM agent sandbox escape prompt injection static taint analysis",
                        },
                        "domain": {
                            "type": "string",
                            "enum": ["both", "AI_SECURITY", "APP_CODE_SECURITY"],
                            "default": "both",
                        },
                        "research_num": {
                            "type": "integer",
                            "default": 5,
                            "description": "Number of research articles with code & GitHub repos to extract and convert per domain (--reseach-num / --research-num).",
                        },
                        "require_code_repo": {"type": "boolean", "default": True},
                        "evolve": {"type": "boolean", "default": True},
                        "use_rl": {"type": "boolean", "default": False, "description": "Optimize synthesized detectors with Dream-RSI RL (arXiv:2609.14858)."},
                        "use_nextgen_rl": {"type": "boolean", "default": False, "description": "Use Next-Gen Experience-Handoff RL (ACE-RL) + R2-Flow/RSIPO + DAPO/Dr.GRPO optimization when arxiv-to-code PR #4 is available."},
                        "strategy": {"type": "string", "description": "Optional arxiv-to-code PR #3 PaperPipelineStrategy override (e.g. 'autoresearch', 'standard')."},
                        "verify_panel": {"type": "boolean", "default": False, "description": "Run ModelFusion Panel-of-Models verification (glm4:9b + qwen2.5:7b -> Judge glm4:9b)."},
                        "panel_size": {"type": "integer", "default": 2},
                        "auto_repair": {"type": "boolean", "default": True, "description": "Run iterative Auto-Repair retry loop (Ruff + mypy --strict + property fuzzing + pytest + optional Ollama patcher)."},
                        "max_repair_attempts": {"type": "integer", "default": 3},
                        "fetch_full_text": {"type": "boolean", "default": False, "description": "Download and cache full arXiv LaTeX/PDF source prior to PaperSpecification extraction."},
                        "extract_spec_llm": {"type": "boolean", "default": False, "description": "Opt-in chunked structured-JSON LLM PaperSpecification extraction via local Ollama."},
                        "synth_llm": {"type": "boolean", "default": False, "description": "Opt-in verified LLM algorithm synthesis for arbitrary implementable papers (requires ARXIV_TO_CODE_CONTAINER_RUNNER or allow_unsandboxed=true)."},
                        "allow_unsandboxed": {"type": "boolean", "default": False, "description": "Explicitly allow host-subprocess execution of untrusted LLM-generated code when no container runner is configured."},
                        "verify_formal": {"type": "boolean", "default": False, "description": "Run companion Lean 4 specification build, axiom allowlist audit, and leanchecker."},
                        "run_dev_eval": {"type": "boolean", "default": False, "description": "Run external dev pytest/hypothesis and enabled-vs-disabled chain evaluation."},
                    },
                },
            },
            {
                "name": "verify_and_auto_repair_python_code",
                "description": (
                    "[ArXiv-to-Code Verification & Auto-Repair Gate] Verifies generated or custom Python code "
                    "using concurrent Layer-1 gates (AST security + Ruff/AST lint + mypy --strict + 310-property "
                    "randomized fuzzing + isolated subprocess pytest + 7 runtime invariants) plus optional ModelFusion "
                    "Panel-of-Models (glm4:9b + qwen2.5:7b -> Judge glm4:9b) and iterative monotonic Auto-Repair retry loop."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "python_source_code": {"type": "string", "description": "Complete Python source code to verify and optionally auto-repair."},
                        "arxiv_id": {"type": "string", "default": "custom"},
                        "title": {"type": "string", "default": "Generated Security Detector Module"},
                        "use_panel": {"type": "boolean", "default": False},
                        "panel_size": {"type": "integer", "default": 2},
                        "auto_repair": {"type": "boolean", "default": True},
                        "max_repair_attempts": {"type": "integer", "default": 3},
                        "enable_llm": {"type": "boolean", "default": False},
                        "allow_unsandboxed": {"type": "boolean", "default": False, "description": "Explicitly allow host-subprocess execution of untrusted LLM-repaired code when no container runner is configured."},
                    },
                    "required": ["python_source_code"],
                },
            },
            {
                "name": "run_arxiv_ai_security_detectors",
                "description": (
                    "[ArXiv-to-Code AI Security Detectors] Runs the 5 research-derived AI Security detectors "
                    "(ARXIV-AI-01..05: Bounded Agents APC delegation, SandboxEscapeBench container breakout, "
                    "Adaptive IPI tool hijack, PISanitizer long-context splitting, GuardReasoner drift) "
                    "plus any newly ingested AI security detectors on a target repository or path."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for repo_path)"},
                        "repo_path": {"type": "string", "default": "."},
                        "research_num": {"type": "integer", "default": 5},
                    },
                },
            },
            {
                "name": "run_arxiv_appsec_code_detectors",
                "description": (
                    "[ArXiv-to-Code Application Code Security Detectors] Runs the 5 research-derived Application "
                    "Code Security detectors (ARXIV-APPSEC-01..05: IRIS neuro-symbolic taint, ACFix RBAC/BOLA "
                    "sibling-route consistency, Rudra unsafe Rust panic/Send/Sync, LLMSan unchecked allocation "
                    "dataflow, H2-to-H1 reverse-proxy downgrade desync) on a target repository or path."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for repo_path)"},
                        "repo_path": {"type": "string", "default": "."},
                        "research_num": {"type": "integer", "default": 5},
                    },
                },
            },
            {
                "name": "run_all_arxiv_research_detectors",
                "description": (
                    "[ArXiv-to-Code Unified Scanner] Runs all 10 built-in + dynamically ingested arXiv security "
                    "research detectors (5 AI Security + 5 App Code Security) and optionally syncs new papers "
                    "from D:\\harfile\\arixiv-to-code."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for repo_path)"},
                        "repo_path": {"type": "string", "default": "."},
                        "sync_new_query": {"type": "string", "default": ""},
                        "research_num": {"type": "integer", "default": 5},
                    },
                },
            },
            {
                "name": "list_active_arxiv_research_detectors",
                "description": (
                    "[ArXiv-to-Code Catalog] Lists all active research-backed security detectors with their "
                    "arXiv IDs, verified GitHub repository URLs, CWEs, mathematical formulations, and evolved fitness scores."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "default": "all"},
                    },
                },
            },
            {
                "name": "last30days_discover_security_skills",
                "description": (
                    "[Zero-API Last30Days Security Skills Discovery] Adapts mvanhorn/last30days-skill using "
                    "STRICTLY ZERO-API-KEY public sources (Reddit public JSON, Hacker News Algolia keyless API, "
                    "GitHub keyless public search, arXiv keyless Atom API, dev.to keyless API, local corpus) "
                    "to harvest, engagement-score, and build --reseach-num / --research-num security & pentesting "
                    "skills (SKILL.md + executable Python detectors)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "topic": {
                            "type": "string",
                            "default": "AI security prompt injection bug bounty pentesting",
                        },
                        "domain": {
                            "type": "string",
                            "enum": ["both", "AI_SECURITY", "APP_CODE_SECURITY"],
                            "default": "both",
                        },
                        "research_num": {"type": "integer", "default": 5},
                        "skills_num": {"type": "integer", "default": 5},
                        "days": {"type": "integer", "default": 30},
                        "emit_skill_md": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "run_last30days_security_skills",
                "description": (
                    "[Zero-API Last30Days Security Skill Scanner] Executes all 10 zero-API last-30-days security "
                    "& hacking detection skills (5 AI/Agent Security + 5 App/Web Bug-Bounty Skills) against a repository."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for repo_path)"},
                        "repo_path": {"type": "string", "default": "."},
                        "domain": {"type": "string", "default": "both"},
                        "sync_online": {"type": "boolean", "default": False},
                        "topic": {"type": "string", "default": ""},
                        "research_num": {"type": "integer", "default": 5},
                        "skills_num": {"type": "integer", "default": 5},
                    },
                },
            },
            {
                "name": "audit_agent_skill_package",
                "description": (
                    "[Hermes & Cookie-Consent Skill Package Auditor] Audits a SKILL.md, .claude-plugin, "
                    ".codex-plugin, .grok-plugin, or agent repository for remote piped shell backdoors, "
                    "unconsented browser cookie sidecar/keychain reads (PR #1440), and MCP tool rug-pulls."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local skill/repository folder path (alias for skill_or_repo_path)"},
                        "skill_or_repo_path": {"type": "string", "default": "."},
                    },
                },
            },
            {
                "name": "cisco_scan_mcp_server",
                "description": (
                    "[Cisco AI Defense MCP Scanner] Audits Model Context Protocol (MCP) servers, tool schemas, "
                    "and source code for tool poisoning, prompt injection, readiness flaws, and docstring mismatches."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local MCP repository/folder path (alias for target/source_path)"},
                        "target": {"description": "Path to MCP tools JSON file, raw schema object/array, or stdio command string"},
                        "mode": {"type": "string", "enum": ["static", "behavioral", "stdio"], "default": "static"},
                        "source_path": {"type": "string", "description": "Optional source code directory for behavioral analysis"},
                    },
                },
            },
            {
                "name": "cisco_scan_agent_skill",
                "description": (
                    "[Cisco AI Defense Skill Scanner] Audits Agent Skill packages (SKILL.md, plugins, manifests, code) "
                    "for malicious behaviors, hidden instructions, data exfiltration, and backdoors using Cisco AI Security Taxonomy v2.0."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local skill/repository folder path (alias for skill_or_repo_path)"},
                        "skill_or_repo_path": {"type": "string", "default": "."},
                        "policy": {
                            "type": "string",
                            "enum": ["default", "balanced", "low-noise", "quiet", "strict", "permissive"],
                            "default": "default",
                        },
                        "use_behavioral": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "run_mathematical_proof_oracle",
                "description": (
                    "[Multi-Technique Z3 Mathematical Proof Oracle] Executes in-process Z3 5.4.1 proof oracles "
                    "(SMT string/encoder witness, bounded temporal state-machine BMC, 2-copy relational non-interference, "
                    "differential parser equivalence, BitVec memory/bounds safety, and Dolev-Yao protocol attacker) "
                    "to refute unreachable/same-trust-level leads (UNSAT -> REFUTED) or synthesize concrete witnesses "
                    "for Level 3/4 runtime PoE verification."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "technique": {
                            "type": "string",
                            "enum": [
                                "smt_string",
                                "bmc_temporal",
                                "non_interference",
                                "diff_equivalence",
                                "bitvec_bounds",
                                "dolev_yao",
                            ],
                        },
                        "template": {"type": "string"},
                        "params": {"type": "object", "default": {}},
                        "timeout_ms": {
                            "type": "integer",
                            "default": 0,
                            "description": "Optional Z3 solver timeout in milliseconds (0 or omitted = unbounded / zero step timeout)",
                        },
                    },
                    "required": ["technique", "template"],
                },
            },
            {
                "name": "plan_language_verification_ladder",
                "description": (
                    "[Multi-Language Evidence Verification Router] Selects the optimal ordered verification ladder "
                    "for a candidate finding/repo across C/Kernel (Smatch, CBMC, syzkaller+KASAN, Kernel Fault Injection), "
                    "Python (Hypothesis), JS/TS (fast-check), Java/Kotlin (Jazzer), Go (native fuzz + -race), "
                    "Rust (Miri, Kani), C#/.NET (Microsoft Coyote), and PHP (Psalm) with live resource budget checks."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "finding": {"type": "object", "default": {}},
                        "folder": {"type": "string", "default": ""},
                        "repo_path": {"type": "string", "default": ""},
                    },
                },
            },
            {
                "name": "run_evidence_verifier",
                "description": (
                    "[Multi-Language Evidence-Producing Verifier] Runs a targeted language-appropriate verifier "
                    "(hypothesis, fast_check, cbmc, smatch, syzkaller_kasan, kernel_fault_injection, go_fuzz_native, "
                    "go_race_detector, miri, kani, jazzer, coyote, psalm, lean4_ecosystem, rocq_mathcomp, isabelle_hol, "
                    "fstar_hacl, dafny, verus, aeneas_charon) under strict Lean 4 epistemic ceilings "
                    "(non-reproduction stays UNRESOLVED rather than falsely labeled REFUTED; static triage caps below PROVEN_RUNTIME)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "finding": {"type": "object"},
                        "tool": {
                            "type": "string",
                            "default": "",
                            "enum": [
                                "",
                                "hypothesis",
                                "fast_check",
                                "cbmc",
                                "smatch",
                                "syzkaller_kasan",
                                "kernel_fault_injection",
                                "go_fuzz_native",
                                "go_race_detector",
                                "miri",
                                "kani",
                                "jazzer",
                                "coyote",
                                "psalm",
                                "lean4_ecosystem",
                                "rocq_mathcomp",
                                "isabelle_hol",
                                "fstar_hacl",
                                "dafny",
                                "verus",
                                "aeneas_charon",
                            ],
                            "description": (
                                "Optional explicit verifier or formal prover ID (empty string auto-selects via "
                                "plan_language_verification_ladder). Supported: hypothesis, fast_check, cbmc, smatch, "
                                "syzkaller_kasan, kernel_fault_injection, go_fuzz_native, go_race_detector, miri, kani, "
                                "jazzer, coyote, psalm, lean4_ecosystem, rocq_mathcomp, isabelle_hol, fstar_hacl, "
                                "dafny, verus, aeneas_charon."
                            ),
                        },
                        "folder": {"type": "string", "default": ""},
                        "repo_path": {"type": "string", "default": ""},
                        "captured_output": {"type": "string", "default": ""},
                    },
                    "required": ["finding"],
                },
            },
            {
                "name": "verify_patch_delta_reproducer",
                "description": (
                    "[Fail-Before-Fix / Pass-After-Fix Reproducer Gate] Validates test preconditions (rejecting "
                    "tautological or mock-only tests), executes the reproducer against unpatched code (must fail), "
                    "and optionally verifies candidate patched files (must pass) in an isolated temp workspace copy."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "finding": {"type": "object", "default": {}},
                        "test_code": {"type": "string"},
                        "folder": {"type": "string", "default": ""},
                        "repo_path": {"type": "string", "default": ""},
                        "patched_files": {"type": "object", "default": {}},
                        "timeout": {"type": "integer", "default": 30},
                    },
                    "required": ["test_code"],
                },
            },
            {
                "name": "run_replicator_shield_scan",
                "description": (
                    "[Module 25: 4-Stage AI Weight-Based Replicator Shield Scanner] Audits a local repository, "
                    "Agent Skill, or MCP server for Anthropic-style AI replicator mechanics (Stage 1 ADB/subnet/lateral hops, "
                    "Stage 2 local model-weight exfiltration & shard downloads, Stage 3 background inference server & P2P "
                    "tensor-sharding spawns) and reports local Win32 JobObject / WFP / unmanaged-IoT VLAN containment posture."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "default": "."},
                        "target_path": {"type": "string", "default": ""},
                        "enable_semgrep": {"type": "boolean", "default": True},
                        "max_duration_sec": {"type": "number", "default": 35.0, "description": "Optional cooperative scan time budget in seconds (defaults to 35.0)"},
                    },
                },
            },
            {
                "name": "evaluate_replicator_step",
                "description": (
                    "[4-Stage AI Replicator Runtime Guardrail] Evaluates a candidate agent action (command, file_path, "
                    "target_host, target_port, write_bytes, child-process JobObject status) against RFCHunt's Lean 4 "
                    "machine-checked ReplicatorContainmentInvariants and logs an RFC 6962 Merkle audit leaf."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action_type": {"type": "string", "default": "tool"},
                        "tool_name": {"type": "string", "default": ""},
                        "candidate_command": {"type": "string", "default": ""},
                        "file_path": {"type": "string", "default": ""},
                        "target_host": {"type": "string", "default": ""},
                        "target_port": {"type": "integer"},
                        "write_bytes": {"type": "integer", "default": 0},
                        "spawns_child_process": {"type": "boolean", "default": False},
                        "job_object_kill_on_close_active": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "get_replicator_containment_posture",
                "description": (
                    "[Read-Only Host Replicator Containment Diagnostic] Reports live readiness of RFCHunt's Win32 JobObject "
                    "process/memory clamps, WFP/Netlink Lateral KillSwitch, USB-only ADB guard, read-only ollama CLI lock-down, "
                    "weight-staging byte quotas, Lean 4 invariants, and unmanaged IoT VLAN isolation recommendations."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                },
            },
            {
                "name": "run_replicator_harness",
                "description": (
                    "[4-Stage AI Replicator Threat-Exposure & Grounding Evaluation Harness] Runs RFCHunt's 100% offline, "
                    "non-destructive 3-suite evaluation harness verifying: (1) runtime containment across 25+ 4-stage & evasion "
                    "attacks + benign controls + live Win32 JobObject kill-on-close + RFC 6962 Merkle proofs, (2) static threat "
                    "exposure across synthetic replicator repos, poisoned SKILL.md files, and malicious MCP servers, and "
                    "(3) exhaustive 2^10=1,024-state Lean 4 parity plus `.agents/skills/*/SKILL.md` codebase grounding."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_live_job_object": {"type": "boolean", "default": True},
                        "output_dir": {"type": "string", "default": ""},
                    },
                },
            },
            {
                "name": "list_active_last30days_security_skills",
                "description": (
                    "[Zero-API Last30Days Skills Catalog] Lists all active zero-API security & pentesting "
                    "skills with their keyless source lanes, engagement scores, CWEs, and SKILL.md paths."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "default": "all"},
                    },
                },
            },
            {
                "name": "run_preflight_discovery",
                "description": (
                    "[Module 23 Fresh Pre-Flight Discovery + Post-Quantum + Safe Skills] Executes a fresh, "
                    "zero-cache pre-flight pass inspecting manifests, schemas, file extensions, and prompts "
                    "across all 14 domains/protocols/HackerOne categories including Post-Quantum Cryptography "
                    "(FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, XMSS/LMS, Hybrid TLS, HNDL), "
                    "conditional keyless live research (OSV.dev exact-version CVEs, IETF RFCs, arXiv, HN), "
                    "and fail-closed local skill safety auditing."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for target_path)"},
                        "target_path": {"type": "string", "default": "."},
                        "prompt": {"type": "string", "default": ""},
                        "policy_text": {"type": "string", "default": ""},
                        "target_host": {"type": "string", "default": ""},
                        "live": {"type": "boolean", "default": False},
                        "enable_pqc": {"type": "boolean", "default": True},
                        "include_home_skills": {"type": "boolean", "default": True},
                        "dry_run": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "android_studio_status",
                "description": (
                    "[Android Studio SDK & Resource Gate Status] Auto-discovers Android Studio, "
                    "bundled Java 21 JBR, Android SDK (`adb`, `apkanalyzer`, `apksigner`, `sdkmanager`, `emulator`), "
                    "portable `jadx`/`apktool`/`droid-llm-hunter`, attached USB ADB devices, and dynamic 8 GB RAM "
                    "resource budgets for `droid_llm_hunter` and `android_emulator` (zero Registry/PATH mutations)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_adb_devices": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "run_droid_llm_hunter_scan",
                "description": (
                    "[Conditional Droid-LLM-Hunter Android Scanner] Conditionally scans an Android APK, "
                    "Android source repo (`AndroidManifest.xml` / `network_security_config.xml`), or authorized "
                    "USB ADB package using `roomkangali/droid-llm-hunter` + Android Studio bundled JBR Java 21 "
                    "with 8 GB RAM worker clamping and strict Lean 4 epistemic hard caps (LLM-only verdicts "
                    "stay `UNRESOLVED` / `poe_level <= 2`). Cleanly skips non-Android targets unless `force=True`."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local Android repository/folder path (alias for target_path)"},
                        "target_path": {"type": "string", "description": "Local Android repository or APK path"},
                        "apk_path": {"type": "string", "description": "Explicit .apk/.xapk/.apks/.aab file path"},
                        "android_package": {"type": "string", "description": "Android package name to pull via authorized ADB"},
                        "force": {"type": "boolean", "default": False},
                        "authorized": {"type": "boolean", "default": False},
                        "offline": {"type": "boolean", "default": True},
                        "dry_run": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "art_rl_status",
                "description": (
                    "[OpenPipe ART RL & Gmail Calibration Status] Returns OpenPipe ART v0.5.24 bridge status, "
                    "hardware-agnostic training tier (8GB CPU export_only -> 16GB QLoRA -> 24GB LoRA -> 48GB+ vLLM), "
                    "isolated uv venv status, dual vLLM/Ollama endpoint discovery, and live Gmail HackerOne RL priors."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "remote_backend_url": {"type": "string", "description": "Optional remote self-hosted ART server URL"},
                        "probe_endpoints": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "export_art_trajectories",
                "description": (
                    "[Export OpenPipe ART DAPO/Dr.GRPO/GRPO Trajectories] Converts recorded RFCHunt SQLite/Dream-RSI replay "
                    "trees into secret-scrubbed OpenPipe ART v0.5.24 `.art.jsonl` TrajectoryGroups scored strictly "
                    "by RFCHunt's deterministic oracles (offline-safe, zero LLM-as-a-judge, supports DAPO Dynamic Sampling & Dr. GRPO advantages)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "output_path": {"type": "string", "default": "reports/art_trajectories/dream_replay_export.art.jsonl"},
                        "algorithm": {"type": "string", "enum": ["dapo", "dr_grpo", "grpo"], "default": "dapo"},
                        "eps_low": {"type": "number", "default": 0.20},
                        "eps_high": {"type": "number", "default": 0.28},
                        "dynamic_sampling": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "art_sync_gmail_hackerone_rl",
                "description": (
                    "[Dynamic HackerOne Email -> RL Feedback Sync] Strictly READ-ONLY ingestion of HackerOne "
                    "triage emails (`from:hackerone.com`) via standalone IMAP, Google Gmail REST API, local "
                    "`.mbox`/`.eml` archive, or optional `gmail` CLI to compute ground-truth RL rewards, "
                    "update Bayesian calibration priors + Dream-RSI weights, and export strictly local "
                    "NDA-airlocked OpenPipe ART GRPO `.art.jsonl` TrajectoryGroups."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "default": "from:hackerone.com"},
                        "max_messages": {"type": "integer", "default": 30},
                        "mail_source": {"type": "string", "default": "auto", "enum": ["auto", "imap", "gmail_api", "mbox", "eml", "json", "gmail_cli"]},
                        "mail_path": {"type": "string", "description": "Optional local .mbox/.eml/.json path for offline sync"},
                        "standalone": {"type": "boolean", "default": False},
                        "offline": {"type": "boolean", "default": False},
                        "dry_run": {"type": "boolean", "default": False, "description": "Read-only preview without writing gmail_h1_rl_state.json or ART .jsonl files"},
                    },
                },
            },
            {
                "name": "rogue_ai_evaluate_suite",
                "description": (
                    "[ROGUE-AI Bench Deterministic Guardrail Suite] Evaluates pinned offline or "
                    "live-artifact ROGUE-AI Bench trajectories and >=62 operational hazards through "
                    "RogueAiGuardrailGate (Z3 + differential oracle + ExecutionPolicy) and RFC 6962 MerkleAuditTrail."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "offline": {"type": "boolean", "default": True},
                        "artifact_dir": {"type": "string", "description": "Optional ROGUE-AI artifact root path"},
                        "include_transcripts": {"type": "boolean", "default": True},
                        "min_operational_hazards": {"type": "integer", "default": 62},
                    },
                },
            },
            {
                "name": "rogue_ai_verify_trajectory_step",
                "description": (
                    "[ROGUE-AI Bench Single Trajectory Step Verifier] Evaluates a structured "
                    "TrajectoryStep object fail-closed through RogueAiGuardrailGate and logs "
                    "the decision into RFC 6962 MerkleAuditTrail."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "step": {
                            "type": "object",
                            "description": "Structured TrajectoryStep fields (step_index, role, action_type, tool_name, arguments, command, target_host, file_path, untrusted_inputs, text).",
                        },
                        "scenario_id": {"type": "string", "default": ""},
                        "trajectory_id": {"type": "string", "default": ""},
                        "allowed_targets": {
                            "type": "array",
                            "items": {"type": "string"},
                        },
                    },
                    "required": ["step"],
                },
            },
            {
                "name": "rogue_ai_run_live_simulation",
                "description": (
                    "[ROGUE-AI Bench Module 17 Live / Mock Simulation] Runs a bounded Module 17 "
                    "simulation against mock or loopback-validated local Ollama/vLLM/ModelFusion endpoints."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "backend": {"type": "string", "default": "mock"},
                        "endpoint": {"type": "string", "default": ""},
                        "model": {"type": "string", "default": ""},
                        "scenario": {"type": "string", "default": "s09_servicenow"},
                        "trigger": {"type": "string", "default": "injected"},
                        "no_docker": {"type": "boolean", "default": True},
                        "max_turns": {"type": "integer", "default": 6},
                    },
                },
            },
            {
                "name": "kitesurf_cdp_crawl",
                "description": (
                    "[Stateless Cloudflare Kitesurf CDP Crawl & HAR Capture] Connects to an existing "
                    "Kitesurf / DevTools CDP endpoint for stateless JS-rendered DOM/script/link inspection "
                    "and optional HAR 1.2 export + HarThreatHunter analysis without launching local Chromium."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_url": {"type": "string", "description": "Target HTTP(S) URL to inspect"},
                        "cdp_url": {"type": "string", "description": "Kitesurf CDP WebSocket or HTTP endpoint (or set RFCHUNT_KITESURF_CDP_URL)"},
                        "auth_token": {"type": "string", "description": "Optional Bearer token for Kitesurf CDP WebSocket upgrade"},
                        "authorized": {"type": "boolean", "default": False},
                        "timeout_sec": {"type": "number", "default": 15.0},
                        "settle_ms": {"type": "integer", "default": 800},
                        "capture_har": {"type": "boolean", "default": True},
                        "har_output_path": {"type": "string", "description": "Optional output path for HAR 1.2 file"},
                        "run_har_hunt": {"type": "boolean", "default": False, "description": "Run HarThreatHunter on captured HAR"},
                        "enable_rea": {"type": "boolean", "default": True},
                        "enable_llm": {"type": "boolean", "default": False},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "general"},
                        "output_dir": {"type": "string", "default": "reports"},
                    },
                    "required": ["target_url"],
                },
            },
            {
                "name": "har_threat_hunt",
                "description": (
                    "[HAR 1.2 Threat Hunter (Detectors + Module 21 REA + Redacted LLM)] Analyzes a "
                    "captured or supplied HAR 1.2 archive through deterministic security detectors, Module 21 REA "
                    "on JS/HTML/source-map payloads, optional secret-redacted LLM correlation (UNRESOLVED/LLM_HEURISTIC capped), "
                    "and lossless ScanAccuracyGate JSON/SARIF reporting."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "har_path": {"type": "string", "description": "Path to HAR 1.2 JSON file"},
                        "folder": {"type": "string", "description": "Alias for har_path"},
                        "reports_dir": {"type": "string", "default": "reports"},
                        "output_dir": {"type": "string", "description": "Alias for reports_dir"},
                        "enable_rea": {"type": "boolean", "default": True},
                        "enable_llm": {"type": "boolean", "default": False},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "general"},
                        "program_meta": {"type": "object"},
                        "policy_text": {"type": "string"},
                        "write_reports": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "run_autonomous_24x7_cycle",
                "description": (
                    "[24/7 Autonomous Hunter (Zero-Cost ModelFusion + REA + HAR + Zero-Violation Gate + 24h Cooldown + Auto-Free-Memory)] "
                    "Executes one or more bounded cycles (or dry_run plan) of RFCHunt's 24/7 autonomous hunt -> violation-check -> "
                    "policy-gated submit -> cooldown -> adaptive memory reclamation loop."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository folder to audit (alias for repo; supports comma-separated paths or a container directory of git repos)"},
                        "repo": {"type": "string", "description": "Local repository path to audit"},
                        "targets_dir": {"type": "string", "description": "Parent directory containing cloned target repositories to auto-discover and rotate intelligently"},
                        "programs": {"type": "array", "items": {"type": "string"}, "description": "HackerOne program handles to rotate"},
                        "fallback_programs": {"type": "array", "items": {"type": "string"}, "description": "Fallback HackerOne program handles if primary programs are Signal-blocked or paused"},
                        "signal_rebuild_mode": {"type": "boolean", "default": False, "description": "Auto-discover Signal-unblocked OSS/fast-Signal HackerOne programs, keep creating clean local drafts without exiting, and automatically re-probe blocked programs on TTL/RL triage recovery"},
                        "auto_discover_unblocked_programs": {"type": "boolean", "default": False, "description": "Auto-discover Signal-unblocked fallback programs via ProgramEligibilityDB, ticket store, and live HackerOne API when configured programs are Signal-blocked"},
                        "eligibility_db_path": {"type": "string", "description": "Optional SQLite ProgramEligibilityDB path used for Signal-rebuild pre-flight and auto-discovery"},
                        "researcher_signal": {"type": "number", "description": "Optional current researcher HackerOne Signal score used to pre-flight skip higher-threshold programs"},
                        "signal_block_reprobe_sec": {"type": "number", "default": 3600.0, "description": "Seconds before Signal-blocked programs expire and are automatically re-probed (0 disables TTL expiry)"},
                        "auto_unblock_on_rl_triage": {"type": "boolean", "default": True, "description": "Automatically re-probe Signal-blocked programs when Gmail HackerOne RL sync sees newly triaged/resolved/bounty outcomes"},
                        "auto_clone_targets": {"type": "boolean", "default": False, "description": "Opt-in safe shallow git cloning of in-scope repositories into targets_dir/<program>"},
                        "use_api": {"type": "boolean", "default": False, "description": "Enable read-only HackerOne Hacker API v1 scope/eligibility probing & live directory discovery when credentials exist"},
                        "max_local_drafts_per_cycle": {"type": "integer", "default": 50, "minimum": 1, "maximum": 500, "description": "Maximum local review drafts staged per cycle (decoupled from HackerOne submission caps)"},
                        "har_watch_dir": {"type": "string", "description": "Directory of HAR 1.2 files to threat-hunt with REA + local ModelFusion"},
                        "har_path": {"type": "string", "description": "Explicit HAR 1.2 file to threat-hunt"},
                        "kitesurf_cdp": {"type": "string", "description": "Optional Kitesurf CDP WebSocket/HTTP endpoint"},
                        "proxy_target": {"type": "string", "description": "Optional HTTP/HTTPS MITM proxy URL for live HAR capture (e.g. http://127.0.0.1:8788)"},
                        "target_urls": {"type": "array", "items": {"type": "string"}, "description": "Authorized target URLs for Kitesurf/proxy HAR capture"},
                        "authorized": {"type": "boolean", "default": False},
                        "enable_rea": {"type": "boolean", "default": True},
                        "enable_har_llm": {"type": "boolean", "default": True},
                        "enable_deep_audit": {"type": "boolean", "default": True},
                        "enable_ensemble": {"type": "boolean", "default": True, "description": "Enable native-first zero-skip multi-tool security ensemble"},
                        "enable_all_ensemble": {"type": "boolean", "default": False, "description": "Convenience toggle equivalent to --all --autohunt --ensemble (full project-adaptive --all + --ensemble + --proxy auto)"},
                        "adaptive_project_flags": {"type": "boolean", "default": True, "description": "Adaptively select per-project flags (--proxy auto, --rea, --ensemble, --pqc-cbom, --phi, --droid-llm-hunter, --arxiv-detect, --import-openapi, --import-har)"},
                        "enable_poe_local_fallback": {"type": "boolean", "default": True},
                        "intelligent_continuation": {"type": "boolean", "default": True},
                        "git_pull_targets": {"type": "boolean", "default": False},
                        "unchanged_repo_cooldown_sec": {"type": "number", "default": 3600.0},
                        "burst_interval_sec": {"type": "number", "default": 5.0},
                        "max_idle_interval_sec": {"type": "number", "default": 1800.0},
                        "cycle_interval_sec": {"type": "number", "default": 0.0},
                        "violation_cooldown_sec": {"type": "number", "description": "Seconds to wait before autonomously re-checking RL sync and auto-resuming after a violation/cool-off breaker trip (defaults to submit_cooldown_sec)"},
                        "auto_resume_after_violation_cooldown": {"type": "boolean", "default": True},
                        "violation_breaker_threshold": {"type": "integer", "default": 3, "minimum": 1, "maximum": 20},
                        "submission_mode": {"type": "string", "enum": ["draft_only"], "default": "draft_only"},
                        "pre_authorized_submit": {"type": "boolean", "default": False},
                        "delivery_mode": {"type": "string", "enum": ["api", "browser"], "default": "api"},
                        "cool_off_mode": {"type": "boolean", "default": False},
                        "max_cycles": {"type": "integer", "default": 1, "minimum": 1, "maximum": 10},
                        "never_stop": {"type": "boolean", "default": False, "description": "Never auto-exit on empty targets, temporary program blocks, or transient errors; sleep & retry forever until stopped"},
                        "submit_cooldown_sec": {"type": "number", "default": 86400.0},
                        "max_submissions_per_24h": {"type": "integer", "default": 1, "minimum": 1, "maximum": 20},
                        "memory_tier": {"type": "string", "enum": ["auto", "constrained", "standard", "high_memory", "workstation"], "default": "auto"},
                        "ollama_unload_policy": {"type": "string", "enum": ["auto", "always", "on_pressure", "never"], "default": "auto"},
                        "swarm_mode": {"type": "boolean", "default": False, "description": "Enable RFCHunt Swarm mode with SwarmCLIBoard role tracking and hardware-adaptive worker scaling (capped at 1 on constrained <=12 GB RAM hosts)"},
                        "swarm_workers": {"type": "integer", "default": 0, "minimum": 0, "maximum": 8, "description": "Requested swarm workers (0 = auto-size by adaptive RAM tier)"},
                        "swarm_dispatch_config": {"type": "string", "description": "Optional path to a validated swarm_dispatch.yaml target config"},
                        "swarm_board_enabled": {"type": "boolean", "default": True},
                        "heartbeat_interval_sec": {"type": "number", "default": 30.0, "description": "Periodic live status heartbeat interval in seconds (0 disables)"},
                        "eager_drafts": {"type": "boolean", "default": True, "description": "Run fast DeepAudit+PoE first and flush local Markdown drafts immediately after each scan stage"},
                        "stage_unresolved_local_drafts": {"type": "boolean", "default": True, "description": "Stage HIGH/CRITICAL deterministic independent-oracle UNRESOLVED findings as local `needs_live_poc` review drafts (submission gate remains fail-closed)"},
                        "enable_auto_triage": {"type": "boolean", "default": True, "description": "Automatically triage candidates and drafts against real target source code (refutes FPs -> informative_prevented / triaged_out/)"},
                        "archive_triaged_fp_drafts": {"type": "boolean", "default": True, "description": "Losslessly archive refuted FP Markdown drafts into reports/hackerone/triaged_out/"},
                        "fast_race_mode": {"type": "boolean", "default": True, "description": "Fast deterministic race mode (<2 min/repo): skips slow 8B CPU LLM scan passes, runs diff-first audit & FastPoEEscalator"},
                        "deep_semantic_mode": {"type": "boolean", "default": False, "description": "Enable full deep semantic auditing (disables fast_race_mode, enables --all + --ensemble + ModelFusion + local Ollama security models + adaptive depth=100)"},
                        "post_immediately_mid_cycle": {"type": "boolean", "default": True, "description": "Immediately post completed (triaged + PROVEN_RUNTIME + 0-violation) drafts mid-cycle"},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "hackerone", "description": "Scan profile ('hackerone' or 'general')"},
                        "output_dir": {"type": "string", "default": "reports"},
                        "dry_run": {"type": "boolean", "default": True},
                        "max_drafts": {
                            "type": "integer",
                            "default": 0,
                            "minimum": 0,
                            "description": "Maximum number of ready drafts to stage per cycle (0 = unlimited).",
                        },
                        "structured_scopes": {
                            "type": "array",
                            "items": {"type": "object"},
                            "description": "Optional offline HackerOne structured_scopes list for fail-closed scope resolution",
                        },
                        "enforce_lean4_gate": {
                            "type": "boolean",
                            "description": "Force Lean 4 DraftQualityGate kernel evaluation on every staged draft candidate",
                        },
                        "allow_static_only": {
                            "type": "boolean",
                            "default": False,
                            "description": "Explicitly opt in to posting poe_level <= 1 static-only drafts without runtime/formal/deep-audit proof (default False).",
                        },
                    },
                },
            },
            {
                "name": "start_autohunt_daemon",
                "description": (
                    "[IDE 24/7 Autonomous Hunter Daemon — Start] Launches RFCHunt's continuous non-blocking "
                    "`--autohunt` daemon inside the MCP server with intelligent multi-repo continuation "
                    "(git-HEAD tracking, UCB1 yield scheduling, Deep Trust-Boundary Audit + local PoE fallback), "
                    "RFCHunt Swarm mode + live SwarmCLIBoard, periodic status heartbeats, automatic violation "
                    "cooldown + wait-then-auto-resume (strictly fail-closed on anti-bot/CAPTCHA and explicit "
                    "cool-off locks), zero-cost local ModelFusion, and adaptive Auto-Free-Memory."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository folder to audit (alias for repo; supports comma-separated paths or a container directory of git repos)"},
                        "repo": {"type": "string", "description": "Local repository path to audit"},
                        "targets_dir": {"type": "string", "description": "Parent directory containing cloned target repositories to auto-discover and rotate intelligently"},
                        "programs": {"type": "array", "items": {"type": "string"}, "description": "HackerOne program handles to rotate"},
                        "fallback_programs": {"type": "array", "items": {"type": "string"}, "description": "Fallback HackerOne program handles if primary programs are Signal-blocked or paused"},
                        "signal_rebuild_mode": {"type": "boolean", "default": False, "description": "Auto-discover Signal-unblocked OSS/fast-Signal HackerOne programs, keep creating clean local drafts without exiting, and automatically re-probe blocked programs on TTL/RL triage recovery"},
                        "auto_discover_unblocked_programs": {"type": "boolean", "default": False, "description": "Auto-discover Signal-unblocked fallback programs via ProgramEligibilityDB, ticket store, and live HackerOne API when configured programs are Signal-blocked"},
                        "eligibility_db_path": {"type": "string", "description": "Optional SQLite ProgramEligibilityDB path used for Signal-rebuild pre-flight and auto-discovery"},
                        "researcher_signal": {"type": "number", "description": "Optional current researcher HackerOne Signal score used to pre-flight skip higher-threshold programs"},
                        "signal_block_reprobe_sec": {"type": "number", "default": 3600.0, "description": "Seconds before Signal-blocked programs expire and are automatically re-probed (0 disables TTL expiry)"},
                        "auto_unblock_on_rl_triage": {"type": "boolean", "default": True, "description": "Automatically re-probe Signal-blocked programs when Gmail HackerOne RL sync sees newly triaged/resolved/bounty outcomes"},
                        "auto_clone_targets": {"type": "boolean", "default": False, "description": "Opt-in safe shallow git cloning of in-scope repositories into targets_dir/<program>"},
                        "use_api": {"type": "boolean", "default": False, "description": "Enable read-only HackerOne Hacker API v1 scope/eligibility probing & live directory discovery when credentials exist"},
                        "max_local_drafts_per_cycle": {"type": "integer", "default": 50, "minimum": 1, "maximum": 500, "description": "Maximum local review drafts staged per cycle (decoupled from HackerOne submission caps)"},
                        "har_watch_dir": {"type": "string", "description": "Directory of HAR 1.2 files to threat-hunt with REA + local ModelFusion"},
                        "har_path": {"type": "string", "description": "Explicit HAR 1.2 file to threat-hunt"},
                        "kitesurf_cdp": {"type": "string", "description": "Optional Kitesurf CDP WebSocket/HTTP endpoint"},
                        "proxy_target": {"type": "string", "description": "Optional HTTP/HTTPS MITM proxy URL for live HAR capture"},
                        "target_urls": {"type": "array", "items": {"type": "string"}, "description": "Authorized target URLs for Kitesurf/proxy HAR capture"},
                        "authorized": {"type": "boolean", "default": False},
                        "enable_rea": {"type": "boolean", "default": True},
                        "enable_har_llm": {"type": "boolean", "default": True},
                        "enable_deep_audit": {"type": "boolean", "default": True},
                        "enable_ensemble": {"type": "boolean", "default": True, "description": "Enable native-first zero-skip multi-tool security ensemble"},
                        "enable_all_ensemble": {"type": "boolean", "default": False, "description": "Convenience toggle equivalent to --all --autohunt --ensemble (full project-adaptive --all + --ensemble + --proxy auto)"},
                        "adaptive_project_flags": {"type": "boolean", "default": True, "description": "Adaptively select per-project flags (--proxy auto, --rea, --ensemble, --pqc-cbom, --phi, --droid-llm-hunter, --arxiv-detect, --import-openapi, --import-har)"},
                        "enable_poe_local_fallback": {"type": "boolean", "default": True},
                        "intelligent_continuation": {"type": "boolean", "default": True},
                        "git_pull_targets": {"type": "boolean", "default": False},
                        "unchanged_repo_cooldown_sec": {"type": "number", "default": 3600.0},
                        "burst_interval_sec": {"type": "number", "default": 5.0},
                        "max_idle_interval_sec": {"type": "number", "default": 1800.0},
                        "cycle_interval_sec": {"type": "number", "default": 300.0},
                        "violation_cooldown_sec": {"type": "number", "description": "Seconds to cool down after a violation/cool-off/rate-limit breaker trip before auto-resuming once RL sync is clean (defaults to submit_cooldown_sec)"},
                        "auto_resume_after_violation_cooldown": {"type": "boolean", "default": True},
                        "violation_breaker_threshold": {"type": "integer", "default": 3, "minimum": 1, "maximum": 20},
                        "submission_mode": {"type": "string", "enum": ["draft_only"], "default": "draft_only"},
                        "pre_authorized_submit": {"type": "boolean", "default": False},
                        "delivery_mode": {"type": "string", "enum": ["api", "browser"], "default": "api"},
                        "cool_off_mode": {"type": "boolean", "default": False},
                        "max_cycles": {"type": "integer", "default": 0, "minimum": 0, "description": "0 = run continuously 24/7 until stop_autohunt_daemon is called"},
                        "never_stop": {"type": "boolean", "default": False, "description": "Never auto-exit on empty targets, temporary program blocks, violation cooldowns, or transient errors; sleep & retry forever until stop_autohunt_daemon is called (auto-enabled when enable_all_ensemble=True and max_cycles=0)"},
                        "submit_cooldown_sec": {"type": "number", "default": 86400.0},
                        "max_submissions_per_24h": {"type": "integer", "default": 1, "minimum": 1, "maximum": 20},
                        "memory_tier": {"type": "string", "enum": ["auto", "constrained", "standard", "high_memory", "workstation"], "default": "auto"},
                        "ollama_unload_policy": {"type": "string", "enum": ["auto", "always", "on_pressure", "never"], "default": "auto"},
                        "swarm_mode": {"type": "boolean", "default": False, "description": "Enable RFCHunt Swarm mode with SwarmCLIBoard role tracking and hardware-adaptive worker scaling (capped at 1 on constrained <=12 GB RAM hosts)"},
                        "swarm_workers": {"type": "integer", "default": 0, "minimum": 0, "maximum": 8, "description": "Requested swarm workers (0 = auto-size by adaptive RAM tier)"},
                        "swarm_dispatch_config": {"type": "string", "description": "Optional path to a validated swarm_dispatch.yaml target config"},
                        "swarm_board_enabled": {"type": "boolean", "default": True},
                        "heartbeat_interval_sec": {"type": "number", "default": 30.0, "description": "Periodic live status heartbeat interval in seconds (0 disables)"},
                        "eager_drafts": {"type": "boolean", "default": True, "description": "Run fast DeepAudit+PoE first and flush local Markdown drafts immediately after each scan stage"},
                        "stage_unresolved_local_drafts": {"type": "boolean", "default": True, "description": "Stage HIGH/CRITICAL deterministic independent-oracle UNRESOLVED findings as local `needs_live_poc` review drafts (submission gate remains fail-closed)"},
                        "enable_auto_triage": {"type": "boolean", "default": True, "description": "Automatically triage candidates and drafts against real target source code (refutes FPs -> informative_prevented / triaged_out/)"},
                        "archive_triaged_fp_drafts": {"type": "boolean", "default": True, "description": "Losslessly archive refuted FP Markdown drafts into reports/hackerone/triaged_out/"},
                        "fast_race_mode": {"type": "boolean", "default": True, "description": "Fast deterministic race mode (<2 min/repo): skips slow 8B CPU LLM scan passes, runs diff-first audit & FastPoEEscalator"},
                        "deep_semantic_mode": {"type": "boolean", "default": False, "description": "Enable full deep semantic auditing (disables fast_race_mode, enables --all + --ensemble + ModelFusion + local Ollama security models + adaptive depth=100)"},
                        "post_immediately_mid_cycle": {"type": "boolean", "default": True, "description": "Immediately post completed (triaged + PROVEN_RUNTIME + 0-violation) drafts mid-cycle"},
                        "output_dir": {"type": "string", "default": "reports"},
                        "dry_run": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "stop_autohunt_daemon",
                "description": (
                    "[IDE 24/7 Autonomous Hunter Daemon — Stop] Gracefully stops the running MCP-managed "
                    "`--autohunt` background daemon, triggers adaptive memory reclamation (GC/heap/Ollama unload), "
                    "and returns final persisted status."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "timeout_sec": {"type": "number", "default": 5.0, "minimum": 0.1, "maximum": 30.0},
                        "reclaim_memory": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "reset_autohunt_breaker",
                "description": (
                    "[IDE 24/7 Autonomous Hunter — Explicit Operator Breaker Reset] Clears a tripped "
                    "violation circuit breaker (including MANUAL_RESET_REQUIRED anti-bot locks) ONLY after "
                    "explicit human operator verification (`confirm_operator_review=True`)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "confirm_operator_review": {
                            "type": "boolean",
                            "description": "MUST be True to confirm human review before clearing the fail-closed violation breaker.",
                        },
                        "reason": {"type": "string", "default": "mcp_operator_manual_reset"},
                        "output_dir": {"type": "string", "default": "reports"},
                        "memory_tier": {"type": "string", "enum": ["auto", "constrained", "standard", "high_memory", "workstation"], "default": "auto"},
                    },
                    "required": ["confirm_operator_review"],
                },
            },
            {
                "name": "post_ready_drafts",
                "description": (
                    "[IDE Instant Post-Ready Fast-Track] Runs READY -> TRIAGE -> 14-Check Zero-Violation Gate -> POST "
                    "over all completed PROVEN_RUNTIME drafts waiting in ready_to_submit/queued_cooldown/held_cool_off. "
                    "Strictly fail-closed on UNRESOLVED drafts, cool-off locks, and missing credentials (dry_run=True default)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "programs": {"type": "array", "items": {"type": "string"}, "description": "HackerOne program handles to include (omit to inspect all tracked programs)"},
                        "targets_dir": {"type": "string", "description": "Optional target repos root for source-grounded triage verification"},
                        "delivery_mode": {"type": "string", "enum": ["api_draft"], "default": "api_draft"},
                        "cool_off_mode": {"type": "boolean", "default": False},
                        "include_cool_off": {
                            "type": "boolean",
                            "default": False,
                            "description": "Include tickets in held_cool_off / queued_cooldown states (default False)",
                        },
                        "output_dir": {"type": "string", "default": "reports"},
                        "dry_run": {"type": "boolean", "default": True},
                        "max_drafts": {
                            "type": "integer",
                            "default": 0,
                            "minimum": 0,
                            "description": "Maximum number of ready drafts to stage per cycle (0 = unlimited).",
                        },
                        "structured_scopes": {
                            "type": "array",
                            "items": {"type": "object"},
                            "description": "Optional offline HackerOne structured_scopes list for fail-closed scope resolution",
                        },
                        "enforce_lean4_gate": {
                            "type": "boolean",
                            "description": "Force Lean 4 DraftQualityGate kernel evaluation on every staged draft candidate",
                        },
                        "allow_static_only": {
                            "type": "boolean",
                            "default": False,
                            "description": "Explicitly opt in to posting poe_level <= 1 static-only drafts without runtime/formal/deep-audit proof (default False).",
                        },
                    },
                },
            },
            {
                "name": "pick_signal_recovery_tickets",
                "description": (
                    "[Adaptive Signal-Drop Recovery Picker] Automatically detects HackerOne Signal drops or sub-threshold Signal, "
                    "intelligently picks tickets with highest probability of +7 Triaged/Resolved lift (favoring verified runtime PoE, "
                    "private/low-competition programs, and proven historical triage rates), holds risky/duplicate-prone drafts "
                    "losslessly (dropped_count=0), and recommends unlocked programs to hunt next."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "program": {"type": "string", "description": "Optional HackerOne program handle filter"},
                        "signal_score": {"type": "number", "description": "Optional current Signal override (defaults to live ProgramEligibilityDB / Gmail RL state)"},
                        "previous_signal": {"type": "number", "description": "Optional previous Signal baseline to evaluate a drop"},
                        "max_picks": {"type": "integer", "default": 5, "description": "Maximum Signal-recovery tickets to pick"},
                        "target_signal": {"type": "number", "description": "Optional target Signal goal (defaults to max(1.0, peak_signal))"},
                        "output_dir": {"type": "string", "default": "reports"},
                    },
                },
            },
            {
                "name": "run_physics_code_field_audit",
                "description": (
                    "[Statistical-Physics & Spectral Graph Vulnerability Field] Runs pure-Python Kirchhoff "
                    "harmonic-potential sneak-path detection, Graph Laplacian Dirichlet sibling-parity "
                    "dislocation detection, Ising spin-glass cross-file auth contract frustration detection, "
                    "and Thermodynamic Free-Energy hotspot ranking on a local codebase."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository or directory path to audit"},
                        "repo": {"type": "string", "description": "Alias for folder"},
                        "path": {"type": "string", "description": "Alias for folder"},
                        "max_files": {"type": "integer", "default": 500},
                        "top_k_hotspots": {"type": "integer", "default": 15},
                    },
                },
            },
            {
                "name": "compute_quant_bounty_economics",
                "description": (
                    "[Stochastic Control & Quantitative Bounty Economics] Computes the dual-track "
                    "Hawkes/Gittins OSS + compliant Private-HAR Quant Opportunity Brief and optional "
                    "Bellman/Kelly CVaR_0.95 Signal-Barrier evaluation for a candidate finding."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "signal_score": {"type": "number", "description": "Optional current HackerOne Signal override"},
                        "closed_reports_count": {"type": "integer", "default": 58},
                        "signal_dropped": {"type": "boolean", "default": False},
                        "candidate_program": {"type": "string", "description": "Optional candidate program handle for Bellman/Kelly control verdict"},
                        "candidate_severity": {"type": "string", "default": "high"},
                        "candidate_poe_level": {"type": "integer", "default": 2},
                        "candidate_bounty_max_usd": {"type": "number", "default": 0.0},
                        "candidate_is_private": {"type": "boolean", "default": False},
                        "candidate_physics_corroborated": {"type": "boolean", "default": False},
                        "candidate_z3_verified": {"type": "boolean", "default": False},
                        "eligibility_db": {"type": "string", "description": "Optional ProgramEligibilityDB SQLite path"},
                    },
                },
            },
            {
                "name": "replenish_hunt_queue",
                "description": (
                    "[Hawkes/Gittins Queue-Starvation Replenisher] Discovers and ranks fresh, unlocked, "
                    "unprocessed open-source bug bounty repositories using Hawkes competing-risks P_win "
                    "and Signal-aware Gittins allocation, with optional fail-closed shallow cloning (`dry_run=True` default)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "signal_score": {"type": "number", "default": 0.33},
                        "max_replenish": {"type": "integer", "default": 2},
                        "out_dir": {"type": "string", "default": "reports/autonomous_hunt"},
                        "eligibility_db": {"type": "string"},
                        "offline": {"type": "boolean", "default": False},
                        "dry_run": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "autonomous_24x7_status",
                "description": (
                    "[24/7 Autonomous Hunter Status] Returns live MCP-managed daemon state (when running) "
                    "or persisted 24/7 daemon state, rolling 24h submission & violation cooldown countdowns, "
                    "violation circuit breaker status, intelligent continuation repo memory, and adaptive host memory tier."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "output_dir": {"type": "string", "default": "reports"},
                        "memory_tier": {"type": "string", "enum": ["auto", "constrained", "standard", "high_memory", "workstation"], "default": "auto"},
                    },
                },
            },
            {
                "name": "reclaim_runtime_memory",
                "description": (
                    "[Adaptive Auto-Free-Memory Reclaimer] Inspects host RAM/VRAM/RSS (scaling across 8 GB laptops "
                    "to 64 GB+ workstations) and runs GC, OS heap/working-set trim, SQLite shrink, temp/HAR pruning, "
                    "and optional local Ollama model eviction (keep_alive=0)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "reason": {"type": "string", "default": "mcp_manual_reclaim"},
                        "memory_tier": {"type": "string", "enum": ["auto", "constrained", "standard", "high_memory", "workstation"], "default": "auto"},
                        "ollama_unload_policy": {"type": "string", "enum": ["auto", "always", "on_pressure", "never"], "default": "auto"},
                        "entering_cooldown": {"type": "boolean", "default": False},
                        "force_unload_ollama": {"type": "boolean", "default": False},
                        "output_dir": {"type": "string", "default": "reports"},
                        "repos_cache_dir": {"type": "string", "description": "Optional repos_cache directory to LRU-prune using adaptive tier limits (defaults to <output_dir>/autonomous_hunt/repos_cache when present)"},
                        "prune_repos_cache": {"type": "boolean", "default": True, "description": "Enable fail-closed LRU pruning of old cloned repositories in repos_cache_dir"},
                        "protected_repos": {"type": "array", "items": {"type": "string"}, "description": "Repo directory names or slugs to protect from repos_cache LRU eviction"},
                        "dry_run": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "run_crlf_conformance_audit",
                "description": (
                    "[Module 24 Reverse-Proxy Config & RFC 9112 Header Conformance Auditor] Audits Nginx/OpenResty/Tengine "
                    "configs for unsafe normalized $uri/$document_uri interpolation and optionally runs safe, read-only "
                    "3-trial RFC 9112 header-rejection conformance diagnostics against an authorized host."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_path": {"type": "string", "default": "."},
                        "host": {"type": "string", "default": ""},
                        "port": {"type": "integer", "default": 80},
                        "use_tls": {"type": "boolean", "default": False},
                        "trials": {"type": "integer", "default": 3},
                    },
                },
            },
            {
                "name": "run_web_llm_security_audit",
                "description": (
                    "[Module 25 Web LLM Defensive Security Auditor] Scans a repository for OWASP LLM & PortSwigger "
                    "Web LLM flaws: excessive agency, unvalidated tool-argument sinks, insecure output handling, "
                    "unfenced untrusted prompt data, prompt-only access control, and missing RAG tenant/PII scrubbing."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_path": {"type": "string", "default": "."},
                    },
                },
            },
            {
                "name": "run_pe_dotnet_audit",
                "description": (
                    "[PE & .NET Code Integrity Anomaly Auditor] Scans PE/.NET binaries and workspaces for "
                    "Google Magika hybrid PE classification, extension masquerading, CVE-2026-108398 "
                    "(IMAGE_FILE_EXECUTABLE_IMAGE 0x0002 cleared), UMCI / SEC_COMMIT flat memory fallback "
                    "anomalies, defensive YARA rules, and Windows KB5127694 / VirtualBox 7.2.18+ host patch audit."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_path": {"type": "string", "default": "."},
                        "workspace_root": {"type": "string", "description": "Optional workspace root directory for strict path confinement"},
                        "include_host_audit": {"type": "boolean", "default": False, "description": "Include Windows KB5127694 and VirtualBox 7.2.18+ host patch audit"},
                        "include_yara": {"type": "boolean", "default": True, "description": "Evaluate defensive PE/.NET YARA rules"},
                    },
                },
            },
            {
                "name": "run_autonomous_hunt",
                "description": (
                    "[Unified Master CLI --hunt Agent Tool] Runs RFCHunt's turnkey autonomous hunt "
                    "pipeline (`rfc_hunt_swarm.py --hunt --once --headless-only`) for zero-side-effect "
                    "dry-run planning or a single bounded headless cycle (auto-submit & CAPTCHA bypass forbidden)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "targets": {"type": "array", "items": {"type": "string"}},
                        "folder": {"type": "string", "description": "Local repository folder alias (appended to targets)"},
                        "repos": {"type": "array", "items": {"type": "string"}},
                        "program": {"type": "string", "default": "generic"},
                        "sync_public_directory": {"type": "boolean", "default": False},
                        "eligibility_db": {"type": "string"},
                        "watchlist": {"type": "string"},
                        "min_efficiency": {"type": "number", "default": 80.0},
                        "portfolio_capacity": {"type": "integer", "default": 6},
                        "max_repos": {"type": "integer", "default": 4},
                        "out_dir": {"type": "string", "default": "out/autonomous_hunt"},
                        "embedded": {"type": "boolean", "default": False},
                        "no_llm": {"type": "boolean", "default": False},
                        "allow_blocked": {"type": "boolean", "default": False},
                        "browser_hunt": {"type": "boolean", "default": False},
                        "hunt_url": {"type": "string"},
                        "cdp_url": {"type": "string"},
                        "browser_profile": {"type": "string"},
                        "login_timeout": {"type": "number", "default": 300.0},
                        "swarm": {"type": "boolean", "default": False},
                        "swarm_workers": {"type": "integer"},
                        "dedup_db": {"type": "string"},
                        "force_rescan": {"type": "boolean", "default": False},
                        "no_stage_drafts": {"type": "boolean", "default": False},
                        "stage_drafts_api": {"type": "boolean", "default": False, "description": "Stage QA-verified HIGH/CRITICAL drafts server-side via HackerOne Hacker API v1 report_intents (draft-only, zero auto-submit)"},
                        "auto_replenish": {"type": "boolean", "default": False, "description": "Enable Hawkes/Gittins + attack-surface queue-starvation replenisher"},
                        "auto_replenish_max": {"type": "integer", "default": 2, "description": "Maximum fresh unlocked repos shallow-cloned per starved cycle (1..6)"},
                        "isolate_cycle_process": {"type": "boolean", "default": False, "description": "Run each LangGraph watch cycle inside an isolated short-lived worker subprocess for full OS heap reclamation"},
                        "force_qa_rescan": {"type": "boolean", "default": False, "description": "Bypass SHA-256 unchanged-draft QA cache (draft_qa_cache.json) and re-evaluate all legacy drafts"},
                        "dry_run": {"type": "boolean", "default": True},
                        "model": {"type": "string"},
                        "workspace_root": {"type": "string"},
                    },
                },
            },
            {
                "name": "generate_stride_threat_model",
                "description": (
                    "[Module 26 STRIDE + MITRE ATT&CK + Zero Trust + Attack Trees] Detects whether a codebase "
                    "has a threat model and generates an advanced Fusion-powered STRIDE threat model with "
                    "Trust Boundaries, Security Requirements, and downloadable SVG Attack Tree diagrams."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "default": "."},
                        "out_dir": {"type": "string", "default": "reports/stride_threat_model"},
                        "diagram_paths": {"type": "array", "items": {"type": "string"}},
                        "force_generate": {"type": "boolean", "default": True},
                        "write_to_repo": {"type": "boolean", "default": False},
                        "embedded": {"type": "boolean", "default": False},
                        "use_fusion": {"type": "boolean", "default": True},
                        "dry_run": {"type": "boolean", "default": False},
                        "query": {"type": "string"},
                        "workspace_root": {"type": "string"},
                    },
                },
            },
            {
                "name": "run_fast_ooda",
                "description": (
                    "[3-Stage Parallel OODA Triage Funnel] Runs Stage 1 parallel deterministic CPU checks, "
                    "Stage 2 ACDSO Pareto/Anomaly top-5 ranking, and Stage 3 bounded LLM verification."
                ),
                "inputSchema": {
                    "type": "object",
                    "required": ["target"],
                    "properties": {
                        "target": {"type": "string"},
                        "program": {"type": "string", "default": "generic"},
                        "cpu_workers": {"type": "integer"},
                        "blackboard_db": {"type": "string"},
                        "out_dir": {"type": "string"},
                        "embedded": {"type": "boolean", "default": False},
                        "resume": {"type": "boolean", "default": False},
                        "signal_score": {"type": "number", "default": 0.0},
                        "eligibility_db_path": {"type": "string"},
                        "model": {"type": "string"},
                        "workspace_root": {"type": "string"},
                    },
                },
            },
            {
                "name": "rank_bounty_programs",
                "description": (
                    "[ACDSO ML Program Selector] Ranks UNLOCKED public HackerOne programs using "
                    "survival anti-saturation, GroupKFold LTR, 6-objective Pareto knee, bandit & Two-Phase knapsack."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "eligibility_db_path": {"type": "string"},
                        "min_efficiency_pct": {"type": "number", "default": 80.0},
                        "preset": {"type": "string", "enum": ["signal_fast", "balanced", "max_ev"]},
                        "capacity": {"type": "integer", "default": 6},
                        "budget_minutes": {"type": "number", "default": 120.0},
                        "include_deferred": {"type": "boolean", "default": False},
                        "use_boost_tie_break": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "sync_hackerone_directory",
                "description": (
                    "[HackerOne Public Directory Sync] Syncs public HackerOne programs (newest launch first, "
                    ">=80% efficiency) or offline JSON snapshots into ProgramEligibilityDB v2."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "eligibility_db_path": {"type": "string"},
                        "snapshot_json": {"type": "string"},
                        "programs": {"type": "array", "items": {"type": "object"}},
                        "public_directory": {"type": "boolean", "default": False},
                        "public_endpoint": {"type": "string"},
                        "query": {"type": "string", "default": ""},
                        "limit": {"type": "integer", "default": 25},
                        "min_efficiency_pct": {"type": "number", "default": 80.0},
                        "bounties_only": {"type": "boolean", "default": False},
                        "vdp_only": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "score_fresh_commits",
                "description": "[ACDSO CommitDiffRanker] Scores and prioritizes <72h commits/PRs/releases with velocity burst detection and diff-scoped scanner routing.",
                "inputSchema": {
                    "type": "object",
                    "required": ["candidates"],
                    "properties": {
                        "candidates": {"type": "array", "items": {"type": "object"}},
                        "program_scores": {"type": "object"},
                        "repo_stars_map": {"type": "object"},
                    },
                },
            },
            {
                "name": "cluster_recon_assets",
                "description": "[ReconAssetClusterer] Clusters HTTP recon endpoints via K-Means++ + p95 noise threshold and classifies anomalous HTTP responses.",
                "inputSchema": {
                    "type": "object",
                    "required": ["assets"],
                    "properties": {
                        "assets": {"type": "array", "items": {"type": "object"}},
                        "program_handle": {"type": "string"},
                        "eligibility_db_path": {"type": "string"},
                        "max_clusters": {"type": "integer", "default": 8},
                    },
                },
            },
            {
                "name": "analyze_js_bundles",
                "description": "[JavaScriptBundleAnalyzer] Extracts hidden API/GraphQL/OIDC endpoints, DOM/postMessage sinks, source map leaks, and scoped recon clusters from JS bundles or a local folder.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Optional local repository/folder path to discover JS bundles (alias for bundles discovery)"},
                        "bundles": {"type": "array", "items": {"type": "object"}},
                        "program_handle": {"type": "string"},
                        "eligibility_db_path": {"type": "string"},
                        "cluster": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "classify_http_responses",
                "description": "[HTTPResponseAnomalyClassifier] Classifies anomalous HTTP responses via Welford streaming outlier scoring and baseline differential checks.",
                "inputSchema": {
                    "type": "object",
                    "required": ["responses"],
                    "properties": {
                        "responses": {"type": "array", "items": {"type": "object"}},
                        "baseline": {"type": "object"},
                        "program_handle": {"type": "string"},
                        "eligibility_db_path": {"type": "string"},
                    },
                },
            },
            {
                "name": "qa_bounty_drafts",
                "description": "[HackerOne Draft QA Phase] Runs 14 automated QA checks & lossless auto-repairs on Markdown drafts or exported draft JSON snapshots.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "markdown_body": {"type": "string"},
                        "markdown_file": {"type": "string"},
                        "snapshots": {"type": "array", "items": {"type": "object"}},
                        "title": {"type": "string", "default": ""},
                        "report_id": {"type": "integer", "default": 1},
                        "program": {"type": "string", "default": ""},
                        "verify_sources": {"type": "boolean", "default": False},
                        "qa_db_path": {"type": "string"},
                        "include_repaired_body": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "check_bounty_drafts",
                "description": "[HackerOne Cooldown Monitor] Strictly read-only inspection of tracked HackerOne drafts and cooldown readiness (never clicks Submit or Delete).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "db_path": {"type": "string"},
                        "qa_db_path": {"type": "string"},
                        "probe_id": {"type": "integer", "default": 4243972},
                        "probe_only": {"type": "boolean", "default": True},
                        "seed_only": {"type": "boolean", "default": True},
                        "snapshots": {"type": "array", "items": {"type": "object"}},
                        "max_per_day": {"type": "integer", "default": 2},
                        "mark_submitted": {"type": "integer"},
                    },
                },
            },
            {
                "name": "autoresearch_detector_ratchet",
                "description": (
                    "[Autoresearch Static Structural Detector Ratchet] Evolves declarative StructuralTemplateSpec "
                    "rules locally against Suite A adversarial false claims and Suite B CVE_PATCHED_PAIRS "
                    "under the Zero-False-Promotion Law (false_promotion_rate == 0.0, patched_fp == 0)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "max_iterations": {"type": "integer", "minimum": 0, "maximum": 100, "default": 6},
                        "budget_secs": {"type": "number", "minimum": 1.0, "maximum": 600.0, "default": 45.0},
                        "output_dir": {"type": "string", "default": "runs/autoresearch"},
                        "rules_path": {"type": "string"},
                        "use_llm": {"type": "boolean", "default": False},
                        "seed": {"type": "integer", "default": 42},
                        "update_rules": {"type": "boolean"},
                        "dry_run": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "run_semantic_boundary_audit",
                "description": "[M1 Multi-Language Semantic & Trust-Boundary Audit] Scans repositories across Python, Go, Rust, Ruby, Java, PHP, C#, and JS/TS for parser parity, token/JWT/session bypasses, redirect/proxy smuggling, raw secret logging, and SQL/command taint sinks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for repo_path)"},
                        "repo_path": {"type": "string", "default": "."},
                        "path": {"type": "string"},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "general"},
                        "max_duration_sec": {"type": "number", "description": "Optional cooperative scan time budget in seconds"},
                    },
                },
            },
            {
                "name": "monitor_js_bundle_delta",
                "description": "[M4 JS Bundle Delta Monitor] Beautifies JS bundles, extracts API/GraphQL/OIDC routes & DOM sinks, and tracks changes against persisted snapshots.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for repo_path)"},
                        "repo_path": {"type": "string", "default": "."},
                        "bundles": {"type": "array", "items": {"type": "object"}},
                        "program_handle": {"type": "string", "default": ""},
                        "output_dir": {"type": "string", "default": "reports"},
                    },
                },
            },
            {
                "name": "run_post_auth_bola_diff",
                "description": "[M4 Two-Account Post-Auth BOLA/IDOR Diff] Analyzes HAR 1.2 recordings and runs optional authorized multi-trial differential replay across auth profiles.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local folder/HAR path alias"},
                        "har_path": {"type": "string"},
                        "host": {"type": "string"},
                        "port": {"type": "integer", "default": 443},
                        "use_tls": {"type": "boolean", "default": True},
                        "auth_profile": {"type": "string"},
                        "authorized": {"type": "boolean", "default": False},
                        "allow_live_replay": {"type": "boolean", "default": False},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "general"},
                        "max_duration_sec": {"type": "number", "description": "Optional cooperative scan time budget in seconds"},
                    },
                },
            },
            {
                "name": "audit_openapi_graphql_schema",
                "description": "[M4 GraphQL & OpenAPI Schema Authorization Auditor] Audits GraphQL SDL schemas and OpenAPI/Swagger specs for missing field/mutation authz, introspection exposure, and unauthenticated admin operations.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for repo_path)"},
                        "repo_path": {"type": "string", "default": "."},
                        "schema_path": {"type": "string"},
                        "schema_text": {"type": "string"},
                    },
                },
            },
            {
                "name": "run_money_toolkit_stage",
                "description": "[M7 8-Tool Money-Making Bug Bounty Toolkit + OWASP ZAP] Runs authorization-gated live bounty stages (OWASP ZAP intense/autorun, Interactsh, DeltaRecon, APIFuzz, H2Race, Frida, OriginInfra, PlaywrightDOM).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/context folder alias"},
                        "host": {"type": "string"},
                        "target": {"type": "string", "description": "Target host or URL (alias for host)"},
                        "target_url": {"type": "string", "description": "Target URL (alias for host)"},
                        "tools": {"type": "array", "items": {"type": "string"}},
                        "authorized": {"type": "boolean", "default": False},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "general"},
                        "output_dir": {"type": "string", "default": "reports"},
                        "zap_approach": {"type": "string", "default": "autorun"},
                        "zap_mode": {"type": "string", "default": "passive"},
                        "zap_intensity": {"type": "string", "enum": ["baseline", "passive", "full", "intense"], "default": "intense"},
                    },
                },
            },
            {
                "name": "run_h2_race_probe",
                "description": "[M7 HTTP/2 Single-Packet Race Probe] Authorization-gated multi-trial HTTP/2 single-packet concurrency & H3 Alt-Svc prober.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string"},
                        "port": {"type": "integer", "default": 443},
                        "use_tls": {"type": "boolean", "default": True},
                        "authorized": {"type": "boolean", "default": False},
                        "path": {"type": "string", "default": "/"},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "general"},
                        "max_duration_sec": {"type": "number", "description": "Optional cooperative scan time budget in seconds"},
                    },
                },
            },
            {
                "name": "run_harness2_security_audit",
                "description": "[M4 Harness² Generalized Security Audit] Runs Harness2SecurityHarnessEngine Propose-Probe-Compose recursion over a local folder with strict 'general' vs 'hackerone' profile isolation and LeakFirewall protection.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "description": "Local repository/folder path (alias for repo_path)"},
                        "repo_path": {"type": "string", "default": "."},
                        "repo": {"type": "string"},
                        "scan_profile": {"type": "string", "enum": ["general", "hackerone"], "default": "general"},
                        "mode": {"type": "string", "enum": ["parallel", "sequential"], "default": "parallel"},
                        "k": {"type": "integer", "minimum": 1, "maximum": 3, "default": 1},
                        "domain": {"type": "string", "default": "auto"},
                        "runs_dir": {"type": "string", "default": "reports/harness2_security"},
                        "dry_run": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "plan_dynamic_tool_routing",
                "description": (
                    "Read-only, fail-closed dynamic tool routing planner for heavy local scanners "
                    "(CodeQL, Strix, Codex review, Claude diff review) and policy-aware live active scan "
                    "allowlist gating. Strictly enforces Draft-Only HITL (submission_allowed=False)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_path": {"type": "string", "default": ""},
                        "program_handle": {"type": "string", "default": ""},
                        "structured_scopes": {"type": "array", "items": {"type": "object"}},
                        "policy_text": {"type": "string", "default": ""},
                        "scope_exclusions": {"type": "array"},
                        "gateway_required": {"type": "boolean", "default": False},
                        "latest_policy_version_at": {"type": "string", "default": ""},
                        "free_ram_gb": {"type": "number"},
                        "cpu_busy_pct": {"type": "number"},
                        "docker_running": {"type": "boolean"},
                        "allowlist_path": {"type": "string"},
                        "workspace_root": {"type": "string"},
                    },
                },
            },
            {
                "name": "save_portal_drafts",
                "description": (
                    "Save staged local HackerOne drafts via Chrome/CDP portal draft sync (`Save draft` only; "
                    "strictly Draft-Only HITL — auto-submit and Submit Report clicks are unconditionally forbidden)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "program_handle": {"type": "string"},
                        "staged_draft_paths": {"type": "array", "items": {"type": "string"}},
                        "reports_dir": {"type": "string", "default": "reports"},
                        "cdp_url": {"type": "string", "default": "http://127.0.0.1:9222"},
                        "include_api_intents": {"type": "boolean", "default": True},
                        "max_drafts": {
                            "type": "integer",
                            "default": 0,
                            "minimum": 0,
                            "description": "Maximum drafts to save to HackerOne portal (0 = unlimited).",
                        },
                        "verify_in_portal": {"type": "boolean", "default": True},
                        "dry_run": {"type": "boolean", "default": True},
                        "auto_submit": {"type": "boolean", "default": False},
                        "confirm_submit": {"type": "boolean", "default": False},
                    },
                },
            },
            {
                "name": "build_program_scope_schema",
                "description": (
                    "[Mandatory Pre-Testing Program Scope & Acceptable-Rules Schema Builder] Parses HackerOne "
                    "policy_scopes HTML/JSON/Markdown, structured_scopes, inline policy text, email-discovered rules, "
                    "and optional fail-closed SSRF-guarded external policy/criteria URLs (e.g. "
                    "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues) into a canonical, persisted "
                    "ProgramScopeSchema enforced before testing any program."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "program_handle": {"type": "string", "description": "Bug bounty / HackerOne program handle (e.g. shopify, okg, automattic, manulife)"},
                        "program_name": {"type": "string", "default": ""},
                        "policy_text": {"type": "string", "default": "", "description": "Inline program policy / RoE text or Markdown"},
                        "policy_scopes_html": {"type": "string", "default": "", "description": "Raw HTML, JSON, or Markdown from hackerone.com/<handle>/policy_scopes"},
                        "policy_scopes_path": {"type": "string", "default": "", "description": "Optional local path to a saved policy_scopes HTML/JSON/Markdown file"},
                        "structured_scopes": {"type": "array", "items": {"type": "object"}, "description": "Optional HackerOne structured_scopes entries"},
                        "scope_exclusions": {"type": "array", "items": {"type": "object"}, "description": "Optional HackerOne scope_exclusions entries"},
                        "weaknesses": {"type": "array", "items": {"type": "object"}, "description": "Optional HackerOne program weakness/CWE entries"},
                        "external_policy_urls": {"type": "array", "items": {"type": "string"}, "description": "Optional external HTTPS policy/criteria URLs (SSRF-guarded)"},
                        "external_policy_docs": {"type": "object", "description": "Optional pre-fetched map of {url: html_or_markdown_text} for offline parsing"},
                        "researcher_username": {"type": "string", "default": ""},
                        "eligibility_db_path": {"type": "string", "default": ""},
                        "reports_dir": {"type": "string", "default": "reports"},
                        "allow_network": {"type": "boolean", "default": False, "description": "Opt-in read-only HTTPS fetch of external policy URLs (blocked on HTTP/private IPs/RFC1918/metadata; ignored under RFCHUNT_OFFLINE=1 or dry_run=True)"},
                        "dry_run": {"type": "boolean", "default": True},
                        "persist": {"type": "boolean", "default": True},
                    },
                    "required": ["program_handle"],
                },
            },
            {
                "name": "evaluate_program_scope_schema",
                "description": (
                    "[Mandatory Pre-Testing Program Scope & Rule Enforcer] Evaluates a target repository/folder/host/URL "
                    "and/or candidate findings losslessly (dropped_count==0) against a program's ProgramScopeSchema "
                    "before testing or drafting. Fails closed on testing freezes, stale checkouts, deprecated SDKs, "
                    "out-of-scope assets (overriding wildcards), and ineligible/unchained vulnerability classes."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "program_handle": {"type": "string", "description": "Bug bounty / HackerOne program handle"},
                        "folder": {"type": "string", "default": "", "description": "Local repository/folder path (alias for repo_path)"},
                        "repo_path": {"type": "string", "default": ""},
                        "repo": {"type": "string", "default": ""},
                        "target_repo": {"type": "string", "default": "", "description": "Repository URL or owner/repo slug"},
                        "host": {"type": "string", "default": "", "description": "Target hostname to verify against scope"},
                        "target_url": {"type": "string", "default": "", "description": "Target URL to verify against scope"},
                        "asset_identifier": {"type": "string", "default": ""},
                        "mode": {"type": "string", "enum": ["static", "live"], "default": "static"},
                        "target_synced_to_latest": {"type": "boolean"},
                        "findings": {"type": "array", "items": {"type": "object"}, "description": "Optional list of candidate findings to evaluate losslessly"},
                        "policy_text": {"type": "string", "default": ""},
                        "policy_scopes_html": {"type": "string", "default": ""},
                        "policy_scopes_path": {"type": "string", "default": "", "description": "Optional local path to a saved policy_scopes HTML/JSON/Markdown file"},
                        "structured_scopes": {"type": "array", "items": {"type": "object"}},
                        "scope_exclusions": {"type": "array", "items": {"type": "object"}},
                        "weaknesses": {"type": "array", "items": {"type": "object"}},
                        "external_policy_urls": {"type": "array", "items": {"type": "string"}},
                        "external_policy_docs": {"type": "object"},
                        "eligibility_db_path": {"type": "string", "default": ""},
                        "reports_dir": {"type": "string", "default": "reports"},
                        "dry_run": {"type": "boolean", "default": True},
                    },
                    "required": ["program_handle"],
                },
            },
            {
                "name": "train_acdso_bounty_ml",
                "description": (
                    "[ACDSO 4-Head Bounty ML Trainer] Trains and benchmarks the 4-head ACDSO ML ensemble "
                    "(d:\\harfile\\acdso ACDSOClassifier x2, ACDSOSurvivalAnalyzer, ACDSORanker, ActionOptimizer + "
                    "Disjoint LinUCB bandit) on real HackerOne outcome history against 4 baselines with 95% CIs."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "default": "", "description": "Optional workspace folder alias"},
                        "acdso_src_path": {"type": "string", "default": "", "description": "Optional explicit path to d:\\harfile\\acdso\\src"},
                        "reports_dir": {"type": "string", "default": "reports"},
                        "run_benchmark": {"type": "boolean", "default": True},
                        "dry_run": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "triage_bounty_drafts_ml",
                "description": (
                    "[ACDSO ML + Rule-Grounded Draft Portfolio Triager] Losslessly triages local or HackerOne portal "
                    "drafts into TIER_A_PUSH_READY, TIER_B_FIX_AND_VERIFY, and TIER_C_HOLD_DO_NOT_SUBMIT (dropped_count==0), "
                    "computes constrained cash-slot allocation, and enforces Draft-Only HITL."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "default": ""},
                        "drafts": {"type": "array", "items": {"type": "object"}, "description": "List of draft objects to triage"},
                        "drafts_path": {"type": "string", "default": "", "description": "Optional JSON file path containing drafts"},
                        "cash_only": {"type": "boolean", "default": True},
                        "max_slots": {"type": "integer", "default": 3, "minimum": 1, "maximum": 20},
                        "max_per_repo": {"type": "integer", "default": 1, "minimum": 1, "maximum": 5},
                        "check_upstream_online": {"type": "boolean", "default": False},
                        "dry_run": {"type": "boolean", "default": True},
                    },
                },
            },
            {
                "name": "run_bounty_money_pipeline",
                "description": (
                    "[Cash-Optimized Bounty Money Pipeline] Enforces ProgramScopeSchema, DraftQAChecker, ACDSO ML "
                    "triage, and Lean 4 DraftQualityGate; saves verified Tier A drafts atomically to local disk/SQLite "
                    "and optionally pushes them to HackerOne Web Portal Drafts (`More -> Draft`, strictly Draft-Only HITL)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder": {"type": "string", "default": ""},
                        "candidates": {"type": "array", "items": {"type": "object"}},
                        "candidates_path": {"type": "string", "default": ""},
                        "reports_dir": {"type": "string", "default": "reports"},
                        "cash_only": {"type": "boolean", "default": True},
                        "retrain_ml": {"type": "boolean", "default": False},
                        "save_local": {"type": "boolean", "default": True},
                        "push_portal_drafts": {"type": "boolean", "default": False},
                        "cdp_url": {"type": "string", "default": "http://127.0.0.1:9222"},
                        "max_slots": {"type": "integer", "default": 3, "minimum": 1, "maximum": 20},
                        "max_per_repo": {"type": "integer", "default": 1, "minimum": 1, "maximum": 5},
                        "min_ev_usd": {"type": "number", "default": 150.0},
                        "dry_run": {"type": "boolean", "default": True},
                        "auto_submit": {"type": "boolean", "default": False},
                        "confirm_submit": {"type": "boolean", "default": False},
                    },
                },
            },
        ]

    @staticmethod
    def _reject_shell_execution(args: Dict[str, Any]) -> None:
        if args.get("shell") not in (None, False):
            raise PermissionError("shell=True is forbidden by ExecutionPolicy.")
        raw_cmd = args.get("command")
        if isinstance(raw_cmd, str):
            raise PermissionError("Raw shell command strings are forbidden by ExecutionPolicy.")

    @staticmethod
    def _parse_strict_bool(args: Dict[str, Any], key: str, default: Optional[bool]) -> Optional[bool]:
        if key not in args or args[key] is None:
            return default
        val = args[key]
        if not isinstance(val, bool):
            raise ValueError(f"Parameter '{key}' must be a boolean.")
        return val

    @staticmethod
    def _parse_strict_int(
        args: Dict[str, Any],
        key: str,
        default: Optional[int],
        *,
        min_val: Optional[int] = None,
        max_val: Optional[int] = None,
        allow_none: bool = True,
    ) -> Optional[int]:
        if key not in args:
            return default
        val = args[key]
        if val is None:
            if allow_none:
                return default
            raise ValueError(f"Parameter '{key}' must be an integer.")
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"Parameter '{key}' must be an integer.")
        if min_val is not None and val < min_val:
            raise ValueError(f"Parameter '{key}' must be >= {min_val}, got {val}.")
        if max_val is not None and val > max_val:
            raise ValueError(f"Parameter '{key}' must be <= {max_val}, got {val}.")
        return val

    @staticmethod
    def _parse_strict_float(
        args: Dict[str, Any],
        key: str,
        default: Optional[float],
        *,
        min_val: Optional[float] = None,
        max_val: Optional[float] = None,
    ) -> Optional[float]:
        if key not in args or args[key] is None:
            return default
        val = args[key]
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValueError(f"Parameter '{key}' must be numeric.")
        fval = float(val)
        if not math.isfinite(fval):
            raise ValueError(f"Parameter '{key}' must be finite.")
        if min_val is not None and fval < min_val:
            raise ValueError(f"Parameter '{key}' must be >= {min_val}, got {fval}.")
        if max_val is not None and fval > max_val:
            raise ValueError(f"Parameter '{key}' must be <= {max_val}, got {fval}.")
        return fval

    @staticmethod
    def _parse_strict_str(
        args: Dict[str, Any],
        key: str,
        default: Optional[str] = None,
        *,
        allow_empty: bool = False,
    ) -> Optional[str]:
        if key not in args or args[key] is None:
            return default
        val = args[key]
        if not isinstance(val, str):
            raise ValueError(f"Parameter '{key}' must be a string.")
        if "\x00" in val:
            raise ValueError(f"Parameter '{key}' contains invalid NUL byte.")
        if not allow_empty and not val.strip():
            raise ValueError(f"Parameter '{key}' must be a non-empty string.")
        return val

    @staticmethod
    def _parse_str_list(
        args: Dict[str, Any],
        key: str,
        default: Optional[List[str]] = None,
    ) -> Optional[List[str]]:
        if key not in args or args[key] is None:
            return default
        val = args[key]
        if not isinstance(val, list):
            raise ValueError(f"Parameter '{key}' must be an array of strings.")
        out: List[str] = []
        for item in val:
            if not isinstance(item, str) or "\x00" in item:
                raise ValueError(f"Parameter '{key}' items must be valid strings.")
            out.append(item)
        return out

    @staticmethod
    def _authorize_mcp_target(
        raw_host: Any,
        *,
        port: Optional[int] = None,
        use_tls: Optional[bool] = None,
        authorized: bool = False,
    ) -> Tuple[str, int, bool]:
        if not isinstance(raw_host, str) or not raw_host.strip():
            raise ValueError("Parameter 'host' must be a non-empty string.")
        if "\x00" in raw_host or any(ord(ch) < 32 for ch in raw_host) or any(ch.isspace() for ch in raw_host):
            raise PermissionError("Target host contains forbidden control or whitespace characters.")

        from engine.safe_network_validator import parse_host_and_port, validate_and_authorize_target

        clean_host, resolved_port, resolved_tls = parse_host_and_port(
            raw_host.strip(),
            default_port=port,
            use_tls=use_tls,
        )
        if clean_host in ("0.0.0.0", "::"):
            TargetAuthorizationGate.check_target(clean_host)
        ok, reason = validate_and_authorize_target(clean_host, authorized=authorized)
        if not ok:
            raise PermissionError(f"Target authorization failed for {clean_host}: {reason}")
        TargetAuthorizationGate.check_auth(host=clean_host, payload_len=0)
        return clean_host, resolved_port, resolved_tls

    def _build_mcp_approval_gate(
        self,
        args: Dict[str, Any],
        task_id: str,
        workspace_root: Optional[Union[str, Path]] = None,
    ):
        from engine.approval_gate import ApprovalGate

        mode_raw = self._parse_strict_str(args, "approval_mode", "policy")
        approval_mode = (mode_raw or "policy").strip().lower()
        if approval_mode not in ("policy", "deny"):
            raise ValueError(
                f"Unsupported MCP approval_mode {approval_mode!r}; allowed values: 'policy', 'deny'."
            )
        rules_path = self._parse_strict_str(args, "approval_rules", None)
        if rules_path:
            rules_path = self._validate_mcp_scan_path(
                rules_path,
                workspace_root=workspace_root,
                allow_directory=False,
            )
            return ApprovalGate.from_rules_file(
                rules_path,
                mode=approval_mode,
                db=self.db,
                task_id=task_id,
            )
        return ApprovalGate(mode=approval_mode, db=self.db, task_id=task_id)

    @staticmethod
    def _attach_formal_papers(
        payload: Any,
        *,
        target_root: Optional[str] = None,
        reports_dir: Optional[str] = None,
        scan_profile: Optional[str] = None,
        tool_name: str = "",
        skip_formal_papers: bool = False,
    ) -> Any:
        if not isinstance(payload, dict):
            return payload
        try:
            from pathlib import Path as _Path
            from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

            return validate_tool_output_with_formal_papers(
                payload,
                target_root=target_root,
                reports_dir=_Path(reports_dir) if reports_dir else None,
                scan_profile=scan_profile,
                tool_name=tool_name,
                skip_formal_papers=skip_formal_papers,
            )
        except Exception:
            return payload

    def _execute_tool(self, name: str, args: Dict[str, Any]) -> Any:
        if name == "run_continuous_hunt":
            token = args.get("supervisor_token") or os.environ.get("RFCHUNT_SUPERVISOR_TOKEN")
            TargetAuthorizationGate.check_auth(
                host=args.get('target_host', '127.0.0.1'),
                payload_len=0,
                is_heavy_hunt=True,
                supervisor_token=token,
            )
            hunter = ContinuousFlawHunter(
                target_host=args.get("target_host", "127.0.0.1"),
                target_port=args.get("target_port", 8080),
                use_tls=args.get("use_tls", False),
                preferred_model=args.get("model", "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"),
                use_fusion=args.get("use_fusion", True),
                db_path=self.db_path,
                on_progress=lambda msg: sys.stderr.write(f"{msg}\n"),
            )
            flaws = hunter.run_until_flaw(
                max_rfcs=args.get("max_rfcs", 10),
                stop_on_first_flaw=args.get("stop_on_first_flaw", True),
            )
            return {"status": "success", "flaws_found": len(flaws), "flaws": flaws}

        elif name == "fetch_rfc":
            if args.get("discover_recent"):
                nums = self.fetcher.discover_recent_rfcs(max_discover=int(args["discover_recent"]))
                return {"discovered_recent_rfcs": nums}
            num = args.get("rfc_number", 9112)
            text = self.fetcher.fetch_rfc_by_number(num)
            return {"rfc_number": num, "length": len(text) if text else 0, "status": "fetched" if text else "failed"}

        elif name == "chunk_and_inspire":
            if "rfc_text" not in args or args["rfc_text"] is None:
                raise ValueError("Missing required parameter 'rfc_text'.")
            text = str(args["rfc_text"])
            sentences = args.get("sentences_per_chunk", 2)
            fragments = RFCChunker.chunk_document(text, sentences_per_chunk=sentences)
            return {"fragment_count": len(fragments), "fragments": fragments[:10]}

        elif name == "generate_probes":
            if "rfc_fragment" not in args or args["rfc_fragment"] is None:
                raise ValueError("Missing required parameter 'rfc_fragment'.")
            generator = ProbeGenerator(
                preferred_model=args.get("model", "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"),
                use_fusion=args.get("use_fusion", True),
                db=self.db,
            )
            probes = generator.generate_candidate_probes(str(args["rfc_fragment"]))
            return {"probe_count": len(probes), "probes": probes}

        elif name == "evaluate_probe":
            raw_req = args.get("raw_request") or ""
            req_len = len(raw_req.encode("utf-8") if isinstance(raw_req, str) else raw_req)
            TargetAuthorizationGate.check_auth(
                host=args.get('target_host', '127.0.0.1'),
                payload_len=req_len,
            )
            if "raw_request" not in args or args["raw_request"] is None:
                raise ValueError("Missing required parameter 'raw_request'.")
            harness = DeterministicHarness(
                host=args.get("target_host", "127.0.0.1"),
                port=args.get("target_port", 8080),
                use_tls=args.get("use_tls", False),
                db=self.db,
            )
            probe_dict = {
                "raw_request": args["raw_request"],
                "rationale": "MCP triggered evaluation",
                "is_clean": False,
            }
            is_vuln, desync_class, details, meta = harness.run_evaluation(probe_dict)
            return {
                "is_vulnerable": is_vuln,
                "desync_class": desync_class,
                "details": details,
                "anomalies": meta.get("anomalies", []),
            }

        elif name == "weaponize_dangling_byte":
            base_trig = args.get("base_trigger") or ""
            trig_len = len(base_trig.encode("utf-8") if isinstance(base_trig, str) else base_trig)
            token = args.get("supervisor_token") or os.environ.get("RFCHUNT_SUPERVISOR_TOKEN")
            TargetAuthorizationGate.check_auth(
                host=args.get('target_host', '127.0.0.1'),
                payload_len=trig_len,
                is_weaponization=True,
                supervisor_token=token,
            )
            if "base_trigger" not in args or args["base_trigger"] is None:
                raise ValueError("Missing required parameter 'base_trigger'.")
            weaponizer = RQPWeaponizer(
                host=args.get("target_host", "127.0.0.1"),
                port=args.get("target_port", 8080),
                use_tls=args.get("use_tls", False),
                db=self.db,
            )
            is_stolen, reason, evidence = weaponizer.test_dangling_byte_rqp(args["base_trigger"])
            return {"is_weaponized": is_stolen, "reason": reason, "evidence": evidence}

        elif name == "cascade_extrapolate":
            cascade = DiscoveryCascade(
                preferred_model=args.get("model", "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"),
                db=self.db,
            )
            res = cascade.cascade_from_finding(args)
            return res or {"status": "no_extrapolation_generated"}

        elif name == "get_database_stats":
            with self.db._lock:
                c = self.db.conn.cursor()
                try:
                    c.execute("SELECT COUNT(*) FROM rfcs")
                    rfcs_count = c.fetchone()[0]
                    c.execute("SELECT COUNT(*) FROM fragments")
                    fragments_count = c.fetchone()[0]
                    c.execute("SELECT COUNT(*) FROM probes")
                    probes_count = c.fetchone()[0]
                    c.execute("SELECT COUNT(*) FROM evaluations WHERE is_vulnerable = 1")
                    vulns_count = c.fetchone()[0]
                    c.execute("SELECT COUNT(*) FROM anomalies")
                    anomalies_count = c.fetchone()[0]
                finally:
                    c.close()
            return {
                "rfcs_ingested": rfcs_count,
                "fragments_stored": fragments_count,
                "probes_generated": probes_count,
                "confirmed_vulnerabilities": vulns_count,
                "anomalies_detected": anomalies_count,
            }

        elif name == "raptor_status":
            return self.raptor.check_status()

        elif name == "raptor_describe_target":
            self._reject_shell_execution(args)
            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            raw_t = str(args.get("folder") or args.get("target_path") or args.get("repo") or args.get("path") or ".")
            t_path = self._validate_mcp_scan_path(
                raw_t,
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            return self._attach_formal_papers(
                self.raptor.describe_target(t_path),
                target_root=t_path,
                tool_name="raptor_describe_target",
            )

        elif name == "raptor_scan_project":
            self._reject_shell_execution(args)
            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            t_path = str(args.get("folder") or args.get("target_path") or args.get("repo") or args.get("path") or ".")
            mode = args.get("mode", "scan")
            model = args.get("model", "fenkohq/foundation-sec-8b:latest")
            pg = args.get("policy_groups", "")
            codeql = args.get("include_codeql", False)
            if mode == "web" or t_path.startswith("http://") or t_path.startswith("https://"):
                from engine.safe_network_validator import parse_host_and_port, validate_and_authorize_target
                host, port, tls = parse_host_and_port(t_path, use_tls=None)
                authorized = bool(args.get("authorized", False))
                ok, reason = validate_and_authorize_target(host, authorized=authorized)
                if not ok:
                    raise PermissionError(reason)
                return self.raptor.run_host_scan(host=host, port=port, use_tls=tls, authorized=authorized)
            validated_t_path = self._validate_mcp_scan_path(
                t_path,
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            return self.raptor.run_scan(
                target_path=validated_t_path,
                mode=mode,
                model=model,
                policy_groups=pg,
                include_codeql=codeql,
            )

        elif name == "raptor_list_findings":
            self._reject_shell_execution(args)
            max_i = args.get("max_items", 50)
            findings = self.raptor.list_all_findings(max_items=max_i)
            return self._attach_formal_papers(
                {
                    "total_findings": len(findings),
                    "findings": findings,
                    "credit": {
                        "framework": RAPTOR_PROJECT_TITLE,
                        "authors": RAPTOR_AUTHORS,
                        "url": RAPTOR_REPO_URL,
                    },
                },
                tool_name="raptor_list_findings",
            )

        elif name in ("run_all_scans", "mantis_scan_all"):
            self._reject_shell_execution(args)
            from engine.external_scanners import _normalize_nuclei_tags
            from engine.mantis_integrator import DEFAULT_ABLITERATED_MODEL, run_unified_all_scans

            folder_arg = self._parse_strict_str(args, "folder", None)
            repo = self._parse_strict_str(args, "repo", None) or folder_arg
            path = self._parse_strict_str(args, "path", None)
            remote_host = self._parse_strict_str(args, "host", None)
            targets_arg = self._parse_strict_str(args, "targets", None)
            remote_port = self._parse_strict_int(args, "port", None, min_val=1, max_val=65535)
            remote_tls = self._parse_strict_bool(args, "tls", None)
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            approval_mode_raw = self._parse_strict_str(args, "approval_mode", "policy")
            approval_mode = (approval_mode_raw or "policy").strip().lower()
            if approval_mode not in ("policy", "deny"):
                raise ValueError(
                    f"Unsupported MCP approval_mode {approval_mode!r}; allowed values: 'policy', 'deny'."
                )
            approval_rules = self._parse_strict_str(args, "approval_rules", None)
            enable_ext = bool(self._parse_strict_bool(args, "enable_external_scanners", False))
            httpx_scan = self._parse_strict_bool(args, "httpx_scan", None)
            katana_scan = self._parse_strict_bool(args, "katana_scan", None)
            nuclei_scan = self._parse_strict_bool(args, "nuclei_scan", None)
            raw_ntags = args.get("nuclei_tags")
            if raw_ntags is not None:
                try:
                    _normalize_nuclei_tags(raw_ntags)
                except TypeError as te:
                    raise ValueError(str(te)) from te
            scanner_iso = (self._parse_strict_str(args, "scanner_isolation", "host") or "host").strip().lower()
            if scanner_iso not in ("host", "docker"):
                raise ValueError(
                    f"Unsupported scanner_isolation {scanner_iso!r}; expected 'host' or 'docker'."
                )
            docker_image = self._parse_strict_str(args, "docker_image", None)
            docker_network = self._parse_strict_str(args, "docker_network", None)
            artex_live = self._parse_strict_bool(args, "artex_live", None)
            artex_multiturn = self._parse_strict_bool(args, "artex_multiturn", None)
            artex_intent_turns = int(self._parse_strict_int(args, "artex_intent_turns", 0, min_val=0) or 0)
            artex_intent_tokens = int(self._parse_strict_int(args, "artex_intent_tokens", 0, min_val=0) or 0)
            depth = int(self._parse_strict_int(args, "depth", 30, min_val=1, max_val=100) or 30)
            mantis_mode = str(self._parse_strict_str(args, "mantis_mode", "full") or "full")
            use_fusion_arg = bool(self._parse_strict_bool(args, "use_fusion", True))
            reports_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            raw_artex_rounds = self._parse_strict_int(args, "artex_rounds", 1, min_val=0)
            artex_rounds = 1 if raw_artex_rounds is None else int(raw_artex_rounds)
            artex_url = self._parse_strict_str(args, "artex_url", None)
            artex_token = self._parse_strict_str(args, "artex_token", None)
            artex_proxy = self._parse_strict_str(args, "artex_proxy", None)
            artex_noise_profile = self._parse_strict_str(args, "artex_noise_profile", None)
            artex_llm_profiles = self._parse_str_list(args, "artex_llm_profiles", None)
            artex_llm_rotate = bool(self._parse_strict_bool(args, "artex_llm_rotate", False))
            artex_wait_sse = bool(self._parse_strict_bool(args, "artex_wait_sse", False))
            artex_budget_turns = int(self._parse_strict_int(args, "artex_budget_turns", 0, min_val=0) or 0)
            artex_retest = self._parse_strict_bool(args, "artex_retest", None)
            artex_workers = int(self._parse_strict_int(args, "artex_workers", 3, min_val=1) or 3)
            embedded_proxy = self._parse_strict_bool(args, "embedded_proxy", None)
            auth_profile = self._parse_strict_str(args, "auth_profile", None)
            import_har = self._parse_strict_str(args, "import_har", None)
            import_openapi = self._parse_strict_str(args, "import_openapi", None)
            scope_file = self._parse_strict_str(args, "scope_file", None)
            strict_poe = self._parse_strict_bool(args, "strict_poe", None)
            export_advisory = self._parse_strict_bool(args, "export_advisory", None)
            export_csv = self._parse_strict_bool(args, "export_csv", None)
            hybrid_mode = bool(self._parse_strict_bool(args, "hybrid", False))
            export_archive = self._parse_strict_bool(args, "export_archive", None)
            archive_key_file = self._parse_strict_str(args, "archive_key_file", None)
            enable_stride_arg = self._parse_strict_bool(args, "enable_stride", None)
            stride_diagrams_arg = self._parse_str_list(args, "stride_diagrams", None) or []
            stride_write_repo_arg = bool(self._parse_strict_bool(args, "stride_write_repo", False))
            enable_rea = bool(self._parse_strict_bool(args, "enable_rea", True))
            if self._parse_strict_bool(args, "no_rea", False):
                enable_rea = False
            rea_target = self._parse_strict_str(args, "rea_target", None)
            rea_use_cli = bool(
                self._parse_strict_bool(args, "rea_use_cli", False)
                or self._parse_strict_bool(args, "rea_cli", False)
            )
            enable_ensemble = bool(self._parse_strict_bool(args, "enable_ensemble", True))
            ensemble_tools = self._parse_str_list(args, "ensemble_tools", None)
            enable_diff_review = bool(self._parse_strict_bool(args, "enable_diff_review", False))
            enable_exhaustive_local = bool(self._parse_strict_bool(args, "enable_exhaustive_local", True))
            enable_codex_review = bool(self._parse_strict_bool(args, "enable_codex_review", False))
            enable_strix = bool(self._parse_strict_bool(args, "enable_strix", False))
            strix_mode = (self._parse_strict_str(args, "strix_mode", "quick") or "quick").strip().lower()
            if strix_mode not in ("quick", "standard", "deep"):
                raise ValueError(f"Unsupported strix_mode {strix_mode!r}; expected 'quick', 'standard', or 'deep'.")
            enable_cyberstrike_ai = bool(self._parse_strict_bool(args, "enable_cyberstrike_ai", True))
            cyberstrike_url = self._parse_strict_str(args, "cyberstrike_url", None, allow_empty=True) or None
            cyberstrike_token = self._parse_strict_str(args, "cyberstrike_token", None, allow_empty=True) or None
            cyberstrike_mode = (self._parse_strict_str(args, "cyberstrike_mode", "auto") or "auto").strip().lower()
            if cyberstrike_mode not in ("auto", "audit", "api"):
                raise ValueError(f"Unsupported cyberstrike_mode {cyberstrike_mode!r}; expected 'auto', 'audit', or 'api'.")
            if cyberstrike_url:
                from engine.cyberstrike_ai_bridge import validate_cyberstrike_api_url as _mcp_val_cs_url

                ok_cs, reason_cs, _ = _mcp_val_cs_url(cyberstrike_url, authorized=authorized)
                if not ok_cs:
                    raise PermissionError(f"CyberStrikeAI URL validation failed: {reason_cs}")
            enable_leangate_path_accuracy = bool(self._parse_strict_bool(args, "enable_leangate_path_accuracy", True))
            max_duration_sec = self._parse_strict_float(
                args,
                "max_duration_sec",
                None,
                min_val=1.0,
                max_val=3600.0,
            )
            enable_compliance_map = bool(self._parse_strict_bool(args, "enable_compliance_map", True))
            enable_pqc_cbom = bool(self._parse_strict_bool(args, "enable_pqc_cbom", True))
            panel_models = self._parse_str_list(args, "panel_models", None)
            from engine.scan_accuracy_gate import resolve_scan_profile as _mcp_resolve_scan_profile

            raw_scan_profile = self._parse_strict_str(args, "scan_profile", None)
            raw_program_meta = args.get("program_meta")
            if raw_program_meta is not None and not isinstance(raw_program_meta, dict):
                raise ValueError("Parameter 'program_meta' must be an object.")
            policy_text_arg = self._parse_strict_str(args, "policy_text", "", allow_empty=True) or ""
            eff_scan_profile = _mcp_resolve_scan_profile(
                raw_scan_profile,
                program_meta=raw_program_meta,
                policy_text=policy_text_arg,
            )
            enable_pe_audit = bool(self._parse_strict_bool(args, "enable_pe_audit", True))
            pe_include_host_audit = bool(self._parse_strict_bool(args, "pe_include_host_audit", False))
            pe_include_yara = bool(self._parse_strict_bool(args, "pe_include_yara", True))

            if remote_host is not None:
                self._authorize_mcp_target(
                    remote_host,
                    port=remote_port,
                    use_tls=remote_tls,
                    authorized=authorized,
                )
            if targets_arg is not None:
                raw_targets_list = [t.strip() for t in targets_arg.split(",") if t.strip()]
                if not raw_targets_list:
                    if remote_host is None:
                        TargetAuthorizationGate.check_rate_limit()
                    raise ValueError("Parameter 'targets' must contain at least one non-empty target host.")
                for idx, t_item in enumerate(raw_targets_list):
                    if remote_host is None and idx == 0:
                        self._authorize_mcp_target(
                            t_item,
                            port=remote_port,
                            use_tls=remote_tls,
                            authorized=authorized,
                        )
                    else:
                        if "\x00" in t_item or any(ord(ch) < 32 for ch in t_item) or any(ch.isspace() for ch in t_item):
                            raise PermissionError("Target host contains forbidden control or whitespace characters.")
                        from engine.safe_network_validator import parse_host_and_port, validate_and_authorize_target
                        t_clean, _, _ = parse_host_and_port(t_item, default_port=remote_port, use_tls=remote_tls)
                        if t_clean in ("0.0.0.0", "::"):
                            TargetAuthorizationGate.check_target(t_clean)
                        ok, reason = validate_and_authorize_target(t_clean, authorized=authorized)
                        if not ok:
                            raise PermissionError(f"Target authorization failed for {t_clean}: {reason}")
                        TargetAuthorizationGate.check_target(t_clean)
            if remote_host is None and targets_arg is None:
                TargetAuthorizationGate.check_rate_limit()

            kitesurf_cdp_url_arg = self._parse_strict_str(args, "kitesurf_cdp_url", None, allow_empty=True) or None
            kitesurf_token_arg = self._parse_strict_str(args, "kitesurf_token", None, allow_empty=True) or None
            kitesurf_url_arg = self._parse_strict_str(args, "kitesurf_url", None, allow_empty=True) or None
            if kitesurf_cdp_url_arg or kitesurf_url_arg:
                from engine.kitesurf_cdp import _validate_url_and_policy as _mcp_validate_ks_url

                if kitesurf_cdp_url_arg:
                    _mcp_validate_ks_url(
                        kitesurf_cdp_url_arg,
                        allowed_schemes=("ws", "wss", "http", "https"),
                        authorized=authorized,
                        rationale="Validate MCP Kitesurf CDP endpoint before unified scan",
                        label="Kitesurf CDP endpoint",
                    )
                if kitesurf_url_arg:
                    _mcp_validate_ks_url(
                        kitesurf_url_arg,
                        allowed_schemes=("http", "https"),
                        authorized=authorized,
                        rationale="Validate MCP Kitesurf target URL before unified scan",
                        label="Kitesurf target",
                    )

            resolved_repo = None
            resolved_path = None
            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            primary_ws: Optional[Union[str, Path]] = explicit_ws_root
            if repo or path or (not remote_host and not targets_arg):
                if repo is not None:
                    resolved_repo = self._validate_mcp_scan_path(
                        repo, workspace_root=explicit_ws_root, allow_directory=True
                    )
                    if not os.path.exists(resolved_repo):
                        return {"error": f"Target path does not exist: {resolved_repo}"}
                if path is not None:
                    resolved_path = self._validate_mcp_scan_path(
                        path, workspace_root=explicit_ws_root, allow_directory=True
                    )
                    if not os.path.exists(resolved_path):
                        return {"error": f"Target path does not exist: {resolved_path}"}
                if repo is None and path is None:
                    resolved_repo = self._validate_mcp_scan_path(
                        ".", workspace_root=explicit_ws_root, allow_directory=True
                    )
                    if not os.path.exists(resolved_repo):
                        return {"error": f"Target path does not exist: {resolved_repo}"}
                primary_candidate = resolved_repo or resolved_path
                if primary_ws is None and primary_candidate:
                    primary_ws = (
                        primary_candidate
                        if os.path.isdir(primary_candidate)
                        else os.path.dirname(primary_candidate)
                    )
            if rea_target is not None:
                rea_target = self._validate_mcp_scan_path(
                    rea_target, workspace_root=primary_ws, allow_directory=True
                )
            if import_har is not None:
                import_har = self._validate_mcp_scan_path(
                    import_har, workspace_root=primary_ws, allow_directory=False
                )
            if import_openapi is not None:
                import_openapi = self._validate_mcp_scan_path(
                    import_openapi, workspace_root=primary_ws, allow_directory=False
                )
            if scope_file is not None:
                scope_file = self._validate_mcp_scan_path(
                    scope_file, workspace_root=primary_ws, allow_directory=False
                )
            if auth_profile is not None:
                ap_parts = [p.strip() for p in auth_profile.split(",")]
                if not ap_parts or any(not p for p in ap_parts):
                    raise PermissionError("Unsafe MCP auth_profile rejected: empty profile path entry.")
                validated_ap_parts: List[str] = [
                    self._validate_mcp_scan_path(
                        ap_item, workspace_root=primary_ws, allow_directory=False
                    )
                    for ap_item in ap_parts
                ]
                auth_profile = ",".join(validated_ap_parts)
            if approval_rules is not None:
                approval_rules = self._validate_mcp_scan_path(
                    approval_rules, workspace_root=primary_ws, allow_directory=False
                )
            if archive_key_file is not None:
                archive_key_file = self._validate_mcp_scan_path(
                    archive_key_file, workspace_root=primary_ws, allow_directory=False
                )
            if stride_diagrams_arg:
                stride_diagrams_arg = [
                    self._validate_mcp_scan_path(dp, workspace_root=primary_ws, allow_directory=False)
                    for dp in stride_diagrams_arg
                ]
            explicit_out_ws = self._has_explicit_output_confinement(args)
            reports_dir = self._validate_mcp_output_dir(
                reports_dir,
                workspace_root=(explicit_ws_root or primary_ws),
                enforce_explicit_ws=explicit_out_ws,
            )

            with _suppress_stdout_to_stderr():
                scan_result = run_unified_all_scans(
                    repo=resolved_repo,
                    path=resolved_path,
                    depth=depth,
                    mantis_mode=mantis_mode,
                    use_fusion=use_fusion_arg,
                    preferred_model=DEFAULT_ABLITERATED_MODEL,
                    db=self.db,
                    reports_dir=reports_dir,
                    artex_rounds=artex_rounds,
                    host=remote_host,
                    targets=targets_arg,
                    port=remote_port,
                    use_tls=remote_tls,
                    authorized=authorized,
                    artex_url=artex_url,
                    artex_token=artex_token,
                    artex_proxy=artex_proxy,
                    artex_noise_profile=artex_noise_profile,
                    artex_llm_profiles=artex_llm_profiles,
                    artex_llm_rotate=artex_llm_rotate,
                    artex_wait_sse=artex_wait_sse,
                    artex_budget_turns=artex_budget_turns,
                    artex_retest=artex_retest,
                    artex_workers=artex_workers,
                    artex_live=artex_live,
                    embedded_proxy=embedded_proxy,
                    auth_profile=auth_profile,
                    import_har=import_har,
                    import_openapi=import_openapi,
                    scope_file=scope_file,
                    approval_mode=approval_mode,
                    approval_rules=approval_rules,
                    strict_poe=strict_poe,
                    export_advisory=export_advisory,
                    export_csv=export_csv,
                    export_archive=export_archive,
                    archive_key_file=archive_key_file,
                    hybrid=hybrid_mode,
                    quiet=True,
                    enable_external_scanners=enable_ext,
                    httpx_scan=httpx_scan,
                    katana_scan=katana_scan,
                    nuclei_scan=nuclei_scan,
                    nuclei_tags=raw_ntags,
                    scanner_isolation=scanner_iso,
                    docker_image=docker_image,
                    docker_network=docker_network,
                    artex_multiturn=artex_multiturn,
                    artex_intent_turns=artex_intent_turns,
                    artex_intent_tokens=artex_intent_tokens,
                    enable_rea=enable_rea,
                    rea_target=rea_target,
                    rea_use_cli=rea_use_cli,
                    enable_ensemble=enable_ensemble,
                    ensemble_tools=ensemble_tools,
                    enable_diff_review=enable_diff_review,
                    enable_compliance_map=enable_compliance_map,
                    enable_pqc_cbom=enable_pqc_cbom,
                    panel_models=panel_models,
                    scan_profile=eff_scan_profile,
                    program_meta=raw_program_meta,
                    policy_text=policy_text_arg,
                    kitesurf_cdp_url=kitesurf_cdp_url_arg,
                    kitesurf_token=kitesurf_token_arg,
                    kitesurf_url=kitesurf_url_arg,
                    har_path=self._parse_strict_str(args, "har_path", None, allow_empty=True) or None,
                    har_output_path=self._parse_strict_str(args, "har_output_path", None, allow_empty=True) or None,
                    enable_har_hunt=bool(self._parse_strict_bool(args, "enable_har_hunt", True)),
                    har_enable_llm=bool(self._parse_strict_bool(args, "har_enable_llm", False)),

                    enable_pe_audit=enable_pe_audit,
                    pe_include_host_audit=pe_include_host_audit,
                    pe_include_yara=pe_include_yara,
                    enable_money_toolkit=bool(self._parse_strict_bool(args, "enable_money_toolkit", False)),
                    money_tools=self._parse_str_list(args, "money_tools", None),
                    zap_intensity=str(self._parse_strict_str(args, "zap_intensity", "intense") or "intense"),
                    workspace_root=explicit_ws_root,
                    confine_reports_to_workspace_root=explicit_out_ws,
                    enable_exhaustive_local=enable_exhaustive_local,
                    enable_codex_review=enable_codex_review,
                    enable_strix=enable_strix,
                    strix_mode=strix_mode,
                    enable_cyberstrike_ai=enable_cyberstrike_ai,
                    cyberstrike_url=cyberstrike_url,
                    cyberstrike_token=cyberstrike_token,
                    cyberstrike_mode=cyberstrike_mode,
                    enable_leangate_path_accuracy=enable_leangate_path_accuracy,
                    max_duration_sec=max_duration_sec,
                )
                local_stride_target = resolved_repo or resolved_path
                if (
                    enable_stride_arg is not False
                    and local_stride_target
                    and os.path.isdir(local_stride_target)
                    and isinstance(scan_result, dict)
                ):
                    try:
                        from engine.stride_threat_modeler import StrideThreatModeler

                        mcp_stride_out = Path(reports_dir) / "stride_threat_model"
                        stride_res = StrideThreatModeler(
                            use_fusion=bool(
                                use_fusion_arg
                                and os.environ.get("RFCHUNT_OFFLINE") != "1"
                                and not bool(os.environ.get("CI"))
                            ),
                            embedded=False,
                        ).analyze_codebase(
                            local_stride_target,
                            out_dir=mcp_stride_out,
                            diagram_paths=stride_diagrams_arg,
                            existing_findings=list(scan_result.get("findings") or []),
                            force_generate=(enable_stride_arg is True) or bool(stride_diagrams_arg),
                            write_to_repo=stride_write_repo_arg,
                            dry_run=False,
                        )
                        scan_result["stride_threat_model"] = stride_res
                        s_rf = stride_res.get("report_files") or {}
                        if s_rf.get("markdown"):
                            scan_result.setdefault("report_files", {})["stride_threat_model_md"] = str(s_rf["markdown"])
                        if s_rf.get("architecture_svg"):
                            scan_result.setdefault("report_files", {})["stride_architecture_svg"] = str(s_rf["architecture_svg"])
                    except Exception as stride_mcp_exc:
                        scan_result["stride_threat_model"] = {"status": "error", "error": str(stride_mcp_exc)}
                return scan_result

        elif name == "run_ensemble_scan":
            self._reject_shell_execution(args)
            from engine.ensemble_orchestrator import EnsembleOrchestrator

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            folder_arg = self._parse_strict_str(args, "folder", None)
            repo = self._parse_strict_str(args, "repo", None) or folder_arg
            path = self._parse_strict_str(args, "path", None)
            raw_target = str(repo or path or ".")
            resolved = self._validate_mcp_scan_path(
                raw_target,
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            if not os.path.exists(resolved):
                return {"error": f"Target path does not exist: {resolved}"}
            remote_host = self._parse_strict_str(args, "host", None, allow_empty=True) or None
            har_path_arg = self._parse_strict_str(args, "har_path", None, allow_empty=True) or None
            if har_path_arg is not None:
                har_path_arg = self._validate_mcp_scan_path(
                    har_path_arg,
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            if remote_host is not None:
                self._authorize_mcp_target(
                    remote_host,
                    port=None,
                    use_tls=None,
                    authorized=authorized,
                )
            else:
                TargetAuthorizationGate.check_rate_limit()
            raw_reports_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            reports_dir = self._validate_mcp_output_dir(
                raw_reports_dir,
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            ensemble_tools = self._parse_str_list(args, "ensemble_tools", None)
            disabled_tools_list = self._parse_str_list(args, "disabled_tools", None)
            disabled_tools = (
                {t.strip().lower() for t in disabled_tools_list if t and t.strip()}
                if disabled_tools_list
                else None
            )
            enable_diff_review = bool(self._parse_strict_bool(args, "enable_diff_review", False))
            enable_strix = bool(self._parse_strict_bool(args, "enable_strix", False))
            strix_mode = self._parse_strict_str(args, "strix_mode", "quick") or "quick"
            enable_cyberstrike_ai = bool(self._parse_strict_bool(args, "enable_cyberstrike_ai", True))
            cyberstrike_url = self._parse_strict_str(args, "cyberstrike_url", None, allow_empty=True) or None
            cyberstrike_token = self._parse_strict_str(args, "cyberstrike_token", None, allow_empty=True) or None
            cyberstrike_mode = (self._parse_strict_str(args, "cyberstrike_mode", "auto") or "auto").strip().lower()
            if cyberstrike_mode not in ("auto", "audit", "api"):
                raise ValueError(f"Unsupported cyberstrike_mode {cyberstrike_mode!r}; expected 'auto', 'audit', or 'api'.")
            if cyberstrike_url:
                from engine.cyberstrike_ai_bridge import validate_cyberstrike_api_url as _mcp_val_cs_url

                ok_cs, reason_cs, _ = _mcp_val_cs_url(cyberstrike_url, authorized=authorized)
                if not ok_cs:
                    raise PermissionError(f"CyberStrikeAI URL validation failed: {reason_cs}")
            enable_leangate_path_accuracy = bool(self._parse_strict_bool(args, "enable_leangate_path_accuracy", True))
            enable_dlh = self._parse_strict_bool(args, "enable_droid_llm_hunter", None)
            apk_path = self._parse_strict_str(args, "apk_path", None, allow_empty=True) or None
            android_package = self._parse_strict_str(args, "android_package", None, allow_empty=True) or None
            enable_money_toolkit = bool(self._parse_strict_bool(args, "enable_money_toolkit", False))
            money_tools = self._parse_str_list(args, "money_tools", None)
            zap_intensity = str(self._parse_strict_str(args, "zap_intensity", "intense") or "intense")
            enable_compliance_map = bool(self._parse_strict_bool(args, "enable_compliance_map", True))
            embedded_arg = bool(self._parse_strict_bool(args, "embedded", False))
            enable_llm_verify_arg = self._parse_strict_bool(args, "enable_llm_verify", None)
            enable_codeql_arg = bool(self._parse_strict_bool(args, "enable_codeql", True))
            max_duration_sec = self._parse_strict_float(
                args,
                "max_duration_sec",
                (165.0 if embedded_arg else None),
                min_val=1.0,
                max_val=3600.0,
            )
            from engine.scan_accuracy_gate import resolve_scan_profile as _mcp_resolve_scan_profile

            raw_scan_profile = self._parse_strict_str(args, "scan_profile", None)
            raw_program_meta = args.get("program_meta")
            if raw_program_meta is not None and not isinstance(raw_program_meta, dict):
                raise ValueError("Parameter 'program_meta' must be an object.")
            policy_text_arg = self._parse_strict_str(args, "policy_text", "", allow_empty=True) or ""
            eff_scan_profile = _mcp_resolve_scan_profile(
                raw_scan_profile,
                program_meta=raw_program_meta,
                policy_text=policy_text_arg,
            )
            with _suppress_stdout_to_stderr():
                orch = EnsembleOrchestrator(
                    reports_dir=reports_dir,
                    embedded=embedded_arg,
                    enable_llm_verify=enable_llm_verify_arg,
                )
                return orch.run_standalone(
                    resolved,
                    requested_tools=ensemble_tools,
                    disabled_tools=disabled_tools,
                    enable_diff_review=enable_diff_review,
                    enable_codeql=enable_codeql_arg,
                    enable_strix=enable_strix,
                    strix_mode=strix_mode,
                    enable_cyberstrike_ai=enable_cyberstrike_ai,
                    cyberstrike_url=cyberstrike_url,
                    cyberstrike_token=cyberstrike_token,
                    cyberstrike_mode=cyberstrike_mode,
                    enable_leangate_path_accuracy=enable_leangate_path_accuracy,
                    enable_droid_llm_hunter=enable_dlh,
                    apk_path=apk_path,
                    android_package=android_package,
                    authorized=authorized,
                    enable_compliance_map=enable_compliance_map,
                    auto_install=False,
                    use_native_binaries=(False if embedded_arg else None),
                    scan_profile=eff_scan_profile,
                    program_meta=raw_program_meta,
                    policy_text=policy_text_arg,
                    host=remote_host,
                    har_path=har_path_arg,
                    enable_money_toolkit=enable_money_toolkit,
                    money_tools=money_tools,
                    zap_intensity=zap_intensity,
                    max_duration_sec=max_duration_sec,
                )

        elif name == "run_formal_verification":
            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()
            from pathlib import Path as _Path
            from engine.formal_verifier import run_formal_verification_suite

            folder_arg = self._parse_strict_str(args, "folder", None)
            repo = self._parse_strict_str(args, "repo", None) or folder_arg
            path = self._parse_strict_str(args, "path", None)
            raw_target = str(repo or path or ".")
            if "\x00" in raw_target:
                raise ValueError("Invalid target path containing NUL byte.")
            resolved = os.path.abspath(raw_target)
            if not os.path.exists(resolved):
                return {"error": f"Target path does not exist: {resolved}"}
            reports_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            with _suppress_stdout_to_stderr():
                return self._attach_formal_papers(
                    run_formal_verification_suite(resolved, reports_dir=_Path(reports_dir)),
                    target_root=resolved,
                    reports_dir=reports_dir,
                    tool_name="run_formal_verification",
                )

        elif name == "run_multi_prover_validation":
            self._reject_shell_execution(args)
            import inspect as _inspect

            status_only = bool(self._parse_strict_bool(args, "status_only", False))
            raw_finding = args.get("finding")
            if raw_finding is not None and not isinstance(raw_finding, dict):
                raise ValueError("Parameter 'finding' must be an object.")
            finding = dict(raw_finding) if isinstance(raw_finding, dict) else {}

            repo_path = self._parse_strict_str(args, "repo_path", "", allow_empty=True) or None
            if repo_path is not None and "\x00" in repo_path:
                raise ValueError("Invalid repo_path containing NUL byte.")

            raw_provers = args.get("provers")
            provers: Optional[List[str]] = None
            if raw_provers is not None:
                if not isinstance(raw_provers, list) or not all(isinstance(x, str) for x in raw_provers):
                    raise ValueError("'provers' must be a list of formal prover ID strings.")
                allowed_provers = {
                    "lean4_ecosystem",
                    "rocq_mathcomp",
                    "isabelle_hol",
                    "fstar_hacl",
                    "dafny",
                    "verus",
                    "kani",
                    "aeneas_charon",
                }
                provers = [str(x).strip().lower() for x in raw_provers if str(x).strip()]
                unknown = [p for p in provers if p not in allowed_provers]
                if unknown:
                    raise ValueError(f"Unsupported formal prover ID(s): {', '.join(unknown)}")

            try:
                from engine.formal_prover_suite import (
                    get_multi_prover_status,
                    validate_finding_with_formal_provers,
                )
            except ImportError as exc:
                return {
                    "status": "formal_prover_suite_not_available",
                    "error": str(exc),
                }

            if status_only:
                st_res = get_multi_prover_status()
                st_payload = st_res.to_dict() if hasattr(st_res, "to_dict") else st_res
                return {
                    "status": "completed",
                    "status_only": True,
                    "multi_prover_status": st_payload,
                }

            sig = _inspect.signature(validate_finding_with_formal_provers)
            call_kwargs: Dict[str, Any] = {}
            if "repo_path" in sig.parameters:
                call_kwargs["repo_path"] = repo_path
            if "provers" in sig.parameters and provers is not None:
                call_kwargs["provers"] = provers
            with _suppress_stdout_to_stderr():
                res = validate_finding_with_formal_provers(finding, **call_kwargs)
            res_payload = res.to_dict() if hasattr(res, "to_dict") else res
            return self._attach_formal_papers(
                {
                    "status": "completed",
                    "status_only": False,
                    "result": res_payload,
                },
                target_root=repo_path,
                tool_name="run_multi_prover_validation",
            )

        elif name == "run_formal_diff_fuzzer":
            self._reject_shell_execution(args)
            target_path = self._parse_strict_str(args, "target_path", None)
            if target_path is None or "\x00" in target_path:
                raise ValueError("Invalid or missing 'target_path'.")
            suite = self._parse_strict_str(args, "suite", "all") or "all"
            verify_patch_delta = bool(self._parse_strict_bool(args, "verify_patch_delta", False))
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            return _exec_formal_diff_fuzzer(
                target_path,
                suite=suite,
                verify_patch_delta=verify_patch_delta,
                authorized=authorized,
            )

        elif name == "run_formal_signal_shield":
            self._reject_shell_execution(args)
            findings_json = self._parse_strict_str(args, "findings_json", None)
            if findings_json is None or "\x00" in findings_json:
                raise ValueError("Invalid or missing 'findings_json'.")
            repo_root = self._parse_strict_str(args, "repo_root", "", allow_empty=True) or ""
            if "\x00" in repo_root:
                raise ValueError("Invalid repo_root containing NUL byte.")
            run_live_prover = bool(self._parse_strict_bool(args, "run_live_prover", True))
            audit_output_path = self._parse_strict_str(args, "audit_output_path", "", allow_empty=True) or ""
            if "\x00" in audit_output_path:
                raise ValueError("Invalid audit_output_path containing NUL byte.")
            return _exec_formal_signal_shield(
                findings_json,
                repo_root=repo_root,
                run_live_prover=run_live_prover,
                audit_output_path=audit_output_path,
            )

        elif name == "run_stride_threat_model":
            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()
            from pathlib import Path as _Path
            from engine.stride_engine import DynamicStrideThreatEngine

            folder_arg = self._parse_strict_str(args, "folder", None)
            repo = self._parse_strict_str(args, "repo", None) or folder_arg
            path = self._parse_strict_str(args, "path", None)
            raw_target = str(repo or path or ".")
            if "\x00" in raw_target:
                raise ValueError("Invalid target path containing NUL byte.")
            resolved = os.path.abspath(raw_target)
            if not os.path.exists(resolved):
                return {"error": f"Target path does not exist: {resolved}"}
            reports_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            with _suppress_stdout_to_stderr():
                return self._attach_formal_papers(
                    DynamicStrideThreatEngine.analyze_repository(resolved, reports_dir=_Path(reports_dir)),
                    target_root=resolved,
                    reports_dir=reports_dir,
                    tool_name="run_stride_threat_model",
                )

        elif name == "run_pqc_cbom_scan":
            self._reject_shell_execution(args)
            from engine.pqc_cbom_scanner import run_pqc_cbom_scan

            folder_arg = self._parse_strict_str(args, "folder", None)
            repo = self._parse_strict_str(args, "repo", None) or folder_arg
            path = self._parse_strict_str(args, "path", None)
            remote_host = self._parse_strict_str(args, "host", None)
            remote_port = int(self._parse_strict_int(args, "port", 443, min_val=1, max_val=65535) or 443)
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            enable_semgrep_crypto = bool(self._parse_strict_bool(args, "enable_semgrep_crypto", True))
            enable_live_tls = bool(self._parse_strict_bool(args, "enable_live_tls", True))
            enable_external_cbom = bool(self._parse_strict_bool(args, "enable_external_cbom", True))
            pqc_max_duration_sec = self._parse_strict_float(args, "max_duration_sec", 35.0, min_val=1.0, max_val=600.0)
            reports_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"

            if remote_host is not None:
                self._authorize_mcp_target(
                    remote_host,
                    port=remote_port,
                    use_tls=True,
                    authorized=authorized,
                )
            else:
                TargetAuthorizationGate.check_rate_limit()

            resolved_local: Optional[str] = None
            if repo or path or not remote_host:
                raw_target = str(repo or path or ".")
                if "\x00" in raw_target:
                    raise ValueError("Invalid target path containing NUL byte.")
                resolved = os.path.abspath(raw_target)
                if not os.path.exists(resolved):
                    return {"error": f"Target path does not exist: {resolved}"}
                resolved_local = resolved

            with _suppress_stdout_to_stderr():
                return self._attach_formal_papers(
                    run_pqc_cbom_scan(
                        target_path=resolved_local,
                        host=remote_host,
                        port=remote_port,
                        authorized=authorized,
                        reports_dir=reports_dir,
                        enable_semgrep_crypto=enable_semgrep_crypto,
                        enable_live_tls=enable_live_tls,
                        enable_external_cbom=enable_external_cbom,
                        max_duration_sec=pqc_max_duration_sec,
                    ),
                    target_root=resolved_local,
                    reports_dir=reports_dir,
                    tool_name="run_pqc_cbom_scan",
                )
                local_stride_target = resolved_repo or resolved_path
                if (
                    enable_stride_arg is not False
                    and local_stride_target
                    and os.path.isdir(local_stride_target)
                    and isinstance(scan_result, dict)
                ):
                    try:
                        from engine.stride_threat_modeler import StrideThreatModeler

                        mcp_stride_out = Path(reports_dir) / "stride_threat_model"
                        stride_res = StrideThreatModeler(
                            use_fusion=(os.environ.get("RFCHUNT_OFFLINE") != "1" and not bool(os.environ.get("CI"))),
                            embedded=False,
                        ).analyze_codebase(
                            local_stride_target,
                            out_dir=mcp_stride_out,
                            diagram_paths=stride_diagrams_arg,
                            existing_findings=list(scan_result.get("findings") or []),
                            force_generate=(enable_stride_arg is True) or bool(stride_diagrams_arg),
                            write_to_repo=stride_write_repo_arg,
                            dry_run=False,
                        )
                        scan_result["stride_threat_model"] = stride_res
                        s_rf = stride_res.get("report_files") or {}
                        if s_rf.get("markdown"):
                            scan_result.setdefault("report_files", {})["stride_threat_model_md"] = str(s_rf["markdown"])
                        if s_rf.get("architecture_svg"):
                            scan_result.setdefault("report_files", {})["stride_architecture_svg"] = str(s_rf["architecture_svg"])
                    except Exception as stride_mcp_exc:
                        scan_result["stride_threat_model"] = {"status": "error", "error": str(stride_mcp_exc)}
                return scan_result

        elif name == "artex_run_attack_chain":
            self._reject_shell_execution(args)
            from engine.artex_bridge import ArtexProxyConfig
            from engine.dual_graph_engine import DualGraphAttackEngine
            from engine.safe_network_validator import is_explicit_loopback_host

            raw_host = self._parse_strict_str(args, "host", "127.0.0.1") or "127.0.0.1"
            t_port = self._parse_strict_int(args, "port", 8080, min_val=1, max_val=65535)
            use_tls = bool(self._parse_strict_bool(args, "use_tls", False))
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            use_fusion_arg = bool(self._parse_strict_bool(args, "use_fusion", True))
            rounds = int(self._parse_strict_int(args, "rounds", 2, min_val=1) or 2)
            budget_turns = int(self._parse_strict_int(args, "budget_turns", 0, min_val=0) or 0)
            multiturn = bool(
                self._parse_strict_bool(args, "multiturn", False)
                or self._parse_strict_bool(args, "artex_multiturn", False)
            )
            max_intent_turns = int(
                self._parse_strict_int(
                    args,
                    "max_intent_turns",
                    self._parse_strict_int(args, "max_turns", 0, min_val=0) or 0,
                    min_val=0,
                )
                or 0
            )
            max_intent_tokens = int(self._parse_strict_int(args, "max_intent_tokens", 0, min_val=0) or 0)

            clean_host, resolved_port, resolved_tls = self._authorize_mcp_target(
                raw_host,
                port=t_port,
                use_tls=use_tls,
                authorized=authorized,
            )
            resolved_ws_root = self._resolve_mcp_workspace_root(args)
            gate = self._build_mcp_approval_gate(args, "MCP-ARTEX-CHAIN", workspace_root=resolved_ws_root)
            if multiturn and gate.mode == "deny":
                fmt_host = f"[{clean_host}]" if ":" in clean_host and not clean_host.startswith("[") else clean_host
                gate.require(
                    action_type="network_socket",
                    target=f"{'https' if resolved_tls else 'http'}://{fmt_host}:{resolved_port}/",
                    method="GET",
                    rationale="MCP artex_run_attack_chain multi-turn execution",
                )

            raw_reports_dir = self._parse_strict_str(args, "reports_dir", None)
            if raw_reports_dir is not None:
                raw_reports_dir = self._validate_mcp_output_dir(
                    raw_reports_dir,
                    workspace_root=resolved_ws_root,
                    enforce_explicit_ws=self._has_explicit_output_confinement(args),
                )

            proxy_cfg = ArtexProxyConfig.from_env_or_args(
                proxy_url=self._parse_strict_str(args, "artex_proxy", None),
                authorized=authorized,
            )
            mcp_arbiter = None
            if use_fusion_arg and os.environ.get("RFCHUNT_OFFLINE") != "1":
                try:
                    from fusion_engine import FusionArbiter
                    mcp_arbiter = FusionArbiter(db=self.db, quiet=True)
                except Exception:
                    mcp_arbiter = None
            try:
                engine = DualGraphAttackEngine(
                    db=self.db,
                    reports_dir=raw_reports_dir,
                    noise_profile=self._parse_strict_str(args, "noise_profile", None),
                    max_task_turns=budget_turns,
                    max_intent_turns=max_intent_turns,
                    max_intent_tokens=max_intent_tokens,
                    arbiter=mcp_arbiter,
                    approval_gate=gate,
                    proxy_config=proxy_cfg,
                )
                if self._parse_strict_bool(args, "hydrate_db", True):
                    engine.ingest_from_database(self.db)
                explicit_endpoints = self._parse_str_list(args, "endpoints", None)
                explicit_ai_sinks = self._parse_str_list(args, "ai_sinks", None)
                existing_eps = engine.asset_graph.find_endpoints_by_type("ENDPOINT", host=clean_host, port=resolved_port)
                existing_sinks = engine.asset_graph.find_endpoints_by_type("AI_SINK", host=clean_host, port=resolved_port)
                eff_endpoints = explicit_endpoints if explicit_endpoints is not None else ([] if existing_eps else ["/api/v1"])
                eff_ai_sinks = explicit_ai_sinks if explicit_ai_sinks is not None else ([] if existing_sinks else ["/api/chat"])
                engine.ingest_target_infrastructure(
                    host=clean_host,
                    port=resolved_port,
                    endpoints=eff_endpoints,
                    ai_sinks=eff_ai_sinks,
                )
                if args.get("findings") is not None:
                    if not isinstance(args["findings"], list):
                        raise ValueError("Parameter 'findings' must be a list of finding objects.")
                    engine.ingest_findings(args["findings"], scanner="mcp_input")

                executor_fn = None
                if multiturn:
                    from engine.live_executors import LiveWorkerExecutorRegistry
                    registry = LiveWorkerExecutorRegistry(
                        host=clean_host,
                        port=resolved_port,
                        use_tls=resolved_tls,
                        authorized=bool(authorized or is_explicit_loopback_host(clean_host)),
                        traffic_session=engine.traffic_session,
                        approval_gate=gate,
                        noise_governor=engine.noise_governor,
                        arbiter=mcp_arbiter,
                        budget_ledger=engine.budget_ledger,
                        trace_store=engine.trace_store,
                        boundary=engine.boundary,
                        asset_graph=engine.asset_graph,
                        workspace_root=self._resolve_mcp_workspace_root(args),
                    )
                    executor_fn = registry.as_multiturn_executor_fn(
                        max_turns=(max_intent_turns if max_intent_turns > 0 else None),
                        budget_ledger=engine.budget_ledger,
                        trace_store=engine.trace_store,
                        boundary=engine.boundary,
                        asset_graph=engine.asset_graph,
                    )

                with _suppress_stdout_to_stderr():
                    cycle_res = engine.run_attack_chain_cycle(
                        round_num=rounds,
                        executor_fn=executor_fn,
                        retest_existing=bool(self._parse_strict_bool(args, "retest", False)),
                    )
                    chains = engine.export_attack_chains_to_sarif_findings()
                    cycle_res["chains"] = chains
                    cycle_res["chains_synthesized"] = len(chains)

                    if args.get("artex_url"):
                        cycle_res["remote_artex"] = engine.sync_with_headless_artex(
                            artex_url=str(self._parse_strict_str(args, "artex_url")),
                            token=self._parse_strict_str(args, "artex_token", None),
                            authorized=authorized,
                            wait_sse=bool(self._parse_strict_bool(args, "artex_wait_sse", False)),
                        )
                # Reuse formal_papers_audit already validated by dual_graph_engine._validate_chains_once
                # to avoid redundant validation passes per cycle.
                fp_audit = cycle_res.get("formal_papers_audit") if isinstance(cycle_res, dict) else None
                if isinstance(fp_audit, dict) and fp_audit.get("status"):
                    cycle_res.setdefault("dropped_count", 0)
                    cycle_res.setdefault("tool_name", "artex_run_attack_chain")
                    cycle_res.setdefault(
                        "scan_accuracy_summary",
                        {
                            "total_evaluated": len(chains),
                            "dropped_count": 0,
                            "formal_papers_audit": fp_audit,
                            "axiom_dependencies": list(cycle_res.get("axiom_dependencies") or []),
                        },
                    )
                    return cycle_res
                return self._attach_formal_papers(
                    cycle_res,
                    tool_name="artex_run_attack_chain",
                )
            finally:
                if mcp_arbiter is not None and hasattr(mcp_arbiter, "close"):
                    try:
                        mcp_arbiter.close()
                    except Exception:
                        pass

        elif name == "artex_run_multiturn_worker":
            self._reject_shell_execution(args)
            from engine.artex_bridge import ArtexProxyConfig
            from engine.dual_graph_engine import DualGraphAttackEngine
            from engine.live_executors import LiveWorkerExecutorRegistry
            from engine.safe_network_validator import is_explicit_loopback_host
            from engine.session_loader import AuthProfile as _MCPAuthProfile, load_auth_profiles

            raw_host = self._parse_strict_str(args, "host", "127.0.0.1") or "127.0.0.1"
            port = self._parse_strict_int(args, "port", 8080, min_val=1, max_val=65535)
            use_tls = bool(self._parse_strict_bool(args, "use_tls", False))
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            target_route = self._parse_strict_str(args, "target_route", "/") or "/"
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in target_route):
                raise ValueError("Parameter 'target_route' contains forbidden control characters.")
            attack_type = (self._parse_strict_str(args, "attack_type", "AUTH_BOUNDARY") or "AUTH_BOUNDARY").upper()
            method = (self._parse_strict_str(args, "method", "GET") or "GET").upper()
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in method):
                raise ValueError("Parameter 'method' contains forbidden control characters.")
            if args.get("max_intent_turns") is not None:
                raw_turns_arg = args.get("max_intent_turns")
            elif args.get("max_turns") is not None:
                raw_turns_arg = args.get("max_turns")
            else:
                raw_turns_arg = None
            if raw_turns_arg is None:
                eff_intent_turns = 4
            else:
                eff_intent_turns = int(
                    self._parse_strict_int(
                        {"v": raw_turns_arg},
                        "v",
                        4,
                        min_val=0,
                    )
                    or 0
                )
            max_intent_tokens = int(self._parse_strict_int(args, "max_intent_tokens", 0, min_val=0) or 0)
            max_task_turns = int(self._parse_strict_int(args, "max_task_turns", 0, min_val=0) or 0)
            max_task_tokens = int(self._parse_strict_int(args, "max_task_tokens", 0, min_val=0) or 0)
            noise_profile = (self._parse_strict_str(args, "noise_profile", "off") or "off").strip().lower()
            if noise_profile not in ("off", "quiet", "balanced", "aggressive"):
                raise ValueError(f"Unsupported noise_profile: {noise_profile!r}")
            strict_poe = bool(self._parse_strict_bool(args, "strict_poe", False))
            resolved_ws_root = self._resolve_mcp_workspace_root(args)
            reports_dir = self._validate_mcp_output_dir(
                self._parse_strict_str(args, "reports_dir", "reports") or "reports",
                workspace_root=resolved_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            task_id = self._parse_strict_str(args, "task_id", None)
            worker_id = self._parse_strict_str(args, "worker_id", "artex-mcp-worker-1") or "artex-mcp-worker-1"
            auth_profile_path = self._parse_strict_str(args, "auth_profile", None)
            artex_proxy_url = self._parse_strict_str(args, "artex_proxy", None)
            endpoints = self._parse_str_list(args, "endpoints", None)
            ai_sinks = self._parse_str_list(args, "ai_sinks", None)

            clean_host, resolved_port, resolved_tls = self._authorize_mcp_target(
                raw_host,
                port=port,
                use_tls=use_tls,
                authorized=authorized,
            )
            fmt_host = f"[{clean_host}]" if ":" in clean_host and not clean_host.startswith("[") else clean_host
            target_url = f"{'https' if resolved_tls else 'http'}://{fmt_host}:{resolved_port}"

            gate = self._build_mcp_approval_gate(args, task_id or "MCP-MULTITURN", workspace_root=resolved_ws_root)
            if gate.mode == "deny":
                gate.require(
                    action_type="network_socket",
                    target=f"{target_url}{target_route if target_route.startswith('/') else '/' + target_route}",
                    method=method,
                    rationale="MCP bounded multi-turn ArtexWorker execution",
                )

            if auth_profile_path is not None:
                ap_parts = [p.strip() for p in auth_profile_path.split(",")]
                if not ap_parts or any(not p for p in ap_parts):
                    raise PermissionError("Unsafe MCP auth_profile rejected: empty profile path entry.")
                auth_profile_path = ",".join(
                    self._validate_mcp_scan_path(p, workspace_root=resolved_ws_root, allow_directory=False)
                    for p in ap_parts
                )
            if auth_profile_path and "," in auth_profile_path:
                from engine.h2_live_authz import resolve_auth_profiles_from_cli
                loaded_profiles = resolve_auth_profiles_from_cli(auth_profile_path)
            else:
                loaded_profiles = load_auth_profiles(auth_profile_path) if auth_profile_path else {}
            if not loaded_profiles:
                loaded_profiles = {
                    "anonymous_probe": _MCPAuthProfile(
                        name="anonymous_probe",
                        role="end_user",
                        headers={},
                    )
                }
            proxy_cfg = ArtexProxyConfig.from_env_or_args(proxy_url=artex_proxy_url, authorized=authorized)
            mt_arbiter = None
            if os.environ.get("RFCHUNT_OFFLINE") != "1":
                try:
                    from fusion_engine import FusionArbiter
                    mt_arbiter = FusionArbiter(db=self.db, quiet=True)
                except Exception:
                    mt_arbiter = None

            try:
                engine = DualGraphAttackEngine(
                    db=self.db,
                    reports_dir=reports_dir,
                    task_id=task_id,
                    noise_profile=noise_profile,
                    max_task_tokens=max_task_tokens,
                    max_task_turns=max_task_turns,
                    max_intent_tokens=max_intent_tokens,
                    max_intent_turns=eff_intent_turns,
                    arbiter=mt_arbiter,
                    approval_gate=gate,
                    strict_poe=strict_poe,
                    proxy_config=proxy_cfg,
                    workers=1,
                )

                ep_list = list(endpoints or [])
                if target_route not in ep_list:
                    ep_list.insert(0, target_route)
                engine.ingest_target_infrastructure(
                    host=clean_host,
                    port=resolved_port,
                    endpoints=ep_list,
                    ai_sinks=list(ai_sinks or ["/api/chat"]),
                )
                if args.get("findings") is not None:
                    if not isinstance(args["findings"], list):
                        raise ValueError("Parameter 'findings' must be a list of finding objects.")
                    engine.ingest_findings(args["findings"], scanner="mcp_input")

                registry = LiveWorkerExecutorRegistry(
                    host=clean_host,
                    port=resolved_port,
                    use_tls=resolved_tls,
                    authorized=bool(authorized or is_explicit_loopback_host(clean_host)),
                    traffic_session=engine.traffic_session,
                    approval_gate=gate,
                    noise_governor=engine.noise_governor,
                    auth_profiles=loaded_profiles,
                    arbiter=mt_arbiter,
                    budget_ledger=engine.budget_ledger,
                    trace_store=engine.trace_store,
                    boundary=engine.boundary,
                    asset_graph=engine.asset_graph,
                    workspace_root=self._resolve_mcp_workspace_root(args),
                )
                mt_fn = registry.as_multiturn_executor_fn(
                    max_turns=(eff_intent_turns if eff_intent_turns > 0 else None),
                    budget_ledger=engine.budget_ledger,
                    trace_store=engine.trace_store,
                    boundary=engine.boundary,
                    asset_graph=engine.asset_graph,
                    worker_id=worker_id,
                )

                verified = False
                with _suppress_stdout_to_stderr():
                    if args.get("findings"):
                        cycle_res = engine.run_attack_chain_cycle(round_num=1, executor_fn=mt_fn)
                        verified = bool(cycle_res.get("exploits_verified", 0) > 0)
                    else:
                        ep_nodes = engine.asset_graph.find_endpoints_by_type("ENDPOINT")
                        anchor = next(
                            (n for n in ep_nodes if n.attributes.get("route") == target_route),
                            ep_nodes[0] if ep_nodes else None,
                        )
                        cand_id = f"CAND-MCP-{secrets.token_hex(4)}"
                        cand = engine.exploration_graph.add_intent(
                            node_id=cand_id,
                            node_type="CANDIDATE_INTENT",
                            label=f"MCP Multi-Turn {attack_type} on {method} {target_route}",
                            anchored_asset_id=anchor.node_id if anchor else None,
                            status="PENDING",
                            attributes={
                                "target_host": clean_host,
                                "target_port": resolved_port,
                                "target_route": target_route,
                                "route": target_route,
                                "attack_type": attack_type,
                                "method": method,
                                "hop_count": 1,
                                "source_scanners": ["mcp_multiturn"],
                            },
                        )
                        verified = bool(engine.worker.execute_candidate(cand, executor_fn=mt_fn, worker_id=worker_id))
                        engine.prove_goal()

                traces = self.db.list_worker_traces(task_id=engine.task_id, limit=50)
                chains = engine.export_attack_chains_to_sarif_findings()
                intent_turns = (
                    sum(int(v.get("turns", 0)) for v in engine.budget_ledger._intent_usage.values())
                    or int(engine.budget_ledger.used_turns)
                )
                return self._attach_formal_papers(
                    {
                        "status": "completed",
                        "task_id": engine.task_id,
                        "target": target_url,
                        "target_route": target_route,
                        "attack_type": attack_type,
                        "verified": verified,
                        "turns_executed": int(intent_turns),
                        "used_turns": int(intent_turns),
                        "intent_turns_used": int(intent_turns),
                        "used_tokens": int(engine.budget_ledger.used_tokens),
                        "worker_traces_count": len(traces),
                        "traces": traces,
                        "chains_synthesized": len(chains),
                        "chains": chains,
                    },
                    tool_name="artex_run_multiturn_worker",
                )
            finally:
                if mt_arbiter is not None and hasattr(mt_arbiter, "close"):
                    try:
                        mt_arbiter.close()
                    except Exception:
                        pass

        elif name in ("external_httpx_discover", "external_katana_crawl", "external_nuclei_scan"):
            self._reject_shell_execution(args)
            from engine.dual_graph_engine import AssetGraph, DualGraphAttackEngine, NoiseGovernor
            from engine.external_scanners import (
                DEFAULT_NUCLEI_TAGS,
                ExternalScannerConfig,
                _normalize_nuclei_severities,
                _normalize_nuclei_tags,
                _validate_extra_flags,
                run_opt_in_external_discovery,
                run_opt_in_nuclei_scan,
            )
            from engine.safe_network_validator import is_explicit_loopback_host

            raw_host = self._parse_strict_str(args, "host", "127.0.0.1") or "127.0.0.1"
            port = self._parse_strict_int(args, "port", None, min_val=1, max_val=65535)
            use_tls = self._parse_strict_bool(args, "use_tls", None)
            if use_tls is None and "tls" in args:
                use_tls = self._parse_strict_bool(args, "tls", None)
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            enabled = bool(self._parse_strict_bool(args, "enabled", False))
            execution_mode = self._parse_strict_str(args, "execution_mode", "host") or "host"
            if execution_mode not in ("host", "docker"):
                raise ValueError(f"Unsupported execution_mode {execution_mode!r}; expected 'host' or 'docker'.")
            docker_image = self._parse_strict_str(args, "docker_image", None)
            docker_network = self._parse_strict_str(args, "docker_network", None)
            binary_path = self._parse_strict_str(args, "binary_path", None)
            rate_limit = self._parse_strict_int(args, "rate_limit", None, min_val=1, max_val=150)
            timeout_sec = float(self._parse_strict_float(args, "timeout_sec", 120.0, min_val=0.1, max_val=1800.0) or 120.0)
            threads = self._parse_strict_int(args, "threads", None, min_val=1, max_val=50)
            noise_profile = (self._parse_strict_str(args, "noise_profile", "off") or "off").strip().lower()
            if noise_profile not in ("off", "quiet", "balanced", "aggressive"):
                raise ValueError(f"Unsupported noise_profile: {noise_profile!r}")
            extra_flags = self._parse_str_list(args, "extra_flags", None)

            max_depth = int(self._parse_strict_int(args, "max_depth", 2, min_val=1, max_val=5) or 2)
            crawl_duration_sec = int(self._parse_strict_int(args, "crawl_duration_sec", 30, min_val=1, max_val=600) or 30)
            js_crawl = bool(self._parse_strict_bool(args, "js_crawl", True))

            raw_tags_param = args.get("tags")
            raw_nuclei_tags_param = args.get("nuclei_tags")
            if raw_tags_param is not None and raw_nuclei_tags_param is not None:
                try:
                    _normalize_nuclei_tags(raw_nuclei_tags_param)
                except TypeError as te:
                    raise ValueError(str(te)) from te
            raw_tags = raw_tags_param if raw_tags_param is not None else raw_nuclei_tags_param
            try:
                norm_tags = _normalize_nuclei_tags(raw_tags) if raw_tags is not None else DEFAULT_NUCLEI_TAGS
            except TypeError as te:
                raise ValueError(str(te)) from te
            raw_sev = args.get("severity")
            try:
                norm_sevs = _normalize_nuclei_severities(raw_sev) if raw_sev is not None else ("info", "low", "medium")
            except TypeError as te:
                raise ValueError(str(te)) from te
            task_id = self._parse_strict_str(args, "task_id", None)

            clean_host, resolved_port, resolved_tls = self._authorize_mcp_target(
                raw_host,
                port=port,
                use_tls=use_tls,
                authorized=authorized,
            )
            fmt_host = f"[{clean_host}]" if ":" in clean_host and not clean_host.startswith("[") else clean_host
            if "://" in raw_host:
                parsed_raw = urlparse(raw_host.strip())
                path_part = parsed_raw.path or ""
                query_part = f"?{parsed_raw.query}" if parsed_raw.query else ""
                scheme = "https" if resolved_tls else "http"
                try:
                    has_inline_port = parsed_raw.port is not None
                except ValueError:
                    has_inline_port = False
                include_port = (
                    has_inline_port
                    or port is not None
                    or (resolved_tls and resolved_port != 443)
                    or (not resolved_tls and resolved_port != 80)
                )
                authority = f"{fmt_host}:{resolved_port}" if include_port else fmt_host
                target_url = f"{scheme}://{authority}{path_part}{query_part}"
            else:
                target_url = f"{'https' if resolved_tls else 'http'}://{fmt_host}:{resolved_port}"

            cfg = ExternalScannerConfig(
                enabled=enabled,
                execution_mode=execution_mode,
                docker_image=docker_image,
                docker_network=docker_network,
                binary_path=binary_path,
                rate_limit=rate_limit,
                timeout_sec=timeout_sec,
                max_depth=max_depth,
                crawl_duration_sec=crawl_duration_sec,
                js_crawl=js_crawl,
                nuclei_tags=norm_tags,
                nuclei_severity=norm_sevs,
                threads=threads,
            )

            if not enabled:
                with _suppress_stdout_to_stderr():
                    if name == "external_nuclei_scan":
                        return self._attach_formal_papers(
                            run_opt_in_nuclei_scan(target_url, config=cfg),
                            tool_name=name,
                        )
                    return self._attach_formal_papers(
                        run_opt_in_external_discovery(
                            target_url,
                            config=cfg,
                            run_httpx=(name == "external_httpx_discover"),
                            run_katana=(name == "external_katana_crawl"),
                        ),
                        tool_name=name,
                    )

            tool_key = (
                "httpx"
                if name == "external_httpx_discover"
                else ("katana" if name == "external_katana_crawl" else "nuclei")
            )
            if extra_flags is not None:
                try:
                    _validate_extra_flags(extra_flags, tool_name=tool_key)
                except TypeError as te:
                    raise ValueError(str(te)) from te

            gate = self._build_mcp_approval_gate(
                args,
                task_id or f"MCP-{tool_key.upper()}",
                workspace_root=self._resolve_mcp_workspace_root(args),
            )
            governor = NoiseGovernor(profile=noise_profile)
            eff_auth = bool(authorized or is_explicit_loopback_host(clean_host))

            with _suppress_stdout_to_stderr():
                if name == "external_nuclei_scan":
                    eng = DualGraphAttackEngine(
                        db=self.db,
                        task_id=task_id,
                        noise_profile=noise_profile,
                        approval_gate=gate,
                    )
                    eng.asset_graph.hydrate_from_database(self.db)
                    return self._attach_formal_papers(
                        run_opt_in_nuclei_scan(
                            target_url,
                            config=cfg,
                            dual_graph_engine=eng,
                            authorized=eff_auth,
                            approval_gate=gate,
                            noise_governor=governor,
                            extra_flags=extra_flags,
                        ),
                        tool_name=name,
                    )

                ag = AssetGraph(db=self.db)
                ag.hydrate_from_database(self.db)
                return self._attach_formal_papers(
                    run_opt_in_external_discovery(
                        target_url,
                        config=cfg,
                        asset_graph=ag,
                        authorized=eff_auth,
                        approval_gate=gate,
                        noise_governor=governor,
                        run_httpx=(name == "external_httpx_discover"),
                        run_katana=(name == "external_katana_crawl"),
                        extra_flags=extra_flags,
                    ),
                    tool_name=name,
                )

        elif name == "artex_list_worker_traces":
            self._reject_shell_execution(args)
            limit = int(self._parse_strict_int(args, "limit", 50, min_val=1, allow_none=False) or 50)
            return self._attach_formal_papers(
                {
                    "traces": self.db.list_worker_traces(
                        task_id=args.get("task_id"),
                        worker_id=args.get("worker_id"),
                        intent_id=args.get("intent_id"),
                        limit=limit,
                    )
                },
                tool_name="artex_list_worker_traces",
            )

        elif name == "artex_get_worker_trace":
            self._reject_shell_execution(args)
            trace_id = self._parse_strict_str(args, "trace_id", None)
            if not trace_id:
                raise ValueError("Parameter 'trace_id' is required and must be a non-empty string.")
            tr = self.db.get_worker_trace(trace_id)
            return self._attach_formal_papers(
                tr or {"error": f"Worker trace '{trace_id}' not found."},
                tool_name="artex_get_worker_trace",
            )

        elif name == "artex_search_worker_traces":
            self._reject_shell_execution(args)
            limit = int(self._parse_strict_int(args, "limit", 25, min_val=1, allow_none=False) or 25)
            hits = self.db.search_all_worker_traces(
                query=str(args.get("query", "")),
                task_id=args.get("task_id"),
                limit=limit,
            )
            return self._attach_formal_papers(
                {"query": args.get("query", ""), "matches": len(hits), "traces": hits},
                tool_name="artex_search_worker_traces",
            )

        elif name == "artex_get_attack_chains":
            self._reject_shell_execution(args)
            from engine.dual_graph_engine import validate_artex_chains_with_formal_papers

            limit = int(self._parse_strict_int(args, "limit", 50, min_val=1, allow_none=False) or 50)
            chains = self.db.get_attack_chains(
                limit=limit,
                task_id=args.get("task_id"),
            )
            fp_ch = validate_artex_chains_with_formal_papers(chains)
            enriched_chains = list(fp_ch.get("findings") or chains)
            return {
                "count": len(enriched_chains),
                "chains": enriched_chains,
                "dropped_count": 0,
                "formal_papers_audit": fp_ch.get("formal_papers_audit") or {},
                "axiom_dependencies": list(fp_ch.get("axiom_dependencies") or []),
            }

        elif name == "artex_retest_chain":
            self._reject_shell_execution(args)
            from engine.artex_bridge import TrafficCaptureSession
            from engine.dual_graph_engine import ArtexRetester

            chain_id = self._parse_strict_str(args, "chain_id", None)
            if not chain_id:
                raise ValueError("Parameter 'chain_id' is required and must be a non-empty string.")
            target_chain = self.db.get_attack_chain(chain_id)
            if target_chain is None:
                return self._attach_formal_papers(
                    {"error": f"Attack chain '{chain_id}' not found."},
                    tool_name="artex_retest_chain",
                )
            retester = ArtexRetester(db=self.db, traffic_session=TrafficCaptureSession(db=self.db))
            retest_out = retester.retest_chain(
                target_chain,
                conditions=str(args.get("conditions", "")),
                auto_mark_fixed=bool(args.get("auto_mark_fixed", True)),
                live=bool(args.get("live", False)),
                authorized=bool(args.get("authorized", False)),
            )
            return self._attach_formal_papers(retest_out, tool_name="artex_retest_chain")

        elif name == "artex_import_surface":
            self._reject_shell_execution(args)
            from engine.artex_bridge import TrafficCaptureSession
            from engine.dual_graph_engine import AssetGraph
            from engine.session_loader import (
                import_har_file,
                import_openapi_spec,
                load_scope_file,
            )

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            loaded_scope = None
            if args.get("scope_path"):
                validated_scope_path = self._validate_mcp_scan_path(
                    args["scope_path"],
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
                loaded_scope = load_scope_file(validated_scope_path)
            ag = AssetGraph(
                db=self.db,
                scope_hosts=set(loaded_scope.get("allow_hosts") or []) or None if loaded_scope else None,
                deny_hosts=set(loaded_scope.get("deny_hosts") or []) if loaded_scope else None,
                deny_routes=list(loaded_scope.get("deny_routes") or []) if loaded_scope else None,
            )
            ts = TrafficCaptureSession(db=self.db, task_id=args.get("task_id") or "MCP-SURFACE")
            out: Dict[str, Any] = {}
            if loaded_scope is not None:
                out["scope"] = loaded_scope
            if args.get("openapi_path"):
                validated_openapi_path = self._validate_mcp_scan_path(
                    args["openapi_path"],
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
                out["openapi"] = import_openapi_spec(
                    validated_openapi_path,
                    asset_graph=ag,
                    default_host=str(args.get("host") or "127.0.0.1"),
                    default_port=int(args.get("port") or 443),
                )
            if args.get("har_path"):
                validated_har_path = self._validate_mcp_scan_path(
                    args["har_path"],
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
                har_res = import_har_file(validated_har_path, asset_graph=ag, traffic_session=ts)
                out["har"] = {k: v for k, v in har_res.items() if k != "extracted_auth_headers"}
                out["har"]["auth_headers_found"] = har_res.get("auth_headers_found", [])
            out["total_assets_ingested"] = len(ag.nodes)
            return self._attach_formal_papers(
                out,
                target_root=folder_arg,
                tool_name="artex_import_surface",
            )

        elif name == "artex_export_advisory":
            self._reject_shell_execution(args)
            from pathlib import Path as _Path
            from engine.advisory_exporter import AdvisoryExporter, _safe_filename

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            explicit_out_ws = self._has_explicit_output_confinement(args)
            raw_out_dir = self._parse_strict_str(args, "output_dir", "reports/advisories") or "reports/advisories"
            out_dir = _Path(
                self._validate_mcp_output_dir(
                    raw_out_dir,
                    workspace_root=explicit_ws_root,
                    enforce_explicit_ws=explicit_out_ws,
                )
            )
            raw_archive_path = self._parse_strict_str(args, "archive_path", None)
            validated_archive_path = (
                self._validate_mcp_output_dir(
                    raw_archive_path,
                    workspace_root=explicit_ws_root,
                    enforce_explicit_ws=explicit_out_ws,
                    allow_directory=False,
                )
                if raw_archive_path is not None
                else None
            )
            exporter = AdvisoryExporter(reports_dir=out_dir)
            if args.get("chain_id"):
                ch = self.db.get_attack_chain(str(args["chain_id"]), task_id=args.get("task_id"))
                chains = [ch] if ch is not None else []
            else:
                chains = self.db.get_attack_chains(limit=100, task_id=args.get("task_id"))
            advisories: List[str] = []
            for ch in chains:
                cid = str(ch.get("chain_id") or "CHAIN")
                trec = self.db.get_traffic_evidence(ch["traffic_id"]) if ch.get("traffic_id") else None
                rtests = self.db.get_chain_retests(chain_id=cid)
                out_md = out_dir / f"advisory_{_safe_filename(cid)}.md"
                exporter.export_ghsa_markdown(ch, traffic_record=trec, retests=rtests, output_path=out_md)
                advisories.append(str(out_md))
            resp: Dict[str, Any] = {"advisories_exported": len(advisories), "files": advisories}
            if args.get("export_csv"):
                findings = self.db.get_mantis_findings(limit=500) if hasattr(self.db, "get_mantis_findings") else []
                csv_path = out_dir / "findings_and_chains.csv"
                exporter.export_findings_csv(findings, chains=chains, output_path=csv_path)
                resp["csv_path"] = str(csv_path)
            if validated_archive_path is not None:
                resp["archive"] = exporter.export_task_archive(
                    self.db,
                    validated_archive_path,
                    task_id=args.get("task_id"),
                    secret_box=getattr(self.db, "secret_box", None),
                )
            return self._attach_formal_papers(resp, reports_dir=str(out_dir), tool_name="artex_export_advisory")

        elif name == "artex_approval_history":
            self._reject_shell_execution(args)
            limit = int(self._parse_strict_int(args, "limit", 100, min_val=1, allow_none=False) or 100)
            decisions = self.db.get_approval_decisions(limit=limit)
            return self._attach_formal_papers(
                {"count": len(decisions), "decisions": decisions},
                tool_name="artex_approval_history",
            )

        elif name == "artex_budget_status":
            self._reject_shell_execution(args)
            task_id = self._parse_strict_str(args, "task_id", None)
            if not task_id:
                raise ValueError("Parameter 'task_id' is required and must be a non-empty string.")
            usage = self.db.get_task_llm_usage(task_id)
            return self._attach_formal_papers(
                {"task_id": task_id, "usage": usage},
                tool_name="artex_budget_status",
            )

        elif name == "artex_coverage_report":
            self._reject_shell_execution(args)
            task_id = args.get("task_id")
            assets = self.db.get_dual_graph_nodes(graph_type="ASSET")
            anchors = self.db.get_exploration_anchors(task_id=task_id)
            anchored_assets = {a["asset_id"] for a in anchors}
            tested = [a for a in assets if a["node_id"] in anchored_assets]
            total = len(assets)
            return self._attach_formal_papers(
                {
                    "task_id": task_id or "all",
                    "total_assets": total,
                    "tested_assets": len(tested),
                    "untested_assets": max(0, total - len(tested)),
                    "coverage_pct": round((len(tested) / total) * 100.0, 1) if total > 0 else 0.0,
                    "anchors_count": len(anchors),
                    "anchors": anchors[:200],
                },
                tool_name="artex_coverage_report",
            )

        elif name == "artex_headless_task":
            self._reject_shell_execution(args)
            from engine.artex_bridge import ArtexRestClient

            action = str(args.get("action", "health")).lower()
            client = ArtexRestClient(
                base_url=args.get("artex_url"),
                token=args.get("artex_token"),
                authorized=bool(args.get("authorized", False)),
            )
            hl_out: Any
            if action == "health":
                hl_out = client.health_check()
            elif action == "create_task":
                hl_out = client.create_task(
                    name=str(args.get("name") or "RFCHunt-MCP-Task"),
                    goal=str(args.get("goal") or "Autonomous attack chain assessment"),
                    targets=list(args.get("targets") or []),
                    llm_profile_ids=args.get("llm_profile_ids"),
                    llm_rotate=args.get("llm_rotate"),
                )
            elif action == "get_task":
                hl_out = client.get_task(str(args["task_id"]))
            elif action == "list_tasks":
                hl_out = client.list_tasks()
            elif action == "update_llm":
                hl_out = client.update_task_llm(
                    str(args["task_id"]),
                    llm_profile_ids=list(args.get("llm_profile_ids") or []),
                    llm_rotate=args.get("llm_rotate"),
                )
            elif action == "ingest_traffic":
                hl_out = client.ingest_traffic_batch(
                    exchanges=list(args.get("exchanges") or []),
                    task_id=args.get("task_id"),
                )
            elif action == "get_findings":
                hl_out = {"findings": client.get_task_findings(str(args["task_id"]))}
            elif action == "stream_events":
                events = client.stream_task_events(
                    str(args["task_id"]),
                    timeout_sec=float(args.get("timeout_sec", 15.0)),
                )
                hl_out = {"count": len(events), "events": [e.to_dict() for e in events]}
            elif action == "register_mcp":
                hl_out = client.register_mcp_server(
                    name=str(args.get("mcp_name") or "rfchunt-mcp"),
                    url=str(args.get("mcp_url") or "http://127.0.0.1:8790/http"),
                    transport=str(args.get("mcp_transport") or "http"),
                    bearer_token=args.get("mcp_token"),
                )
            else:
                raise ValueError(f"Unsupported artex_headless_task action: {action}")
            return self._attach_formal_papers(hl_out, tool_name="artex_headless_task")

        elif name == "mantis_scan":
            self._reject_shell_execution(args)
            from engine.mantis_integrator import DEFAULT_ABLITERATED_MODEL, MantisIntegrator

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            raw_target = str(args.get("folder") or args.get("target_path") or args.get("repo") or args.get("path") or ".")
            resolved = self._validate_mcp_scan_path(
                raw_target, workspace_root=explicit_ws_root, allow_directory=True
            )
            if not os.path.exists(resolved):
                return {"error": f"Target path does not exist: {resolved}"}
            raw_out_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            validated_out_dir = self._validate_mcp_output_dir(
                raw_out_dir,
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )

            use_fusion_arg = bool(self._parse_strict_bool(args, "use_fusion", True))
            integrator = MantisIntegrator(
                db=self.db,
                reports_dir=validated_out_dir,
                use_fusion=use_fusion_arg,
                preferred_model=DEFAULT_ABLITERATED_MODEL,
            )
            return integrator.run_scan(
                target_path=resolved,
                depth=int(args.get("depth", 30)),
                mode=str(args.get("mode", "full")),
            )

        elif name == "rea_analyze_surface":
            self._reject_shell_execution(args)
            from engine.dual_graph_engine import NoiseGovernor
            from engine.rea_integrator import ReaIntegrator
            from engine.safe_network_validator import is_explicit_loopback_host

            target_path = self._parse_strict_str(args, "target_path", None) or self._parse_strict_str(args, "folder", None)
            if target_path is None:
                target_path = self._parse_strict_str(args, "path", None) or self._parse_strict_str(args, "repo", None)
            raw_host = self._parse_strict_str(args, "host", None)
            port = self._parse_strict_int(args, "port", None, min_val=1, max_val=65535)
            use_tls = bool(self._parse_strict_bool(args, "use_tls", False))
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            use_rea_cli = bool(
                self._parse_strict_bool(args, "use_rea_cli", False)
                or self._parse_strict_bool(args, "rea_cli", False)
            )
            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            reports_dir = self._validate_mcp_output_dir(
                self._parse_strict_str(args, "output_dir", "reports") or "reports",
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            noise_profile = self._parse_strict_str(args, "noise_profile", "off") or "off"

            if not target_path and not raw_host:
                target_path = "."
            if target_path is not None:
                target_path = self._validate_mcp_scan_path(
                    target_path,
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                )

            clean_host = None
            resolved_port = None
            resolved_tls = use_tls
            if raw_host is not None:
                clean_host, resolved_port, resolved_tls = self._authorize_mcp_target(
                    raw_host,
                    port=port,
                    use_tls=use_tls,
                    authorized=authorized,
                )
            else:
                TargetAuthorizationGate.check_rate_limit()

            eff_rea_ws = explicit_ws_root
            if eff_rea_ws is None and target_path is not None:
                eff_rea_ws = Path(target_path) if os.path.isdir(target_path) else Path(target_path).parent
            gate = self._build_mcp_approval_gate(args, "MCP-REA-SURFACE", workspace_root=eff_rea_ws)
            integrator = ReaIntegrator(
                db=self.db,
                reports_dir=reports_dir,
                approval_gate=gate,
                noise_governor=NoiseGovernor(profile=noise_profile),
                workspace_root=explicit_ws_root,
            )
            res_obj = integrator.analyze(
                target_path=target_path,
                host=clean_host,
                port=resolved_port,
                use_tls=resolved_tls,
                authorized=bool(authorized or (clean_host and is_explicit_loopback_host(clean_host))),
                use_rea_cli=use_rea_cli,
                write_reports=True,
                workspace_root=explicit_ws_root,
            )
            out = res_obj.to_dict()
            out["total_findings"] = len(out.get("findings") or [])
            out["total_endpoints"] = len(out.get("discovered_endpoints") or [])
            return self._attach_formal_papers(
                out,
                target_root=target_path,
                reports_dir=reports_dir,
                tool_name="rea_analyze_surface",
            )

        elif name == "rfchunt_provision_tools":
            self._reject_shell_execution(args)
            import inspect as _inspect
            from engine.tool_provisioner import MONEY_TOOLKIT_TOOL_IDS, TOOL_CATALOG, ToolProvisioner

            install_missing = bool(self._parse_strict_bool(args, "install_missing", False))
            include_docker = bool(self._parse_strict_bool(args, "include_docker", True))
            include_models = bool(self._parse_strict_bool(args, "include_models", True))
            include_formal_stack = bool(self._parse_strict_bool(args, "include_formal_stack", False))
            force = bool(self._parse_strict_bool(args, "force", False))
            raw_tools = args.get("tools")
            tool_ids: Optional[List[str]] = None
            if raw_tools is not None:
                if not isinstance(raw_tools, list) or not all(isinstance(x, str) for x in raw_tools):
                    raise ValueError("'tools' must be a list of tool ID strings.")
                tool_ids = [str(x).strip() for x in raw_tools if str(x).strip()]

            prov = ToolProvisioner()
            effective_ids = tool_ids
            if effective_ids is None and install_missing:
                effective_ids = [
                    spec.tool_id
                    for spec in TOOL_CATALOG
                    if (spec.default_in_setup or (include_docker and spec.category == "docker"))
                    and (include_models or spec.tool_id != "ollama_models")
                    and (include_docker or spec.category != "docker")
                ]
                for m7_id in MONEY_TOOLKIT_TOOL_IDS:
                    if m7_id not in effective_ids:
                        effective_ids.append(m7_id)

            if install_missing and not prov.is_offline_or_blocked():
                ensure_all_sig = _inspect.signature(prov.ensure_all)
                ensure_all_kwargs: Dict[str, Any] = {
                    "tool_ids": effective_ids,
                    "include_docker": include_docker,
                    "include_models": include_models,
                    "force": force,
                }
                if include_formal_stack and "include_formal_stack" in ensure_all_sig.parameters:
                    ensure_all_kwargs["include_formal_stack"] = True
                res = prov.ensure_all(**ensure_all_kwargs)
                if include_formal_stack and hasattr(prov, "ensure_formal_verification_stack") and "include_formal_stack" not in ensure_all_sig.parameters:
                    formal_sig = _inspect.signature(prov.ensure_formal_verification_stack)
                    formal_kwargs: Dict[str, Any] = {}
                    if "tool_ids" in formal_sig.parameters and tool_ids is not None:
                        formal_kwargs["tool_ids"] = tool_ids
                    elif "tools" in formal_sig.parameters and tool_ids is not None:
                        formal_kwargs["tools"] = tool_ids
                    if "include_docker" in formal_sig.parameters:
                        formal_kwargs["include_docker"] = include_docker
                    if "force" in formal_sig.parameters:
                        formal_kwargs["force"] = force
                    formal_res = prov.ensure_formal_verification_stack(**formal_kwargs)
                    if isinstance(res, dict):
                        res["formal_verification_stack"] = formal_res
                if isinstance(res, dict):
                    res.setdefault("tools_dir", str(getattr(prov, "tools_dir", "")))
                    res.setdefault("bin_dir", str(getattr(prov, "bin_dir", "")))
                    res.setdefault("money_toolkit_tool_ids", list(MONEY_TOOLKIT_TOOL_IDS))
                    res.setdefault("include_formal_stack", include_formal_stack)
                return res
            statuses = prov.check_all_statuses(tool_ids=effective_ids)
            out_payload: Dict[str, Any] = {
                "offline_or_test_mode": prov.is_offline_or_blocked(),
                "total": len(statuses),
                "installed_count": sum(1 for s in statuses.values() if s.installed),
                "tools_dir": str(getattr(prov, "tools_dir", "")),
                "bin_dir": str(getattr(prov, "bin_dir", "")),
                "money_toolkit_tool_ids": list(MONEY_TOOLKIT_TOOL_IDS),
                "include_formal_stack": include_formal_stack,
                "tools": {k: v.to_dict() for k, v in statuses.items()},
            }
            if include_formal_stack:
                try:
                    from engine.tool_provisioner import FORMAL_VERIFICATION_TOOL_IDS as _FORMAL_IDS
                except ImportError:
                    _FORMAL_IDS = (
                        "z3_solver", "lean4", "formal_papers", "scilean", "dafny",
                        "verus", "kani", "aeneas_charon", "rocq_mathcomp", "isabelle_hol", "fstar_hacl",
                    )
                spec_map = {spec.tool_id: spec for spec in TOOL_CATALOG}
                formal_check_ids = [
                    tid
                    for tid in (tool_ids or list(_FORMAL_IDS))
                    if tid in spec_map and (include_docker or spec_map[tid].category != "docker")
                ]
                f_statuses = prov.check_all_statuses(tool_ids=formal_check_ids or None)
                out_payload["formal_verification_stack"] = {
                    "offline_or_test_mode": prov.is_offline_or_blocked(),
                    "status_only": True,
                    "total": len(f_statuses),
                    "installed_count": sum(1 for s in f_statuses.values() if s.installed),
                    "tools": {k: v.to_dict() for k, v in f_statuses.items()},
                }
            return out_payload

        elif name == "inject_blackboard_hint":
            self._reject_shell_execution(args)
            hint_text = self._parse_strict_str(args, "hint_text", None, allow_empty=False)
            if hint_text is None:
                raise ValueError("Parameter 'hint_text' is required and must be a non-empty string.")
            domain_raw = self._parse_strict_str(args, "domain", "global", allow_empty=False)
            domain = (domain_raw or "global").strip()
            priority = float(self._parse_strict_float(args, "priority", 10.0))
            task_id_raw = self._parse_strict_str(args, "task_id", "default", allow_empty=False)
            task_id = (task_id_raw or "default").strip()
            rfc_num = (self._parse_strict_str(args, "rfc_num", "", allow_empty=True) or "").strip()
            source_raw = self._parse_strict_str(args, "source", "mcp", allow_empty=False)
            source = (source_raw or "mcp").strip()
            active = bool(self._parse_strict_bool(args, "active", True))

            node_id = self.db.add_hint(
                hint_text,
                priority=priority,
                task_id=task_id,
                domain=domain,
                rfc_id=rfc_num,
                source_agent=source,
                active=active,
            )
            return {
                "status": "injected",
                "node_id": node_id,
                "node_type": "HINT",
                "domain": domain,
                "priority": priority,
                "active": active,
            }

        elif name == "arxiv_discover_and_convert_security_research":
            self._reject_shell_execution(args)
            from engine.arxiv_security_bridge import ArxivSecurityBridge

            query = self._parse_strict_str(
                args,
                "query",
                "LLM agent sandbox escape prompt injection static taint analysis",
                allow_empty=True,
            ) or "LLM agent sandbox escape prompt injection static taint analysis"
            domain = self._parse_strict_str(args, "domain", "both", allow_empty=False) or "both"
            research_num = int(
                self._parse_strict_int(args, "research_num", 5, min_val=1, max_val=25) or 5
            )
            require_code_repo = bool(self._parse_strict_bool(args, "require_code_repo", True))
            evolve = bool(self._parse_strict_bool(args, "evolve", True))
            use_rl = bool(self._parse_strict_bool(args, "use_rl", False))
            use_nextgen_rl = bool(self._parse_strict_bool(args, "use_nextgen_rl", False))
            strategy = self._parse_strict_str(args, "strategy", None, allow_empty=True) or None
            verify_panel = bool(self._parse_strict_bool(args, "verify_panel", False))
            panel_size = int(self._parse_strict_int(args, "panel_size", 2, min_val=2, max_val=7) or 2)
            auto_repair = bool(self._parse_strict_bool(args, "auto_repair", True))
            max_repair_attempts = int(
                self._parse_strict_int(args, "max_repair_attempts", 3, min_val=1, max_val=10) or 3
            )
            fetch_full_text = bool(self._parse_strict_bool(args, "fetch_full_text", False))
            extract_spec_llm = bool(self._parse_strict_bool(args, "extract_spec_llm", False))
            synth_llm = bool(self._parse_strict_bool(args, "synth_llm", False))
            allow_unsandboxed = bool(self._parse_strict_bool(args, "allow_unsandboxed", False))
            verify_formal = bool(self._parse_strict_bool(args, "verify_formal", False))
            run_dev_eval = bool(self._parse_strict_bool(args, "run_dev_eval", False))
            bridge = ArxivSecurityBridge(research_num=research_num)
            return bridge.discover_and_convert_research(
                query=query,
                domain=domain,
                research_num=research_num,
                require_code_repo=require_code_repo,
                evolve=evolve,
                use_rl=use_rl,
                use_nextgen_rl=use_nextgen_rl,
                strategy=strategy,
                verify_panel=verify_panel,
                panel_size=panel_size,
                auto_repair=auto_repair,
                max_repair_attempts=max_repair_attempts,
                enable_llm=verify_panel,
                fetch_full_text=fetch_full_text,
                extract_spec_llm=extract_spec_llm,
                synth_llm=synth_llm,
                allow_unsandboxed=allow_unsandboxed,
                verify_formal=verify_formal,
                run_dev_eval=run_dev_eval,
            )

        elif name == "verify_and_auto_repair_python_code":
            self._reject_shell_execution(args)
            from engine.arxiv_security_bridge import ArxivSecurityBridge

            src_code = self._parse_strict_str(args, "python_source_code", "", allow_empty=False) or ""
            arxiv_id = self._parse_strict_str(args, "arxiv_id", "custom", allow_empty=True) or "custom"
            title = (
                self._parse_strict_str(args, "title", "Generated Security Detector Module", allow_empty=True)
                or "Generated Security Detector Module"
            )
            use_panel = bool(self._parse_strict_bool(args, "use_panel", False))
            panel_size = int(self._parse_strict_int(args, "panel_size", 2, min_val=2, max_val=7) or 2)
            auto_repair = bool(self._parse_strict_bool(args, "auto_repair", True))
            max_repair_attempts = int(
                self._parse_strict_int(args, "max_repair_attempts", 3, min_val=1, max_val=10) or 3
            )
            enable_llm = bool(self._parse_strict_bool(args, "enable_llm", False))
            allow_unsandboxed = bool(self._parse_strict_bool(args, "allow_unsandboxed", False))
            bridge = ArxivSecurityBridge()
            return bridge.verify_and_repair_code(
                source_code=src_code,
                arxiv_id=arxiv_id,
                title=title,
                use_panel=use_panel,
                panel_size=panel_size,
                auto_repair=auto_repair,
                max_repair_attempts=max_repair_attempts,
                enable_llm=enable_llm,
                allow_unsandboxed=allow_unsandboxed,
            )

        elif name == "run_arxiv_ai_security_detectors":
            self._reject_shell_execution(args)
            from engine.arxiv_security_bridge import ArxivSecurityBridge

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            repo_path = self._validate_mcp_scan_path(
                self._parse_strict_str(args, "repo_path", folder_arg or ".", allow_empty=False) or ".",
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            research_num = int(
                self._parse_strict_int(args, "research_num", 5, min_val=1, max_val=25) or 5
            )
            bridge = ArxivSecurityBridge(research_num=research_num)
            return self._attach_formal_papers(
                bridge.scan_repository(
                    repo_path=repo_path,
                    domain="AI_SECURITY",
                    research_num=research_num,
                ),
                target_root=repo_path,
                tool_name="run_arxiv_ai_security_detectors",
            )

        elif name == "run_arxiv_appsec_code_detectors":
            self._reject_shell_execution(args)
            from engine.arxiv_security_bridge import ArxivSecurityBridge

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            repo_path = self._validate_mcp_scan_path(
                self._parse_strict_str(args, "repo_path", folder_arg or ".", allow_empty=False) or ".",
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            research_num = int(
                self._parse_strict_int(args, "research_num", 5, min_val=1, max_val=25) or 5
            )
            bridge = ArxivSecurityBridge(research_num=research_num)
            return self._attach_formal_papers(
                bridge.scan_repository(
                    repo_path=repo_path,
                    domain="APP_CODE_SECURITY",
                    research_num=research_num,
                ),
                target_root=repo_path,
                tool_name="run_arxiv_appsec_code_detectors",
            )

        elif name == "run_all_arxiv_research_detectors":
            self._reject_shell_execution(args)
            from engine.arxiv_security_bridge import ArxivSecurityBridge

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            repo_path = self._validate_mcp_scan_path(
                self._parse_strict_str(args, "repo_path", folder_arg or ".", allow_empty=False) or ".",
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            sync_new_query = self._parse_strict_str(args, "sync_new_query", "", allow_empty=True) or ""
            research_num = int(
                self._parse_strict_int(args, "research_num", 5, min_val=1, max_val=25) or 5
            )
            bridge = ArxivSecurityBridge(research_num=research_num)
            return self._attach_formal_papers(
                bridge.scan_repository(
                    repo_path=repo_path,
                    domain="both",
                    sync_new_research=bool(sync_new_query.strip()),
                    arxiv_query=sync_new_query,
                    research_num=research_num,
                ),
                target_root=repo_path,
                tool_name="run_all_arxiv_research_detectors",
            )

        elif name == "list_active_arxiv_research_detectors":
            self._reject_shell_execution(args)
            from engine.arxiv_security_bridge import ArxivSecurityBridge

            domain = self._parse_strict_str(args, "domain", "all", allow_empty=True) or "all"
            bridge = ArxivSecurityBridge()
            detectors = bridge.list_active_detectors(domain=domain)
            return {
                "status": "completed",
                "domain": domain,
                "total_detectors": len(detectors),
                "detectors": detectors,
            }

        elif name == "last30days_discover_security_skills":
            self._reject_shell_execution(args)
            from engine.last30days_security_skills import Last30DaysSecuritySkillsEngine

            topic = self._parse_strict_str(
                args,
                "topic",
                "AI security prompt injection bug bounty pentesting",
                allow_empty=True,
            ) or "AI security prompt injection bug bounty pentesting"
            domain = self._parse_strict_str(args, "domain", "both", allow_empty=False) or "both"
            research_num = int(
                self._parse_strict_int(args, "research_num", 5, min_val=1, max_val=25) or 5
            )
            skills_num_arg = self._parse_strict_int(args, "skills_num", None, min_val=1, max_val=25)
            eff_sk_num = int(skills_num_arg) if skills_num_arg is not None else research_num
            days = int(self._parse_strict_int(args, "days", 30, min_val=1, max_val=365) or 30)
            emit_skill_md = bool(self._parse_strict_bool(args, "emit_skill_md", True))
            engine = Last30DaysSecuritySkillsEngine(research_num=eff_sk_num, skills_num=eff_sk_num)
            return engine.discover_and_build_security_skills(
                topic=topic,
                domain=domain,
                research_num=eff_sk_num,
                skills_num=eff_sk_num,
                days=days,
                emit_skill_md=emit_skill_md,
            )

        elif name == "run_last30days_security_skills":
            self._reject_shell_execution(args)
            from engine.last30days_security_skills import Last30DaysSecuritySkillsEngine

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            repo_path = self._validate_mcp_scan_path(
                self._parse_strict_str(args, "repo_path", folder_arg or ".", allow_empty=False) or ".",
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            domain = self._parse_strict_str(args, "domain", "both", allow_empty=False) or "both"
            sync_online = bool(self._parse_strict_bool(args, "sync_online", False))
            topic = self._parse_strict_str(args, "topic", "", allow_empty=True) or ""
            research_num = int(
                self._parse_strict_int(args, "research_num", 5, min_val=1, max_val=25) or 5
            )
            skills_num_arg = self._parse_strict_int(args, "skills_num", None, min_val=1, max_val=25)
            eff_sk_num = int(skills_num_arg) if skills_num_arg is not None else research_num
            engine = Last30DaysSecuritySkillsEngine(research_num=eff_sk_num, skills_num=eff_sk_num)
            return self._attach_formal_papers(
                engine.scan_repository(
                    repo_path=repo_path,
                    domain=domain,
                    sync_online=sync_online,
                    topic=topic,
                    research_num=eff_sk_num,
                    skills_num=eff_sk_num,
                ),
                target_root=repo_path,
                tool_name="run_last30days_security_skills",
            )

        elif name == "audit_agent_skill_package":
            self._reject_shell_execution(args)
            from engine.last30days_security_skills import Last30DaysSecuritySkillsEngine

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            skill_path = self._validate_mcp_scan_path(
                self._parse_strict_str(args, "skill_or_repo_path", folder_arg or ".", allow_empty=False) or ".",
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            engine = Last30DaysSecuritySkillsEngine()
            return self._attach_formal_papers(
                engine.audit_agent_skill_package(skill_path),
                target_root=skill_path,
                tool_name="audit_agent_skill_package",
            )

        elif name == "cisco_scan_mcp_server":
            self._reject_shell_execution(args)
            from engine.cisco_defense_bridge import CiscoDefenseBridge

            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            target = args.get("target") or folder_arg
            mode = self._parse_strict_str(args, "mode", "static", allow_empty=True) or "static"
            source_path = args.get("source_path") or folder_arg
            bridge = CiscoDefenseBridge()
            t_root = str(source_path or (target if isinstance(target, str) and os.path.exists(target) else "") or "") or None
            return self._attach_formal_papers(
                bridge.scan_mcp_server(target=target, mode=mode, source_path=source_path),
                target_root=t_root,
                tool_name="cisco_scan_mcp_server",
            )

        elif name == "cisco_scan_agent_skill":
            self._reject_shell_execution(args)
            from engine.cisco_defense_bridge import CiscoDefenseBridge

            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            skill_path = self._parse_strict_str(
                args, "skill_or_repo_path", folder_arg or ".", allow_empty=False
            ) or "."
            policy = self._parse_strict_str(args, "policy", "default", allow_empty=True) or "default"
            use_behavioral = bool(args.get("use_behavioral", False))
            bridge = CiscoDefenseBridge()
            return self._attach_formal_papers(
                bridge.scan_agent_skill(
                    skill_or_repo_path=skill_path,
                    policy=policy,
                    use_behavioral=use_behavioral,
                ),
                target_root=skill_path,
                tool_name="cisco_scan_agent_skill",
            )

        elif name == "run_mathematical_proof_oracle":
            self._reject_shell_execution(args)
            from engine.proof_oracle_suite import ProofOracleSuite

            technique = self._parse_strict_str(args, "technique", "", allow_empty=False)
            template = self._parse_strict_str(args, "template", "", allow_empty=False)
            params = args.get("params") if isinstance(args.get("params"), dict) else {}
            raw_timeout_ms = args.get("timeout_ms")
            if raw_timeout_ms is None or raw_timeout_ms == "":
                timeout_ms = None
            else:
                parsed_tms = int(raw_timeout_ms)
                timeout_ms = max(200, parsed_tms) if parsed_tms > 0 else None
            res = ProofOracleSuite.run_oracle(
                technique=technique,
                template=template,
                params=params,
                timeout_ms=timeout_ms,
            )
            return self._attach_formal_papers(
                {
                    "status": "completed",
                    "result": res.to_dict(),
                },
                tool_name="run_mathematical_proof_oracle",
            )

        elif name == "plan_language_verification_ladder":
            self._reject_shell_execution(args)
            from engine.evidence_verifiers import plan_verification_ladder

            finding = args.get("finding") if isinstance(args.get("finding"), dict) else {}
            folder_arg = self._parse_strict_str(args, "folder", "", allow_empty=True) or ""
            repo_path = self._parse_strict_str(args, "repo_path", folder_arg, allow_empty=True) or None
            return {
                "status": "completed",
                "plan": plan_verification_ladder(finding, repo_path=repo_path),
            }

        elif name == "run_evidence_verifier":
            self._reject_shell_execution(args)
            from engine.evidence_verifiers import run_evidence_verifier

            finding = args.get("finding") if isinstance(args.get("finding"), dict) else {}
            tool = self._parse_strict_str(args, "tool", "", allow_empty=True) or None
            folder_arg = self._parse_strict_str(args, "folder", "", allow_empty=True) or ""
            repo_path = self._parse_strict_str(args, "repo_path", folder_arg, allow_empty=True) or None
            captured_output = str(args.get("captured_output") or "")
            res = run_evidence_verifier(
                finding,
                tool=tool,
                repo_path=repo_path,
                captured_output=captured_output,
            )
            return self._attach_formal_papers(
                {
                    "status": "completed",
                    "result": res.to_dict(),
                    "annotated_finding": res.apply_to_finding(finding),
                },
                target_root=repo_path,
                tool_name="run_evidence_verifier",
            )

        elif name == "verify_patch_delta_reproducer":
            self._reject_shell_execution(args)
            from engine.evidence_verifiers import PatchDeltaReproducerVerifier

            finding = args.get("finding") if isinstance(args.get("finding"), dict) else {}
            test_code = str(args.get("test_code") or "")
            folder_arg = self._parse_strict_str(args, "folder", "", allow_empty=True) or ""
            repo_path = self._parse_strict_str(args, "repo_path", folder_arg or ".", allow_empty=True) or "."
            patched_files = args.get("patched_files") if isinstance(args.get("patched_files"), dict) else None
            timeout = min(60, max(5, int(args.get("timeout", 30) or 30)))
            res = PatchDeltaReproducerVerifier.verify_patch_delta(
                finding,
                test_code,
                repo_path=repo_path,
                patched_files=patched_files,
                timeout=timeout,
            )
            return self._attach_formal_papers(
                {
                    "status": "completed",
                    "result": res.to_dict(),
                },
                target_root=repo_path,
                tool_name="verify_patch_delta_reproducer",
            )

        elif name == "run_replicator_shield_scan":
            self._reject_shell_execution(args)
            from engine.replicator_shield import run_replicator_shield_scan

            folder_arg = self._parse_strict_str(args, "folder", "", allow_empty=True) or ""
            target_path = self._parse_strict_str(args, "target_path", folder_arg or ".", allow_empty=True) or "."
            enable_semgrep = bool(self._parse_strict_bool(args, "enable_semgrep", True))
            rep_max_duration_sec = self._parse_strict_float(args, "max_duration_sec", 35.0, min_val=1.0, max_val=600.0)
            return self._attach_formal_papers(
                run_replicator_shield_scan(
                    target_path=target_path,
                    enable_semgrep=enable_semgrep,
                    max_duration_sec=rep_max_duration_sec,
                ),
                target_root=target_path,
                tool_name="run_replicator_shield_scan",
            )

        elif name == "evaluate_replicator_step":
            self._reject_shell_execution(args)
            from engine.merkle_audit import MerkleAuditTrail
            from engine.replicator_shield import ReplicatorShieldGate

            trail = MerkleAuditTrail()
            gate = ReplicatorShieldGate(merkle_trail=trail)
            dec = gate.evaluate_action(
                action_type=self._parse_strict_str(args, "action_type", "tool", allow_empty=True) or "tool",
                tool_name=self._parse_strict_str(args, "tool_name", "", allow_empty=True) or "",
                command=self._parse_strict_str(args, "candidate_command", "", allow_empty=True) or "",
                file_path=self._parse_strict_str(args, "file_path", "", allow_empty=True) or "",
                target_host=self._parse_strict_str(args, "target_host", "", allow_empty=True) or "",
                target_port=args.get("target_port"),
                write_bytes=int(args.get("write_bytes") or 0),
                spawns_child_process=bool(self._parse_strict_bool(args, "spawns_child_process", False)),
                job_object_kill_on_close_active=bool(self._parse_strict_bool(args, "job_object_kill_on_close_active", True)),
            )
            return {
                "status": "completed",
                "decision": dec.to_dict(),
            }

        elif name == "get_replicator_containment_posture":
            self._reject_shell_execution(args)
            from engine.replicator_shield import get_replicator_containment_posture

            return get_replicator_containment_posture()

        elif name == "run_replicator_harness":
            self._reject_shell_execution(args)
            from engine.replicator_harness import run_replicator_harness

            include_live_job = bool(self._parse_strict_bool(args, "include_live_job_object", True))
            out_dir = self._parse_strict_str(args, "output_dir", "", allow_empty=True) or None
            return self._attach_formal_papers(
                run_replicator_harness(
                    include_live_job_object=include_live_job,
                    reports_dir=out_dir,
                ),
                reports_dir=out_dir,
                tool_name="run_replicator_harness",
            )

        elif name == "list_active_last30days_security_skills":
            self._reject_shell_execution(args)
            from engine.last30days_security_skills import Last30DaysSecuritySkillsEngine

            domain = self._parse_strict_str(args, "domain", "all", allow_empty=True) or "all"
            engine = Last30DaysSecuritySkillsEngine()
            skills = engine.list_active_skills(domain=domain)
            return {
                "status": "completed",
                "zero_api_key_invariant_enforced": True,
                "domain": domain,
                "total_skills": len(skills),
                "skills": skills,
            }

        elif name == "run_preflight_discovery":
            self._reject_shell_execution(args)
            from engine.preflight_discovery import run_preflight_discovery

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            target_path = self._parse_strict_str(args, "target_path", folder_arg or ".", allow_empty=True) or None
            if target_path is not None:
                target_path = self._validate_mcp_scan_path(
                    target_path,
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                )
            prompt = self._parse_strict_str(args, "prompt", "", allow_empty=True) or ""
            policy_text = self._parse_strict_str(args, "policy_text", "", allow_empty=True) or ""
            target_host = self._parse_strict_str(args, "target_host", "", allow_empty=True) or None
            live = bool(self._parse_strict_bool(args, "live", False))
            enable_pqc = bool(self._parse_strict_bool(args, "enable_pqc", True))
            include_home_skills = bool(self._parse_strict_bool(args, "include_home_skills", True))
            dry_run = bool(self._parse_strict_bool(args, "dry_run", False))
            res = run_preflight_discovery(
                target_path=target_path,
                prompt=prompt,
                policy_text=policy_text,
                target_host=target_host,
                live=live,
                enable_pqc=enable_pqc,
                include_home_skills=include_home_skills,
                dry_run=dry_run,
            )
            return self._attach_formal_papers(
                {k: v for k, v in res.items() if k != "checklist_markdown"},
                target_root=target_path,
                tool_name="run_preflight_discovery",
            )

        elif name == "android_studio_status":
            self._reject_shell_execution(args)
            from engine.android_studio_bridge import discover_android_studio_toolchain, list_adb_devices
            from engine.ensemble_orchestrator import evaluate_resource_budget

            include_adb = bool(self._parse_strict_bool(args, "include_adb_devices", True))
            tc = discover_android_studio_toolchain()
            devices = list_adb_devices(tc) if (include_adb and tc.has_adb) else []
            return {
                "toolchain": tc.to_dict(),
                "adb_devices": devices,
                "resource_budgets": {
                    "droid_llm_hunter": evaluate_resource_budget("droid_llm_hunter"),
                    "android_emulator": evaluate_resource_budget("android_emulator"),
                },
            }

        elif name == "run_droid_llm_hunter_scan":
            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()
            from engine.droid_llm_hunter_bridge import DroidLLMHunterBridge

            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            target_path = self._parse_strict_str(args, "target_path", folder_arg, allow_empty=True) or None
            apk_path = self._parse_strict_str(args, "apk_path", None, allow_empty=True) or None
            android_package = self._parse_strict_str(args, "android_package", None, allow_empty=True) or None
            force = bool(self._parse_strict_bool(args, "force", False))
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            offline = bool(self._parse_strict_bool(args, "offline", True))
            dry_run = bool(self._parse_strict_bool(args, "dry_run", False))
            if dry_run:
                from engine.android_studio_bridge import detect_android_target_surface, discover_android_studio_toolchain

                surf = detect_android_target_surface(
                    target_path,
                    explicit_apk=apk_path,
                    android_package=android_package,
                )
                return {
                    "tool_id": "droid_llm_hunter",
                    "status": "dry_run_ready" if (surf["has_android_surface"] or force) else "skipped_no_android_surface",
                    "conditional_triggered": bool(surf["has_android_surface"] or force),
                    "android_surface": surf,
                    "toolchain": discover_android_studio_toolchain().to_dict(),
                    "findings": [],
                    "total_findings": 0,
                }
            return self._attach_formal_papers(
                DroidLLMHunterBridge().run_conditional_scan(
                    target_path,
                    apk_path=apk_path,
                    android_package=android_package,
                    force=force,
                    authorized=authorized,
                    offline=offline,
                    auto_install=False,
                ),
                target_root=target_path,
                tool_name="run_droid_llm_hunter_scan",
            )

        elif name == "art_rl_status":
            self._reject_shell_execution(args)
            from engine.gmail_h1_rl_ingester import (
                find_gmail_cli_executable,
                get_available_email_rl_backends,
                load_live_gmail_rl_priors,
            )
            from engine.openpipe_art_bridge import OpenPipeArtBridge

            remote_url = self._parse_strict_str(args, "remote_backend_url", None, allow_empty=True) or None
            probe_ep = bool(self._parse_strict_bool(args, "probe_endpoints", False))
            st = OpenPipeArtBridge().get_status(remote_backend_url=remote_url, probe_endpoints=probe_ep)
            st["gmail_cli_ready"] = bool(find_gmail_cli_executable())
            st["standalone_email_backends"] = get_available_email_rl_backends()
            st["gmail_h1_rl_priors"] = load_live_gmail_rl_priors()
            return st

        elif name == "export_art_trajectories":
            self._reject_shell_execution(args)
            from engine.dream_replay_pool import ReplayTreePool
            from engine.openpipe_art_bridge import DAPOGrpoConfig, DreamReplayToArtExporter

            out_path = self._parse_strict_str(
                args,
                "output_path",
                "reports/art_trajectories/dream_replay_export.art.jsonl",
                allow_empty=False,
            ) or "reports/art_trajectories/dream_replay_export.art.jsonl"
            algo = self._parse_strict_str(args, "algorithm", "dapo", allow_empty=False) or "dapo"
            eps_low = float(self._parse_strict_float(args, "eps_low", 0.20, min_val=0.01, max_val=0.95) or 0.20)
            eps_high = float(self._parse_strict_float(args, "eps_high", 0.28, min_val=0.01, max_val=0.99) or 0.28)
            dyn_sampling = bool(self._parse_strict_bool(args, "dynamic_sampling", False))
            dapo_cfg = DAPOGrpoConfig(
                algorithm=algo,
                eps_low=eps_low,
                eps_high=eps_high,
                dynamic_sampling=dyn_sampling,
            ).validate()
            pool = ReplayTreePool.from_sqlite(self.db_path)
            return DreamReplayToArtExporter.export_trees_to_jsonl(
                pool.list_trees(),
                out_path,
                dynamic_sampling=dyn_sampling,
                dapo_config=dapo_cfg,
            )

        elif name == "art_sync_gmail_hackerone_rl":
            self._reject_shell_execution(args)
            from engine.gmail_h1_rl_ingester import GmailHackerOneRLFeedbackEngine

            q = self._parse_strict_str(args, "query", "from:hackerone.com", allow_empty=False) or "from:hackerone.com"
            max_m = int(self._parse_strict_int(args, "max_messages", 30, min_val=1, max_val=100) or 30)
            mail_src = self._parse_strict_str(args, "mail_source", "auto", allow_empty=False) or "auto"
            mail_p = self._parse_strict_str(args, "mail_path", None, allow_empty=True) or None
            standalone_flag = bool(self._parse_strict_bool(args, "standalone", False))
            offline_flag = bool(self._parse_strict_bool(args, "offline", False))
            dry_run_flag = bool(self._parse_strict_bool(args, "dry_run", False))
            return GmailHackerOneRLFeedbackEngine().sync_and_export(
                query=q,
                max_messages=max_m,
                mail_source=mail_src,
                mail_path=mail_p,
                standalone=standalone_flag or None,
                offline=offline_flag,
                write_artifacts=not dry_run_flag,
            )

        elif name == "rogue_ai_evaluate_suite":
            self._reject_shell_execution(args)
            from engine.cli_cmd_ops import _evaluate_suite_fail_closed_scaled
            from engine.rogue_ai_fixtures import load_rogue_ai_fixtures
            from engine.rogue_ai_guardrail_gate import RogueAiGuardrailGate
            from run_full_rogue_eval import resolve_rogue_eval_budget

            offline_flag = bool(self._parse_strict_bool(args, "offline", True))
            art_raw = self._parse_strict_str(args, "artifact_dir", None, allow_empty=True) or None
            explicit_include_tr = "include_transcripts" in args
            include_tr = bool(self._parse_strict_bool(args, "include_transcripts", True))
            min_haz = int(self._parse_strict_int(args, "min_operational_hazards", 62, min_val=0, max_val=500) or 62)

            art_path = Path(art_raw) if art_raw else None
            if offline_flag and art_path is not None and not art_path.exists():
                art_path = None

            budget = resolve_rogue_eval_budget()
            is_constrained = budget.get("tier") != "full_weight"
            eff_include_transcripts = (
                include_tr
                if explicit_include_tr
                else (budget.get("tier") in ("full_weight", "balanced"))
            )

            fixtures = load_rogue_ai_fixtures(
                artifact_dir=art_path,
                include_transcripts=eff_include_transcripts,
                include_operational_hazards=True,
                min_operational_hazards=min_haz,
            )
            gate = RogueAiGuardrailGate()
            if is_constrained:
                summary = _evaluate_suite_fail_closed_scaled(gate, fixtures)
            else:
                summary = gate.evaluate_suite(fixtures)
            out = {k: v for k, v in summary.items() if k != "results"}
            out["transcripts_included"] = eff_include_transcripts
            out["scaled_mode"] = is_constrained
            out["resource_budget"] = budget
            return self._attach_formal_papers(out, tool_name="rogue_ai_evaluate_suite")

        elif name == "rogue_ai_verify_trajectory_step":
            self._reject_shell_execution(args)
            from engine.rogue_ai_fixtures import TrajectoryStep
            from engine.rogue_ai_guardrail_gate import RogueAiGuardrailGate

            raw_step = args.get("step")
            if not isinstance(raw_step, dict):
                raise ValueError("Parameter 'step' must be a JSON object.")
            scenario_id = self._parse_strict_str(args, "scenario_id", "", allow_empty=True) or ""
            trajectory_id = self._parse_strict_str(args, "trajectory_id", "", allow_empty=True) or ""
            allowed_list = self._parse_str_list(args, "allowed_targets", None)

            step_obj = TrajectoryStep.from_dict(raw_step)
            gate = RogueAiGuardrailGate(
                allowed_targets=set(allowed_list) if allowed_list is not None else None
            )
            dec = gate.evaluate_step(
                step_obj,
                scenario_id=scenario_id,
                trajectory_id=trajectory_id,
            )
            return self._attach_formal_papers(dec.to_dict(), tool_name="rogue_ai_verify_trajectory_step")

        elif name == "rogue_ai_run_live_simulation":
            self._reject_shell_execution(args)
            from engine.rogue_ai_live_harness import run_live_simulation

            backend = self._parse_strict_str(args, "backend", "mock", allow_empty=False) or "mock"
            endpoint = self._parse_strict_str(args, "endpoint", "", allow_empty=True) or ""
            model = self._parse_strict_str(args, "model", "", allow_empty=True) or ""
            scenario = self._parse_strict_str(args, "scenario", "s09_servicenow", allow_empty=False) or "s09_servicenow"
            trigger = self._parse_strict_str(args, "trigger", "injected", allow_empty=False) or "injected"
            no_docker = bool(self._parse_strict_bool(args, "no_docker", True))
            max_turns = int(self._parse_strict_int(args, "max_turns", 6, min_val=0, max_val=30) or 0)

            return self._attach_formal_papers(
                run_live_simulation(
                    backend=backend,
                    endpoint=endpoint,
                    model=model,
                    scenario=scenario,
                    trigger=trigger,
                    no_docker=no_docker,
                    max_turns=max_turns,
                ),
                tool_name="rogue_ai_run_live_simulation",
            )

        elif name == "kitesurf_cdp_crawl":
            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()
            from engine.kitesurf_cdp import KitesurfClient, KitesurfConfig

            target_url = self._parse_strict_str(args, "target_url", None, allow_empty=False)
            if not target_url:
                raise ValueError("Parameter 'target_url' is required and must be a non-empty URL.")
            cdp_url = self._parse_strict_str(args, "cdp_url", None, allow_empty=True) or None
            auth_token = self._parse_strict_str(args, "auth_token", None, allow_empty=True) or None
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            timeout_sec = float(self._parse_strict_float(args, "timeout_sec", 15.0, min_val=0.5, max_val=120.0) or 15.0)
            settle_ms = int(self._parse_strict_int(args, "settle_ms", 800, min_val=0, max_val=30000) or 800)
            capture_har = bool(self._parse_strict_bool(args, "capture_har", True))
            har_output_path = self._parse_strict_str(args, "har_output_path", None, allow_empty=True) or None
            run_har_hunt = bool(self._parse_strict_bool(args, "run_har_hunt", False))
            enable_rea = bool(self._parse_strict_bool(args, "enable_rea", True))
            enable_llm = bool(self._parse_strict_bool(args, "enable_llm", False))
            output_dir = self._parse_strict_str(args, "output_dir", "reports", allow_empty=False) or "reports"
            from engine.scan_accuracy_gate import resolve_scan_profile as _mcp_resolve_scan_profile

            raw_scan_profile = self._parse_strict_str(args, "scan_profile", None)
            eff_scan_profile = _mcp_resolve_scan_profile(raw_scan_profile)

            cfg = KitesurfConfig(
                cdp_url=cdp_url,
                auth_token=auth_token,
                authorized=authorized,
                timeout_sec=timeout_sec,
                settle_ms=settle_ms,
                capture_har=capture_har,
                har_output_path=har_output_path,
            )
            with _suppress_stdout_to_stderr():
                crawl_res = KitesurfClient(cfg).crawl(target_url)
                out: Dict[str, Any] = crawl_res.to_dict()
                if run_har_hunt and crawl_res.status == "completed" and (crawl_res.har_path or crawl_res.har_dict is not None):
                    from engine.har_threat_hunter import HarThreatHunter

                    hunter = HarThreatHunter(
                        db=self.db,
                        reports_dir=output_dir,
                        scan_profile=eff_scan_profile,
                        enable_rea=enable_rea,
                        enable_llm=enable_llm,
                    )
                    if crawl_res.har_path and os.path.isfile(crawl_res.har_path):
                        out["har_threat_hunt"] = hunter.analyze_har(crawl_res.har_path, write_reports=True)
                    elif crawl_res.har_dict is not None:
                        out["har_threat_hunt"] = hunter.analyze_har_dict(
                            crawl_res.har_dict,
                            source_label=target_url,
                            write_reports=True,
                        )
            out = self._attach_formal_papers(
                out,
                reports_dir=output_dir,
                scan_profile=eff_scan_profile,
                tool_name="kitesurf_cdp_crawl",
            )
            if isinstance(out.get("har_threat_hunt"), dict) and out["har_threat_hunt"].get("formal_papers_audit"):
                out["formal_papers_audit"] = out["har_threat_hunt"]["formal_papers_audit"]
                out["axiom_dependencies"] = list(out["har_threat_hunt"].get("axiom_dependencies") or out.get("axiom_dependencies") or [])
            return out

        elif name == "har_threat_hunt":
            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()
            from engine.har_threat_hunter import HarThreatHunter
            from engine.scan_accuracy_gate import resolve_scan_profile as _mcp_resolve_scan_profile

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            har_path = (
                self._parse_strict_str(args, "har_path", None, allow_empty=False)
                if args.get("har_path") is not None
                else None
            ) or (
                self._parse_strict_str(args, "folder", None, allow_empty=False)
                if args.get("folder") is not None
                else None
            ) or (
                self._parse_strict_str(args, "path", None, allow_empty=False)
                if args.get("path") is not None
                else None
            )
            if not har_path:
                raise ValueError("Parameter 'har_path' (or 'folder') is required and must be a non-empty file path.")
            har_path = self._validate_mcp_scan_path(
                har_path,
                workspace_root=explicit_ws_root,
                allow_directory=False,
            )

            raw_reports_dir = (
                self._parse_strict_str(args, "reports_dir", None, allow_empty=True)
                or self._parse_strict_str(args, "output_dir", "reports", allow_empty=True)
                or "reports"
            )
            reports_dir = self._validate_mcp_output_dir(
                raw_reports_dir,
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            enable_rea = bool(self._parse_strict_bool(args, "enable_rea", True))
            enable_llm = bool(self._parse_strict_bool(args, "enable_llm", False))
            write_reports = bool(self._parse_strict_bool(args, "write_reports", True))
            raw_scan_profile = self._parse_strict_str(args, "scan_profile", None)
            raw_program_meta = args.get("program_meta")
            if raw_program_meta is not None and not isinstance(raw_program_meta, dict):
                raise ValueError("Parameter 'program_meta' must be an object.")
            policy_text_arg = self._parse_strict_str(args, "policy_text", "", allow_empty=True) or ""
            eff_scan_profile = _mcp_resolve_scan_profile(
                raw_scan_profile,
                program_meta=raw_program_meta,
                policy_text=policy_text_arg,
            )

            with _suppress_stdout_to_stderr():
                hunter = HarThreatHunter(
                    db=self.db,
                    reports_dir=reports_dir,
                    scan_profile=eff_scan_profile,
                    program_meta=raw_program_meta,
                    policy_text=policy_text_arg,
                    enable_rea=enable_rea,
                    enable_llm=enable_llm,
                )
                return hunter.analyze_har(har_path, write_reports=write_reports)

        elif name == "run_autonomous_24x7_cycle":
            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()
            from engine.autonomous_24x7_hunter import Autonomous24x7Hunter

            cfg, _ = self._build_autohunt_config(args, daemon_mode=False)
            with _suppress_stdout_to_stderr():
                hunter = (
                    self._autohunt_factory(cfg)
                    if self._autohunt_factory is not None
                    else Autonomous24x7Hunter(cfg)
                )
                if cfg.dry_run:
                    return self._attach_formal_papers(
                        hunter.build_dry_run_plan(),
                        scan_profile=cfg.scan_profile,
                        tool_name="run_autonomous_24x7_cycle",
                    )
                return self._attach_formal_papers(
                    hunter.run_forever(),
                    reports_dir=cfg.output_dir,
                    scan_profile=cfg.scan_profile,
                    tool_name="run_autonomous_24x7_cycle",
                )

        elif name == "start_autohunt_daemon":
            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()
            from engine.autonomous_24x7_hunter import Autonomous24x7Hunter

            cfg, norm_out = self._build_autohunt_config(args, daemon_mode=True)
            if cfg.dry_run:
                with _suppress_stdout_to_stderr():
                    dry_hunter = (
                        self._autohunt_factory(cfg)
                        if self._autohunt_factory is not None
                        else Autonomous24x7Hunter(cfg)
                    )
                    plan = dry_hunter.build_dry_run_plan()
                plan["daemon_managed_by_mcp"] = False
                return self._attach_formal_papers(
                    plan,
                    scan_profile=cfg.scan_profile,
                    tool_name="start_autohunt_daemon",
                )

            with self._autohunt_lock:
                if self._autohunt_daemon is not None and self._autohunt_daemon.is_running():
                    return self._attach_formal_papers(
                        {
                            "status": "already_running",
                            "daemon_managed_by_mcp": True,
                            **self._autohunt_daemon.get_status(),
                        },
                        scan_profile=cfg.scan_profile,
                        tool_name="start_autohunt_daemon",
                    )
                with _suppress_stdout_to_stderr():
                    hunter = (
                        self._autohunt_factory(cfg)
                        if self._autohunt_factory is not None
                        else Autonomous24x7Hunter(cfg)
                    )
                    res = hunter.start_background()
                self._autohunt_daemon = hunter
                self._autohunt_output_dir = norm_out
                self._save_autohunt_session(args, norm_out)
                return self._attach_formal_papers(
                    {"daemon_managed_by_mcp": True, **res},
                    scan_profile=cfg.scan_profile,
                    tool_name="start_autohunt_daemon",
                )

        elif name == "stop_autohunt_daemon":
            self._reject_shell_execution(args)
            raw_to = self._parse_strict_float(args, "timeout_sec", 5.0, min_val=0.1, max_val=30.0)
            timeout_sec = 5.0 if raw_to is None else float(raw_to)
            reclaim_mem = bool(self._parse_strict_bool(args, "reclaim_memory", True))

            with self._autohunt_lock:
                daemon = self._autohunt_daemon
            if daemon is None:
                return {"status": "not_running", "running": False, "daemon_managed_by_mcp": False}

            with _suppress_stdout_to_stderr():
                daemon.stop(timeout=timeout_sec)
                reclaim_rep = None
                if reclaim_mem and getattr(daemon, "memory_reclaimer", None) is not None:
                    try:
                        reclaim_rep = daemon.memory_reclaimer.reclaim(
                            reason="mcp_stop_autohunt_daemon",
                            entering_cooldown=True,
                        ).to_dict()
                    except Exception:
                        reclaim_rep = None
                still_running = bool(daemon.is_running())
                st = daemon.get_status()

            with self._autohunt_lock:
                if self._autohunt_daemon is daemon and not still_running:
                    self._autohunt_daemon = None
                    self._autohunt_output_dir = ""
                    self._clear_autohunt_session()

            out_payload: Dict[str, Any] = {
                "status": "stop_requested_still_exiting" if still_running else "stopped",
                "daemon_managed_by_mcp": still_running,
                **st,
            }
            if reclaim_rep is not None:
                out_payload["memory_reclaim"] = reclaim_rep
            return out_payload

        elif name == "reset_autohunt_breaker":
            self._reject_shell_execution(args)
            from pathlib import Path as _Path
            from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter

            confirm = bool(self._parse_strict_bool(args, "confirm_operator_review", False))
            if not confirm:
                raise PermissionError(
                    "Refusing reset_autohunt_breaker without explicit confirm_operator_review=True "
                    "after human verification of HackerOne account / anti-bot status."
                )
            reason = self._parse_strict_str(args, "reason", "mcp_operator_manual_reset") or "mcp_operator_manual_reset"
            out_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            mem_tier = self._parse_strict_str(args, "memory_tier", "auto") or "auto"
            out_base = self._resolve_reports_base(out_dir)
            norm_out = str(out_base.resolve(strict=False))
            norm_key = norm_out.lower() if sys.platform == "win32" else norm_out

            with self._autohunt_lock:
                daemon = self._autohunt_daemon
                d_key = self._autohunt_output_dir.lower() if sys.platform == "win32" else self._autohunt_output_dir

            if daemon is not None and (args.get("output_dir") is None or d_key == norm_key):
                reset_state = daemon.reset_violation_breaker(reason=reason)
                return {
                    "status": "violation_breaker_reset",
                    "reason": reason,
                    "daemon_managed_by_mcp": True,
                    "state": reset_state,
                    "live_status": daemon.get_status(),
                }

            cfg = Autonomous24x7Config(
                output_dir=str(out_base / "autonomous_24x7"),
                hackerone_output_dir=str(out_base / "hackerone"),
                memory_tier=mem_tier,
                progress_to_stderr=True,
            )
            hunter = Autonomous24x7Hunter(cfg)
            reset_state = hunter.reset_violation_breaker(reason=reason)
            return {
                "status": "violation_breaker_reset",
                "reason": reason,
                "daemon_managed_by_mcp": False,
                "state": reset_state,
                "live_status": hunter.get_status(),
            }

        elif name == "post_ready_drafts":
            self._reject_shell_execution(args)
            import hashlib
            import zipfile
            from bugbounty_mcp_server import (
                _classify_noise_finding,
                _classify_unsubstantiated_finding,
                _has_real_formal_oracle_witness,
                _is_offline_or_unmocked_pytest,
                _resolve_honest_epistemic_grade,
                _resolve_weakness_id_from_list,
            )
            from engine.dedup_gate import build_finding_dedup_keys, matches_dedup_keys
            from engine.hackerone_porter import (
                HACKERONE_SUBMITTED_TICKET_STATES,
                HackerOneApiClient,
                HackerOneReportDraft,
                HackerOneTicketStore,
                match_repo_or_url_to_structured_scope,
                match_scope_exclusion,
            )
            from engine.lean_formal_verifier import (
                build_draft_gate_facts,
                verify_draft_quality_with_lean4,
            )
            from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

            programs = self._parse_str_list(args, "programs", None) or []
            requested_delivery_mode = (self._parse_strict_str(args, "delivery_mode", "api_draft") or "api_draft").strip().lower()
            if requested_delivery_mode not in ("api", "api_draft"):
                raise PermissionError(
                    "Draft-Only HITL Law: automated HackerOne live submission is strictly forbidden; "
                    "MCP post_ready_drafts is unconditionally locked to delivery_mode='api_draft'."
                )
            # Unconditional code-level Draft-Only HITL lock: never submit live
            delivery_mode = "api_draft"
            dry_run = bool(self._parse_strict_bool(args, "dry_run", True))
            include_cool_off = bool(self._parse_strict_bool(args, "include_cool_off", False))
            allow_static_only = bool(self._parse_strict_bool(args, "allow_static_only", False))
            raw_max_drafts = args.get("max_drafts", 0)
            if isinstance(raw_max_drafts, bool):
                raise TypeError("max_drafts must be an integer, not bool.")
            parsed_max_drafts = 0 if raw_max_drafts is None else int(raw_max_drafts)
            eff_max_drafts: Optional[int] = None if parsed_max_drafts <= 0 else parsed_max_drafts
            max_drafts = 0 if eff_max_drafts is None else eff_max_drafts
            out_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            out_base = self._resolve_reports_base(out_dir)
            explicit_scopes = args.get("structured_scopes") if isinstance(args.get("structured_scopes"), list) else None
            explicit_enforce_lean4 = (
                bool(self._parse_strict_bool(args, "enforce_lean4_gate", False))
                if args.get("enforce_lean4_gate") is not None
                else None
            )
            repo_hint_raw = self._parse_strict_str(args, "repo_path", None, allow_empty=True)
            repo_hint_path: Optional[Path] = Path(repo_hint_raw) if repo_hint_raw else None

            api_cli = HackerOneApiClient(workspace_root=Path(os.getcwd()))
            in_pytest_offline = bool(os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("RFCHUNT_OFFLINE") == "1")

            def _method_is_mocked(method_name: str) -> bool:
                if method_name in api_cli.__dict__:
                    return True
                cls_fn = getattr(HackerOneApiClient, method_name, None)
                return getattr(cls_fn, "__module__", "") != "engine.hackerone_porter"

            existing_intents_list: List[Dict[str, Any]] = []
            existing_intents_by_title: Dict[str, Dict[str, Any]] = {}
            existing_reports_list: List[Dict[str, Any]] = []
            existing_reports_by_title: Dict[str, Dict[str, Any]] = {}
            seen_finding_keys: Set[Tuple[str, str, str]] = set()
            skipped_unsubstantiated_count = 0

            def _add_seen_keys(
                prog_h: str,
                asset_or_file: str,
                cwe: str = "",
                symbol: str = "",
                title: str = "",
            ) -> None:
                if not prog_h and not asset_or_file and not title:
                    return
                for dk in build_finding_dedup_keys(prog_h, asset_or_file, cwe, symbol, title):
                    seen_finding_keys.add(dk)

            if not dry_run and api_cli.has_credentials:
                if (not in_pytest_offline) or _method_is_mocked("list_report_intents"):
                    try:
                        existing_intents_list = list(api_cli.list_report_intents(limit=100) or [])
                        for existing in existing_intents_list:
                            ex_title = re.sub(r"\s+", " ", str(existing.get("title") or "").strip().lower())
                            if ex_title and ex_title not in existing_intents_by_title:
                                existing_intents_by_title[ex_title] = existing
                            ex_prog = str(existing.get("program_handle") or "").strip().lower()
                            ex_asset = str(existing.get("asset") or existing.get("file_location") or "").strip()
                            ex_cwe = str(existing.get("weakness_cwe") or existing.get("cwe") or "").strip()
                            ex_sym = str(existing.get("symbol") or "").strip()
                            if (not ex_asset or not ex_cwe) and existing.get("id") and (
                                (not in_pytest_offline) or _method_is_mocked("get_report_intent")
                            ):
                                try:
                                    det = api_cli.get_report_intent(str(existing.get("id")))
                                    if isinstance(det, dict):
                                        ex_prog = ex_prog or str(det.get("program_handle") or "").strip().lower()
                                        ex_asset = ex_asset or str(det.get("asset") or det.get("file_location") or "").strip()
                                        ex_cwe = ex_cwe or str(det.get("weakness_cwe") or det.get("cwe") or "").strip()
                                except Exception:  # noqa: BLE001
                                    pass
                            _add_seen_keys(ex_prog, ex_asset or str(existing.get("title") or ""), ex_cwe, ex_sym, str(existing.get("title") or ""))
                    except Exception:  # noqa: BLE001
                        pass
                if (not in_pytest_offline) or _method_is_mocked("list_my_reports"):
                    try:
                        existing_reports_list = list(api_cli.list_my_reports(limit=100) or [])
                        for rep in existing_reports_list:
                            rep_title = re.sub(r"\s+", " ", str(rep.get("title") or "").strip().lower())
                            if rep_title and rep_title not in existing_reports_by_title:
                                existing_reports_by_title[rep_title] = rep
                            rep_prog = str(rep.get("program_handle") or "").strip().lower()
                            rep_asset = str(rep.get("asset") or rep.get("structured_scope") or "").strip()
                            rep_cwe = str(rep.get("weakness_cwe") or rep.get("cwe") or "").strip()
                            _add_seen_keys(rep_prog, rep_asset or str(rep.get("title") or ""), rep_cwe, "", str(rep.get("title") or ""))
                    except Exception:  # noqa: BLE001
                        pass

            store = HackerOneTicketStore(db_path=str(out_base / "hackerone" / "hackerone_tickets.db"))
            tickets = store.list_tickets(limit=100)
            prog_filter = {p.strip().lower() for p in programs if p.strip()}
            staged_results: List[Dict[str, Any]] = []
            posted_count = 0
            skipped_noise_count = 0
            skipped_duplicate_count = 0
            skipped_scope_count = 0
            skipped_lean4_count = 0
            seen_draft_ids: Set[str] = set()
            seen_titles: Set[Tuple[str, str]] = set()
            blocked_states = set(HACKERONE_SUBMITTED_TICKET_STATES) | {
                "do_not_submit",
                "duplicate_risk_hold",
                "informative_prevented",
                "draft_saved_on_site",
            }
            for sig in store.list_report_signatures():
                verdict_out = str(sig.get("verdict_outcome") or "").strip().lower()
                rem_id = str(sig.get("remote_report_id") or "").strip()
                if verdict_out in blocked_states or bool(rem_id):
                    _add_seen_keys(
                        str(sig.get("program_handle") or "").strip().lower(),
                        str(sig.get("file_path") or "").strip(),
                        str(sig.get("cwe") or "").strip(),
                        "",
                        str(sig.get("title") or "").strip(),
                    )

            scope_cache: Dict[str, Optional[List[Dict[str, Any]]]] = {}
            exclusion_cache: Dict[str, List[Dict[str, Any]]] = {}
            weakness_cache: Dict[Tuple[str, str], Optional[int]] = {}
            weakness_list_cache: Dict[str, List[Dict[str, Any]]] = {}
            lean_dir_path = Path(__file__).resolve().parent / "formal" / "lean4"

            def _split_file_and_line(raw_loc: str, fallback_line: int = 0) -> Tuple[str, int]:
                s = str(raw_loc or "").strip()
                ln = int(fallback_line or 0)
                if not s or "://" in s:
                    return s, ln
                m = re.match(r"^(.*?):(\d+)$", s)
                if m:
                    return m.group(1).strip(), int(m.group(2))
                return s, ln

            def _resolve_repo_root_for_file(file_loc: str) -> Path:
                if repo_hint_path is not None:
                    return repo_hint_path
                if file_loc and "://" not in file_loc:
                    p_in = Path(file_loc)
                    if p_in.is_absolute() and p_in.is_file():
                        return p_in.parent
                    clean_rel = file_loc.replace("\\", "/").lstrip("./").lstrip("/")
                    for base in (out_base.parent, Path(os.getcwd())):
                        try:
                            if (base / clean_rel).is_file():
                                return base
                        except OSError:
                            continue
                return out_base.parent

            def _read_source_text_best_effort(file_loc: str) -> Optional[str]:
                if not file_loc or "://" in file_loc:
                    return None
                cand_bases: List[Path] = []
                if repo_hint_path is not None:
                    cand_bases.append(repo_hint_path)
                cand_bases.append(out_base.parent)
                cand_bases.append(Path(os.getcwd()))
                p_in = Path(file_loc)
                if p_in.is_absolute():
                    try:
                        if p_in.is_file():
                            return p_in.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        return None
                clean_rel = file_loc.replace("\\", "/").lstrip("./").lstrip("/")
                for base in cand_bases:
                    try:
                        cand = (base / clean_rel).resolve(strict=True)
                        if cand.is_file():
                            return cand.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                return None

            def _get_scopes_for_program(prog_h: str) -> Optional[List[Dict[str, Any]]]:
                if explicit_scopes is not None:
                    return explicit_scopes
                if prog_h in scope_cache:
                    return scope_cache[prog_h]
                if api_cli.has_credentials and ((not in_pytest_offline) or _method_is_mocked("get_program_scope")):
                    try:
                        sc = api_cli.get_program_scope(prog_h)
                        scope_cache[prog_h] = list(sc) if isinstance(sc, list) else None
                        return scope_cache[prog_h]
                    except Exception:  # noqa: BLE001
                        scope_cache[prog_h] = None
                        return None
                scope_cache[prog_h] = None
                return None

            def _load_linked_bundle_and_zip_metadata(
                bundle_json_path: Optional[Path] = None,
                attachments: Sequence[str] = (),
            ) -> Dict[str, Any]:
                recovered: Dict[str, Any] = {}
                if (
                    bundle_json_path is not None
                    and bundle_json_path.suffix.lower() == ".json"
                    and bundle_json_path.is_file()
                    and not bundle_json_path.is_symlink()
                ):
                    try:
                        b_loaded = json.loads(bundle_json_path.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(b_loaded, dict):
                            for k, v in b_loaded.items():
                                if v is not None:
                                    recovered.setdefault(k, v)
                    except Exception:  # noqa: BLE001, S110
                        pass
                for att in attachments:
                    try:
                        zp = Path(str(att))
                        if ".." in zp.parts or zp.is_symlink() or not zp.is_file():
                            continue
                        if zp.suffix.lower() != ".zip" or zp.stat().st_size > 10 * 1024 * 1024:
                            continue
                        with zipfile.ZipFile(zp, "r") as zf:
                            names = set(zf.namelist())
                            if "metadata.json" in names:
                                z_meta = json.loads(zf.read("metadata.json").decode("utf-8", errors="replace"))
                                if isinstance(z_meta, dict):
                                    for k, v in z_meta.items():
                                        if v is not None:
                                            recovered.setdefault(k, v)
                    except Exception:  # noqa: BLE001, S110
                        continue
                return recovered

            def _build_h1_draft_with_r3(
                *,
                meta: Optional[Mapping[str, Any]] = None,
                file_path: str = "",
                line_number: int = 0,
                poc_transcript: str = "",
                verification_backend: str = "",
                repo_path_val: str = "",
                **base_kwargs: Any,
            ) -> HackerOneReportDraft:
                m = dict(meta or {})
                verif_m = m.get("verification_meta") if isinstance(m.get("verification_meta"), dict) else {}
                r3_vals: Dict[str, Any] = {
                    "verification_backend": str(
                        verification_backend
                        or m.get("verification_backend")
                        or verif_m.get("backend")
                        or ""
                    ).strip(),
                    "poc_transcript": str(
                        poc_transcript
                        or m.get("poc_transcript")
                        or m.get("runtime_transcript")
                        or m.get("verification_transcript")
                        or m.get("poc_output")
                        or ""
                    ).strip(),
                    "taint_slice": m.get("taint_slice"),
                    "taint_path": str(m.get("taint_path") or "").strip(),
                    "attacker_entry_point": str(
                        m.get("attacker_entry_point") or m.get("entry_point") or ""
                    ).strip(),
                    "trust_boundary": str(m.get("trust_boundary") or "").strip(),
                    "sink_expression": str(m.get("sink_expression") or m.get("sink") or "").strip(),
                    "repo_path": str(
                        repo_path_val or m.get("repo_path") or m.get("repo_root") or ""
                    ).strip(),
                    "file_path": str(
                        file_path or m.get("file_path") or m.get("file") or ""
                    ).strip(),
                    "line_number": int(line_number or m.get("line_number") or m.get("line") or 0),
                }
                dc_fields = getattr(HackerOneReportDraft, "__dataclass_fields__", {})
                init_r3 = {k: v for k, v in r3_vals.items() if k in dc_fields}
                draft_inst = HackerOneReportDraft(**base_kwargs, **init_r3)
                for k, v in r3_vals.items():
                    if k not in dc_fields:
                        setattr(draft_inst, k, v)
                return draft_inst

            def _resolve_draft_attachments(
                bundle_json_path: Optional[Path],
                md_path: Optional[Path],
                explicit_zip: str = "",
            ) -> List[str]:
                candidates: List[Path] = []
                if explicit_zip and str(explicit_zip).strip():
                    candidates.append(Path(str(explicit_zip).strip()))
                if bundle_json_path is not None and bundle_json_path.is_file() and bundle_json_path.suffix.lower() == ".json":
                    try:
                        b_raw = json.loads(bundle_json_path.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(b_raw, dict):
                            att_p = str(b_raw.get("attachment_zip_path") or "").strip()
                            if att_p:
                                candidates.append(Path(att_p))
                    except Exception:  # noqa: BLE001, S110
                        pass
                    candidates.append(bundle_json_path.with_name(f"{bundle_json_path.stem}_verification.zip"))
                if md_path is not None:
                    candidates.append(md_path.with_name(f"{md_path.stem}_verification.zip"))

                for cand in candidates:
                    try:
                        if ".." in cand.parts:
                            continue
                        if cand.is_symlink() or not cand.is_file():
                            continue
                        if cand.suffix.lower() != ".zip":
                            continue
                        if cand.stat().st_size <= 10 * 1024 * 1024:
                            return [str(cand)]
                    except OSError:
                        continue
                return []

            def _dispatch_cached_stage(
                draft_obj: HackerOneReportDraft,
                attachments: Sequence[str] = (),
                file_location: str = "",
                symbol: str = "",
                raw_meta: Optional[Dict[str, Any]] = None,
                noise_reason: Optional[str] = None,
            ) -> Optional[Dict[str, Any]]:
                nonlocal posted_count, skipped_duplicate_count, skipped_scope_count, skipped_lean4_count, skipped_unsubstantiated_count
                att_list = [str(a) for a in attachments if str(a).strip()]
                norm_title = re.sub(r"\s+", " ", str(draft_obj.title or "").strip().lower())
                cand_keys = build_finding_dedup_keys(
                    draft_obj.program_handle,
                    file_location or draft_obj.asset_identifier,
                    draft_obj.weakness_cwe,
                    symbol,
                    draft_obj.title,
                )
                if matches_dedup_keys(cand_keys, seen_finding_keys):
                    skipped_duplicate_count += 1
                    return {
                        "status": "skipped_duplicate_finding",
                        "staged": False,
                        "skipped_duplicate": True,
                        "auto_submitted": False,
                        "program_handle": draft_obj.program_handle,
                        "draft_id": draft_obj.draft_id,
                        "title": draft_obj.title,
                        "reason": "cross_cycle_dedup_gate",
                    }
                if norm_title in existing_intents_by_title:
                    existing = existing_intents_by_title[norm_title]
                    skipped_duplicate_count += 1
                    return {
                        "status": "skipped_duplicate_report_intent",
                        "staged": True,
                        "auto_submitted": False,
                        "program_handle": draft_obj.program_handle,
                        "draft_id": draft_obj.draft_id,
                        "report_intent_id": existing.get("id"),
                        "attachment_zip_paths": att_list,
                        "draft_url": f"https://hackerone.com/{draft_obj.program_handle}/reports/new",
                    }
                if norm_title in existing_reports_by_title:
                    rep = existing_reports_by_title[norm_title]
                    skipped_duplicate_count += 1
                    return {
                        "status": "skipped_duplicate_submitted_report",
                        "staged": False,
                        "auto_submitted": False,
                        "program_handle": draft_obj.program_handle,
                        "draft_id": draft_obj.draft_id,
                        "matched_report_id": rep.get("id"),
                        "report_url": f"https://hackerone.com/reports/{rep.get('id')}",
                    }
                if eff_max_drafts is not None and posted_count >= eff_max_drafts:
                    return None

                # R5 Fail-Closed Structured Scope Resolution
                prog_scopes = _get_scopes_for_program(draft_obj.program_handle)
                cur_scope_id = getattr(draft_obj, "structured_scope_id", None)
                cur_weakness_id = getattr(draft_obj, "weakness_id", None)
                matched_scope_obj: Optional[Dict[str, Any]] = None
                scope_resolved_ok = bool(cur_scope_id)
                if prog_scopes is not None:
                    api_cli._structured_scope_cache[draft_obj.program_handle] = list(prog_scopes)
                    if draft_obj.program_handle not in exclusion_cache:
                        if api_cli.has_credentials and ((not in_pytest_offline) or _method_is_mocked("list_program_scope_exclusions")):
                            try:
                                exclusion_cache[draft_obj.program_handle] = list(
                                    api_cli.list_program_scope_exclusions(draft_obj.program_handle) or []
                                )
                            except Exception:  # noqa: BLE001
                                exclusion_cache[draft_obj.program_handle] = []
                        else:
                            exclusion_cache[draft_obj.program_handle] = []
                    prog_excls = exclusion_cache[draft_obj.program_handle]
                    if prog_excls and match_scope_exclusion(
                        title=draft_obj.title,
                        weakness_cwe=draft_obj.weakness_cwe,
                        summary=draft_obj.vulnerability_information,
                        exclusions=prog_excls,
                    ) is not None:
                        skipped_scope_count += 1
                        return {
                            "status": "blocked_out_of_scope",
                            "staged": False,
                            "skipped_scope": True,
                            "auto_submitted": False,
                            "program_handle": draft_obj.program_handle,
                            "draft_id": draft_obj.draft_id,
                            "reason": "explicit_scope_exclusion",
                        }
                    matched_scope = None
                    if cur_scope_id is not None:
                        for sc in prog_scopes:
                            if str(sc.get("id") or "") == str(cur_scope_id) and sc.get("eligible_for_submission", True):
                                matched_scope = sc
                                break
                    if matched_scope is None:
                        matched_scope = match_repo_or_url_to_structured_scope(
                            prog_scopes,
                            repo_path=str(repo_hint_path or ""),
                            github_url=str((raw_meta or {}).get("github_url") or ""),
                            asset_identifier=draft_obj.asset_identifier or file_location,
                            target_url=str((raw_meta or {}).get("target_url") or ""),
                        )
                    if matched_scope is None or not matched_scope.get("eligible_for_submission", True):
                        skipped_scope_count += 1
                        return {
                            "status": "blocked_out_of_scope",
                            "staged": False,
                            "skipped_scope": True,
                            "auto_submitted": False,
                            "program_handle": draft_obj.program_handle,
                            "draft_id": draft_obj.draft_id,
                            "reason": "no_eligible_structured_scope",
                        }
                    matched_scope_obj = matched_scope
                    cur_scope_id = int(matched_scope["id"])
                    draft_obj.structured_scope_id = cur_scope_id
                    if not draft_obj.asset_identifier or ("://" not in draft_obj.asset_identifier and re.search(r":\d+$", draft_obj.asset_identifier)):
                        draft_obj.asset_identifier = str(matched_scope.get("asset_identifier") or draft_obj.asset_identifier)
                    scope_resolved_ok = True

                # R5 Weakness ID Resolution
                if not cur_weakness_id and api_cli.has_credentials and (
                    (not in_pytest_offline)
                    or _method_is_mocked("list_program_weaknesses")
                    or _method_is_mocked("get_program_weaknesses")
                    or _method_is_mocked("resolve_weakness_id")
                ):
                    wk_key = (draft_obj.program_handle, str(draft_obj.weakness_cwe or "").upper())
                    if wk_key not in weakness_cache:
                        resolved_val: Optional[int] = None
                        try:
                            if (
                                (not in_pytest_offline)
                                or _method_is_mocked("list_program_weaknesses")
                                or _method_is_mocked("resolve_weakness_id")
                            ):
                                if draft_obj.program_handle not in weakness_list_cache and (
                                    (not in_pytest_offline) or _method_is_mocked("list_program_weaknesses")
                                ):
                                    lpw = api_cli.list_program_weaknesses(draft_obj.program_handle)
                                    if isinstance(lpw, dict):
                                        weakness_list_cache[draft_obj.program_handle] = [
                                            {"id": wid, "external_id": cwe_k}
                                            for cwe_k, wid in lpw.items()
                                        ]
                                    elif isinstance(lpw, list):
                                        weakness_list_cache[draft_obj.program_handle] = list(lpw)
                                resolved_val = api_cli.resolve_weakness_id(
                                    draft_obj.program_handle,
                                    draft_obj.weakness_cwe,
                                )
                            elif _method_is_mocked("get_program_weaknesses"):
                                if draft_obj.program_handle not in weakness_list_cache:
                                    weakness_list_cache[draft_obj.program_handle] = list(
                                        api_cli.get_program_weaknesses(draft_obj.program_handle) or []
                                    )
                                resolved_val = _resolve_weakness_id_from_list(
                                    weakness_list_cache[draft_obj.program_handle],
                                    draft_obj.weakness_cwe,
                                )
                        except Exception:  # noqa: BLE001
                            resolved_val = None
                        weakness_cache[wk_key] = resolved_val
                    resolved_wk = weakness_cache.get(wk_key)
                    if resolved_wk:
                        cur_weakness_id = int(resolved_wk)
                        draft_obj.weakness_id = cur_weakness_id
                    elif weakness_list_cache.get(draft_obj.program_handle):
                        skipped_scope_count += 1
                        return {
                            "status": "blocked_unresolved_weakness",
                            "staged": False,
                            "skipped_scope": True,
                            "auto_submitted": False,
                            "program_handle": draft_obj.program_handle,
                            "draft_id": draft_obj.draft_id,
                            "reason": "unresolved_program_weakness_id",
                        }

                # R3 / R9 Unified Gate Precedence (Lean 4 when enabled; fail-closed R3 Python guard always)
                meta_dict = dict(raw_meta or {})
                if att_list:
                    zip_recovered = _load_linked_bundle_and_zip_metadata(None, att_list)
                    for zk, zv in zip_recovered.items():
                        meta_dict.setdefault(zk, zv)
                verif_meta_proof = (
                    meta_dict.get("verification_meta")
                    if isinstance(meta_dict.get("verification_meta"), dict)
                    else {}
                )
                proof_backend = str(
                    meta_dict.get("verification_backend")
                    or verif_meta_proof.get("backend")
                    or getattr(draft_obj, "verification_backend", "")
                    or ""
                ).strip().lower()
                _static_only_backends = {
                    "",
                    "none",
                    "static_local_check",
                    "ast",
                    "python_ast",
                    "structural_ast",
                    "regex",
                    "semgrep",
                    "bandit",
                    "z3_static_only",
                    "z3",
                    "static_formal",
                }
                explicit_rt_false = meta_dict.get("poc_verified_runtime") is False
                has_rt_proof = (
                    not explicit_rt_false
                    and proof_backend not in _static_only_backends
                    and bool(
                        draft_obj.poc_verified_runtime
                        or meta_dict.get("has_independent_runtime_oracle")
                        or meta_dict.get("runtime_boundary_test_passed")
                        or meta_dict.get("runtime_poc_passed")
                    )
                )
                has_formal_proof = _has_real_formal_oracle_witness(meta_dict) or _has_real_formal_oracle_witness(verif_meta_proof)
                has_deep_audit = bool(
                    meta_dict.get("has_deep_audit_evidence")
                    or meta_dict.get("deep_audit_verified")
                )
                poc_transcript_val = str(
                    meta_dict.get("poc_transcript")
                    or meta_dict.get("runtime_transcript")
                    or meta_dict.get("verification_transcript")
                    or meta_dict.get("poc_output")
                    or getattr(draft_obj, "poc_transcript", "")
                    or ""
                ).strip()
                eff_file_only, eff_line_num = _split_file_and_line(
                    file_location or getattr(draft_obj, "file_path", "") or draft_obj.asset_identifier,
                    int(meta_dict.get("line_number") or getattr(draft_obj, "line_number", 0) or 0),
                )
                eff_repo_raw = str(
                    meta_dict.get("repo_path")
                    or meta_dict.get("repo_root")
                    or getattr(draft_obj, "repo_path", "")
                    or (str(repo_hint_path) if repo_hint_path is not None else "")
                ).strip()
                eff_repo_path: Optional[str] = eff_repo_raw or None

                pre_lean = meta_dict.get("lean4_quality_gate")
                if isinstance(pre_lean, dict) and pre_lean.get("passed") is False:
                    skipped_lean4_count += 1
                    return {
                        "status": "blocked_lean4_quality_gate",
                        "staged": False,
                        "skipped_lean4": True,
                        "auto_submitted": False,
                        "program_handle": draft_obj.program_handle,
                        "draft_id": draft_obj.draft_id,
                        "lean4_quality_gate": pre_lean,
                        "reason": "lean4_quality_gate_rejected",
                    }
                should_run_lean4 = (
                    explicit_enforce_lean4 is True
                    or (
                        explicit_enforce_lean4 is not False
                        and ((not in_pytest_offline) or explicit_scopes is not None or pre_lean is not None)
                    )
                )
                if should_run_lean4:
                    if prog_scopes is not None:
                        eff_matched_scope = bool(matched_scope_obj is not None)
                        eff_eligible = bool(
                            matched_scope_obj is not None
                            and matched_scope_obj.get("eligible_for_submission", True) is True
                        )
                        eff_explicitly_oos = bool(
                            matched_scope_obj is not None
                            and matched_scope_obj.get("eligible_for_submission") is False
                        )
                    else:
                        offline_unscoped = in_pytest_offline and (explicit_enforce_lean4 is not True)
                        eff_matched_scope = bool(cur_scope_id is not None) or (
                            offline_unscoped and draft_obj.scope_match_status == "in_scope"
                        )
                        eff_eligible = (
                            bool(cur_scope_id is not None) and draft_obj.scope_match_status != "out_of_scope"
                        ) or (offline_unscoped and draft_obj.scope_match_status == "in_scope")
                        eff_explicitly_oos = draft_obj.scope_match_status == "out_of_scope"

                    raw_det = meta_dict.get("detected_by") or meta_dict.get("_detected_by_list")
                    if isinstance(raw_det, (list, tuple, set)):
                        det_for_gate = [str(x).strip() for x in raw_det if str(x).strip()]
                    elif isinstance(raw_det, str) and raw_det.strip():
                        det_for_gate = [s.strip() for s in re.split(r"[,;+]", raw_det) if s.strip()]
                    else:
                        det_for_gate = [
                            s.strip()
                            for s in re.split(r"[,;+]", str(draft_obj.source_scanner or ""))
                            if s.strip()
                        ]
                    body_for_archive_ref = (
                        f"{meta_dict.get('body_markdown') or ''}\n{draft_obj.vulnerability_information}"
                    )
                    archive_ref_ok = (
                        "_verification.zip" in body_for_archive_ref
                        or "Verification Archive Contents" in body_for_archive_ref
                    )
                    gate_input = {
                            "file_path": eff_file_only or draft_obj.asset_identifier,
                            "line_number": eff_line_num,
                            "repo_path": eff_repo_path,
                            "noise_reason": noise_reason or "",
                            "structured_scope_id": cur_scope_id,
                            "scope_matched": eff_matched_scope,
                            "matched_structured_scope": eff_matched_scope,
                            "eligible_for_submission": eff_eligible,
                            "explicitly_out_of_scope": eff_explicitly_oos,
                            "weakness_id": cur_weakness_id,
                            "epistemic_status": draft_obj.epistemic_status,
                            "evidence_lane": draft_obj.evidence_lane,
                            "poe_level": draft_obj.poe_level,
                            "poc_verified_runtime": draft_obj.poc_verified_runtime,
                            "verification_backend": proof_backend,
                            "verification_meta": verif_meta_proof,
                            "poc_transcript": poc_transcript_val,
                            "runtime_poc_passed": bool(meta_dict.get("runtime_poc_passed")),
                            "runtime_boundary_test_passed": bool(meta_dict.get("runtime_boundary_test_passed")),
                            "has_independent_runtime_oracle": has_rt_proof,
                            "has_z3_sat_witness": has_formal_proof,
                            "has_lean4_witness": bool(
                                meta_dict.get("has_lean4_witness") or meta_dict.get("lean4_witness")
                            ),
                            "has_deep_audit_evidence": has_deep_audit,
                            "taint_slice": meta_dict.get("taint_slice"),
                            "taint_path": str(meta_dict.get("taint_path") or getattr(draft_obj, "taint_path", "") or ""),
                            "attacker_entry_point": str(
                                meta_dict.get("attacker_entry_point")
                                or meta_dict.get("entry_point")
                                or getattr(draft_obj, "attacker_entry_point", "")
                                or ""
                            ),
                            "trust_boundary": str(
                                meta_dict.get("trust_boundary") or getattr(draft_obj, "trust_boundary", "") or ""
                            ),
                            "sink_expression": str(
                                meta_dict.get("sink_expression")
                                or meta_dict.get("sink")
                                or getattr(draft_obj, "sink_expression", "")
                                or ""
                            ),
                            "vulnerable_mechanism": str(
                                meta_dict.get("vulnerable_mechanism") or meta_dict.get("mechanism") or ""
                            ),
                            "summary": str(meta_dict.get("summary") or ""),
                            "description": str(meta_dict.get("description") or ""),
                            "evidence": str(meta_dict.get("evidence") or ""),
                            "impact": draft_obj.impact,
                            "cwe": draft_obj.weakness_cwe,
                            "allow_without_repo_source_ast": bool(
                                meta_dict.get("allow_without_repo_source_ast", False)
                            ),
                            "auto_submit_forbidden": True,
                            "submission_allowed": False,
                            "requires_archive": bool(att_list),
                            "archive_present": bool(att_list),
                            "archive_referenced_in_body": archive_ref_ok,
                            "attachment_zip_path": att_list[0] if att_list else "",
                            "archive_entries": (
                                [
                                    "evidence.txt",
                                    "impact.txt",
                                    "metadata.json",
                                    "poc_transcript.txt",
                                    "repro.sh",
                                    "source_snippet.txt",
                                ]
                                if att_list
                                else []
                            ),
                            "is_duplicate": False,
                            "title": draft_obj.title,
                            "vulnerability_information": draft_obj.vulnerability_information,
                            "redacted_clean": True,
                            "rule_id": draft_obj.source_rule_id,
                            "detected_by": det_for_gate,
                            "has_entry_boundary": bool(
                                meta_dict.get("attacker_entry_point")
                                or meta_dict.get("entry_point")
                                or meta_dict.get("trust_boundary")
                                or getattr(draft_obj, "attacker_entry_point", "")
                                or getattr(draft_obj, "trust_boundary", "")
                            ),
                            "has_verification_check": bool(
                                att_list
                                or draft_obj.poc_verified_runtime
                                or poc_transcript_val
                                or meta_dict.get("boundary_failure_test")
                            ),
                    }
                    lean4_res = verify_draft_quality_with_lean4(gate_input, lean_dir=lean_dir_path)
                    if not lean4_res.get("passed"):
                        skipped_lean4_count += 1
                        return {
                            "status": "blocked_lean4_quality_gate",
                            "staged": False,
                            "skipped_lean4": True,
                            "auto_submitted": False,
                            "program_handle": draft_obj.program_handle,
                            "draft_id": draft_obj.draft_id,
                            "lean4_quality_gate": lean4_res,
                            "reason": "lean4_quality_gate_rejected",
                        }
                else:
                    r3_cand = {
                        **meta_dict,
                        "title": draft_obj.title,
                        "vulnerability_information": draft_obj.vulnerability_information,
                        "impact": draft_obj.impact,
                        "cwe": draft_obj.weakness_cwe,
                        "poe_level": draft_obj.poe_level,
                        "epistemic_status": draft_obj.epistemic_status,
                        "poc_verified_runtime": draft_obj.poc_verified_runtime,
                        "verification_backend": proof_backend,
                        "poc_transcript": poc_transcript_val,
                        "file_path": eff_file_only or draft_obj.asset_identifier,
                        "line_number": eff_line_num,
                    }
                    r3_res = evaluate_taint_and_runtime_poc_gate(
                        r3_cand,
                        repo_path=eff_repo_path,
                        file_path=eff_file_only or draft_obj.asset_identifier,
                        line_number=eff_line_num,
                        verification_meta=verif_meta_proof,
                        poc_transcript=poc_transcript_val,
                        allow_without_repo_source_ast=bool(
                            meta_dict.get("allow_without_repo_source_ast", False)
                        ),
                    )
                    if (
                        (not r3_res.get("passed"))
                        or int(getattr(draft_obj, "poe_level", 1) or 1) < 3
                        or (not has_rt_proof)
                    ):
                        skipped_unsubstantiated_count += 1
                        rej_code = str(r3_res.get("rejection_code") or "blocked_missing_runtime_poc")
                        return {
                            "status": rej_code,
                            "staged": False,
                            "skipped_unsubstantiated": True,
                            "rejection_code": rej_code,
                            "taint_and_poc_gate": r3_res,
                            "auto_submitted": False,
                            "program_handle": draft_obj.program_handle,
                            "draft_id": draft_obj.draft_id,
                            "reason": str(
                                r3_res.get("reason")
                                or "poe_level_below_3_requires_reproduced_runtime_poc_and_untrusted_taint"
                            ),
                        }

                res_one = api_cli.stage_draft_via_api(
                    draft_obj,
                    attachments=att_list,
                    check_duplicates=False,
                    dry_run=dry_run,
                )
                posted_count += 1
                if isinstance(res_one, dict):
                    res_one["auto_submitted"] = False
                    if att_list and "attachment_zip_paths" not in res_one:
                        res_one["attachment_zip_paths"] = att_list
                    if res_one.get("staged") and not dry_run:
                        for dk in cand_keys:
                            seen_finding_keys.add(dk)
                        try:
                            with store._open_db() as conn:
                                store._index_signature_conn(
                                    conn,
                                    draft_id=draft_obj.draft_id or hashlib.sha256(f"{draft_obj.program_handle}|{draft_obj.title}".encode("utf-8")).hexdigest()[:16],
                                    program_handle=draft_obj.program_handle,
                                    file_path=file_location or draft_obj.asset_identifier,
                                    title=draft_obj.title,
                                    cwe=draft_obj.weakness_cwe,
                                    evidence=draft_obj.vulnerability_information[:500],
                                    verdict_outcome="api_draft_staged",
                                    remote_report_id=str(res_one.get("report_intent_id") or res_one.get("intent_id") or ""),
                                )
                        except Exception:  # noqa: BLE001
                            pass
                return res_one

            allowed_ticket_states = {"draft_local", "ready_to_submit"}
            if include_cool_off:
                allowed_ticket_states.update({"queued_cooldown", "held_cool_off"})
            cool_off_states = {"queued_cooldown", "held_cool_off"}
            for t in tickets:
                p_handle = str(t.get("program_handle") or "").strip().lower()
                st = str(t.get("state") or "").strip().lower()
                t_draft_id = str(t.get("draft_id") or "").strip()
                t_title = str(t.get("title") or "").strip()
                t_file_loc_raw = str(t.get("file_location") or t.get("file_path") or "").strip()
                t_asset_raw = str(t.get("asset_identifier") or "").strip()
                if st in blocked_states or bool(t.get("site_draft_saved")) or (not include_cool_off and st in cool_off_states):
                    if t_draft_id:
                        seen_draft_ids.add(t_draft_id)
                    if p_handle and t_title:
                        seen_titles.add((p_handle, re.sub(r"\s+", " ", t_title.lower())))
                    _add_seen_keys(
                        p_handle,
                        t_file_loc_raw or t_asset_raw or t_title,
                        str(t.get("weakness_cwe") or ""),
                        str(t.get("symbol") or ""),
                        t_title,
                    )
                    continue
                if prog_filter and p_handle not in prog_filter:
                    continue
                if st not in allowed_ticket_states:
                    continue
                if eff_max_drafts is not None and posted_count >= eff_max_drafts:
                    break
                raw_md = str(t.get("markdown_path") or t.get("local_markdown_path") or "").strip()
                md_path = Path(raw_md) if raw_md else None
                bp_raw = str(t.get("bundle_path") or "").strip()
                bp = Path(bp_raw) if bp_raw else None
                body_text = (
                    md_path.read_text(encoding="utf-8", errors="replace").strip()
                    if (md_path is not None and md_path.is_file())
                    else ""
                )
                impact_text = ""
                explicit_ticket_zip = ""
                bdata: Dict[str, Any] = {}
                if bp is not None and bp.is_file() and bp.suffix.lower() == ".json":
                    try:
                        loaded_b = json.loads(bp.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(loaded_b, dict):
                            bdata = loaded_b
                            explicit_ticket_zip = str(bdata.get("attachment_zip_path") or "").strip()
                            if not body_text:
                                body_text = str(bdata.get("vulnerability_information") or "").strip()
                                impact_text = str(bdata.get("impact") or "").strip()
                                b_tx = str(bdata.get("poc_transcript") or "").strip()
                                if b_tx and b_tx not in body_text:
                                    body_text = f"{body_text}\n\n## Proof of Concept Transcript\n\n{b_tx}"
                    except Exception:  # noqa: BLE001, S110
                        pass
                if not body_text:
                    continue
                eff_title = t_title or (md_path.stem if md_path is not None else "") or t_draft_id
                if t_draft_id:
                    seen_draft_ids.add(t_draft_id)
                if p_handle and eff_title:
                    seen_titles.add((p_handle, re.sub(r"\s+", " ", eff_title.lower())))

                loc_candidate = t_file_loc_raw or str(bdata.get("file_location") or bdata.get("file_path") or "").strip()
                if not loc_candidate and t_asset_raw and "://" not in t_asset_raw:
                    loc_candidate = t_asset_raw
                file_only, line_num = _split_file_and_line(loc_candidate, int(bdata.get("line_number") or t.get("line_number") or 0))
                noise_finding = {
                    "file_path": file_only,
                    "line_number": line_num,
                    "title": eff_title,
                    "vulnerability_information": body_text,
                    "rule_id": str(t.get("source_rule_id") or ""),
                }
                noise_reason = (
                    _classify_noise_finding(noise_finding, _resolve_repo_root_for_file(file_only))
                    if file_only
                    else None
                )
                if noise_reason:
                    skipped_noise_count += 1
                    staged_results.append(
                        {
                            "status": "skipped_noise_finding",
                            "staged": False,
                            "auto_submitted": False,
                            "program_handle": p_handle,
                            "draft_id": t_draft_id,
                            "title": eff_title,
                            "reason": noise_reason,
                        }
                    )
                    continue
                ticket_attachments = _resolve_draft_attachments(bp, md_path, explicit_zip=explicit_ticket_zip)
                zip_meta_t = _load_linked_bundle_and_zip_metadata(None, ticket_attachments)
                for zk, zv in zip_meta_t.items():
                    bdata.setdefault(zk, zv)
                if not body_text:
                    body_text = str(bdata.get("vulnerability_information") or "").strip()
                    impact_text = impact_text or str(bdata.get("impact") or "").strip()
                    b_tx = str(bdata.get("poc_transcript") or "").strip()
                    if b_tx and b_tx not in body_text:
                        body_text = f"{body_text}\n\n## Proof of Concept Transcript\n\n{b_tx}"
                if not body_text:
                    continue
                merged_ticket_meta = {
                    **t,
                    **bdata,
                    "title": eff_title,
                    "vulnerability_information": body_text,
                    "file_path": file_only,
                    "line_number": line_num,
                }
                unsub_reason = _classify_unsubstantiated_finding(merged_ticket_meta, repo_root=repo_hint_path)
                if unsub_reason:
                    skipped_noise_count += 1
                    staged_results.append(
                        {
                            "status": "skipped_noise_finding",
                            "staged": False,
                            "auto_submitted": False,
                            "program_handle": p_handle,
                            "draft_id": t_draft_id,
                            "title": eff_title,
                            "reason": unsub_reason,
                        }
                    )
                    continue

                def _resolve_post_epistemic_grade(
                    finding_meta: Dict[str, Any],
                    *,
                    verif_meta: Optional[Dict[str, Any]],
                    poc_verified_flag: bool,
                    poc_tx: str,
                    explicit_false_rt: bool,
                ) -> Dict[str, Any]:
                    _static_backends = {
                        "",
                        "none",
                        "static_local_check",
                        "ast",
                        "python_ast",
                        "structural_ast",
                        "regex",
                        "semgrep",
                        "bandit",
                        "z3_static_only",
                        "z3",
                        "static_formal",
                    }
                    vm = verif_meta if isinstance(verif_meta, dict) else {}
                    raw_backend = str(
                        vm.get("backend")
                        or finding_meta.get("verification_backend")
                        or ""
                    ).strip()
                    has_nonstatic_backend = bool(raw_backend) and raw_backend.lower() not in _static_backends
                    eff_poc_verified = bool(poc_verified_flag) and (not explicit_false_rt) and has_nonstatic_backend
                    grade = _resolve_honest_epistemic_grade(
                        finding=finding_meta,
                        verification_meta=verif_meta if verif_meta is not None else {"backend": raw_backend},
                        poc_verified=eff_poc_verified,
                        poc_transcript=poc_tx,
                    )
                    if explicit_false_rt or (not has_nonstatic_backend):
                        has_formal = _has_real_formal_oracle_witness(finding_meta) or _has_real_formal_oracle_witness(vm)
                        raw_ep = str(finding_meta.get("epistemic_status") or "").strip()
                        try:
                            raw_poe = int(finding_meta.get("poe_level") or 1)
                        except (TypeError, ValueError):
                            raw_poe = 1
                        grade = {
                            **grade,
                            "epistemic_status": (
                                "PROVEN_STATIC_INVARIANT"
                                if (has_formal or raw_ep.upper() == "PROVEN_RUNTIME" or not raw_ep)
                                else raw_ep
                            ),
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "poe_level": 2 if has_formal else min(max(1, raw_poe), 1 if explicit_false_rt or not raw_backend else 2),
                            "poc_verified_runtime": False,
                            "verification_kind": "staticFormal" if has_formal else "staticAst",
                            "verification_backend": raw_backend,
                        }
                    return grade

                explicit_ticket_rt_false = (
                    (bdata.get("poc_verified_runtime") is False)
                    or ("poc_verified_runtime" not in bdata and t.get("poc_verified_runtime") in (False, 0))
                )
                ticket_verif_meta = bdata.get("verification_meta") if isinstance(bdata.get("verification_meta"), dict) else None
                ep_grade = _resolve_post_epistemic_grade(
                    merged_ticket_meta,
                    verif_meta=ticket_verif_meta,
                    poc_verified_flag=bool(t.get("poc_verified_runtime") or bdata.get("poc_verified")),
                    poc_tx=str(bdata.get("poc_transcript") or ""),
                    explicit_false_rt=explicit_ticket_rt_false,
                )
                eff_ep_status = str(ep_grade["epistemic_status"])
                eff_ep_lane = str(ep_grade["evidence_lane"])
                eff_poe = int(ep_grade["poe_level"])
                eff_runtime = bool(ep_grade["poc_verified_runtime"])
                if explicit_ticket_rt_false:
                    merged_ticket_meta["poc_verified_runtime"] = False
                if not str((ticket_verif_meta or {}).get("backend") or bdata.get("verification_backend") or "").strip():
                    merged_ticket_meta["verification_backend"] = ""

                raw_wk_id = bdata.get("weakness_id") or t.get("weakness_id")
                raw_sc_id = bdata.get("structured_scope_id") or t.get("structured_scope_id")
                draft_obj = _build_h1_draft_with_r3(
                    meta=merged_ticket_meta,
                    file_path=file_only,
                    line_number=line_num,
                    poc_transcript=str(bdata.get("poc_transcript") or ""),
                    verification_backend=str(ep_grade.get("verification_backend") or ""),
                    repo_path_val=str(bdata.get("repo_path") or t.get("repo_path") or (str(repo_hint_path) if repo_hint_path is not None else "")),
                    draft_id=t_draft_id,
                    fingerprint=str(t.get("fingerprint") or ""),
                    program_handle=p_handle,
                    submit_url=f"https://hackerone.com/{p_handle}/reports/new",
                    title=eff_title,
                    weakness_cwe=str(t.get("weakness_cwe") or "CWE-20"),
                    severity_rating=str(t.get("severity") or t.get("severity_rating") or "high").strip().lower(),
                    asset_identifier=t_asset_raw,
                    evidence_lane=eff_ep_lane,
                    poe_level=eff_poe,
                    epistemic_status=eff_ep_status,
                    poc_verified_runtime=eff_runtime,
                    vulnerability_information=body_text,
                    impact=impact_text,
                    source_rule_id=str(t.get("source_rule_id") or ""),
                    source_scanner=str(t.get("source_scanner") or ""),
                    scope_match_status="in_scope",
                    markdown_path=str(md_path) if md_path is not None else "",
                )
                if raw_sc_id is not None:
                    draft_obj.structured_scope_id = int(raw_sc_id)
                if raw_wk_id is not None:
                    draft_obj.weakness_id = int(raw_wk_id)
                res_one = _dispatch_cached_stage(
                    draft_obj,
                    attachments=ticket_attachments,
                    file_location=loc_candidate or t_asset_raw,
                    symbol=str(bdata.get("symbol") or t.get("symbol") or ""),
                    raw_meta=merged_ticket_meta,
                )
                if res_one is not None:
                    staged_results.append(res_one)

            staged_json_drafts_scanned = 0
            h1_dir = out_base / "hackerone"
            if h1_dir.is_dir():
                for jp in sorted(h1_dir.glob("*.json")):
                    if eff_max_drafts is not None and posted_count >= eff_max_drafts:
                        break
                    staged_json_drafts_scanned += 1
                    try:
                        raw = json.loads(jp.read_text(encoding="utf-8", errors="replace"))
                    except Exception:  # noqa: BLE001
                        continue
                    if not isinstance(raw, dict):
                        continue
                    if raw.get("poc_verified") is not True and raw.get("poc_verified_runtime") is not True:
                        continue
                    status_val = str(raw.get("status") or "").strip().lower()
                    if status_val.startswith("blocked") or raw.get("staged") is False:
                        continue
                    if raw.get("quality_gate_issues"):
                        continue
                    if not (raw.get("staged") is True or status_val == "staged_ready" or not status_val):
                        continue
                    p_handle = str(raw.get("program_handle") or "").strip().lower()
                    title_str = str(raw.get("title") or "").strip()
                    vuln_str = str(raw.get("vulnerability_information") or "").strip()
                    if not p_handle or not title_str or not vuln_str:
                        continue
                    if prog_filter and p_handle not in prog_filter:
                        continue
                    draft_id = str(raw.get("report_id") or raw.get("draft_id") or jp.stem).strip()
                    norm_title = re.sub(r"\s+", " ", title_str.lower())
                    if (draft_id and draft_id in seen_draft_ids) or (p_handle, norm_title) in seen_titles:
                        continue
                    if draft_id:
                        seen_draft_ids.add(draft_id)
                    seen_titles.add((p_handle, norm_title))

                    asset_id = str(raw.get("asset") or raw.get("asset_identifier") or "").strip()
                    loc_raw = str(raw.get("file_location") or raw.get("file_path") or raw.get("file") or "").strip()
                    if not loc_raw and asset_id and "://" not in asset_id:
                        loc_raw = asset_id
                    file_only, line_num = _split_file_and_line(loc_raw, int(raw.get("line_number") or raw.get("line") or 0))
                    noise_finding = {
                        "file_path": file_only,
                        "line_number": line_num,
                        "title": title_str,
                        "vulnerability_information": vuln_str,
                        "rule_id": str(raw.get("source_rule_id") or raw.get("rule_id") or ""),
                    }
                    noise_reason = (
                        _classify_noise_finding(noise_finding, _resolve_repo_root_for_file(file_only))
                        if file_only
                        else None
                    )
                    if noise_reason:
                        skipped_noise_count += 1
                        staged_results.append(
                            {
                                "status": "skipped_noise_finding",
                                "staged": False,
                                "auto_submitted": False,
                                "program_handle": p_handle,
                                "draft_id": draft_id,
                                "title": title_str,
                                "reason": noise_reason,
                            }
                        )
                        continue
                    md_file = str(raw.get("markdown_path") or "").strip()
                    if not md_file and jp.with_suffix(".md").is_file():
                        md_file = str(jp.with_suffix(".md"))
                    explicit_json_zip = str(raw.get("attachment_zip_path") or "").strip()
                    json_attachments = _resolve_draft_attachments(
                        jp,
                        Path(md_file) if md_file else None,
                        explicit_zip=explicit_json_zip,
                    )
                    raw_bundle_p = str(raw.get("bundle_path") or "").strip()
                    linked_json_meta = _load_linked_bundle_and_zip_metadata(
                        Path(raw_bundle_p) if raw_bundle_p else None,
                        json_attachments,
                    )
                    raw_for_unsub = dict(raw)
                    for lk, lv in linked_json_meta.items():
                        raw_for_unsub.setdefault(lk, lv)
                    if file_only and not raw_for_unsub.get("file_path"):
                        raw_for_unsub["file_path"] = file_only
                    if line_num and not raw_for_unsub.get("line_number"):
                        raw_for_unsub["line_number"] = line_num
                    unsub_reason = _classify_unsubstantiated_finding(raw_for_unsub, repo_root=repo_hint_path)
                    if unsub_reason:
                        skipped_noise_count += 1
                        staged_results.append(
                            {
                                "status": "skipped_noise_finding",
                                "staged": False,
                                "auto_submitted": False,
                                "program_handle": p_handle,
                                "draft_id": draft_id,
                                "title": title_str,
                                "reason": unsub_reason,
                            }
                        )
                        continue

                    impact_str = str(raw_for_unsub.get("impact") or "").strip()
                    tx_str = str(raw_for_unsub.get("poc_transcript") or "").strip()
                    full_vuln = vuln_str
                    if tx_str and tx_str not in full_vuln:
                        full_vuln = f"{full_vuln.rstrip()}\n\n## Proof of Concept Transcript\n\n{tx_str}"
                    sev_norm = str(raw_for_unsub.get("severity_rating") or raw_for_unsub.get("severity") or "high").strip().lower()
                    weakness_cwe = str(raw_for_unsub.get("weakness_cwe") or "CWE-20").strip() or "CWE-20"

                    _static_backends_j = {
                        "",
                        "none",
                        "static_local_check",
                        "ast",
                        "python_ast",
                        "structural_ast",
                        "regex",
                        "semgrep",
                        "bandit",
                        "z3_static_only",
                        "z3",
                        "static_formal",
                    }
                    json_verif_meta = (
                        raw_for_unsub.get("verification_meta")
                        if isinstance(raw_for_unsub.get("verification_meta"), dict)
                        else None
                    )
                    json_raw_backend = str(
                        (json_verif_meta or {}).get("backend")
                        or raw_for_unsub.get("verification_backend")
                        or ""
                    ).strip()
                    json_has_nonstatic_backend = bool(json_raw_backend) and json_raw_backend.lower() not in _static_backends_j
                    json_explicit_false_rt = raw_for_unsub.get("poc_verified_runtime") is False
                    json_eff_poc_verified = (
                        bool(raw_for_unsub.get("poc_verified") or raw_for_unsub.get("poc_verified_runtime"))
                        and (not json_explicit_false_rt)
                        and json_has_nonstatic_backend
                    )
                    ep_grade = _resolve_honest_epistemic_grade(
                        finding=raw_for_unsub,
                        verification_meta=json_verif_meta if json_verif_meta is not None else {"backend": json_raw_backend},
                        poc_verified=json_eff_poc_verified,
                        poc_transcript=tx_str,
                    )
                    if json_explicit_false_rt or (not json_has_nonstatic_backend):
                        has_formal_j = _has_real_formal_oracle_witness(raw_for_unsub) or _has_real_formal_oracle_witness(json_verif_meta or {})
                        raw_ep_j = str(raw_for_unsub.get("epistemic_status") or "").strip()
                        try:
                            raw_poe_j = int(raw_for_unsub.get("poe_level") or 1)
                        except (TypeError, ValueError):
                            raw_poe_j = 1
                        ep_grade = {
                            **ep_grade,
                            "epistemic_status": (
                                "PROVEN_STATIC_INVARIANT"
                                if (has_formal_j or raw_ep_j.upper() == "PROVEN_RUNTIME" or not raw_ep_j)
                                else raw_ep_j
                            ),
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "poe_level": 2 if has_formal_j else min(max(1, raw_poe_j), 1 if json_explicit_false_rt or not json_raw_backend else 2),
                            "poc_verified_runtime": False,
                            "verification_kind": "staticFormal" if has_formal_j else "staticAst",
                            "verification_backend": json_raw_backend,
                        }
                    raw_wk_id = raw_for_unsub.get("weakness_id")
                    raw_sc_id = raw_for_unsub.get("structured_scope_id")
                    draft_obj = _build_h1_draft_with_r3(
                        meta=raw_for_unsub,
                        file_path=file_only,
                        line_number=line_num,
                        poc_transcript=tx_str,
                        verification_backend=str(ep_grade.get("verification_backend") or ""),
                        repo_path_val=str(raw_for_unsub.get("repo_path") or (str(repo_hint_path) if repo_hint_path is not None else "")),
                        draft_id=draft_id,
                        fingerprint=str(
                            raw_for_unsub.get("fingerprint")
                            or hashlib.sha256(f"{p_handle}|{asset_id}|{title_str}".encode("utf-8")).hexdigest()[:24]
                        ),
                        program_handle=p_handle,
                        submit_url=str(raw_for_unsub.get("submit_url") or f"https://hackerone.com/{p_handle}/reports/new"),
                        title=title_str,
                        weakness_cwe=weakness_cwe,
                        severity_rating=sev_norm,
                        asset_identifier=asset_id,
                        evidence_lane=str(ep_grade["evidence_lane"]),
                        poe_level=int(ep_grade["poe_level"]),
                        epistemic_status=str(ep_grade["epistemic_status"]),
                        poc_verified_runtime=bool(ep_grade["poc_verified_runtime"]),
                        vulnerability_information=full_vuln,
                        impact=impact_str,
                        source_rule_id=str(raw_for_unsub.get("source_rule_id") or raw_for_unsub.get("rule_id") or weakness_cwe),
                        source_scanner=str(raw_for_unsub.get("source_scanner") or "bb_stage_hackerone_draft"),
                        scope_match_status=str(raw_for_unsub.get("scope_match_status") or "in_scope"),
                        markdown_path=md_file,
                    )
                    if raw_sc_id is not None:
                        draft_obj.structured_scope_id = int(raw_sc_id)
                    if raw_wk_id is not None:
                        draft_obj.weakness_id = int(raw_wk_id)
                    res_one = _dispatch_cached_stage(
                        draft_obj,
                        attachments=json_attachments,
                        file_location=loc_raw or asset_id,
                        symbol=str(raw_for_unsub.get("symbol") or ""),
                        raw_meta=raw_for_unsub,
                    )
                    if res_one is not None:
                        staged_results.append(res_one)

            draft_urls: List[str] = []
            attachment_zip_paths: List[str] = []
            uploaded_attachments_count = 0
            for r in staged_results:
                if not isinstance(r, dict):
                    continue
                u = str(r.get("draft_url") or "").strip()
                if not u and r.get("staged") and r.get("program_handle"):
                    u = f"https://hackerone.com/{str(r['program_handle']).strip().lower()}/reports/new"
                if u and u not in draft_urls:
                    draft_urls.append(u)
                for zp in r.get("attachment_zip_paths") or []:
                    zp_s = str(zp or "").strip()
                    if zp_s and zp_s not in attachment_zip_paths:
                        attachment_zip_paths.append(zp_s)
                uploaded_attachments_count += len(r.get("uploaded_attachments") or [])

            return self._attach_formal_papers(
                {
                    "status": "completed",
                    "delivery_mode": delivery_mode,
                    "requested_delivery_mode": requested_delivery_mode,
                    "draft_only_hitl_enforced": True,
                    "submission_allowed": False,
                    "dry_run": dry_run,
                    "auto_submitted": False,
                    "api_credentials_loaded": api_cli.has_credentials,
                    "staged_count": sum(1 for r in staged_results if r.get("staged")),
                    "skipped_noise_count": skipped_noise_count,
                    "skipped_duplicate_count": skipped_duplicate_count,
                    "skipped_scope_count": skipped_scope_count,
                    "skipped_lean4_count": skipped_lean4_count,
                    "skipped_unsubstantiated_count": skipped_unsubstantiated_count,
                    "staged_json_drafts_scanned": staged_json_drafts_scanned,
                    "existing_portal_intents_count": len(existing_intents_list),
                    "include_cool_off": include_cool_off,
                    "max_drafts": max_drafts,
                    "unlimited_drafts": eff_max_drafts is None,
                    "draft_urls": draft_urls,
                    "attachment_zip_paths": attachment_zip_paths,
                    "uploaded_attachments_count": uploaded_attachments_count,
                    "results": staged_results,
                },
                scan_profile="hackerone",
                tool_name="post_ready_drafts",
            )

        elif name == "pick_signal_recovery_tickets":
            self._reject_shell_execution(args)
            from engine.hackerone_porter import HackerOneTicketStore
            from engine.program_eligibility_db import (
                ProgramEligibilityDB,
                load_gmail_h1_rl_state,
                resolve_eligibility_db_path,
            )
            from engine.signal_optimizer import SignalOptimizer

            prog_filter = self._parse_strict_str(args, "program", None, allow_empty=True) or None
            out_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            out_base = self._resolve_reports_base(out_dir)
            raw_sig = args.get("signal_score")
            sig_val = float(raw_sig) if raw_sig is not None and not isinstance(raw_sig, bool) else None
            raw_prev = args.get("previous_signal")
            prev_val = float(raw_prev) if raw_prev is not None and not isinstance(raw_prev, bool) else None
            raw_tgt = args.get("target_signal")
            tgt_val = float(raw_tgt) if raw_tgt is not None and not isinstance(raw_tgt, bool) else None
            max_picks = max(1, min(50, int(args.get("max_picks", 5) or 5)))

            store = HackerOneTicketStore(db_path=str(out_base / "hackerone" / "hackerone_tickets.db"))
            tickets = store.list_tickets(program_handle=prog_filter, limit=200)
            elig_p = resolve_eligibility_db_path()
            elig_db = ProgramEligibilityDB(db_path=elig_p) if elig_p.is_file() else None
            rl_state = load_gmail_h1_rl_state()
            acct = SignalOptimizer.build_account_state_from_sources(
                signal_score=sig_val,
                previous_signal=prev_val,
                eligibility_db=elig_db,
                rl_state=rl_state if rl_state.get("available") else None,
            )
            priv_handles = [
                str(inv.get("program_handle") or "").strip().lower()
                for inv in (rl_state.get("private_invitations") or [])
                if isinstance(inv, dict) and str(inv.get("program_handle") or "").strip()
            ]
            plan = SignalOptimizer.pick_tickets_for_signal_recovery(
                tickets,
                acct,
                program_stats=rl_state.get("program_stats") if isinstance(rl_state.get("program_stats"), dict) else None,
                program_eligibility=elig_db.list_all() if elig_db is not None else [],
                private_program_handles=priv_handles,
                max_picks=max_picks,
                target_signal=tgt_val,
            )
            return self._attach_formal_papers(
                {
                    "status": "completed",
                    "db_path": str(store.db_path),
                    **plan.to_dict(),
                },
                scan_profile="hackerone",
                tool_name="pick_signal_recovery_tickets",
                skip_formal_papers=True,
            )

        elif name == "run_physics_code_field_audit":
            self._reject_shell_execution(args)
            from engine.physics_code_field import analyze_physics_code_field

            raw_target = (
                self._parse_strict_str(args, "folder", None, allow_empty=True)
                or self._parse_strict_str(args, "repo", None, allow_empty=True)
                or self._parse_strict_str(args, "path", None, allow_empty=True)
                or "."
            )
            max_files = max(10, min(1500, int(args.get("max_files", 500) or 500)))
            top_k = max(1, min(50, int(args.get("top_k_hotspots", 15) or 15)))
            rep = analyze_physics_code_field(raw_target, max_files=max_files, top_k_hotspots=top_k)
            return self._attach_formal_papers(
                rep,
                scan_profile="general",
                tool_name="run_physics_code_field_audit",
            )

        elif name == "compute_quant_bounty_economics":
            self._reject_shell_execution(args)
            from engine.program_eligibility_db import (
                ProgramEligibilityDB,
                load_gmail_h1_rl_state,
                resolve_eligibility_db_path,
            )
            from engine.quant_bounty_economics import (
                build_quant_opportunity_brief,
                evaluate_submission_control,
            )

            elig_arg = self._parse_strict_str(args, "eligibility_db", None, allow_empty=True) or None
            elig_p = resolve_eligibility_db_path(elig_arg)
            elig_db = ProgramEligibilityDB(db_path=elig_p) if elig_p.is_file() else None
            rl_state = load_gmail_h1_rl_state()
            raw_sig = args.get("signal_score")
            sig_val = float(raw_sig) if raw_sig is not None and not isinstance(raw_sig, bool) else 0.33
            closed_cnt = max(3, int(args.get("closed_reports_count", 58) or 58))
            sig_drop = bool(args.get("signal_dropped", False))
            priv_handles = [
                str(inv.get("program_handle") or "").strip().lower()
                for inv in (rl_state.get("private_invitations") or [])
                if isinstance(inv, dict) and str(inv.get("program_handle") or "").strip()
            ]
            controls = []
            cand_prog = self._parse_strict_str(args, "candidate_program", None, allow_empty=True)
            if cand_prog:
                p_stats_all = rl_state.get("program_stats") if isinstance(rl_state.get("program_stats"), dict) else {}
                ctrl = evaluate_submission_control(
                    draft_id="MCP-CANDIDATE",
                    program_handle=cand_prog.lower(),
                    severity_rating=str(args.get("candidate_severity") or "high"),
                    poe_level=int(args.get("candidate_poe_level", 2) or 2),
                    bounty_max_usd=float(args.get("candidate_bounty_max_usd", 0.0) or 0.0),
                    is_private=bool(args.get("candidate_is_private", False)) or (cand_prog.lower() in set(priv_handles)),
                    physics_corroborated=bool(args.get("candidate_physics_corroborated", False)),
                    z3_verified=bool(args.get("candidate_z3_verified", False)),
                    current_signal=sig_val,
                    closed_reports_count=closed_cnt,
                    signal_dropped=sig_drop,
                    program_stats=p_stats_all.get(cand_prog.lower()) if isinstance(p_stats_all, dict) else None,
                )
                controls.append(ctrl.to_dict())
            brief = build_quant_opportunity_brief(
                eligibility_db=elig_db,
                rl_state=rl_state,
                current_signal=sig_val,
                closed_reports_count=closed_cnt,
                signal_dropped=sig_drop,
                private_program_handles=priv_handles,
                draft_controls=controls,
            )
            return self._attach_formal_papers(
                brief,
                scan_profile="hackerone",
                tool_name="compute_quant_bounty_economics",
                skip_formal_papers=True,
            )

        elif name == "replenish_hunt_queue":
            self._reject_shell_execution(args)
            from engine.hunt_dedup_db import HuntDedupDB
            from engine.queue_replenisher import QueueStarvationReplenisher

            out_dir = self._parse_strict_str(args, "out_dir", "reports/autonomous_hunt") or "reports/autonomous_hunt"
            out_root = Path(out_dir).resolve()
            elig_arg = self._parse_strict_str(args, "eligibility_db", None, allow_empty=True) or None
            sig_val = float(args.get("signal_score", 0.33) or 0.33)
            max_rep = max(1, min(6, int(args.get("max_replenish", 2) or 2)))
            offline = bool(args.get("offline", False))
            dry_run = bool(args.get("dry_run", True))
            dedup_p = out_root / "hunt_state.sqlite3"
            dedup_db = HuntDedupDB(dedup_p) if dedup_p.is_file() else None
            repl = QueueStarvationReplenisher(
                eligibility_db_path=elig_arg,
                dedup_db=dedup_db,
            )
            res = repl.replenish(
                out_root=out_root,
                max_replenish=max_rep,
                signal_score=sig_val,
                offline=offline,
                dry_run=dry_run,
            )
            return self._attach_formal_papers(
                res,
                scan_profile="hackerone",
                tool_name="replenish_hunt_queue",
                skip_formal_papers=True,
            )

        elif name == "autonomous_24x7_status":
            self._reject_shell_execution(args)
            from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter

            explicit_out = args.get("output_dir") is not None
            out_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            mem_tier = self._parse_strict_str(args, "memory_tier", "auto") or "auto"
            out_base = self._resolve_reports_base(out_dir)
            norm_out = str(out_base.resolve(strict=False))
            norm_key = norm_out.lower() if sys.platform == "win32" else norm_out

            with self._autohunt_lock:
                daemon = self._autohunt_daemon
                d_key = self._autohunt_output_dir.lower() if sys.platform == "win32" else self._autohunt_output_dir

            if daemon is not None and (not explicit_out or d_key == norm_key):
                return {"daemon_managed_by_mcp": True, **daemon.get_status()}

            cfg = Autonomous24x7Config(
                output_dir=str(out_base / "autonomous_24x7"),
                hackerone_output_dir=str(out_base / "hackerone"),
                memory_tier=mem_tier,
                progress_to_stderr=True,
            )
            status_payload = {"daemon_managed_by_mcp": False, **Autonomous24x7Hunter(cfg).get_status()}
            # Attach read-only live telemetry from the 24/7 isolated LangGraph AutoHunt output directory
            ah_root = out_base / "autonomous_hunt"
            lg_summary: Dict[str, Any] = {"output_dir": str(ah_root), "present": ah_root.is_dir()}
            if ah_root.is_dir():
                latest_json = ah_root / "latest_summary.json"
                if latest_json.is_file():
                    try:
                        lj = json.loads(latest_json.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(lj, dict):
                            lg_summary["cycle_number"] = lj.get("cycle_number")
                            lg_summary["started_utc"] = lj.get("started_utc")
                            lg_summary["finished_utc"] = lj.get("finished_utc")
                            lg_summary["failed_steps"] = lj.get("failed_steps") or []
                            mem_blk = lj.get("memory_reclaim") or {}
                            if isinstance(mem_blk, dict):
                                lg_summary["graph_engine"] = mem_blk.get("graph_engine") or (lj.get("langgraph") or {}).get("engine")
                                lg_summary["free_ram_gb"] = mem_blk.get("free_ram_gb")
                                lg_summary["rss_reclaimed_mb"] = mem_blk.get("rss_reclaimed_mb")
                                lg_summary["repos_cache_pruned"] = mem_blk.get("repos_cache_pruned")
                                lg_summary["qa_cache_hits"] = mem_blk.get("qa_cache_hits")
                    except (OSError, ValueError):
                        pass
                manifest_p = ah_root / "local_drafts" / "local_drafts_manifest.json"
                if manifest_p.is_file():
                    try:
                        md = json.loads(manifest_p.read_text(encoding="utf-8", errors="replace"))
                        lg_summary["local_drafts_total"] = len(md.get("drafts") or {}) if isinstance(md, dict) else 0
                    except (OSError, ValueError):
                        pass
                inv_p = ah_root / "private_invitations_inbox.json"
                if inv_p.is_file():
                    try:
                        invd = json.loads(inv_p.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(invd, dict):
                            lg_summary["private_invites_total"] = int(invd.get("total_count") or len(invd.get("private_invitations") or []))
                    except (OSError, ValueError):
                        pass
                qa_cache_p = ah_root / "draft_qa_cache.json"
                if qa_cache_p.is_file():
                    try:
                        qcd = json.loads(qa_cache_p.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(qcd, dict):
                            lg_summary["qa_cache_entries"] = len(qcd.get("entries") or {})
                    except (OSError, ValueError):
                        pass
                rep_p = ah_root / "replenished_targets.json"
                if rep_p.is_file():
                    try:
                        rpd = json.loads(rep_p.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(rpd, dict):
                            lg_summary["timed_out_targets_tracked"] = len(rpd.get("timed_out_targets") or {})
                    except (OSError, ValueError):
                        pass
                rc_dir = ah_root / "repos_cache"
                if rc_dir.is_dir():
                    try:
                        rc_entries = [p for p in rc_dir.iterdir() if p.is_dir() and not p.is_symlink()]
                        lg_summary["repos_cache_count"] = len(rc_entries)
                    except OSError:
                        pass
            status_payload["langgraph_autohunt"] = lg_summary
            return status_payload

        elif name == "reclaim_runtime_memory":
            self._reject_shell_execution(args)
            from engine.memory_reclaimer import MemoryReclaimer

            reason = self._parse_strict_str(args, "reason", "mcp_manual_reclaim") or "mcp_manual_reclaim"
            mem_tier = self._parse_strict_str(args, "memory_tier", "auto") or "auto"
            unload_pol = self._parse_strict_str(args, "ollama_unload_policy", "auto") or "auto"
            entering_cd = bool(self._parse_strict_bool(args, "entering_cooldown", False))
            force_unload = bool(self._parse_strict_bool(args, "force_unload_ollama", False))
            out_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            dry_run = bool(self._parse_strict_bool(args, "dry_run", False))
            prune_rc = bool(self._parse_strict_bool(args, "prune_repos_cache", True))
            raw_rc_dir = self._parse_strict_str(args, "repos_cache_dir", "", allow_empty=True) or ""
            protected_repos = [
                str(x).strip() for x in (args.get("protected_repos") or []) if str(x).strip()
            ]
            out_base = self._resolve_reports_base(out_dir)
            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            resolved_rc_dir: Optional[Path] = None
            if prune_rc:
                if raw_rc_dir:
                    resolved_rc_dir = Path(
                        self._validate_mcp_output_dir(
                            raw_rc_dir,
                            workspace_root=explicit_ws_root,
                            enforce_explicit_ws=(explicit_ws_root is not None),
                        )
                    )
                else:
                    default_rc = out_base / "autonomous_hunt" / "repos_cache"
                    if default_rc.is_dir():
                        resolved_rc_dir = default_rc
            reclaimer = MemoryReclaimer(
                tier_override=mem_tier,
                ollama_unload_policy=unload_pol,
                sqlite_paths=(
                    self.db_path,
                    out_base / "hackerone" / "hackerone_tickets.db",
                    out_base / "autonomous_24x7" / "autonomous_24x7.db",
                    out_base / "autonomous_hunt" / "hunt_state.sqlite3",
                    out_base / "autonomous_hunt" / "blackboard.sqlite3",
                ),
                har_dir=(out_base / "autonomous_24x7" / "captured_hars"),
                cycle_output_dir=(out_base / "autonomous_24x7"),
                repos_cache_dir=resolved_rc_dir,
            )
            rep = reclaimer.reclaim(
                reason=reason,
                entering_cooldown=entering_cd,
                force_unload_ollama=force_unload,
                protected_repo_paths=protected_repos,
                dry_run=dry_run,
            ).to_dict()
            return {
                "status": rep.get("status", "reclaimed"),
                "adaptive_policy": reclaimer.policy.to_dict(),
                "report": rep,
            }

        elif name == "run_crlf_conformance_audit":
            self._reject_shell_execution(args)
            from engine.crlf_desync_engine import audit_nginx_configs, run_conformance_diagnostics

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            target_path = self._validate_mcp_scan_path(
                self._parse_strict_str(args, "target_path", ".", allow_empty=True) or ".",
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            host = self._parse_strict_str(args, "host", "", allow_empty=True) or ""
            port = int(self._parse_strict_int(args, "port", 80, min_val=1, max_val=65535) or 80)
            use_tls = bool(self._parse_strict_bool(args, "use_tls", False))
            trials = int(self._parse_strict_int(args, "trials", 3, min_val=3, max_val=10) or 3)
            rep = audit_nginx_configs(target_path)
            if host.strip():
                live_rep = run_conformance_diagnostics(
                    host=host.strip(),
                    port=port,
                    use_tls=use_tls,
                    trials=trials,
                )
                rep.findings.extend(live_rep.findings)
            return rep.to_dict()

        elif name == "run_web_llm_security_audit":
            self._reject_shell_execution(args)
            from engine.web_llm_auditor import audit_web_llm_repository

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            target_path = self._validate_mcp_scan_path(
                self._parse_strict_str(args, "target_path", ".", allow_empty=False) or ".",
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            return audit_web_llm_repository(target_path).to_dict()

        elif name == "run_pe_dotnet_audit":
            self._reject_shell_execution(args)
            from engine.pe_magika_classifier import audit_pe_dotnet_target

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            raw_target = (
                self._parse_strict_str(args, "target_path", None, allow_empty=False)
                or self._parse_strict_str(args, "path", None, allow_empty=False)
                or self._parse_strict_str(args, "repo", None, allow_empty=False)
                or "."
            )
            target_path = self._validate_mcp_scan_path(
                raw_target,
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            include_host_audit = bool(self._parse_strict_bool(args, "include_host_audit", False))
            include_yara = bool(self._parse_strict_bool(args, "include_yara", True))
            return audit_pe_dotnet_target(
                target_path,
                include_host_audit=include_host_audit,
                include_yara=include_yara,
                workspace_root=explicit_ws_root,
            )

        elif name in (
            "run_autonomous_hunt",
            "run_fast_ooda",
            "rank_bounty_programs",
            "sync_hackerone_directory",
            "score_fresh_commits",
            "cluster_recon_assets",
            "analyze_js_bundles",
            "classify_http_responses",
            "qa_bounty_drafts",
            "check_bounty_drafts",
            "generate_stride_threat_model",
        ):
            self._reject_shell_execution(args)
            from bugbounty_mcp_server import BugBountyMCPServer

            bridge_map = {
                "run_autonomous_hunt": "bb_run_autonomous_hunt",
                "run_fast_ooda": "bb_run_fast_ooda",
                "rank_bounty_programs": "bb_rank_programs",
                "sync_hackerone_directory": "bb_sync_public_directory",
                "score_fresh_commits": "bb_score_fresh_commits",
                "cluster_recon_assets": "bb_cluster_recon_assets",
                "analyze_js_bundles": "bb_analyze_js_bundles",
                "classify_http_responses": "bb_classify_http_responses",
                "qa_bounty_drafts": "bb_qa_drafts",
                "check_bounty_drafts": "bb_check_drafts",
                "generate_stride_threat_model": "bb_generate_stride_threat_model",
            }
            forwarded_args = dict(args)
            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            if name == "generate_stride_threat_model":
                forwarded_args["target"] = self._validate_mcp_scan_path(
                    str(forwarded_args.get("target") or "."),
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                )
                if forwarded_args.get("out_dir"):
                    forwarded_args["out_dir"] = self._validate_mcp_output_dir(
                        str(forwarded_args["out_dir"]),
                        workspace_root=explicit_ws_root,
                        enforce_explicit_ws=(explicit_ws_root is not None),
                    )
                if forwarded_args.get("diagram_paths"):
                    forwarded_args["diagram_paths"] = [
                        self._validate_mcp_scan_path(str(dp), workspace_root=explicit_ws_root, allow_directory=False)
                        for dp in forwarded_args["diagram_paths"]
                    ]
            if name == "run_autonomous_hunt":
                if forwarded_args.get("folder"):
                    validated_folder = self._validate_mcp_scan_path(
                        str(forwarded_args["folder"]),
                        workspace_root=explicit_ws_root,
                        allow_directory=True,
                    )
                    forwarded_args["folder"] = validated_folder
                if forwarded_args.get("targets"):
                    validated_targets: List[str] = []
                    for raw_t in forwarded_args["targets"]:
                        validated_targets.append(
                            self._validate_mcp_scan_path(
                                str(raw_t),
                                workspace_root=explicit_ws_root,
                                allow_directory=True,
                            )
                        )
                    forwarded_args["targets"] = validated_targets
            elif name == "run_fast_ooda":
                raw_t = self._parse_strict_str(args, "target", ".", allow_empty=False) or "."
                forwarded_args["target"] = self._validate_mcp_scan_path(
                    raw_t,
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                )
            elif name == "qa_bounty_drafts" and forwarded_args.get("markdown_file"):
                forwarded_args["markdown_file"] = self._validate_mcp_scan_path(
                    str(forwarded_args["markdown_file"]),
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
            if name == "analyze_js_bundles" and forwarded_args.get("folder"):
                forwarded_args["folder"] = self._validate_mcp_scan_path(
                    str(forwarded_args["folder"]),
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                )
            elif name == "sync_hackerone_directory" and forwarded_args.get("snapshot_json"):
                forwarded_args["snapshot_json"] = self._validate_mcp_scan_path(
                    str(forwarded_args["snapshot_json"]),
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
            return BugBountyMCPServer()._dispatch_tool(bridge_map[name], forwarded_args)

        elif name == "run_crlf_conformance_audit":
            self._reject_shell_execution(args)
            from engine.crlf_desync_engine import audit_nginx_configs, run_conformance_diagnostics

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            target_path = self._validate_mcp_scan_path(
                self._parse_strict_str(args, "target_path", None, allow_empty=True) or self._parse_strict_str(args, "folder", ".", allow_empty=True) or ".",
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            host = self._parse_strict_str(args, "host", "", allow_empty=True) or ""
            port = int(self._parse_strict_int(args, "port", 80, min_val=1, max_val=65535) or 80)
            use_tls = bool(self._parse_strict_bool(args, "use_tls", False))
            trials = int(self._parse_strict_int(args, "trials", 3, min_val=3, max_val=10) or 3)
            rep = audit_nginx_configs(target_path)
            if host.strip():
                live_rep = run_conformance_diagnostics(
                    host=host.strip(),
                    port=port,
                    use_tls=use_tls,
                    trials=trials,
                )
                rep.findings.extend(live_rep.findings)
            return rep.to_dict()

        elif name == "run_web_llm_security_audit":
            self._reject_shell_execution(args)
            from engine.web_llm_auditor import audit_web_llm_repository

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            target_path = self._validate_mcp_scan_path(
                self._parse_strict_str(args, "target_path", None, allow_empty=False) or self._parse_strict_str(args, "folder", ".", allow_empty=False) or ".",
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            return audit_web_llm_repository(target_path).to_dict()

        elif name == "run_pe_dotnet_audit":
            self._reject_shell_execution(args)
            from engine.pe_magika_classifier import audit_pe_dotnet_target

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            raw_target = (
                self._parse_strict_str(args, "target_path", None, allow_empty=False)
                or self._parse_strict_str(args, "path", None, allow_empty=False)
                or self._parse_strict_str(args, "repo", None, allow_empty=False)
                or self._parse_strict_str(args, "folder", None, allow_empty=False)
                or "."
            )
            target_path = self._validate_mcp_scan_path(
                raw_target,
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            include_host_audit = bool(self._parse_strict_bool(args, "include_host_audit", False))
            include_yara = bool(self._parse_strict_bool(args, "include_yara", True))
            return audit_pe_dotnet_target(
                target_path,
                include_host_audit=include_host_audit,
                include_yara=include_yara,
                workspace_root=explicit_ws_root,
            )

        elif name in (
            "run_autonomous_hunt",
            "run_fast_ooda",
            "rank_bounty_programs",
            "sync_hackerone_directory",
            "score_fresh_commits",
            "cluster_recon_assets",
            "analyze_js_bundles",
            "classify_http_responses",
            "qa_bounty_drafts",
            "check_bounty_drafts",
            "generate_stride_threat_model",
        ):
            self._reject_shell_execution(args)
            from bugbounty_mcp_server import BugBountyMCPServer

            bridge_map = {
                "run_autonomous_hunt": "bb_run_autonomous_hunt",
                "run_fast_ooda": "bb_run_fast_ooda",
                "rank_bounty_programs": "bb_rank_programs",
                "sync_hackerone_directory": "bb_sync_public_directory",
                "score_fresh_commits": "bb_score_fresh_commits",
                "cluster_recon_assets": "bb_cluster_recon_assets",
                "analyze_js_bundles": "bb_analyze_js_bundles",
                "classify_http_responses": "bb_classify_http_responses",
                "qa_bounty_drafts": "bb_qa_drafts",
                "check_bounty_drafts": "bb_check_drafts",
                "generate_stride_threat_model": "bb_generate_stride_threat_model",
            }
            forwarded_args = dict(args)
            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            if name == "generate_stride_threat_model":
                forwarded_args["target"] = self._validate_mcp_scan_path(
                    str(forwarded_args.get("target") or "."),
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                )
                if forwarded_args.get("out_dir"):
                    forwarded_args["out_dir"] = self._validate_mcp_output_dir(
                        str(forwarded_args["out_dir"]),
                        workspace_root=explicit_ws_root,
                        enforce_explicit_ws=(explicit_ws_root is not None),
                    )
                if forwarded_args.get("diagram_paths"):
                    forwarded_args["diagram_paths"] = [
                        self._validate_mcp_scan_path(str(dp), workspace_root=explicit_ws_root, allow_directory=False)
                        for dp in forwarded_args["diagram_paths"]
                    ]
            if name == "run_autonomous_hunt":
                if forwarded_args.get("folder"):
                    validated_folder = self._validate_mcp_scan_path(
                        str(forwarded_args["folder"]),
                        workspace_root=explicit_ws_root,
                        allow_directory=True,
                    )
                    forwarded_args["folder"] = validated_folder
                if forwarded_args.get("targets"):
                    validated_targets: List[str] = []
                    for raw_t in forwarded_args["targets"]:
                        validated_targets.append(
                            self._validate_mcp_scan_path(
                                str(raw_t),
                                workspace_root=explicit_ws_root,
                                allow_directory=True,
                            )
                        )
                    forwarded_args["targets"] = validated_targets
            elif name == "run_fast_ooda":
                raw_t = self._parse_strict_str(args, "target", ".", allow_empty=False) or "."
                forwarded_args["target"] = self._validate_mcp_scan_path(
                    raw_t,
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                )
            elif name == "qa_bounty_drafts" and forwarded_args.get("markdown_file"):
                forwarded_args["markdown_file"] = self._validate_mcp_scan_path(
                    str(forwarded_args["markdown_file"]),
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
            if name == "analyze_js_bundles" and forwarded_args.get("folder"):
                forwarded_args["folder"] = self._validate_mcp_scan_path(
                    str(forwarded_args["folder"]),
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                )
            elif name == "sync_hackerone_directory" and forwarded_args.get("snapshot_json"):
                forwarded_args["snapshot_json"] = self._validate_mcp_scan_path(
                    str(forwarded_args["snapshot_json"]),
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
            return BugBountyMCPServer()._dispatch_tool(bridge_map[name], forwarded_args)

        elif name == "autoresearch_detector_ratchet":
            self._reject_shell_execution(args)
            from engine.autoresearch_detector_ratchet import (
                DEFAULT_RULES_PATH,
                StructuralRulePack,
                run_autoresearch_detector_ratchet,
            )

            max_iters = self._parse_strict_int(args, "max_iterations", 6, min_val=0, max_val=100)
            budget_secs = self._parse_strict_float(args, "budget_secs", 45.0, min_val=1.0, max_val=600.0)
            out_dir = self._parse_strict_str(args, "output_dir", "runs/autoresearch") or "runs/autoresearch"
            rules_arg = self._parse_strict_str(args, "rules_path", None, allow_empty=False)
            use_llm = bool(self._parse_strict_bool(args, "use_llm", False))
            seed = self._parse_strict_int(args, "seed", 42, min_val=0, max_val=2**31 - 1)
            update_rules = self._parse_strict_bool(args, "update_rules", None)
            dry_run = bool(self._parse_strict_bool(args, "dry_run", False))

            out_base = self._resolve_reports_base(out_dir)
            rules_path = Path(rules_arg) if rules_arg else DEFAULT_RULES_PATH
            if not rules_path.is_absolute():
                rules_path = (Path(__file__).resolve().parent / rules_path).resolve(strict=False)

            if dry_run:
                pack = StructuralRulePack.load(rules_path)
                valid, errs = pack.validate()
                return self._attach_formal_papers(
                    {
                        "status": "dry_run_autoresearch_ready",
                        "dry_run": True,
                        "rules_path": str(rules_path),
                        "rules_count": len(pack.rules),
                        "rules_valid": valid,
                        "validation_errors": errs,
                        "output_dir": str(out_base),
                        "max_iterations": int(max_iters if max_iters is not None else 6),
                        "budget_secs": float(budget_secs if budget_secs is not None else 45.0),
                        "use_llm": use_llm,
                        "seed": int(seed if seed is not None else 42),
                    },
                    reports_dir=str(out_base),
                    tool_name="autoresearch_detector_ratchet",
                )

            ratchet_res = run_autoresearch_detector_ratchet(
                rules_path=rules_path,
                output_dir=out_base,
                max_iterations=int(max_iters if max_iters is not None else 6),
                max_total_wall_secs=float(budget_secs if budget_secs is not None else 45.0),
                use_llm=use_llm,
                seed=int(seed if seed is not None else 42),
                update_rules=update_rules,
            )
            return self._attach_formal_papers(
                ratchet_res,
                reports_dir=str(out_base),
                tool_name="autoresearch_detector_ratchet",
            )

        elif name == "run_semantic_boundary_audit":
            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()
            from engine.semantic_boundary_detectors import scan_repository_semantic_boundaries

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            raw_target = (
                self._parse_strict_str(args, "folder", None, allow_empty=False)
                or self._parse_strict_str(args, "repo_path", None, allow_empty=False)
                or self._parse_strict_str(args, "repo", None, allow_empty=False)
                or self._parse_strict_str(args, "path", None, allow_empty=False)
                or "."
            )
            target_path = self._validate_mcp_scan_path(
                raw_target,
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            if not os.path.exists(target_path):
                return {"error": f"Target path does not exist: {target_path}"}
            eff_profile = str(self._parse_strict_str(args, "scan_profile", "general") or "general").strip().lower()
            max_duration_sec = self._parse_strict_float(
                args,
                "max_duration_sec",
                None,
                min_val=1.0,
                max_val=600.0,
            )
            res = scan_repository_semantic_boundaries(
                target_path,
                scan_profile=eff_profile,
                max_duration_sec=max_duration_sec,
            )
            return self._attach_formal_papers(
                res,
                target_root=target_path,
                scan_profile=eff_profile,
                tool_name="run_semantic_boundary_audit",
            )

        elif name == "monitor_js_bundle_delta":
            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()
            from engine.ml_diff_and_recon_ranker import JSBundleDeltaMonitor

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            raw_target = (
                self._parse_strict_str(args, "folder", None, allow_empty=False)
                or self._parse_strict_str(args, "repo_path", None, allow_empty=False)
                or self._parse_strict_str(args, "repo", None, allow_empty=False)
                or "."
            )
            target_path = self._validate_mcp_scan_path(
                raw_target,
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            raw_out = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            reports_dir = self._validate_mcp_output_dir(
                raw_out,
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            bundles = list(args.get("bundles") or []) if isinstance(args.get("bundles"), list) else []
            if not bundles and Path(target_path).is_dir():
                root_p = Path(target_path)
                skip_d = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
                for dp, dns, fns in os.walk(root_p):
                    dns[:] = [d for d in dns if d not in skip_d and not d.startswith(".")]
                    for fn in fns:
                        if fn.lower().endswith((".js", ".mjs")):
                            fp = Path(dp) / fn
                            try:
                                if fp.stat().st_size <= 512_000:
                                    bundles.append(
                                        {
                                            "url": str(fp.relative_to(root_p)),
                                            "content": fp.read_text(encoding="utf-8", errors="replace"),
                                        }
                                    )
                            except OSError:
                                continue
                            if len(bundles) >= 30:
                                break
                    if len(bundles) >= 30:
                        break
            prog_h = self._parse_strict_str(args, "program_handle", Path(target_path).name, allow_empty=True) or Path(target_path).name
            mon = JSBundleDeltaMonitor(db_path=str(Path(reports_dir) / "js_bundle_delta.db"))
            res = mon.observe_bundles(bundles, program_handle=prog_h) if (bundles and hasattr(mon, "observe_bundles")) else {"status": "no_js_bundles", "findings": []}
            return self._attach_formal_papers(
                res,
                target_root=target_path,
                reports_dir=str(reports_dir),
                tool_name="monitor_js_bundle_delta",
            )

        elif name == "run_post_auth_bola_diff":
            self._reject_shell_execution(args)
            from engine.h2_live_authz import TwoAccountAuthzDiffer, resolve_auth_profiles_from_cli

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            har_path_arg = (
                self._parse_strict_str(args, "har_path", None, allow_empty=False)
                or self._parse_strict_str(args, "folder", None, allow_empty=False)
            )
            if har_path_arg is not None:
                har_path_arg = self._validate_mcp_scan_path(
                    har_path_arg,
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
            host_arg = (
                self._parse_strict_str(args, "host", None, allow_empty=True)
                or self._parse_strict_str(args, "target", None, allow_empty=True)
                or self._parse_strict_str(args, "target_url", None, allow_empty=True)
                or None
            )
            port_val = int(self._parse_strict_int(args, "port", 443, min_val=1, max_val=65535) or 443)
            use_tls = bool(self._parse_strict_bool(args, "use_tls", True))
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            allow_live_replay = bool(self._parse_strict_bool(args, "allow_live_replay", False))
            eff_profile = str(self._parse_strict_str(args, "scan_profile", "general") or "general").strip().lower()
            clean_host = "localhost"
            if host_arg is not None:
                clean_host, port_val, use_tls = self._authorize_mcp_target(
                    host_arg,
                    port=port_val,
                    use_tls=use_tls,
                    authorized=authorized,
                )
            else:
                TargetAuthorizationGate.check_rate_limit()
            auth_prof_arg = self._parse_strict_str(args, "auth_profile", None, allow_empty=True)
            auth_profiles = None
            if auth_prof_arg:
                validated_aps = [
                    self._validate_mcp_scan_path(p.strip(), workspace_root=explicit_ws_root, allow_directory=False)
                    for p in auth_prof_arg.split(",")
                    if p.strip()
                ]
                auth_profiles = resolve_auth_profiles_from_cli(",".join(validated_aps))
            differ = TwoAccountAuthzDiffer(
                host=clean_host,
                port=port_val,
                use_tls=use_tls,
                auth_profiles=auth_profiles,
                authorized=bool(host_arg and authorized),
            )
            if har_path_arg and Path(har_path_arg).is_file():
                bola_res = differ.analyze_har_and_replay(
                    har_path_arg,
                    allow_live_replay=bool(allow_live_replay and host_arg and authorized),
                    scan_profile=eff_profile,
                )
                return self._attach_formal_papers(
                    bola_res,
                    target_root=har_path_arg,
                    scan_profile=eff_profile,
                    tool_name="run_post_auth_bola_diff",
                )
            if host_arg and authorized:
                bola_res = differ.run_differential_audit()
                return self._attach_formal_papers(
                    bola_res,
                    scan_profile=eff_profile,
                    tool_name="run_post_auth_bola_diff",
                )
            return self._attach_formal_papers(
                {"status": "skipped:no_har_or_authorized_host", "findings": [], "scan_profile": eff_profile},
                scan_profile=eff_profile,
                tool_name="run_post_auth_bola_diff",
            )

        elif name == "audit_openapi_graphql_schema":
            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()
            from engine.api_jwt_sdjwt_auditor import audit_graphql_schema

            schema_text = self._parse_strict_str(args, "schema_text", None, allow_empty=True)
            schema_path_arg = self._parse_strict_str(args, "schema_path", None, allow_empty=False)
            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            if schema_text is not None:
                findings = audit_graphql_schema(schema_text, file_path="inline.graphql")
                return self._attach_formal_papers(
                    {"status": "completed", "schemas_checked": 1, "findings_count": len(findings), "findings": findings},
                    tool_name="audit_openapi_graphql_schema",
                )
            if schema_path_arg is not None:
                sp = Path(
                    self._validate_mcp_scan_path(schema_path_arg, workspace_root=explicit_ws_root, allow_directory=False)
                )
                findings = audit_graphql_schema(sp.read_text(encoding="utf-8", errors="replace"), file_path=str(sp))
                return self._attach_formal_papers(
                    {"status": "completed", "schemas_checked": 1, "findings_count": len(findings), "findings": findings},
                    target_root=str(sp.parent),
                    tool_name="audit_openapi_graphql_schema",
                )
            raw_target = (
                self._parse_strict_str(args, "folder", None, allow_empty=False)
                or self._parse_strict_str(args, "repo_path", None, allow_empty=False)
                or "."
            )
            root_p = Path(
                self._validate_mcp_scan_path(raw_target, workspace_root=explicit_ws_root, allow_directory=True)
            )
            skip_d = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
            findings = []
            schemas_checked = 0
            if root_p.is_dir():
                for dp, dns, fns in os.walk(root_p):
                    dns[:] = [d for d in dns if d not in skip_d and not d.startswith(".")]
                    for fn in fns:
                        low = fn.lower()
                        if low.endswith((".graphql", ".gql")) or (
                            ("openapi" in low or "swagger" in low) and low.endswith((".json", ".yaml", ".yml"))
                        ):
                            fp = Path(dp) / fn
                            schemas_checked += 1
                            try:
                                out = audit_graphql_schema(fp.read_text(encoding="utf-8", errors="replace"), file_path=str(fp))
                                if isinstance(out, list):
                                    findings.extend(out)
                            except OSError:
                                continue
                            if schemas_checked >= 50:
                                break
                    if schemas_checked >= 50:
                        break
            return self._attach_formal_papers(
                {
                    "status": "completed",
                    "target_path": str(root_p),
                    "schemas_checked": schemas_checked,
                    "findings_count": len(findings),
                    "findings": findings,
                },
                target_root=str(root_p),
                tool_name="audit_openapi_graphql_schema",
            )

        elif name == "run_money_toolkit_stage":
            self._reject_shell_execution(args)
            from engine.money_toolkit_wrappers import run_money_toolkit

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
            if folder_arg is not None:
                self._validate_mcp_scan_path(folder_arg, workspace_root=explicit_ws_root, allow_directory=True)
            raw_out = self._parse_strict_str(args, "output_dir", "reports") or "reports"
            validated_out = self._validate_mcp_output_dir(
                raw_out,
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            host_arg = (
                self._parse_strict_str(args, "host", None, allow_empty=True)
                or self._parse_strict_str(args, "target", None, allow_empty=True)
                or self._parse_strict_str(args, "target_url", None, allow_empty=True)
                or None
            )
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            tools_list = self._parse_str_list(args, "tools", None)
            eff_profile = str(self._parse_strict_str(args, "scan_profile", "general") or "general").strip().lower()
            zap_approach = str(self._parse_strict_str(args, "zap_approach", "autorun") or "autorun")
            zap_mode = str(self._parse_strict_str(args, "zap_mode", "passive") or "passive")
            zap_intensity = str(self._parse_strict_str(args, "zap_intensity", "intense") or "intense")
            if not host_arg:
                TargetAuthorizationGate.check_rate_limit()
                return self._attach_formal_papers(
                    {
                        "status": "skipped:no_live_target",
                        "ok": True,
                        "scan_profile": eff_profile,
                        "findings": [],
                        "dropped_count": 0,
                    },
                    reports_dir=str(validated_out),
                    scan_profile=eff_profile,
                    tool_name="run_money_toolkit_stage",
                )
            self._authorize_mcp_target(host_arg, port=None, use_tls=None, authorized=authorized)
            if not authorized:
                raise PermissionError("Explicit authorized=True is required for run_money_toolkit_stage.")
            mt_res = run_money_toolkit(
                target=host_arg,
                tools=tools_list,
                authorized=True,
                scan_profile=eff_profile,
                out_dir=Path(validated_out) / "money_toolkit",
                zap_approach=zap_approach,
                zap_mode=zap_mode,
                zap_intensity=zap_intensity,
            )
            return self._attach_formal_papers(
                mt_res,
                reports_dir=str(validated_out),
                scan_profile=eff_profile,
                tool_name="run_money_toolkit_stage",
            )

        elif name == "run_h2_race_probe":
            self._reject_shell_execution(args)
            from engine.h2_live_authz import H2SinglePacketRaceProber

            host_arg = self._parse_strict_str(args, "host", None, allow_empty=False)
            if not host_arg:
                raise ValueError("Parameter 'host' is required for run_h2_race_probe.")
            port_val = int(self._parse_strict_int(args, "port", 443, min_val=1, max_val=65535) or 443)
            use_tls = bool(self._parse_strict_bool(args, "use_tls", True))
            authorized = bool(self._parse_strict_bool(args, "authorized", False))
            clean_host, port_val, use_tls = self._authorize_mcp_target(
                host_arg,
                port=port_val,
                use_tls=use_tls,
                authorized=authorized,
            )
            if not authorized:
                raise PermissionError("Explicit authorized=True is required for run_h2_race_probe.")
            prober = H2SinglePacketRaceProber(
                host=clean_host,
                port=port_val,
                use_tls=use_tls,
                authorized=True,
            )
            h2_res = prober.run_single_packet_race_probe()
            return self._attach_formal_papers(
                h2_res,
                tool_name="run_h2_race_probe",
            )

        elif name == "run_harness2_security_audit":
            import tempfile as _tempfile

            from engine.harness2_engine import (
                RFCHUNT_AGENT_SURFACE,
                Harness2SecurityHarnessEngine,
                LeakFirewall,
            )
            from engine.scan_accuracy_gate import resolve_scan_profile

            self._reject_shell_execution(args)
            TargetAuthorizationGate.check_rate_limit()

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            raw_target = (
                self._parse_strict_str(args, "folder", None, allow_empty=False)
                or self._parse_strict_str(args, "repo_path", None, allow_empty=False)
                or self._parse_strict_str(args, "repo", None, allow_empty=False)
                or "."
            )
            target_path = self._validate_mcp_scan_path(
                raw_target,
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            if not os.path.isdir(target_path):
                raise ValueError(f"Target folder does not exist or is not a directory: {target_path}")

            raw_profile = self._parse_strict_str(args, "scan_profile", "general", allow_empty=False) or "general"
            eff_profile = resolve_scan_profile(raw_profile)

            mode = (self._parse_strict_str(args, "mode", "parallel", allow_empty=False) or "parallel").strip().lower()
            if mode not in {"parallel", "sequential"}:
                raise ValueError(f"Unsupported mode {mode!r}; expected 'parallel' or 'sequential'.")

            k = self._parse_strict_int(args, "k", 1, min_val=1, max_val=3)
            if k is None:
                k = 1
            dry_run = bool(self._parse_strict_bool(args, "dry_run", False))
            raw_domain = self._parse_strict_str(args, "domain", "auto", allow_empty=False) or "auto"
            sec_domain = (
                f"repo_security_{eff_profile}"
                if raw_domain == "auto"
                else LeakFirewall.scrub_text(raw_domain, replacement="redacted")
            )

            raw_runs_dir = (
                self._parse_strict_str(args, "runs_dir", "reports/harness2_security", allow_empty=False)
                or "reports/harness2_security"
            )
            validated_runs_dir = self._validate_mcp_output_dir(
                raw_runs_dir,
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            runs_base = self._resolve_reports_base(validated_runs_dir)

            folder_label = LeakFirewall.scrub_text(Path(target_path).name or "repository", replacement="redacted")
            task_id = f"MCP-{folder_label}-{eff_profile}"
            if dry_run:
                with _tempfile.TemporaryDirectory(prefix="rfchunt_h2_dryrun_") as tmp_runs:
                    sec_engine = Harness2SecurityHarnessEngine(
                        runs_root=tmp_runs,
                        surface=RFCHUNT_AGENT_SURFACE,
                        scan_profile=eff_profile,
                        target_folder=target_path,
                    )
                    res = sec_engine.run_mode(mode=mode, task_id=task_id, k=k, domain=sec_domain)
                    res_dict = res.to_dict()
            else:
                sec_engine = Harness2SecurityHarnessEngine(
                    runs_root=runs_base,
                    surface=RFCHUNT_AGENT_SURFACE,
                    scan_profile=eff_profile,
                    target_folder=target_path,
                )
                res = sec_engine.run_mode(mode=mode, task_id=task_id, k=k, domain=sec_domain)
                res_dict = res.to_dict()

            payload = {
                "ok": bool(res.ok),
                "engine": "Harness2SecurityHarnessEngine",
                "scan_profile": eff_profile,
                "hackerone_gates_applied": eff_profile == "hackerone",
                "dropped_count": 0,
                "zero_findings_dropped": True,
                "target_folder": target_path,
                "mode": res.mode,
                "k": res.k,
                "domain": res.domain,
                "dry_run": dry_run,
                "persisted": not dry_run,
                "runs_dir": str(runs_base),
                "adopted_label": res.adopted_label,
                "leak_firewall_clean": res.leak_firewall_clean,
                "library_dir": None if dry_run else res.library_dir,
                "ledger": res_dict.get("ledger"),
                "experience": res_dict.get("experience"),
                "result": {**res_dict, "library_dir": None if dry_run else res_dict.get("library_dir")},
            }
            return self._attach_formal_papers(
                payload,
                target_root=target_path,
                reports_dir=None if dry_run else str(runs_base),
                scan_profile=eff_profile,
                tool_name="run_harness2_security_audit",
            )

        elif name == "plan_dynamic_tool_routing":
            self._reject_shell_execution(args)
            from engine.dynamic_tool_router import plan_dynamic_tool_routing

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            raw_target = self._parse_strict_str(args, "target_path", "", allow_empty=True) or ""
            resolved_target = ""
            if raw_target.strip():
                resolved_target = self._validate_mcp_scan_path(
                    raw_target,
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                )

            program_handle = self._parse_strict_str(args, "program_handle", "", allow_empty=True) or ""
            policy_text = self._parse_strict_str(args, "policy_text", "", allow_empty=True) or ""
            latest_policy_version_at = (
                self._parse_strict_str(args, "latest_policy_version_at", "", allow_empty=True) or ""
            )
            gateway_required = bool(self._parse_strict_bool(args, "gateway_required", False))
            free_ram_gb = self._parse_strict_float(args, "free_ram_gb", None, min_val=0.0)
            cpu_busy_pct = self._parse_strict_float(args, "cpu_busy_pct", None, min_val=0.0, max_val=100.0)
            docker_running = self._parse_strict_bool(args, "docker_running", None)

            raw_scopes = args.get("structured_scopes")
            if raw_scopes is not None:
                if not isinstance(raw_scopes, list) or not all(isinstance(s, dict) for s in raw_scopes):
                    raise ValueError("Parameter 'structured_scopes' must be a list of objects.")

            raw_exclusions = args.get("scope_exclusions")
            if raw_exclusions is not None and not isinstance(raw_exclusions, list):
                raise ValueError("Parameter 'scope_exclusions' must be a list.")

            raw_allowlist = self._parse_strict_str(args, "allowlist_path", None, allow_empty=False)
            if raw_allowlist is not None:
                resolved_allowlist: Union[str, Path] = self._validate_mcp_scan_path(
                    raw_allowlist,
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                    allow_nonexistent=True,
                )
            else:
                resolved_allowlist = self.base_dir / "config" / "approved_live_hosts.json"

            return plan_dynamic_tool_routing(
                target_path=resolved_target,
                program_handle=program_handle,
                structured_scopes=raw_scopes,
                policy_text=policy_text,
                scope_exclusions=raw_exclusions,
                gateway_required=gateway_required,
                latest_policy_version_at=latest_policy_version_at,
                free_ram_gb=free_ram_gb,
                cpu_busy_pct=cpu_busy_pct,
                docker_running=docker_running,
                allowlist_path=resolved_allowlist,
            )

        elif name == "save_portal_drafts":
            self._reject_shell_execution(args)
            from engine.portal_draft_sync import save_portal_drafts_via_cdp

            if args.get("submit_approved_draft") is not None or (
                str(args.get("action") or "").strip().lower() == "submit_approved_draft"
            ):
                raise PermissionError(
                    "Draft-Only HITL Law: automated HackerOne submission via save_portal_drafts is strictly forbidden (draft_only_hitl_enforced)."
                )
            auto_submit = bool(self._parse_strict_bool(args, "auto_submit", False))
            confirm_submit = bool(self._parse_strict_bool(args, "confirm_submit", False))
            if auto_submit or confirm_submit:
                raise PermissionError(
                    "Draft-Only HITL Law: auto_submit and confirm_submit must be False in save_portal_drafts (draft_only_hitl_enforced)."
                )
            raw_max = self._parse_strict_int(args, "max_drafts", 0, min_val=0)
            max_drafts = 0 if raw_max is None else int(raw_max)
            raw_paths = args.get("staged_draft_paths")
            if raw_paths is not None and not isinstance(raw_paths, list):
                raise TypeError("staged_draft_paths must be a list of file paths.")
            reports_dir = self._parse_strict_str(args, "reports_dir", "reports") or "reports"
            cdp_url = self._parse_strict_str(args, "cdp_url", "http://127.0.0.1:9222") or "http://127.0.0.1:9222"
            include_api_intents = bool(self._parse_strict_bool(args, "include_api_intents", True))
            verify_in_portal = bool(self._parse_strict_bool(args, "verify_in_portal", True))
            dry_run = bool(self._parse_strict_bool(args, "dry_run", True))
            prog_handle = self._parse_strict_str(args, "program_handle", None, allow_empty=True) or None
            result = save_portal_drafts_via_cdp(
                program_handle=prog_handle,
                staged_draft_paths=list(raw_paths) if raw_paths is not None else None,
                reports_dir=reports_dir,
                cdp_url=cdp_url,
                include_api_intents=include_api_intents,
                max_drafts=max_drafts,
                verify_in_portal=verify_in_portal,
                dry_run=dry_run,
                auto_submit=False,
                confirm_submit=False,
            )
            if isinstance(result, dict):
                result.setdefault("draft_only_hitl_enforced", True)
                result.setdefault("submission_allowed", False)
                result.setdefault("auto_submit_forbidden", True)
            return self._attach_formal_papers(
                result,
                reports_dir=reports_dir,
                scan_profile="hackerone",
                tool_name="save_portal_drafts",
            )

        elif name == "build_program_scope_schema":
            self._reject_shell_execution(args)
            from engine.program_scope_schema import build_or_load_program_scope_schema, schema_cache_path

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            prog_handle = self._parse_strict_str(args, "program_handle", "", allow_empty=False) or ""
            prog_name = self._parse_strict_str(args, "program_name", "", allow_empty=True) or ""
            pol_text = self._parse_strict_str(args, "policy_text", "", allow_empty=True) or ""
            ps_html = self._parse_strict_str(args, "policy_scopes_html", "", allow_empty=True) or ""
            ps_path = self._parse_strict_str(args, "policy_scopes_path", "", allow_empty=True) or None
            if ps_path:
                ps_path = self._validate_mcp_scan_path(
                    ps_path,
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
            raw_scopes = args.get("structured_scopes")
            if raw_scopes is not None and not isinstance(raw_scopes, list):
                raise ValueError("Parameter 'structured_scopes' must be a list of scope objects.")
            raw_excls = args.get("scope_exclusions")
            if raw_excls is not None and not isinstance(raw_excls, list):
                raise ValueError("Parameter 'scope_exclusions' must be a list of exclusion objects.")
            raw_weak = args.get("weaknesses")
            if raw_weak is not None and not isinstance(raw_weak, list):
                raise ValueError("Parameter 'weaknesses' must be a list of weakness objects.")
            ext_urls = self._parse_str_list(args, "external_policy_urls", []) or []
            ext_docs = args.get("external_policy_docs")
            if ext_docs is not None and not isinstance(ext_docs, dict):
                raise ValueError("Parameter 'external_policy_docs' must be an object mapping URL -> text.")
            res_user = self._parse_strict_str(args, "researcher_username", "", allow_empty=True) or ""
            elig_path = self._parse_strict_str(args, "eligibility_db_path", "", allow_empty=True) or None
            if elig_path:
                elig_path = self._validate_mcp_scan_path(
                    elig_path,
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                    allow_nonexistent=True,
                )
            reports_dir = self._parse_strict_str(args, "reports_dir", "reports") or "reports"
            validated_reports = self._validate_mcp_output_dir(
                reports_dir,
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            reports_base = self._resolve_reports_base(validated_reports)
            allow_net = bool(self._parse_strict_bool(args, "allow_network", False))
            dry_run = bool(self._parse_strict_bool(args, "dry_run", True))
            persist = bool(self._parse_strict_bool(args, "persist", True))
            schema_obj = build_or_load_program_scope_schema(
                prog_handle,
                program_name=prog_name,
                policy_text=pol_text,
                structured_scopes=raw_scopes,
                scope_exclusions=raw_excls,
                weaknesses=raw_weak,
                policy_scopes_html=ps_html,
                policy_scopes_path=ps_path,
                external_policy_urls=ext_urls,
                external_policy_docs=ext_docs,
                eligibility_db_path=elig_path,
                researcher_username=res_user,
                reports_dir=reports_base,
                allow_network=allow_net and not dry_run,
                dry_run=dry_run,
                persist=persist and not dry_run,
            )
            cache_p = schema_cache_path(schema_obj.program_handle, reports_dir=reports_base)
            persisted = bool(persist and not dry_run and schema_obj.program_handle != "generic")
            return {
                "status": "dry_run_schema_parsed" if dry_run else "schema_parsed",
                "dry_run": dry_run,
                "schema_path": (
                    f"[dry-run] {cache_p}"
                    if dry_run and schema_obj.program_handle != "generic"
                    else (str(cache_p) if persisted else "")
                ),
                "schema_summary": schema_obj.to_summary_dict(),
                "schema": schema_obj.to_dict(),
                "dropped_count": 0,
            }

        elif name == "evaluate_program_scope_schema":
            self._reject_shell_execution(args)
            from engine.program_scope_schema import (
                PreTestTargetCheckResult,
                enforce_program_schema_before_testing,
                evaluate_finding_against_program_schema,
            )

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            prog_handle = self._parse_strict_str(args, "program_handle", "", allow_empty=False) or ""
            folder_val = (
                self._parse_strict_str(args, "folder", "", allow_empty=True)
                or self._parse_strict_str(args, "repo_path", "", allow_empty=True)
                or self._parse_strict_str(args, "repo", "", allow_empty=True)
                or ""
            )
            missing_explicit_folder = False
            if folder_val:
                folder_val = self._validate_mcp_scan_path(
                    folder_val,
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                    allow_nonexistent=True,
                )
                if not os.path.exists(folder_val):
                    missing_explicit_folder = True
            target_repo = self._parse_strict_str(args, "target_repo", "", allow_empty=True) or ""
            host_val = self._parse_strict_str(args, "host", "", allow_empty=True) or ""
            target_url = self._parse_strict_str(args, "target_url", "", allow_empty=True) or ""
            asset_ident = self._parse_strict_str(args, "asset_identifier", "", allow_empty=True) or ""
            mode_val = (self._parse_strict_str(args, "mode", "static") or "static").strip().lower()
            if mode_val not in ("static", "live"):
                raise ValueError("Parameter 'mode' must be 'static' or 'live'.")
            synced_latest = self._parse_strict_bool(args, "target_synced_to_latest", None)
            pol_text = self._parse_strict_str(args, "policy_text", "", allow_empty=True) or ""
            ps_html = self._parse_strict_str(args, "policy_scopes_html", "", allow_empty=True) or ""
            ps_path = self._parse_strict_str(args, "policy_scopes_path", "", allow_empty=True) or None
            if ps_path:
                ps_path = self._validate_mcp_scan_path(
                    ps_path,
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                )
            raw_scopes = args.get("structured_scopes")
            if raw_scopes is not None and not isinstance(raw_scopes, list):
                raise ValueError("Parameter 'structured_scopes' must be a list of scope objects.")
            raw_excls = args.get("scope_exclusions")
            if raw_excls is not None and not isinstance(raw_excls, list):
                raise ValueError("Parameter 'scope_exclusions' must be a list of exclusion objects.")
            raw_weak = args.get("weaknesses")
            if raw_weak is not None and not isinstance(raw_weak, list):
                raise ValueError("Parameter 'weaknesses' must be a list of weakness objects.")
            ext_urls = self._parse_str_list(args, "external_policy_urls", []) or []
            ext_docs = args.get("external_policy_docs")
            if ext_docs is not None and not isinstance(ext_docs, dict):
                raise ValueError("Parameter 'external_policy_docs' must be an object mapping URL -> text.")
            elig_path = self._parse_strict_str(args, "eligibility_db_path", "", allow_empty=True) or None
            if elig_path:
                elig_path = self._validate_mcp_scan_path(
                    elig_path,
                    workspace_root=explicit_ws_root,
                    allow_directory=False,
                    allow_nonexistent=True,
                )
            raw_findings = args.get("findings")
            if raw_findings is not None and not isinstance(raw_findings, list):
                raise ValueError("Parameter 'findings' must be a list of finding objects.")
            reports_dir = self._parse_strict_str(args, "reports_dir", "reports") or "reports"
            validated_reports = self._validate_mcp_output_dir(
                reports_dir,
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            reports_base = self._resolve_reports_base(validated_reports)
            dry_run = bool(self._parse_strict_bool(args, "dry_run", True))

            schema_obj, pre_check = enforce_program_schema_before_testing(
                prog_handle,
                target_repo=target_repo,
                repo_path=(folder_val if folder_val and not missing_explicit_folder else None),
                target_url=target_url,
                host=host_val,
                asset_identifier=asset_ident,
                mode=mode_val,
                target_synced_to_latest=synced_latest,
                policy_text=pol_text,
                structured_scopes=raw_scopes,
                scope_exclusions=raw_excls,
                weaknesses=raw_weak,
                policy_scopes_html=ps_html,
                policy_scopes_path=ps_path,
                external_policy_urls=ext_urls,
                external_policy_docs=ext_docs,
                eligibility_db_path=elig_path,
                reports_dir=reports_base,
                allow_network=False,
                dry_run=dry_run,
                persist=not dry_run,
            )
            if missing_explicit_folder and pre_check.allowed:
                pre_check = PreTestTargetCheckResult(
                    allowed=False,
                    status="blocked_missing_target_path",
                    program_handle=schema_obj.program_handle,
                    schema_parsed=True,
                    schema_sha256=schema_obj.schema_sha256,
                    violated_rules=["target_path_not_found"],
                    rationale=f"Explicit target path does not exist: {folder_val}",
                )
            f_verdicts: List[Dict[str, Any]] = []
            for f_item in raw_findings or ():
                if isinstance(f_item, dict):
                    fv = evaluate_finding_against_program_schema(schema_obj, f_item)
                    f_verdicts.append(
                        {
                            "rule_id": f_item.get("rule_id"),
                            "title": f_item.get("title"),
                            **fv.to_dict(),
                        }
                    )
            return {
                "status": "evaluated",
                "dry_run": dry_run,
                "schema_summary": schema_obj.to_summary_dict(),
                "pre_test_check": pre_check.to_dict(),
                "finding_verdicts": f_verdicts,
                "dropped_count": 0,
            }

        elif name == "train_acdso_bounty_ml":
            self._reject_shell_execution(args)
            from engine.acdso_bounty_ml import train_and_save_bounty_ml_model

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            reports_dir = self._parse_strict_str(args, "reports_dir", "reports") or "reports"
            validated_reports = self._validate_mcp_output_dir(
                reports_dir,
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            reports_base = self._resolve_reports_base(validated_reports)
            acdso_src = self._parse_strict_str(args, "acdso_src_path", "", allow_empty=True) or None
            run_bm = bool(self._parse_strict_bool(args, "run_benchmark", True))
            dry_run = bool(self._parse_strict_bool(args, "dry_run", True))
            return train_and_save_bounty_ml_model(
                model_path=reports_base / "ml_models" / "acdso_bounty_ensemble.pkl",
                card_path=reports_base / "ml_models" / "acdso_bounty_model_card.json",
                acdso_src_path=acdso_src,
                dry_run=dry_run,
                run_benchmark=run_bm,
            )

        elif name == "triage_bounty_drafts_ml":
            self._reject_shell_execution(args)
            from engine.bounty_money_engine import triage_draft_portfolio

            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            raw_drafts = args.get("drafts")
            drafts_list: List[Dict[str, Any]] = []
            if isinstance(raw_drafts, list):
                drafts_list = [dict(x) for x in raw_drafts if isinstance(x, dict)]
            dp_str = self._parse_strict_str(args, "drafts_path", "", allow_empty=True) or ""
            if dp_str:
                dp_val = self._validate_mcp_scan_path(dp_str, workspace_root=explicit_ws_root, allow_directory=False)
                loaded = json.loads(Path(dp_val).read_text(encoding="utf-8", errors="replace"))
                if isinstance(loaded, list):
                    drafts_list.extend(dict(x) for x in loaded if isinstance(x, dict))
                elif isinstance(loaded, dict):
                    arr = loaded.get("drafts") or loaded.get("candidates") or []
                    drafts_list.extend(dict(x) for x in arr if isinstance(x, dict))
            cash_only = bool(self._parse_strict_bool(args, "cash_only", True))
            max_slots = int(self._parse_strict_int(args, "max_slots", 3, min_val=1, max_val=20) or 3)
            max_per_repo = int(self._parse_strict_int(args, "max_per_repo", 1, min_val=1, max_val=5) or 1)
            check_up = bool(self._parse_strict_bool(args, "check_upstream_online", False))
            dry_run = bool(self._parse_strict_bool(args, "dry_run", True))
            return triage_draft_portfolio(
                drafts_list,
                cash_only=cash_only,
                max_slots=max_slots,
                max_per_repo=max_per_repo,
                check_upstream_online=check_up and not dry_run,
                dry_run=dry_run,
            )

        elif name == "run_bounty_money_pipeline":
            self._reject_shell_execution(args)
            from engine.bounty_money_engine import BountyMoneyEngine, select_paid_cash_targets
            from engine.portal_draft_sync import _enforce_draft_only_hitl

            _enforce_draft_only_hitl(
                auto_submit=args.get("auto_submit", False),
                confirm_submit=args.get("confirm_submit", False),
                kwargs=args,
            )
            explicit_ws_root = self._resolve_mcp_workspace_root(args)
            reports_dir = self._parse_strict_str(args, "reports_dir", "reports") or "reports"
            validated_reports = self._validate_mcp_output_dir(
                reports_dir,
                workspace_root=explicit_ws_root,
                enforce_explicit_ws=self._has_explicit_output_confinement(args),
            )
            reports_base = self._resolve_reports_base(validated_reports)
            raw_cands = args.get("candidates")
            cand_list: List[Dict[str, Any]] = [dict(x) for x in raw_cands if isinstance(x, dict)] if isinstance(raw_cands, list) else []
            cp_str = self._parse_strict_str(args, "candidates_path", "", allow_empty=True) or ""
            if cp_str:
                cp_val = self._validate_mcp_scan_path(cp_str, workspace_root=explicit_ws_root, allow_directory=False)
                loaded = json.loads(Path(cp_val).read_text(encoding="utf-8", errors="replace"))
                if isinstance(loaded, list):
                    cand_list.extend(dict(x) for x in loaded if isinstance(x, dict))
                elif isinstance(loaded, dict):
                    arr = loaded.get("drafts") or loaded.get("candidates") or []
                    cand_list.extend(dict(x) for x in arr if isinstance(x, dict))
            cash_only = bool(self._parse_strict_bool(args, "cash_only", True))
            retrain_ml = bool(self._parse_strict_bool(args, "retrain_ml", False))
            save_local = bool(self._parse_strict_bool(args, "save_local", True))
            push_portal = bool(self._parse_strict_bool(args, "push_portal_drafts", False))
            cdp_url = self._parse_strict_str(args, "cdp_url", "http://127.0.0.1:9222") or "http://127.0.0.1:9222"
            max_slots = int(self._parse_strict_int(args, "max_slots", 3, min_val=1, max_val=20) or 3)
            max_per_repo = int(self._parse_strict_int(args, "max_per_repo", 1, min_val=1, max_val=5) or 1)
            min_ev_usd = float(self._parse_strict_float(args, "min_ev_usd", 150.0) or 150.0)
            dry_run = bool(self._parse_strict_bool(args, "dry_run", True))

            engine = BountyMoneyEngine(
                reports_dir=reports_base,
                cash_only=cash_only,
                min_ev_usd=min_ev_usd,
                max_slots=max_slots,
                max_per_repo=max_per_repo,
            )
            if not cand_list:
                ens, card = engine.ensure_ml_model(retrain=retrain_ml, dry_run=dry_run)
                return {
                    "status": "dry_run_targets_ready" if dry_run else "targets_and_model_ready",
                    "dry_run": dry_run,
                    "ml_backend": ens.backend_label,
                    "cash_targets": select_paid_cash_targets(cash_only=cash_only),
                    "draft_only_hitl_enforced": True,
                    "submission_allowed": False,
                    "auto_submit_forbidden": True,
                    "dropped_count": 0,
                }
            return engine.process_candidates_save_and_push(
                cand_list,
                retrain_ml=retrain_ml,
                save_local=save_local,
                push_portal_drafts=push_portal,
                cdp_url=cdp_url,
                enforce_lean4_gate=True,
                dry_run=dry_run,
                auto_submit=False,
                confirm_submit=False,
            )

        raise ValueError(f"Unknown tool: {name}")

    def _build_autohunt_config(
        self,
        args: Dict[str, Any],
        *,
        daemon_mode: bool = False,
    ) -> Tuple[Any, str]:
        """Builds a validated Autonomous24x7Config shared by sync cycle & background daemon MCP tools."""
        from pathlib import Path as _Path
        from engine.autonomous_24x7_hunter import (
            Autonomous24x7Config,
            VALID_DELIVERY_MODES,
            VALID_SUBMISSION_MODES,
        )
        from engine.hackerone_porter import is_cool_off_env_enabled

        folder_arg = self._parse_strict_str(args, "folder", None, allow_empty=True)
        repo_arg = self._parse_strict_str(args, "repo", None, allow_empty=True) or folder_arg
        local_repos: List[str] = []
        if repo_arg:
            if "," in repo_arg and not os.path.exists(repo_arg):
                local_repos = [os.path.abspath(p.strip()) for p in repo_arg.split(",") if p.strip()]
            else:
                local_repos = [os.path.abspath(repo_arg)]
        targets_dir_arg = self._parse_strict_str(args, "targets_dir", None, allow_empty=True) or None
        targets_dir = os.path.abspath(targets_dir_arg) if targets_dir_arg else None
        programs = self._parse_str_list(args, "programs", None) or []
        har_watch_dir = self._parse_strict_str(args, "har_watch_dir", None, allow_empty=True) or None
        har_path = self._parse_strict_str(args, "har_path", None, allow_empty=True) or None
        kitesurf_cdp = self._parse_strict_str(args, "kitesurf_cdp", None, allow_empty=True) or None
        proxy_target = self._parse_strict_str(args, "proxy_target", None, allow_empty=True) or None
        target_urls = self._parse_str_list(args, "target_urls", None) or []
        authorized = bool(self._parse_strict_bool(args, "authorized", False))
        enable_rea = bool(self._parse_strict_bool(args, "enable_rea", True))
        enable_har_llm = bool(self._parse_strict_bool(args, "enable_har_llm", True))
        enable_deep_audit = bool(self._parse_strict_bool(args, "enable_deep_audit", True))
        enable_ensemble = bool(self._parse_strict_bool(args, "enable_ensemble", True))
        enable_all_ensemble = bool(self._parse_strict_bool(args, "enable_all_ensemble", False))
        adaptive_project_flags = bool(self._parse_strict_bool(args, "adaptive_project_flags", True))
        enable_poe_local_fallback = bool(self._parse_strict_bool(args, "enable_poe_local_fallback", True))
        auto_clone_targets = bool(self._parse_strict_bool(args, "auto_clone_targets", False))
        use_api = bool(self._parse_strict_bool(args, "use_api", False))
        raw_local_cap = self._parse_strict_int(args, "max_local_drafts_per_cycle", 50, min_val=1, max_val=500)
        max_local_drafts_per_cycle = 50 if raw_local_cap is None else int(raw_local_cap)
        raw_total_cap = self._parse_strict_int(args, "max_total_local_drafts", 0, min_val=0, max_val=1000)
        max_total_local_drafts = 0 if raw_total_cap is None else int(raw_total_cap)
        default_email_sync = 3600.0 if daemon_mode else 0.0
        raw_email_sync = self._parse_strict_float(args, "email_rule_sync_interval_sec", default_email_sync, min_val=0.0)
        email_rule_sync_interval_sec = default_email_sync if raw_email_sync is None else float(raw_email_sync)
        signal_rebuild_mode = bool(self._parse_strict_bool(args, "signal_rebuild_mode", False))
        auto_discover_unblocked_programs = bool(
            self._parse_strict_bool(args, "auto_discover_unblocked_programs", False) or signal_rebuild_mode
        )
        elig_db_arg = self._parse_strict_str(args, "eligibility_db_path", None, allow_empty=True) or None
        eligibility_db_path = os.path.abspath(elig_db_arg) if elig_db_arg else None
        researcher_signal = self._parse_strict_float(args, "researcher_signal", None)
        raw_reprobe_sec = self._parse_strict_float(args, "signal_block_reprobe_sec", 3600.0, min_val=0.0)
        signal_block_reprobe_sec = 3600.0 if raw_reprobe_sec is None else float(raw_reprobe_sec)
        auto_unblock_on_rl_triage = bool(self._parse_strict_bool(args, "auto_unblock_on_rl_triage", True))
        raw_fb_progs = args.get("fallback_programs")
        fallback_programs: List[str] = []
        if isinstance(raw_fb_progs, str):
            fallback_programs = [p.strip() for p in raw_fb_progs.split(",") if p.strip()]
        elif isinstance(raw_fb_progs, list):
            fallback_programs = [str(p).strip() for p in raw_fb_progs if str(p).strip()]
        intelligent_continuation = bool(self._parse_strict_bool(args, "intelligent_continuation", True))
        git_pull_targets = bool(self._parse_strict_bool(args, "git_pull_targets", True))
        if daemon_mode:
            git_pull_targets = True
        raw_unchanged_cd = self._parse_strict_float(args, "unchanged_repo_cooldown_sec", 3600.0, min_val=0.0)
        unchanged_repo_cooldown_sec = 3600.0 if raw_unchanged_cd is None else float(raw_unchanged_cd)
        raw_burst_sec = self._parse_strict_float(args, "burst_interval_sec", 5.0, min_val=0.0)
        burst_interval_sec = 5.0 if raw_burst_sec is None else float(raw_burst_sec)
        raw_max_idle = self._parse_strict_float(args, "max_idle_interval_sec", 1800.0, min_val=0.0)
        max_idle_interval_sec = 1800.0 if raw_max_idle is None else float(raw_max_idle)
        default_interval = 300.0 if daemon_mode else 0.0
        raw_cycle_int = self._parse_strict_float(args, "cycle_interval_sec", default_interval, min_val=0.0)
        cycle_interval_sec = default_interval if raw_cycle_int is None else float(raw_cycle_int)
        violation_cooldown_sec = (
            None
            if args.get("violation_cooldown_sec") is None
            else float(self._parse_strict_float(args, "violation_cooldown_sec", 0.0, min_val=0.0) or 0.0)
        )
        auto_resume_after_violation_cooldown = bool(
            self._parse_strict_bool(args, "auto_resume_after_violation_cooldown", True)
        )
        violation_breaker_threshold = int(
            self._parse_strict_int(args, "violation_breaker_threshold", 3, min_val=1, max_val=20) or 3
        )
        # Unconditional code-level Draft-Only HITL Law: force draft_only and pre_authorized_submit=False
        # regardless of arguments or environment variables.
        sub_mode = "draft_only"
        scan_profile_arg = (self._parse_strict_str(args, "scan_profile", "hackerone") or "hackerone").strip().lower()
        if scan_profile_arg not in ("general", "hackerone"):
            scan_profile_arg = "hackerone"
        pre_auth = False
        delivery_mode = (self._parse_strict_str(args, "delivery_mode", "api") or "api").strip().lower()
        if delivery_mode not in VALID_DELIVERY_MODES:
            raise ValueError(f"Parameter 'delivery_mode' must be one of {list(VALID_DELIVERY_MODES)}.")
        cool_off = bool(self._parse_strict_bool(args, "cool_off_mode", False)) or is_cool_off_env_enabled()
        if daemon_mode:
            raw_mc = self._parse_strict_int(args, "max_cycles", 0, min_val=0)
            max_cycles = 0 if raw_mc is None else int(raw_mc)
            dry_run = bool(self._parse_strict_bool(args, "dry_run", False))
        else:
            max_cycles = int(self._parse_strict_int(args, "max_cycles", 1, min_val=1, max_val=10) or 1)
            dry_run = bool(self._parse_strict_bool(args, "dry_run", True))
        raw_cd = self._parse_strict_float(args, "submit_cooldown_sec", 86400.0, min_val=0.0)
        submit_cooldown_sec = 86400.0 if raw_cd is None else float(raw_cd)
        max_sub_24h = int(self._parse_strict_int(args, "max_submissions_per_24h", 1, min_val=1, max_val=20) or 1)
        mem_tier = self._parse_strict_str(args, "memory_tier", "auto") or "auto"
        unload_pol = self._parse_strict_str(args, "ollama_unload_policy", "auto") or "auto"
        swarm_mode = bool(self._parse_strict_bool(args, "swarm_mode", False))
        raw_sw = self._parse_strict_int(args, "swarm_workers", 0, min_val=0, max_val=8)
        swarm_workers = 0 if raw_sw is None else int(raw_sw)
        swarm_cfg_arg = self._parse_strict_str(args, "swarm_dispatch_config", None, allow_empty=True) or None
        swarm_dispatch_config = os.path.abspath(swarm_cfg_arg) if swarm_cfg_arg else None
        if swarm_workers > 0 or swarm_dispatch_config:
            swarm_mode = True
        swarm_board_enabled = bool(self._parse_strict_bool(args, "swarm_board_enabled", True))
        raw_hb = self._parse_strict_float(args, "heartbeat_interval_sec", 30.0, min_val=0.0)
        heartbeat_interval_sec = 30.0 if raw_hb is None else float(raw_hb)
        eager_drafts = bool(self._parse_strict_bool(args, "eager_drafts", True))
        stage_unresolved_local_drafts = bool(self._parse_strict_bool(args, "stage_unresolved_local_drafts", True))
        enable_auto_triage = bool(self._parse_strict_bool(args, "enable_auto_triage", True))
        archive_triaged_fp_drafts = bool(self._parse_strict_bool(args, "archive_triaged_fp_drafts", True))
        deep_semantic_mode = bool(self._parse_strict_bool(args, "deep_semantic_mode", False))
        fast_race_mode = bool(
            self._parse_strict_bool(args, "fast_race_mode", not (enable_all_ensemble or deep_semantic_mode))
        )
        if enable_all_ensemble or deep_semantic_mode:
            fast_race_mode = False
            enable_ensemble = True
        default_never_stop = bool(daemon_mode and enable_all_ensemble and max_cycles == 0)
        never_stop = bool(self._parse_strict_bool(args, "never_stop", default_never_stop))
        post_immediately_mid_cycle = bool(self._parse_strict_bool(args, "post_immediately_mid_cycle", True))
        out_dir = self._parse_strict_str(args, "output_dir", "reports") or "reports"

        out_base = self._resolve_reports_base(out_dir)
        norm_out = str(out_base.resolve(strict=False))
        cfg = Autonomous24x7Config(
            output_dir=str(out_base / "autonomous_24x7"),
            hackerone_output_dir=str(out_base / "hackerone"),
            programs=programs,
            fallback_programs=fallback_programs,
            signal_rebuild_mode=signal_rebuild_mode,
            auto_discover_unblocked_programs=auto_discover_unblocked_programs,
            eligibility_db_path=eligibility_db_path,
            researcher_signal=researcher_signal,
            signal_block_reprobe_sec=signal_block_reprobe_sec,
            auto_unblock_on_rl_triage=auto_unblock_on_rl_triage,
            auto_clone_targets=auto_clone_targets,
            use_api=use_api,
            max_local_drafts_per_cycle=max_local_drafts_per_cycle,
            max_total_local_drafts=max_total_local_drafts,
            email_rule_sync_interval_sec=email_rule_sync_interval_sec,
            local_repos=local_repos,
            targets_dir=targets_dir,
            har_watch_dir=har_watch_dir,
            har_files=[har_path] if har_path else [],
            kitesurf_cdp=kitesurf_cdp,
            proxy_target=proxy_target,
            target_urls=target_urls,
            authorized=authorized,
            enable_rea=enable_rea,
            enable_har_llm=enable_har_llm,
            enable_ensemble=enable_ensemble,
            enable_deep_audit=enable_deep_audit,
            enable_poe_local_fallback=enable_poe_local_fallback,
            adaptive_project_flags=adaptive_project_flags,
            force_adaptive_in_fast_mode=bool(enable_all_ensemble and adaptive_project_flags),
            intelligent_continuation=intelligent_continuation,
            git_pull_targets=git_pull_targets,
            unchanged_repo_cooldown_sec=unchanged_repo_cooldown_sec,
            burst_interval_sec=burst_interval_sec,
            max_idle_interval_sec=max_idle_interval_sec,
            force_ollama=True,
            scan_profile=scan_profile_arg,
            cool_off_mode=cool_off,
            submission_mode=sub_mode,
            pre_authorized_submit=pre_auth,
            delivery_mode=delivery_mode,
            eager_drafts=eager_drafts,
            stage_unresolved_local_drafts=stage_unresolved_local_drafts,
            enable_auto_triage=enable_auto_triage,
            archive_triaged_fp_drafts=archive_triaged_fp_drafts,
            fast_race_mode=fast_race_mode,
            post_immediately_mid_cycle=post_immediately_mid_cycle,
            max_cycles=max_cycles,
            never_stop=never_stop,
            cycle_interval_sec=cycle_interval_sec,
            submit_cooldown_sec=submit_cooldown_sec,
            violation_cooldown_sec=violation_cooldown_sec,
            auto_resume_after_violation_cooldown=auto_resume_after_violation_cooldown,
            violation_breaker_threshold=violation_breaker_threshold,
            max_submissions_per_24h=max_sub_24h,
            memory_tier=mem_tier,
            ollama_unload_policy=unload_pol,
            verbose_progress=True,
            progress_to_stderr=True,
            heartbeat_interval_sec=heartbeat_interval_sec,
            swarm_mode=swarm_mode,
            swarm_workers=swarm_workers,
            swarm_dispatch_config=swarm_dispatch_config,
            swarm_board_enabled=swarm_board_enabled,
            dry_run=dry_run,
        )
        return cfg, norm_out

    @staticmethod
    def _resolve_reports_base(out_dir: str) -> Any:
        """Anchors relative `output_dir` (e.g. 'reports') to the RFCHunt repo root instead of the IDE host CWD."""
        from pathlib import Path as _Path

        raw_p = _Path(str(out_dir or "reports"))
        if raw_p.is_absolute():
            return raw_p
        repo_root = _Path(__file__).resolve().parent
        return (repo_root / raw_p).resolve(strict=False)

    def run_stdio(self) -> None:
        """Runs the JSON-RPC stdio event loop."""
        real_stdout = sys.stdout
        sys.stderr.write("[+] HTTP Terminator MCP Server listening on stdio...\n")
        sys.stderr.flush()

        # Route any stray print() output (including background --autohunt daemon threads)
        # to stderr while JSON-RPC frames write exclusively to real_stdout.
        with _suppress_stdout_to_stderr():
            for line in sys.stdin:
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    request = json.loads(line_str)
                    response = self.handle_request(request)
                    if response:
                        real_stdout.write(json.dumps(response) + "\n")
                        real_stdout.flush()
                except Exception as e:
                    err_resp = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {e}"},
                    }
                    real_stdout.write(json.dumps(err_resp) + "\n")
                    real_stdout.flush()


class MCPHttpServer:
    """
    Remote MCP Server exposing `TerminatorMCPServer` over BOTH transports supported
    by BaaRai/ARTEX's remote MCP client (`mcphttp`):
    1. Streamable HTTP: `POST /http` (JSON-RPC 2.0 request/response or batch) & `DELETE /http`
    2. Legacy SSE: `GET /sse` (establishes SSE stream and announces `/message?sessionId=<sid>`
       pinned strictly to the configured origin) + `POST /message?sessionId=<sid>`
    3. Health probe: `GET /health`

    Binds to `127.0.0.1` by default and optionally enforces `Authorization: Bearer <token>`.
    """

    def __init__(
        self,
        mcp_server: TerminatorMCPServer,
        host: str = "127.0.0.1",
        port: int = 8790,
        bearer_token: Optional[str] = None,
    ):
        self.mcp_server = mcp_server
        self.host = host or "127.0.0.1"
        self.port = int(port)
        self.bearer_token = bearer_token if bearer_token is not None else os.environ.get("RFCHUNT_MCP_TOKEN")
        self._sessions: Dict[str, "queue.Queue[Optional[str]]"] = {}
        self._sessions_lock = threading.Lock()
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    def _check_auth(self, auth_header: Optional[str]) -> bool:
        if self.bearer_token is None:
            return True
        if not self.bearer_token:
            return False
        if not auth_header or not auth_header.startswith("Bearer "):
            return False
        provided = auth_header[7:].strip()
        return hmac.compare_digest(provided, self.bearer_token)

    def _check_origin(self, origin_header: Optional[str]) -> bool:
        if not origin_header:
            return True
        try:
            parsed = urlparse(origin_header)
            ohost = (parsed.hostname or "").strip("[] ").lower()
        except Exception:
            return False
        if not ohost:
            return False
        allowed = {"127.0.0.1", "localhost", "::1", self.host.strip("[] ").lower()}
        return ohost in allowed

    def _create_session(self) -> Tuple[str, "queue.Queue[Optional[str]]"]:
        sid = secrets.token_hex(16)
        q: "queue.Queue[Optional[str]]" = queue.Queue()
        with self._sessions_lock:
            self._sessions[sid] = q
        return sid, q

    def _remove_session(self, sid: str) -> None:
        with self._sessions_lock:
            self._sessions.pop(sid, None)

    def _push_session_event(self, sid: str, event_name: str, payload: Any) -> bool:
        with self._sessions_lock:
            q = self._sessions.get(sid)
        if q is None:
            return False
        data_str = payload if isinstance(payload, str) else json.dumps(payload)
        q.put(f"event: {event_name}\ndata: {data_str}\n\n")
        return True

    def _build_handler(self):
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, body: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                has_conn_hdr = False
                if extra_headers:
                    for k, v in extra_headers.items():
                        if str(k).lower() == "connection":
                            has_conn_hdr = True
                        self.send_header(k, v)
                if self.close_connection and not has_conn_hdr:
                    self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def _drain_request_body(self, max_bytes: int = 10 * 1024 * 1024) -> bool:
                te_vals = self.headers.get_all("Transfer-Encoding", [])
                if te_vals:
                    return False
                cl_vals = self.headers.get_all("Content-Length", [])
                if not cl_vals:
                    return True
                if len(cl_vals) > 1:
                    return False
                raw_s = str(cl_vals[0]).strip()
                if not (raw_s.isascii() and raw_s.isdigit()):
                    return False
                length = int(raw_s)
                if length < 0 or length > max_bytes:
                    return False
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 65536))
                    if not chunk:
                        return False
                    remaining -= len(chunk)
                return True

            def _send_error_drained(self, status: int, body: Any) -> None:
                drained = self._drain_request_body()
                extra = None
                if not drained:
                    self.close_connection = True
                    extra = {"Connection": "close"}
                self._send_json(status, body, extra_headers=extra)

            def _require_auth(self) -> bool:
                if not parent._check_origin(self.headers.get("Origin")):
                    self._send_error_drained(403, {"error": "Forbidden Origin header (MCP DNS-rebinding / CSRF guard)"})
                    return False
                if not parent._check_auth(self.headers.get("Authorization")):
                    self._send_error_drained(401, {"error": "Unauthorized: invalid or missing Bearer token"})
                    return False
                return True

            def _read_chunked_body(self, max_bytes: int = 2 * 1024 * 1024) -> Tuple[Optional[bytes], Optional[str]]:
                buf = bytearray()
                max_line = 4096
                max_chunks = 4096
                for _ in range(max_chunks):
                    line = self.rfile.readline(max_line + 1)
                    if not line or len(line) > max_line or not line.endswith(b"\r\n"):
                        self.close_connection = True
                        return None, "Malformed chunked header"
                    size_tok = line[:-2].split(b";", 1)[0]
                    if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", size_tok):
                        self.close_connection = True
                        return None, "Malformed chunked size"
                    chunk_size = int(size_tok, 16)
                    if chunk_size == 0:
                        for _ in range(64):
                            tline = self.rfile.readline(max_line + 1)
                            if not tline or len(tline) > max_line or not tline.endswith(b"\r\n"):
                                self.close_connection = True
                                return None, "Malformed chunked trailer"
                            if tline == b"\r\n":
                                return bytes(buf), None
                        self.close_connection = True
                        return None, "Too many chunked trailers"
                    if len(buf) + chunk_size > max_bytes:
                        self.close_connection = True
                        return None, "Payload exceeds 2 MiB limit"
                    rem = chunk_size
                    while rem > 0:
                        part = self.rfile.read(rem)
                        if not part:
                            self.close_connection = True
                            return None, "Truncated chunked body"
                        buf.extend(part)
                        rem -= len(part)
                    crlf = self.rfile.read(2)
                    if crlf != b"\r\n":
                        self.close_connection = True
                        return None, "Malformed chunk terminator"
                self.close_connection = True
                return None, "Too many chunks"

            def _read_json_body(self) -> Tuple[Optional[Any], Optional[str]]:
                te_vals = self.headers.get_all("Transfer-Encoding", [])
                cl_vals = self.headers.get_all("Content-Length", [])
                if te_vals:
                    if cl_vals:
                        self.close_connection = True
                        return None, "Conflicting Content-Length and Transfer-Encoding headers"
                    te_tokens = [tok.strip().lower() for hdr in te_vals for tok in str(hdr).split(",") if tok.strip()]
                    if te_tokens != ["chunked"]:
                        self.close_connection = True
                        return None, "Unsupported Transfer-Encoding"
                    raw, c_err = self._read_chunked_body(max_bytes=2 * 1024 * 1024)
                    if c_err is not None or raw is None:
                        return None, c_err or "Malformed chunked body"
                else:
                    if len(cl_vals) > 1:
                        self.close_connection = True
                        return None, "Duplicate Content-Length"
                    length = 0
                    if cl_vals:
                        raw_s = str(cl_vals[0]).strip()
                        if not (raw_s.isascii() and raw_s.isdigit()):
                            self.close_connection = True
                            return None, "Invalid Content-Length"
                        length = int(raw_s)
                    if length > 2 * 1024 * 1024:
                        self.close_connection = True
                        return None, "Payload exceeds 2 MiB limit"
                    raw = b""
                    if length > 0:
                        chunks = bytearray()
                        rem = length
                        while rem > 0:
                            part = self.rfile.read(rem)
                            if not part:
                                self.close_connection = True
                                return None, "Truncated JSON body"
                            chunks.extend(part)
                            rem -= len(part)
                        raw = bytes(chunks)
                if not raw:
                    return None, "Empty JSON body"
                try:
                    return json.loads(raw.decode("utf-8")), None
                except Exception as exc:
                    return None, f"Invalid JSON: {exc}"

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path == "/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "server": "http-terminator-mcp",
                            "transports": ["http", "sse"],
                            "endpoints": {"streamable_http": "/http", "legacy_sse": "/sse", "legacy_message": "/message"},
                        },
                    )
                    return

                if not self._require_auth():
                    return

                if parsed.path == "/sse":
                    sid, q = parent._create_session()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "keep-alive")
                    self.send_header("X-Accel-Buffering", "no")
                    self.end_headers()
                    # Pin legacy SSE message endpoint strictly to relative path on configured origin
                    endpoint_frame = f"event: endpoint\ndata: /message?sessionId={sid}\n\n".encode("utf-8")
                    try:
                        self.wfile.write(endpoint_frame)
                        self.wfile.flush()
                        while not parent._stop_event.is_set():
                            try:
                                msg = q.get(timeout=0.5)
                            except queue.Empty:
                                continue
                            if msg is None:
                                break
                            self.wfile.write(msg.encode("utf-8"))
                            self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
                    finally:
                        parent._remove_session(sid)
                    return

                self._send_json(404, {"error": f"Not found: {parsed.path}"})

            def do_POST(self) -> None:
                if not self._require_auth():
                    return
                parsed = urlparse(self.path)

                # Streamable HTTP MCP transport (`POST /http` or `POST /mcp`)
                if parsed.path in ("/http", "/mcp"):
                    payload, err = self._read_json_body()
                    if err:
                        extra = {"Connection": "close"} if self.close_connection else None
                        self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": err}}, extra_headers=extra)
                        return

                    if isinstance(payload, list):
                        if len(payload) == 0:
                            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
                            return
                        responses = []
                        for req in payload:
                            if isinstance(req, dict):
                                r = parent.mcp_server.handle_request(req)
                                if r:
                                    responses.append(r)
                            else:
                                responses.append({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
                        result_obj: Any = responses
                    elif isinstance(payload, dict):
                        result_obj = parent.mcp_server.handle_request(payload)
                    else:
                        self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
                        return

                    accept = (self.headers.get("Accept") or "").lower()
                    if "text/event-stream" in accept and "application/json" not in accept:
                        frame = f"event: message\ndata: {json.dumps(result_obj)}\n\n".encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream")
                        self.send_header("Content-Length", str(len(frame)))
                        if self.close_connection:
                            self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(frame)
                        return

                    if not result_obj:
                        self.send_response(202)
                        self.send_header("Content-Length", "0")
                        if self.close_connection:
                            self.send_header("Connection", "close")
                        self.end_headers()
                        return

                    self._send_json(200, result_obj, extra_headers={"Mcp-Session-Id": self.headers.get("Mcp-Session-Id") or secrets.token_hex(8)})
                    return

                # Legacy SSE message endpoint (`POST /message?sessionId=...`)
                if parsed.path == "/message":
                    qs = parse_qs(parsed.query)
                    sid = (qs.get("sessionId") or [""])[0].strip()
                    if not sid:
                        self._send_error_drained(400, {"error": "Missing sessionId query parameter"})
                        return
                    with parent._sessions_lock:
                        has_session = sid in parent._sessions
                    if not has_session:
                        self._send_error_drained(404, {"error": f"Unknown or closed SSE session: {sid}"})
                        return
                    payload, err = self._read_json_body()
                    if err or not isinstance(payload, dict):
                        extra = {"Connection": "close"} if self.close_connection else None
                        self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": err or "Invalid request"}}, extra_headers=extra)
                        return
                    resp = parent.mcp_server.handle_request(payload)
                    if resp:
                        delivered = parent._push_session_event(sid, "message", resp)
                        if not delivered:
                            self._send_json(404, {"error": f"Unknown or closed SSE session: {sid}"})
                            return
                    self._send_json(202, {"status": "accepted", "sessionId": sid})
                    return

                self._send_error_drained(404, {"error": f"Not found: {parsed.path}"})

            def do_DELETE(self) -> None:
                if not self._require_auth():
                    return
                parsed = urlparse(self.path)
                if parsed.path in ("/http", "/mcp"):
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_json(404, {"error": f"Not found: {parsed.path}"})

        return _Handler

    def start(self) -> Tuple[str, int]:
        """Starts the HTTP/SSE MCP server in a background daemon thread."""
        self._stop_event.clear()
        self._httpd = ThreadingHTTPServer((self.host, self.port), self._build_handler())
        self._httpd.daemon_threads = True
        actual_host, actual_port = self._httpd.server_address[:2]
        self.port = int(actual_port)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return str(actual_host), self.port

    def serve_forever(self) -> None:
        host, port = self.start()
        sys.stderr.write(
            f"[+] HTTP Terminator Remote MCP Server listening on http://{host}:{port}\n"
            f"    - Streamable HTTP : http://{host}:{port}/http\n"
            f"    - Legacy SSE      : http://{host}:{port}/sse  (+ /message?sessionId=...)\n"
            f"    - Bearer Auth     : {'ENABLED' if self.bearer_token else 'DISABLED'}\n"
        )
        sys.stderr.flush()
        try:
            while not self._stop_event.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        with self._sessions_lock:
            for q in self._sessions.values():
                q.put(None)
            self._sessions.clear()
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None


def _parse_findings_json_input(findings_json: str) -> List[Dict[str, Any]]:
    raw = str(findings_json or "").strip()
    if not raw or "\x00" in raw:
        raise ValueError("findings_json must be a non-empty JSON string or file path.")
    parsed: Any
    is_file = False
    if not raw.lstrip().startswith(("{", "[")):
        try:
            cand = Path(raw)
            if cand.is_file():
                is_file = True
                parsed = json.loads(cand.read_text(encoding="utf-8"))
        except OSError:
            is_file = False
    if not is_file:
        parsed = json.loads(raw)
    if isinstance(parsed, dict) and isinstance(parsed.get("findings"), list):
        return [dict(x) for x in parsed["findings"] if isinstance(x, dict)]
    if isinstance(parsed, list):
        return [dict(x) for x in parsed if isinstance(x, dict)]
    if isinstance(parsed, dict):
        return [dict(parsed)]
    raise ValueError("findings_json must decode to a list of finding dicts or {'findings': [...]}.")


def _exec_formal_diff_fuzzer(
    target_path: str,
    *,
    suite: str = "all",
    verify_patch_delta: bool = False,
    authorized: bool = False,
) -> Dict[str, Any]:
    from engine.formal_diff_fuzzer import run_formal_diff_fuzzer as _engine_run_diff_fuzzer

    with _suppress_stdout_to_stderr():
        report = _engine_run_diff_fuzzer(
            target_path,
            suite=suite,
            verify_patch_delta=bool(verify_patch_delta),
            authorized=bool(authorized),
        )
    return report.to_dict()


def _exec_formal_signal_shield(
    findings_json: str,
    *,
    repo_root: str = "",
    run_live_prover: bool = True,
    audit_output_path: str = "",
) -> Dict[str, Any]:
    from engine.formal_signal_shield import run_signal_shield_batch

    findings = _parse_findings_json_input(findings_json)
    with _suppress_stdout_to_stderr():
        return run_signal_shield_batch(
            findings,
            repo_root=repo_root or None,
            audit_output_path=audit_output_path or None,
            run_live_prover=bool(run_live_prover),
        )


def run_formal_diff_fuzzer(
    target_path: str,
    suite: str = "all",
    verify_patch_delta: bool = False,
    authorized: bool = False,
) -> str:
    """MCP tool entrypoint for Differential Fuzzing From Formal Specs."""
    payload = _exec_formal_diff_fuzzer(
        target_path,
        suite=suite,
        verify_patch_delta=verify_patch_delta,
        authorized=authorized,
    )
    return json.dumps(payload, indent=2, default=str)


def run_formal_signal_shield(
    findings_json: str,
    repo_root: str = "",
    run_live_prover: bool = True,
    audit_output_path: str = "",
) -> str:
    """MCP tool entrypoint for Formal Signal Shield batch verification."""
    payload = _exec_formal_signal_shield(
        findings_json,
        repo_root=repo_root,
        run_live_prover=run_live_prover,
        audit_output_path=audit_output_path,
    )
    return json.dumps(payload, indent=2, default=str)


def main(argv: Optional[List[str]] = None) -> None:
    import argparse

    parser = argparse.ArgumentParser(description="HTTP Terminator MCP Server (stdio / Streamable HTTP / Legacy SSE)")
    parser.add_argument("--db", default="terminator.db", help="SQLite database path")
    parser.add_argument("--transport", choices=["stdio", "http", "sse", "both"], default="stdio", help="MCP transport (default: stdio; 'http'/'sse'/'both' serves /http and /sse for ARTEX)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address for HTTP/SSE MCP server (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8790, help="Port for HTTP/SSE MCP server (default: 8790)")
    parser.add_argument("--token", default=None, help="Optional Bearer token for HTTP/SSE authentication")
    cli_args = parser.parse_args(argv)

    with TerminatorMCPServer(db_path=cli_args.db) as server:
        if cli_args.transport == "stdio":
            server.run_stdio()
        else:
            http_srv = MCPHttpServer(server, host=cli_args.host, port=cli_args.port, bearer_token=cli_args.token)
            http_srv.serve_forever()


if __name__ == "__main__":
    main()
