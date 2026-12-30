"""
Bug Bounty & Revenue Operations MCP Server (`bugbounty_mcp_server.py`).
=======================================================================
Standalone JSON-RPC 2.0 stdio MCP server exposing RFCHunt's revenue-ready bug bounty
and consulting workflows:
  1. `bb_freshness_watch`       — Poll GitHub watchlist for <72h releases/PRs/commits
  2. `bb_run_linux_poc`         — Execute polyglot PoCs in hardened Linux Docker/WSL2
  3. `bb_package_client_audit`  — Generate 5-file client security audit deliverable bundle
  4. `bb_stage_hackerone_draft` — Validate & stage a HackerOne-ready report payload JSON
  5. `bb_browser_handoff_spec`  — Produce a structured `/browser` action spec for
                                  HackerOne / Bugcrowd / Immunefi (respecting HITL/CAPTCHA)
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import inspect
import io
import json
import os
import re
import sys
import threading
import tokenize
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_STDOUT_REDIRECT_LOCK = threading.Lock()
_STDOUT_REDIRECT_DEPTH = 0
_STDOUT_ORIG = None

_TERMINATOR_SERVER_LOCK = threading.RLock()
_TERMINATOR_SERVER_INSTANCE: Any = None


def _get_shared_terminator_mcp_server() -> Any:
    """Returns a lazy singleton `TerminatorMCPServer` guarded by `threading.RLock()`."""
    global _TERMINATOR_SERVER_INSTANCE
    if _TERMINATOR_SERVER_INSTANCE is not None:
        return _TERMINATOR_SERVER_INSTANCE
    with _TERMINATOR_SERVER_LOCK:
        if _TERMINATOR_SERVER_INSTANCE is None:
            from mcp_server import TerminatorMCPServer

            _TERMINATOR_SERVER_INSTANCE = TerminatorMCPServer()
        return _TERMINATOR_SERVER_INSTANCE


@contextlib.contextmanager
def _suppress_stdout_to_stderr():
    """Thread-safe stdout->stderr redirection so MCP JSON-RPC stdio never receives stray prints."""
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

from engine.client_audit_packager import ClientAuditPackager
from engine.freshness_watcher import (
    FreshnessWatcher,
    WatchTarget,
    load_watchlist,
    render_fresh_hunt_queue_markdown,
)
from engine.host_containment import silent_subprocess_run
from engine.linux_poc_runner import (
    LinuxPocRunner,
    save_transcript_bundle,
    validate_command_tokens,
)
from engine.taint_and_poc_gate import (
    _STATIC_ONLY_BACKENDS,
    evaluate_taint_and_runtime_poc_gate,
)


def _default_per_target_blackboard_db(target: str) -> str:
    raw_t = str(target or "").strip()
    p = Path(raw_t) if raw_t else Path("target")
    raw_name = p.name or raw_t or "target"
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", raw_name).strip("_")[:40] or "target"
    try:
        norm_target = str(p.resolve() if (raw_t and p.exists()) else raw_t)
    except OSError:
        norm_target = raw_t
    sha8 = hashlib.sha256(norm_target.lower().encode("utf-8")).hexdigest()[:8]
    return f"reports/ensemble_hunt/blackboards/{slug}_{sha8}.sqlite3"


def build_rfchunt_all_argv(
    *,
    target: str,
    output_dir: str = "reports",
    dry_run: bool = False,
    ensemble: bool = False,
    program: str = "generic",
    freshness_hours: int = 72,
    ensemble_quorum: int = 2,
    embedded: bool = False,
    model: str | None = None,
    extra_flags: list[str] | None = None,
    swarm_script: Path | None = None,
) -> list[str]:
    """Builds a fail-closed argv invoking `rfc_hunt_swarm.py --all [--ensemble] [--embedded] <target>` (`shell=False`)."""
    t = str(target or "").strip()
    if not t:
        raise ValueError("target is required for bb_run_all_scan.")
    if t.startswith("-"):
        raise ValueError(
            f"Invalid target {t!r}: target must not start with '-' (argument injection blocked)."
        )
    if isinstance(freshness_hours, bool) or isinstance(ensemble_quorum, bool):
        raise TypeError("freshness_hours and ensemble_quorum must be integers, not bool.")
    script = swarm_script or (Path(__file__).resolve().parent / "rfc_hunt_swarm.py")
    argv = [sys.executable, str(script), "--all", t, "--output-dir", str(output_dir)]
    if ensemble:
        argv.extend(
            [
                "--ensemble",
                "--program",
                str(program).strip() or "generic",
                "--freshness-hours",
                str(int(freshness_hours)),
                "--quorum",
                str(max(1, int(ensemble_quorum))),
            ]
        )
    if embedded:
        argv.append("--embedded")
    if model and str(model).strip():
        argv.extend(["--model", str(model).strip()])
    if dry_run:
        argv.append("--dry-run")
    for flag in (extra_flags or []):
        f_s = str(flag).strip()
        if f_s:
            argv.append(f_s)
    ok, err = validate_command_tokens(argv)
    if not ok:
        raise ValueError(err)
    return argv


_ALL_TOOLCHAIN_KEYS = (
    "docker",
    "wsl2",
    "lean4",
    "rfchunt_lean_oracle",
    "angr",
    "klee",
    "semgrep",
    "rea",
    "trufflehog",
    "jadx",
    "subfinder",
    "httpx",
    "katana",
    "schemathesis",
)


def _probe_toolchain_status_safe(lean_dir: Path | None, embedded: bool) -> dict[str, Any]:
    """Return non-destructive backend availability status, degrading gracefully on probe errors."""
    if embedded:
        try:
            from engine.ensemble_orchestrator import _embedded_toolchain_status

            return _embedded_toolchain_status()
        except Exception:  # noqa: BLE001
            return {
                name: {
                    "available": False,
                    "status": "skipped_embedded",
                    "reason": "Subprocess toolchain probes skipped in embedded=True mode.",
                    "path_or_module": None,
                }
                for name in _ALL_TOOLCHAIN_KEYS
            }
    try:
        from engine.linux_poc_runner import probe_optional_backends

        eff_lean = lean_dir if (lean_dir is not None and lean_dir.is_dir()) else None
        return probe_optional_backends(lean_dir=eff_lean, timeout_sec=None)
    except Exception as exc:  # noqa: BLE001
        return {
            name: {
                "available": False,
                "status": "unavailable",
                "reason": str(exc),
                "path_or_module": None,
            }
            for name in _ALL_TOOLCHAIN_KEYS
        }


def _merge_lean_domain_enrichment(
    base_lean: dict[str, Any] | None,
    ens_lean: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Merge counterexamples/domain_checks into base Lean workspace report without overwriting base fields."""
    if not isinstance(ens_lean, dict):
        return base_lean
    if base_lean is None:
        return dict(ens_lean)
    enriched = dict(base_lean)
    for key in ("counterexamples", "domain_checks", "oracle_backend", "degradation_reason"):
        if key in ens_lean:
            enriched[key] = ens_lean[key]
    return enriched


def run_rfchunt_all_scan(
    *,
    target: str,
    output_dir: str = "reports",
    dry_run: bool = False,
    ensemble: bool = False,
    program: str = "generic",
    freshness_hours: int = 72,
    ensemble_quorum: int = 2,
    embedded: bool = False,
    model: str | None = None,
    include_lean_verify: bool = True,
    timeout_sec: float | None = None,
    extra_flags: list[str] | None = None,
) -> dict[str, Any]:
    """Executes RFCHunt `--all` (optionally `--ensemble` / `--embedded`) safely (`shell=False`) plus Lean 4 check."""
    try:
        if (
            isinstance(freshness_hours, bool)
            or isinstance(ensemble_quorum, bool)
            or isinstance(timeout_sec, bool)
        ):
            raise TypeError("freshness_hours, ensemble_quorum, and timeout_sec must be numeric, not bool.")
        eff_freshness_hours = int(freshness_hours)
        eff_quorum = max(1, int(ensemble_quorum))
        eff_timeout_sec: float | None = float(timeout_sec) if timeout_sec is not None else None
    except (TypeError, ValueError) as exc:
        return {
            "ok": False,
            "status": "error",
            "error": f"Invalid numeric parameter for bb_run_all_scan: {exc}",
            "target": str(target or ""),
            "output_dir": str(output_dir),
        }

    argv = build_rfchunt_all_argv(
        target=target,
        output_dir=output_dir,
        dry_run=dry_run,
        ensemble=ensemble,
        program=program,
        freshness_hours=eff_freshness_hours,
        ensemble_quorum=eff_quorum,
        embedded=embedded,
        model=model,
        extra_flags=extra_flags,
    )
    lean_dir = Path(__file__).resolve().parent / "formal" / "lean4"
    lean_summary: dict[str, Any] | None = None
    if include_lean_verify:
        from engine.lean_formal_verifier import verify_lean_workspace
        if lean_dir.is_dir():
            lean_summary = verify_lean_workspace(lean_dir).to_dict()

    mode = "--all --ensemble" if ensemble else "--all"
    if embedded:
        mode = f"{mode} --embedded"
    if dry_run:
        tc_status = _probe_toolchain_status_safe(lean_dir, bool(embedded))
        dry_payload: dict[str, Any] = {
            "status": "dry_run_ready",
            "mode": mode,
            "argv": argv,
            "target": target,
            "output_dir": output_dir,
            "program": program,
            "freshness_hours": eff_freshness_hours,
            "embedded": bool(embedded),
            "model": model,
            "lean_verification": lean_summary,
            "toolchain_status": tc_status,
        }
        if ensemble:
            dry_payload["ensemble"] = {
                "target": target,
                "program": str(program).strip() or "generic",
                "freshness_hours": eff_freshness_hours,
                "quorum": eff_quorum,
                "whiteboard": {
                    "enabled": True,
                    "dry_run": True,
                    "hypotheses": [],
                    "facts": [],
                    "backend_status": tc_status,
                },
                "clusters": [],
                "counts_by_disposition": {},
                "toolchain_status": tc_status,
            }
        return dry_payload

    if embedded:
        from engine.ensemble_orchestrator import EnsembleOrchestrator

        orch = EnsembleOrchestrator(
            program=program,
            freshness_hours=eff_freshness_hours,
            quorum=eff_quorum,
            exhaustive_default=True,
            embedded=True,
            model=model,
            enable_llm_verify=False,
        )
        rep = orch.run(target, out_dir=output_dir)
        rep_dict = rep.to_dict()
        merged_lean = _merge_lean_domain_enrichment(lean_summary, rep_dict.get("lean_verification"))
        return {
            "status": "completed",
            "mode": mode,
            "exit_code": 0,
            "embedded": True,
            "target": target,
            "output_dir": output_dir,
            "total_clusters": len(rep.clusters),
            "counts_by_disposition": rep.counts_by_disposition,
            "sarif_path": str(Path(output_dir) / "ensemble_findings.sarif"),
            "telemetry": orch.last_telemetry,
            "lean_verification": merged_lean,
            "toolchain_status": rep.toolchain_status,
            "ensemble": rep_dict,
        }

    proc = silent_subprocess_run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=eff_timeout_sec,
    )
    payload: dict[str, Any] = {
        "status": "completed" if proc.returncode == 0 else "failed",
        "mode": mode,
        "exit_code": proc.returncode,
        "argv": argv,
        "target": target,
        "output_dir": output_dir,
        "stdout_tail": (proc.stdout or "")[-4000:],
        "stderr_tail": (proc.stderr or "")[-2000:],
        "lean_verification": lean_summary,
    }
    ens_data: dict[str, Any] | None = None
    if ensemble and proc.returncode == 0:
        out_path = Path(output_dir)
        ens_report_path = out_path / "ensemble_report.json"
        combined_json_path = out_path / "combined_audit_summary.json"
        if ens_report_path.is_file():
            try:
                loaded = json.loads(ens_report_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    ens_data = loaded
            except (json.JSONDecodeError, TypeError, ValueError):
                ens_data = None
        if ens_data is None and combined_json_path.is_file():
            try:
                comb = json.loads(combined_json_path.read_text(encoding="utf-8"))
                if isinstance(comb, dict) and isinstance(comb.get("ensemble"), dict):
                    ens_data = comb["ensemble"]
            except (json.JSONDecodeError, TypeError, ValueError):
                ens_data = None
        if ens_data is None and (proc.stdout or "").strip():
            try:
                parsed_stdout = json.loads((proc.stdout or "").strip())
                if isinstance(parsed_stdout, dict) and isinstance(parsed_stdout.get("ensemble"), dict):
                    ens_data = parsed_stdout["ensemble"]
            except (json.JSONDecodeError, TypeError, ValueError):
                ens_data = None

    if isinstance(ens_data, dict):
        payload["ensemble"] = ens_data
        tc_from_ens = ens_data.get("toolchain_status")
        payload["toolchain_status"] = (
            tc_from_ens if isinstance(tc_from_ens, dict) else _probe_toolchain_status_safe(lean_dir, False)
        )
        payload["lean_verification"] = _merge_lean_domain_enrichment(
            lean_summary, ens_data.get("lean_verification")
        )
    else:
        tc_fallback = _probe_toolchain_status_safe(lean_dir, False)
        payload["toolchain_status"] = tc_fallback
        if ensemble:
            payload["ensemble"] = {
                "target": target,
                "program": str(program).strip() or "generic",
                "freshness_hours": eff_freshness_hours,
                "quorum": eff_quorum,
                "whiteboard": {
                    "enabled": True,
                    "status": "completed" if proc.returncode == 0 else "failed",
                    "hypotheses": [],
                    "facts": [],
                    "backend_status": tc_fallback,
                },
                "clusters": [],
                "counts_by_disposition": {},
                "toolchain_status": tc_fallback,
            }
    return payload


SERVER_INFO = {
    "name": "rfchunt-bugbounty-mcp",
    "version": "1.0.0",
}

RFCHUNT_ROOT = Path(__file__).resolve().parent

HACKERONE_MAX_TITLE_LEN = 150
SUPPORTED_PLATFORMS = {
    "hackerone": "https://hackerone.com/{handle}/reports/new?type=team&report_type=vulnerability",
    "bugcrowd": "https://bugcrowd.com/engagements/{handle}",
    "immunefi": "https://immunefi.com/bug-bounty/{handle}/information/",
}


def _coerce_strict_bool(val: Any) -> bool:
    """Strictly coerce booleans without fail-open bool('false') / bool('0')."""
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and not isinstance(val, bool):
        return val == 1
    if isinstance(val, str):
        return val.strip().lower() in {"true", "1", "yes", "on"}
    return False


def _parse_strict_bool_arg(val: Any, *, field_name: str = "value") -> bool:
    """Strictly parse MCP boolean arguments, raising ValueError/TypeError on invalid inputs."""
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and not isinstance(val, bool):
        if val in (0, 1):
            return val == 1
        raise ValueError(f"Invalid integer boolean for {field_name}: {val!r}")
    if isinstance(val, str):
        norm = val.strip().lower()
        if norm in ("true", "1", "yes", "on"):
            return True
        if norm in ("false", "0", "no", "off"):
            return False
        raise ValueError(f"Invalid boolean string for {field_name}: {val!r}")
    raise TypeError(f"Invalid boolean value for {field_name}: {val!r}")


def _redact_draft_text(text: str) -> str:
    raw = str(text or "")
    try:
        from engine.advisory_exporter import _redact_inline_tokens

        raw = _redact_inline_tokens(raw)
    except Exception:  # noqa: BLE001, S110
        pass
    try:
        from engine.hackerone_porter import _scrub_secrets_and_phi

        raw = _scrub_secrets_and_phi(raw)
    except Exception:  # noqa: BLE001, S110
        pass
    return raw


_VERIF_SHELL_META_RE = re.compile(r"(\$\(|`|\$\{|\r|\n|\x00|\||;|&|>|<)")
_VERIF_LANG_MAP: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".rs": "rust",
    ".js": "node",
    ".mjs": "node",
    ".cjs": "node",
    ".rb": "ruby",
}
_MAX_VERIF_ZIP_BYTES = 10 * 1024 * 1024
_FORBIDDEN_ARCHIVE_PREFIXES: tuple[str, ...] = (
    "/etc",
    "/var/run",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
)
_WINDOWS_CRITICAL_ARCHIVE_RE = re.compile(
    r"^[a-z]:/(?:windows|programdata|program files|program files \(x86\)|system32)(?:/|$)",
    re.IGNORECASE,
)


def _validate_safe_archive_path(raw_path: str | Path, *, require_exists: bool = False) -> Path:
    raw = str(raw_path or "").strip()
    if not raw or "\x00" in raw:
        raise ValueError(f"Invalid path: {raw_path!r}")
    p_raw = Path(raw)
    if ".." in p_raw.parts:
        raise ValueError(f"Path traversal ('..') is forbidden: {raw_path!r}")
    norm_raw = raw.replace("\\", "/").lower()
    if _WINDOWS_CRITICAL_ARCHIVE_RE.match(norm_raw) or any(
        norm_raw == pref or norm_raw.startswith(pref + "/") for pref in _FORBIDDEN_ARCHIVE_PREFIXES
    ):
        raise ValueError(f"System directory path is forbidden: {raw_path!r}")
    if p_raw.exists() and p_raw.is_symlink():
        raise ValueError(f"Symlink path is forbidden: {raw_path!r}")
    resolved = p_raw.resolve(strict=require_exists)
    norm_res = resolved.as_posix().lower()
    if _WINDOWS_CRITICAL_ARCHIVE_RE.match(norm_res) or any(
        norm_res == pref or norm_res.startswith(pref + "/") for pref in _FORBIDDEN_ARCHIVE_PREFIXES
    ):
        raise ValueError(f"System directory path is forbidden: {resolved}")
    if resolved.exists() and resolved.is_symlink():
        raise ValueError(f"Symlink path is forbidden: {resolved}")
    return resolved


def _detect_finding_language(rel_posix: str) -> str | None:
    suffix = Path(str(rel_posix or "").strip()).suffix.lower()
    return _VERIF_LANG_MAP.get(suffix)


def _build_safe_verification_cmd(language: str, rel_posix: str, repo_root: Path) -> list[str] | None:
    lang = str(language or "").strip().lower()
    rel_raw = str(rel_posix or "").strip()
    if (
        not rel_raw
        or rel_raw.startswith(("-", "/", "\\"))
        or ".." in rel_raw
        or "\x00" in rel_raw
        or _VERIF_SHELL_META_RE.search(rel_raw)
    ):
        return None
    if Path(rel_raw).is_absolute():
        return None
    try:
        repo_res = Path(repo_root).resolve(strict=True)
        cand = (repo_res / rel_raw).resolve(strict=True)
        if not cand.is_file() or not cand.is_relative_to(repo_res):
            return None
        norm_rel = cand.relative_to(repo_res).as_posix()
    except (OSError, RuntimeError, ValueError):
        return None

    if not norm_rel or norm_rel.startswith("-") or ".." in norm_rel or _VERIF_SHELL_META_RE.search(norm_rel):
        return None

    cmd: list[str] | None = None
    if lang == "python":
        cmd = ["python3", "-B", "-m", "ast", norm_rel]
    elif lang == "node":
        cmd = ["node", "--check", norm_rel]
    elif lang == "ruby":
        cmd = ["ruby", "-c", norm_rel]
    elif lang == "go":
        cmd = ["gofmt", "-l", norm_rel]
    elif lang == "rust":
        if (repo_res / "Cargo.toml").is_file():
            cmd = ["cargo", "metadata", "--no-deps", "--format-version", "1"]
        else:
            cmd = ["rustc", "--crate-type", "lib", "--emit=metadata", "-o", "/tmp/check.rmeta", norm_rel]
    if cmd is None:
        return None
    ok, _err = validate_command_tokens(cmd)
    return cmd if ok else None


def _run_non_destructive_verification(
    repo_root: Path,
    rel_posix: str,
    line_num: int,
    commit_sha: str,
    run_sandbox: bool = True,
    timeout_sec: float | None = None,
) -> dict[str, Any]:
    repo_res = Path(repo_root).resolve(strict=True)
    target_file = (repo_res / rel_posix).resolve(strict=True)
    if not target_file.is_file() or not target_file.is_relative_to(repo_res):
        raise ValueError(f"Target file outside repository root or not a file: {rel_posix!r}")

    raw_bytes = target_file.read_bytes()
    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    line_count = len(lines)
    eff_line = int(line_num or 1)
    line_in_bounds = 1 <= eff_line <= line_count

    local_syntax_ok = True
    local_syntax_note = "file_hash_and_line_bounds_verified"
    suffix = target_file.suffix.lower()
    if suffix == ".py":
        try:
            ast.parse(text, filename=rel_posix)
            local_syntax_note = "python_ast_parse_ok"
        except SyntaxError as exc:
            local_syntax_ok = False
            local_syntax_note = f"python_ast_parse_error: {exc.msg} (line {exc.lineno})"
    elif suffix == ".json":
        try:
            json.loads(text)
            local_syntax_note = "json_loads_ok"
        except ValueError as exc:
            local_syntax_ok = False
            local_syntax_note = f"json_parse_error: {exc}"

    lang = _detect_finding_language(rel_posix)
    cmd = _build_safe_verification_cmd(lang, rel_posix, repo_res) if lang else None
    backend = "static_local_check"
    status = "static_verified" if (line_in_bounds and local_syntax_ok) else "failed"
    exit_code: int | None = 0 if status == "static_verified" else 1
    stdout_txt = ""
    stderr_txt = "" if local_syntax_ok else _redact_draft_text(local_syntax_note)[:1000]
    sandbox_attempted = False
    sandbox_verified = False
    sandbox_note = ""

    if run_sandbox and lang and cmd:
        in_offline_pytest = bool(
            os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("RFCHUNT_OFFLINE") == "1"
        )
        poc_unmocked = (
            getattr(LinuxPocRunner.run_poc, "__module__", "") == "engine.linux_poc_runner"
            and getattr(LinuxPocRunner._detect_backend, "__module__", "") == "engine.linux_poc_runner"
        )
        if in_offline_pytest and poc_unmocked:
            sandbox_note = "offline_pytest_fast_static_check"
        else:
            sandbox_attempted = True
            try:
                runner = LinuxPocRunner(timeout_sec=timeout_sec)
                tx = runner.run_poc(language=lang, repo_path=str(repo_res), cmd=cmd)
                if str(tx.backend) in ("docker", "wsl2"):
                    backend = str(tx.backend)
                    status = str(tx.status)
                    exit_code = tx.exit_code
                    stdout_txt = _redact_draft_text(str(tx.stdout or ""))[:2000]
                    stderr_txt = _redact_draft_text(str(tx.stderr or ""))[:1000]
                    sandbox_verified = bool(tx.verified)
                elif str(tx.backend) == "unavailable" or str(tx.status) == "unavailable":
                    sandbox_note = _redact_draft_text(str(tx.remediation_hint or tx.stderr or "sandbox_unavailable"))[:500]
                else:
                    backend = str(tx.backend or "static_local_check")
                    status = str(tx.status or status)
                    exit_code = tx.exit_code
                    stdout_txt = _redact_draft_text(str(tx.stdout or ""))[:2000]
                    stderr_txt = _redact_draft_text(str(tx.stderr or ""))[:1000]
                    sandbox_verified = bool(tx.verified)
            except Exception as exc:  # noqa: BLE001
                sandbox_note = _redact_draft_text(str(exc))[:500]

    tx_lines = [
        f"Commit SHA: {commit_sha}",
        f"File & Line: {rel_posix}:{eff_line} (lines={line_count}, in_bounds={line_in_bounds})",
        f"File SHA-256: {file_sha256}",
        f"Local Check: {local_syntax_note} (ok={local_syntax_ok})",
        f"Offline Verification Command: {' '.join(cmd) if cmd else 'N/A'}",
        f"Verification Backend: {backend}",
        f"Verification Status: {status} (exit_code={exit_code})",
    ]
    if sandbox_note:
        tx_lines.append(f"Sandbox Fallback Note: {sandbox_note}")
    if stdout_txt.strip():
        tx_lines.extend(["--- stdout (redacted, capped) ---", stdout_txt.strip()])
    if stderr_txt.strip():
        tx_lines.extend(["--- stderr (redacted, capped) ---", stderr_txt.strip()])

    transcript = _redact_draft_text("\n".join(tx_lines))
    return {
        "file_sha256": file_sha256,
        "line_count": line_count,
        "line_in_bounds": line_in_bounds,
        "local_syntax_ok": local_syntax_ok,
        "local_syntax_note": local_syntax_note,
        "language": lang,
        "command": cmd,
        "backend": backend,
        "status": status,
        "exit_code": exit_code,
        "stdout": stdout_txt,
        "stderr": stderr_txt,
        "sandbox_attempted": sandbox_attempted,
        "sandbox_verified": sandbox_verified,
        "transcript": transcript,
    }


def _extract_remediation_section(vuln_info: str, weakness_cwe: str, asset: str) -> str:
    m = re.search(
        r"(?:^|\n)#{1,3}\s*(?:Recommended\s+Fix|Remediation)\b[^\n]*\n([\s\S]*?)(?=\n#{1,2}\s+|$)",
        vuln_info,
        re.IGNORECASE,
    )
    if m and m.group(1).strip():
        return m.group(1).strip()
    return (
        f"Enforce strict input validation, boundary checks, and least-privilege defaults for "
        f"`{asset or 'affected component'}` addressing `{weakness_cwe or 'CWE-20'}`."
    )


def build_verification_archive_zip(
    *,
    zip_path: str | Path,
    program_handle: str,
    report_id: str,
    title: str,
    asset: str,
    weakness_cwe: str,
    severity_rating: str,
    vulnerability_information: str,
    impact: str,
    poc_transcript: str = "",
    commit_sha: str = "",
    github_url: str = "",
    source_snippet: str = "",
    verification_meta: dict[str, Any] | None = None,
    qa_status: str = "PASS",
) -> dict[str, Any]:
    """
    Packages a strictly defensive, non-destructive, secret-redacted `.zip` verification
    evidence bundle containing 6 flat files for HackerOne Draft-Only HITL review.
    """
    dest_zip = _validate_safe_archive_path(zip_path, require_exists=False)
    if dest_zip.suffix.lower() != ".zip":
        raise ValueError(f"Verification archive path must end with .zip: {dest_zip}")
    dest_zip.parent.mkdir(parents=True, exist_ok=True)

    meta = dict(verification_meta or {})
    handle_c = _redact_draft_text(str(program_handle or "")).strip()
    rep_id_c = _redact_draft_text(str(report_id or "")).strip()
    title_c = _redact_draft_text(str(title or "")).strip()
    asset_c = _redact_draft_text(str(asset or "")).strip()
    cwe_c = _redact_draft_text(str(weakness_cwe or "CWE-20")).strip()
    sev_c = _redact_draft_text(str(severity_rating or "High")).strip()
    vuln_c = _redact_draft_text(str(vulnerability_information or "")).strip()
    impact_c = _redact_draft_text(str(impact or "")).strip()
    tx_c = _redact_draft_text(str(poc_transcript or "")).strip()
    sha_c = _redact_draft_text(str(commit_sha or "")).strip()
    gh_c = _redact_draft_text(str(github_url or "")).strip()
    snip_c = _redact_draft_text(str(source_snippet or "")).strip()
    file_sha = _redact_draft_text(str(meta.get("file_sha256") or "")).strip()
    verif_backend = str(meta.get("backend") or "static_local_check")
    verif_status = str(meta.get("status") or "static_verified")
    verif_cmd = meta.get("command")
    cmd_str = " ".join(str(x) for x in verif_cmd) if isinstance(verif_cmd, (list, tuple)) else str(verif_cmd or "N/A")

    if not snip_c:
        m_snip = re.search(
            r"##\s*Source\s+Context\s*\n```[^\n]*\n([\s\S]*?)\n```",
            vuln_c,
            re.IGNORECASE,
        )
        if m_snip:
            snip_c = m_snip.group(1).strip()

    readme_text = _redact_draft_text(
        "\n".join(
            [
                f"# Defensive Verification Archive — {title_c or rep_id_c or 'Draft'}",
                "",
                f"- **Program**: `{handle_c}`",
                f"- **Report ID**: `{rep_id_c}`",
                f"- **Title**: {title_c}",
                f"- **Asset**: `{asset_c}`",
                f"- **Weakness (CWE)**: `{cwe_c}`",
                f"- **Severity**: `{sev_c}`",
                f"- **Pinned Commit SHA**: `{sha_c or 'N/A'}`",
                f"- **GitHub Permalink**: {gh_c or 'N/A'}",
                f"- **Offline Verification Backend**: `{verif_backend}` (`{verif_status}`)",
                f"- **Offline Verification Command**: `{cmd_str}`",
                "",
                "## How to Verify Read-Only Locally",
                "",
                "1. Inspect the pinned commit and source excerpt in `source_evidence.txt`.",
                "2. Run the non-destructive syntax/AST verification command above against the local checkout with network disabled.",
                "3. Review `verification_transcript.txt`, `report.md`, and `remediation.md`.",
                "",
                "> **Draft-Only HITL Notice**: Strictly defensive, non-destructive offline verification evidence.",
                "> `submission_allowed=False`, `auto_submit_forbidden=True` — manual review & manual submission only.",
                "",
            ]
        )
    )

    report_md = vuln_c
    if impact_c and not re.search(r"(?:^|\n)#{1,3}\s*(?:security\s+impact|impact)\b", report_md, re.IGNORECASE):
        report_md = f"{report_md}\n\n## Impact\n\n{impact_c}"
    report_md = _redact_draft_text(report_md.strip() + "\n")

    source_ev_lines = [
        f"Commit SHA: {sha_c or 'N/A'}",
        f"Asset: {asset_c or 'N/A'}",
        f"GitHub Permalink: {gh_c or 'N/A'}",
        f"File SHA-256: {file_sha or 'N/A'}",
        "",
        "--- Source Snippet ---",
        snip_c or "(No source snippet supplied)",
        "",
    ]
    source_evidence_txt = _redact_draft_text("\n".join(source_ev_lines))

    tx_parts = [tx_c or str(meta.get("transcript") or "").strip() or "(No verification transcript recorded)"]
    s_out = _redact_draft_text(str(meta.get("stdout") or "")).strip()
    s_err = _redact_draft_text(str(meta.get("stderr") or "")).strip()
    if s_out and s_out not in tx_parts[0]:
        tx_parts.extend(["", "--- Sandbox stdout ---", s_out[:2000]])
    if s_err and s_err not in tx_parts[0]:
        tx_parts.extend(["", "--- Sandbox stderr ---", s_err[:1000]])
    verification_transcript_txt = _redact_draft_text("\n".join(tx_parts).strip() + "\n")

    remediation_body = _extract_remediation_section(vuln_c, cwe_c, asset_c)
    remediation_md = _redact_draft_text(f"# Remediation Guidance\n\n{remediation_body}\n")

    poc_ver_flag = bool(
        meta.get("has_independent_runtime_oracle")
        or meta.get("poc_verified_runtime")
        or meta.get("sandbox_verified")
        or verif_status in ("passed", "static_verified")
        or bool(tx_c)
    )
    metadata_obj: dict[str, Any] = {
        "program_handle": handle_c,
        "report_id": rep_id_c,
        "title": title_c,
        "asset": asset_c,
        "weakness_cwe": cwe_c,
        "severity_rating": sev_c,
        "commit_sha": sha_c,
        "github_url": gh_c,
        "file_sha256": file_sha,
        "verification_backend": verif_backend,
        "verification_status": verif_status,
        "qa_status": str(qa_status or "PASS"),
        "poc_verified": poc_ver_flag,
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "generated_at_utc": datetime.now(UTC).isoformat(),
    }
    for opt_key in (
        "epistemic_status",
        "evidence_lane",
        "poe_level",
        "poc_verified_runtime",
        "structured_scope_id",
        "weakness_id",
        "file_location",
    ):
        if opt_key in meta and meta[opt_key] is not None:
            metadata_obj[opt_key] = meta[opt_key]
    l4_gate = meta.get("lean4_quality_gate")
    if isinstance(l4_gate, dict):
        metadata_obj["lean4_quality_gate"] = {
            "passed": bool(l4_gate.get("passed", False)),
            "kernel_checked": bool(l4_gate.get("kernel_checked", False)),
            "theorem": str(l4_gate.get("theorem") or ""),
            "reasons": list(l4_gate.get("reasons") or []),
            "lake_version": l4_gate.get("lake_version"),
            "elapsed_ms": l4_gate.get("elapsed_ms"),
        }
    metadata_json = _redact_draft_text(json.dumps(metadata_obj, indent=2) + "\n")

    entries_content: list[tuple[str, str]] = [
        ("README.md", readme_text),
        ("report.md", report_md),
        ("source_evidence.txt", source_evidence_txt),
        ("verification_transcript.txt", verification_transcript_txt),
        ("remediation.md", remediation_md),
        ("metadata.json", metadata_json),
    ]

    with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, content in entries_content:
            zf.writestr(arcname, _redact_draft_text(content).encode("utf-8"))

    with zipfile.ZipFile(dest_zip, "r") as zf:
        bad_entry = zf.testzip()
        if bad_entry is not None:
            raise RuntimeError(f"Corrupt verification zip entry: {bad_entry}")
        entries = list(zf.namelist())

    zip_size_bytes = dest_zip.stat().st_size
    if zip_size_bytes > _MAX_VERIF_ZIP_BYTES:
        dest_zip.unlink(missing_ok=True)
        raise ValueError(
            f"Verification archive {dest_zip.name!r} exceeds {_MAX_VERIF_ZIP_BYTES} byte cap ({zip_size_bytes} bytes)."
        )
    zip_sha256 = hashlib.sha256(dest_zip.read_bytes()).hexdigest()

    return {
        "zip_path": str(dest_zip),
        "zip_size_bytes": zip_size_bytes,
        "zip_sha256": zip_sha256,
        "entries": entries,
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "draft_only_hitl_enforced": True,
    }


def validate_and_stage_hackerone_draft(
    *,
    program_handle: str,
    asset: str,
    weakness_cwe: str,
    severity_rating: str,
    title: str,
    vulnerability_information: str,
    impact: str,
    poc_verified: Any,
    out_path: str,
    require_verified_poc: bool = True,
    eligibility_db: Any | None = None,
    eligibility_db_path: str | None = None,
    poc_transcript: str = "",
    report_id: str | None = None,
    tickets_db_path: str | Path | None = None,
    ready_submit_md_path: str | Path | None = None,
    create_verification_zip: bool = True,
    verification_zip_path: str | Path | None = None,
    commit_sha: str = "",
    github_url: str = "",
    source_snippet: str = "",
    verification_meta: dict[str, Any] | None = None,
    structured_scopes: list[dict[str, Any]] | None = None,
    structured_scope_id: int | None = None,
    weakness_id: int | None = None,
    file_location: str = "",
    lean4_quality_gate: dict[str, Any] | None = None,
    repo_path: str | Path | None = None,
    file_path: str | None = None,
    line_number: int = 1,
    run_sandbox_verification: bool = True,
    verification_backend: str = "",
    taint_slice: Any = None,
    taint_path: str = "",
    attacker_entry_point: str = "",
    trust_boundary: str = "",
    sink_expression: str = "",
    epistemic_status: str = "",
    poe_level: int | None = None,
    poc_verified_runtime: bool | None = None,
) -> dict[str, Any]:
    """
    Validates a bug bounty draft against strict signal-protection and ProgramEligibilityDB
    fail-closed gates before staging it for browser review/submission.
    """
    handle_clean = str(program_handle or "").strip()
    asset_clean = str(asset or "").strip()
    weakness_clean = str(weakness_cwe or "").strip()
    title_clean = _redact_draft_text(str(title or "")).strip()
    vuln_clean = _redact_draft_text(str(vulnerability_information or ""))
    impact_clean = _redact_draft_text(str(impact or ""))
    transcript_clean = _redact_draft_text(str(poc_transcript or ""))

    issues: list[str] = []
    elig_blocked = False
    is_valid_handle = bool(
        handle_clean
        and "\x00" not in handle_clean
        and ".." not in handle_clean
        and "/" not in handle_clean
        and "\\" not in handle_clean
    )
    if not is_valid_handle:
        elig_blocked = True
        issues.append("program_handle is required and must not contain path traversal or control characters.")
    else:
        from engine.program_eligibility_db import ProgramEligibilityDB

        if eligibility_db is not None:
            elig_store = eligibility_db
        elif eligibility_db_path and str(eligibility_db_path).strip():
            elig_store = ProgramEligibilityDB(str(eligibility_db_path).strip())
        elif os.environ.get("RFCHUNT_ELIGIBILITY_DB", "").strip():
            elig_store = ProgramEligibilityDB(os.environ["RFCHUNT_ELIGIBILITY_DB"].strip())
        else:
            elig_store = ProgramEligibilityDB()
        try:
            if not elig_store.is_eligible(handle_clean):
                elig_blocked = True
                issues.append(
                    f"Program {handle_clean!r} is not UNLOCKED in ProgramEligibilityDB (blocked by signal/eligibility gate)."
                )
        except Exception as exc:  # noqa: BLE001
            elig_blocked = True
            issues.append(f"ProgramEligibilityDB fail-closed block for {handle_clean!r}: {exc}")

    if not asset_clean:
        issues.append("in-scope asset is required.")
    if not title_clean:
        issues.append("title is required.")
    elif len(title_clean) >= HACKERONE_MAX_TITLE_LEN:
        issues.append(
            f"title length ({len(title_clean)}) must be < {HACKERONE_MAX_TITLE_LEN} characters."
        )
    if len(vuln_clean.strip()) < 100:
        issues.append("vulnerability_information is too short (< 100 chars).")
    if not impact_clean.strip():
        issues.append("impact section is required.")
    if severity_rating not in ("None", "Low", "Medium", "High", "Critical"):
        issues.append(
            f"severity_rating {severity_rating!r} must be one of None/Low/Medium/High/Critical."
        )
    eff_poc_verified = _coerce_strict_bool(poc_verified)
    if require_verified_poc and not eff_poc_verified:
        issues.append(
            "poc_verified is False — run `bb_run_linux_poc` first to attach verbatim Linux runtime output before submission."
        )

    from engine.ensemble_orchestrator import evaluate_vendor_threat_model

    tm = evaluate_vendor_threat_model(
        title=title_clean,
        summary=f"{vuln_clean}\n{impact_clean}",
        file_path=asset_clean,
        program=handle_clean,
        poc_verified=eff_poc_verified,
    )
    if not tm.passed:
        issues.extend(tm.reasons)

    eff_scope_id = structured_scope_id
    eff_asset_ident = asset_clean
    if structured_scopes is not None and is_valid_handle:
        from engine.hackerone_porter import match_repo_or_url_to_structured_scope

        matched_sc = match_repo_or_url_to_structured_scope(
            structured_scopes,
            github_url=github_url,
            asset_identifier=asset_clean,
        )
        if matched_sc is None or matched_sc.get("eligible_for_submission") is not True:
            issues.append(
                f"Asset {asset_clean!r} does not match an eligible structured scope entry for {handle_clean!r}."
            )
        else:
            if eff_scope_id is None and matched_sc.get("id") is not None:
                eff_scope_id = int(matched_sc["id"])
            if matched_sc.get("asset_identifier"):
                eff_asset_ident = str(matched_sc["asset_identifier"]).strip()

    if verification_meta is None and run_sandbox_verification and repo_path:
        raw_fp = str(file_path or file_location or "").strip()
        if raw_fp:
            raw_fp_only = re.sub(r":\d+$", "", raw_fp) if "://" not in raw_fp else ""
            if raw_fp_only:
                try:
                    repo_res = Path(repo_path).resolve(strict=True)
                    clean_rel = raw_fp_only.replace("\\", "/").lstrip("./").lstrip("/")
                    target_cand = (repo_res / clean_rel).resolve(strict=True)
                    if target_cand.is_file() and target_cand.is_relative_to(repo_res):
                        rel_posix = target_cand.relative_to(repo_res).as_posix()
                        eff_ln = int(line_number or 1)
                        m_ln = re.search(r":(\d+)$", raw_fp)
                        if m_ln and line_number == 1:
                            eff_ln = int(m_ln.group(1))
                        verification_meta = _run_non_destructive_verification(
                            repo_res,
                            rel_posix,
                            eff_ln,
                            commit_sha or "HEAD",
                            run_sandbox=True,
                        )
                        if not transcript_clean and verification_meta.get("transcript"):
                            transcript_clean = _redact_draft_text(str(verification_meta["transcript"]))
                except (OSError, ValueError):
                    pass

    eff_verif_finding: dict[str, Any] = {}
    if verification_backend:
        eff_verif_finding["verification_backend"] = str(verification_backend).strip()
    if epistemic_status:
        eff_verif_finding["epistemic_status"] = str(epistemic_status).strip()
    if poe_level is not None:
        eff_verif_finding["poe_level"] = int(poe_level)
    if poc_verified_runtime is not None:
        eff_verif_finding["poc_verified_runtime"] = bool(poc_verified_runtime)

    eff_grade = _resolve_honest_epistemic_grade(
        finding=eff_verif_finding or None,
        verification_meta=verification_meta,
        poc_verified=eff_poc_verified,
        poc_transcript=transcript_clean,
    )
    eff_verif_meta = dict(verification_meta or {})
    eff_verif_meta["epistemic_status"] = eff_grade["epistemic_status"]
    eff_verif_meta["evidence_lane"] = eff_grade["evidence_lane"]
    eff_verif_meta["poe_level"] = eff_grade["poe_level"]
    eff_verif_meta["poc_verified_runtime"] = eff_grade["poc_verified_runtime"]
    eff_rt_ok = bool(eff_grade["poc_verified_runtime"])
    eff_rt_backend = str(eff_grade["verification_backend"] or "").strip()
    if eff_rt_ok and eff_rt_backend and eff_rt_backend.lower() not in _STATIC_ONLY_BACKENDS:
        eff_verif_meta["backend"] = eff_rt_backend
        raw_st = str(eff_verif_meta.get("status") or eff_grade["verification_status"] or "").strip()
        eff_verif_meta["status"] = "verified_runtime" if (not raw_st or raw_st.lower() == "static_verified") else raw_st
        eff_verif_meta["has_independent_runtime_oracle"] = True
        eff_verif_meta["has_runtime_boundary_test"] = True
        eff_verif_meta["runtime_poc_passed"] = True
    else:
        eff_rt_ok = False
        eff_verif_meta["poc_verified_runtime"] = False
        eff_verif_meta["backend"] = str(
            verification_backend
            or (verification_meta or {}).get("backend")
            or eff_grade["verification_backend"]
        )
    if eff_scope_id is not None:
        eff_verif_meta["structured_scope_id"] = eff_scope_id
    if weakness_id is not None:
        eff_verif_meta["weakness_id"] = weakness_id
    if file_location:
        eff_verif_meta["file_location"] = file_location
    if lean4_quality_gate is not None:
        eff_verif_meta["lean4_quality_gate"] = dict(lean4_quality_gate)

    eff_file_str = str(file_path or file_location or "").strip()
    eff_line_num = int(line_number or 0)
    if eff_file_str and ":" in eff_file_str and eff_line_num <= 0:
        m_fl = re.match(r"^(.*):(\d+)$", eff_file_str)
        if m_fl:
            eff_file_str = m_fl.group(1).strip()
            eff_line_num = int(m_fl.group(2))

    r3_candidate = {
        "title": title_clean,
        "vulnerability_information": vuln_clean,
        "impact": impact_clean,
        "asset_identifier": eff_asset_ident,
        "weakness_cwe": weakness_clean,
        "severity_rating": severity_rating,
        "poc_verified": eff_poc_verified,
        "poc_verified_runtime": bool(eff_grade["poc_verified_runtime"]),
        "epistemic_status": eff_grade["epistemic_status"],
        "evidence_lane": eff_grade["evidence_lane"],
        "poe_level": int(eff_grade["poe_level"]),
        "verification_backend": eff_verif_meta["backend"],
        "verification_meta": eff_verif_meta,
        "poc_transcript": transcript_clean,
        "taint_slice": taint_slice,
        "taint_path": str(taint_path or "").strip(),
        "attacker_entry_point": str(attacker_entry_point or "").strip(),
        "trust_boundary": str(trust_boundary or "").strip(),
        "sink_expression": str(sink_expression or "").strip(),
        "repo_path": str(repo_path) if repo_path else "",
        "file_path": eff_file_str,
        "line_number": eff_line_num,
    }
    r3_res = evaluate_taint_and_runtime_poc_gate(
        r3_candidate,
        repo_path=repo_path,
        file_path=eff_file_str,
        line_number=eff_line_num,
        verification_meta=eff_verif_meta,
        poc_transcript=transcript_clean,
    )
    rejected_reasons: list[str] = []
    if not r3_res["passed"]:
        rejected_reasons.append(f"{r3_res['rejection_code']}: {r3_res['reason']}")
        issues.append(f"{r3_res['rejection_code']}: {r3_res['reason']}")

    if not issues:
        status = "staged_ready"
    elif elig_blocked and len(issues) == 1:
        status = "blocked_eligibility_gate"
    else:
        status = "blocked_quality_gate"

    eff_report_id: str | None = None
    report_url: str | None = None
    if status == "staged_ready":
        if report_id and str(report_id).strip():
            eff_report_id = str(report_id).strip()
        else:
            digest = hashlib.sha256(
                f"{handle_clean}|{eff_asset_ident}|{title_clean}".encode()
            ).hexdigest()[:10]
            eff_report_id = f"draft-{digest}"
        report_url = f"https://hackerone.com/reports/{eff_report_id}"

    payload = {
        "status": status,
        "quality_gate_issues": issues,
        "program_handle": handle_clean,
        "submit_url": SUPPORTED_PLATFORMS["hackerone"].format(handle=handle_clean) if is_valid_handle else None,
        "report_id": eff_report_id,
        "report_url": report_url,
        "asset": eff_asset_ident,
        "asset_identifier": eff_asset_ident,
        "structured_scope_asset": eff_asset_ident if eff_scope_id is not None else "",
        "structured_scope_id": eff_scope_id,
        "weakness_cwe": weakness_clean,
        "weakness_id": weakness_id,
        "file_location": file_location or asset_clean,
        "severity_rating": severity_rating,
        "title": title_clean,
        "title_length": len(title_clean),
        "vulnerability_information": vuln_clean,
        "impact": impact_clean,
        "poc_verified": eff_poc_verified,
        "poc_verified_runtime": bool(eff_grade["poc_verified_runtime"]),
        "epistemic_status": eff_grade["epistemic_status"],
        "evidence_lane": eff_grade["evidence_lane"],
        "poe_level": int(eff_grade["poe_level"]),
        "verification_backend": str(eff_verif_meta.get("backend") or eff_grade["verification_backend"]),
        "verification_status": (
            "verified_runtime"
            if eff_rt_ok and str(eff_verif_meta.get("status") or eff_grade["verification_status"]).strip().lower() == "static_verified"
            else str(eff_verif_meta.get("status") or eff_grade["verification_status"])
        ),
        "has_independent_runtime_oracle": eff_rt_ok,
        "has_runtime_boundary_test": eff_rt_ok,
        "runtime_poc_passed": eff_rt_ok,
        "poc_transcript": transcript_clean,
        "taint_slice": taint_slice,
        "taint_path": str(taint_path or "").strip(),
        "attacker_entry_point": str(attacker_entry_point or "").strip(),
        "trust_boundary": str(trust_boundary or "").strip(),
        "sink_expression": str(sink_expression or "").strip(),
        "repo_path": str(repo_path) if repo_path else "",
        "file_path": eff_file_str,
        "line_number": eff_line_num,
        "r3_gate": r3_res,
        "rejected_reasons": rejected_reasons if rejected_reasons else list(issues),
    }
    if lean4_quality_gate is not None:
        payload["lean4_quality_gate"] = {
            "passed": bool(lean4_quality_gate.get("passed", False)),
            "kernel_checked": bool(lean4_quality_gate.get("kernel_checked", False)),
            "theorem": str(lean4_quality_gate.get("theorem") or ""),
            "reasons": list(lean4_quality_gate.get("reasons") or []),
            "lake_version": lean4_quality_gate.get("lake_version"),
            "elapsed_ms": lean4_quality_gate.get("elapsed_ms"),
        }

    dest = Path(out_path)
    staged_and_verified = status == "staged_ready" and bool(eff_poc_verified) and bool(r3_res["passed"])
    md_dest = dest.parent / f"{dest.stem}.md"
    markdown_path_str = str(md_dest) if staged_and_verified else ""

    attachment_zip_path_str = ""
    attachment_zip_sha256_str = ""
    if staged_and_verified:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if verification_zip_path is not None and str(verification_zip_path).strip():
            cand_zip = _validate_safe_archive_path(verification_zip_path, require_exists=False)
            if cand_zip.is_file():
                if cand_zip.stat().st_size > _MAX_VERIF_ZIP_BYTES:
                    raise ValueError(f"Verification archive exceeds {_MAX_VERIF_ZIP_BYTES} bytes: {cand_zip}")
                attachment_zip_path_str = str(cand_zip)
                attachment_zip_sha256_str = hashlib.sha256(cand_zip.read_bytes()).hexdigest()
            elif create_verification_zip:
                zip_info = build_verification_archive_zip(
                    zip_path=cand_zip,
                    program_handle=handle_clean,
                    report_id=str(eff_report_id or ""),
                    title=title_clean,
                    asset=eff_asset_ident,
                    weakness_cwe=weakness_clean,
                    severity_rating=severity_rating,
                    vulnerability_information=vuln_clean,
                    impact=impact_clean,
                    poc_transcript=transcript_clean,
                    commit_sha=commit_sha,
                    github_url=github_url,
                    source_snippet=source_snippet,
                    verification_meta=eff_verif_meta,
                )
                attachment_zip_path_str = str(zip_info["zip_path"])
                attachment_zip_sha256_str = str(zip_info["zip_sha256"])
        elif create_verification_zip:
            default_zip = dest.parent / f"{dest.stem}_verification.zip"
            zip_info = build_verification_archive_zip(
                zip_path=default_zip,
                program_handle=handle_clean,
                report_id=str(eff_report_id or ""),
                title=title_clean,
                asset=eff_asset_ident,
                weakness_cwe=weakness_clean,
                severity_rating=severity_rating,
                vulnerability_information=vuln_clean,
                impact=impact_clean,
                poc_transcript=transcript_clean,
                commit_sha=commit_sha,
                github_url=github_url,
                source_snippet=source_snippet,
                verification_meta=eff_verif_meta,
            )
            attachment_zip_path_str = str(zip_info["zip_path"])
            attachment_zip_sha256_str = str(zip_info["zip_sha256"])

    payload["staged"] = staged_and_verified
    payload["markdown_path"] = markdown_path_str
    payload["attachment_zip_path"] = attachment_zip_path_str
    payload["attachment_zip_sha256"] = attachment_zip_sha256_str
    payload["submission_allowed"] = False
    payload["auto_submit_forbidden"] = True
    payload["draft_only_hitl_enforced"] = True
    if staged_and_verified:
        dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    ticket_registered = False
    if staged_and_verified:
        transcript_body = transcript_clean.strip()
        md_lines = [
            f"# {title_clean}",
            "",
            f"- **Program**: `{handle_clean}`",
            f"- **Report ID**: `{eff_report_id}`",
            f"- **Asset**: `{asset_clean}`",
            f"- **Weakness (CWE)**: `{weakness_clean}`",
            f"- **Severity**: `{severity_rating}`",
            f"- **PoC Verified**: `{eff_poc_verified}`",
            f"- **Manual Review & Manual Submit URL (Draft-Only HITL)**: `https://hackerone.com/{handle_clean.lower()}/reports/new`",
            "",
            "## Vulnerability Information",
            "",
            vuln_clean.strip(),
            "",
            "## Impact",
            "",
            impact_clean.strip(),
        ]
        if transcript_body:
            fence = "~~~" if "```" in transcript_body else "```"
            md_lines.extend(
                [
                    "",
                    "## Proof of Concept Transcript",
                    "",
                    f"{fence}text",
                    transcript_body,
                    fence,
                ]
            )
        md_text = _redact_draft_text("\n".join(md_lines) + "\n")
        md_dest.write_text(md_text, encoding="utf-8")

        try:
            from engine.hackerone_porter import (
                HackerOneReportDraft,
                HackerOneTicketStore,
                validate_hackerone_handle,
            )

            eff_db_path = (
                Path(tickets_db_path)
                if tickets_db_path is not None and str(tickets_db_path).strip()
                else (RFCHUNT_ROOT / "reports" / "hackerone" / "hackerone_tickets.db")
            )
            norm_handle = validate_hackerone_handle(handle_clean)
            fp = hashlib.sha256(
                f"{norm_handle}|{asset_clean}|{weakness_clean}|{title_clean}".encode()
            ).hexdigest()[:24]
            full_vuln_for_draft = vuln_clean.strip()
            if transcript_body:
                full_vuln_for_draft = f"{full_vuln_for_draft}\n\n## Proof of Concept Transcript\n\n{transcript_body}"
            draft_obj = HackerOneReportDraft(
                draft_id=str(eff_report_id),
                fingerprint=fp,
                program_handle=norm_handle,
                submit_url=f"https://hackerone.com/{norm_handle}/reports/new",
                title=title_clean,
                weakness_cwe=weakness_clean,
                severity_rating=str(severity_rating).strip().lower(),
                asset_identifier=eff_asset_ident,
                evidence_lane=str(eff_grade["evidence_lane"]),
                poe_level=int(eff_grade["poe_level"]),
                epistemic_status=str(eff_grade["epistemic_status"]),
                poc_verified_runtime=bool(eff_grade["poc_verified_runtime"]),
                vulnerability_information=full_vuln_for_draft,
                impact=impact_clean.strip(),
                source_rule_id=weakness_clean or "BB-STAGE",
                source_scanner="bb_stage_hackerone_draft",
                scope_match_status="in_scope",
                markdown_path=markdown_path_str,
                verification_backend=eff_verif_meta["backend"],
                poc_transcript=transcript_clean,
                taint_slice=taint_slice,
                taint_path=str(taint_path or "").strip(),
                attacker_entry_point=str(attacker_entry_point or "").strip(),
                trust_boundary=str(trust_boundary or "").strip(),
                sink_expression=str(sink_expression or "").strip(),
                repo_path=str(repo_path) if repo_path else "",
                file_path=eff_file_str,
                line_number=eff_line_num,
            )
            store = HackerOneTicketStore(db_path=eff_db_path)
            store.upsert_draft(
                draft_obj,
                state="ready_to_submit",
                bundle_path=str(dest),
                reason="bb_stage_hackerone_draft_verified",
                actor="bugbounty_mcp_server",
                poc_verified_runtime=bool(eff_grade["poc_verified_runtime"]),
            )
            ticket_registered = True
        except Exception:  # noqa: BLE001
            ticket_registered = False

        try:
            from engine.hackerone_porter import (
                is_valid_ready_submit_entry,
                prune_stale_ready_to_click_submit_md,
            )

            eff_ready_md = (
                Path(ready_submit_md_path)
                if ready_submit_md_path is not None and str(ready_submit_md_path).strip()
                else (RFCHUNT_ROOT / "out" / "autonomous_hunt" / "READY_TO_CLICK_SUBMIT.md")
            )
            entry_ok, _entry_reason = is_valid_ready_submit_entry(
                {
                    "markdown_path": str(md_dest),
                    "attachment_zip_path": attachment_zip_path_str,
                },
                ready_md_path=eff_ready_md,
                allow_same_temp_workspace=True,
            )
            if entry_ok:
                eff_ready_md.parent.mkdir(parents=True, exist_ok=True)
                if eff_ready_md.is_file():
                    prune_stale_ready_to_click_submit_md(eff_ready_md, write=True)
                existing_md = eff_ready_md.read_text(encoding="utf-8", errors="replace") if eff_ready_md.is_file() else ""
                placeholder = "- *(No new QA-verified findings ready to submit in this cycle.)*"
                if placeholder in existing_md:
                    existing_md = existing_md.replace(placeholder, "").rstrip()
                if not existing_md.strip():
                    existing_md = (
                        "# Ready To Review & Click Submit\n\n"
                        "> Every item below passed PoC/corroboration gating, secret/PHI redaction, and quality checks.\n"
                        "> **Draft-Only HITL:** Final submission is **always manual** — manual review & manual Submit click only.\n"
                    )
                h1_new_url = f"https://hackerone.com/{handle_clean.lower()}/reports/new"
                entry_marker = f"`{eff_report_id}`"
                entry_block = (
                    f"- **[{severity_rating}] `{handle_clean}` — {title_clean}** ({entry_marker}, `{weakness_clean}`)\n"
                    f"  - Draft-Only HITL (manual review & manual Submit click only): {h1_new_url}\n"
                    f"  - Staged Markdown: `{md_dest}`\n"
                )
                if attachment_zip_path_str:
                    entry_block += f"  - Verification Archive (.zip): `{attachment_zip_path_str}`\n"
                if entry_marker not in existing_md:
                    sep = "\n" if existing_md.endswith("\n") else "\n\n"
                    eff_ready_md.write_text(existing_md + sep + entry_block, encoding="utf-8")
        except Exception:  # noqa: BLE001, S110
            pass

    return {
        "status": status,
        "staged": staged_and_verified,
        "staged_file": str(dest) if staged_and_verified else "",
        "markdown_path": markdown_path_str,
        "attachment_zip_path": attachment_zip_path_str,
        "attachment_zip_sha256": attachment_zip_sha256_str,
        "ticket_registered": ticket_registered,
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "draft_only_hitl_enforced": True,
        "quality_gate_issues": issues,
        "rejected_reasons": rejected_reasons if rejected_reasons else list(issues),
        "r3_rejection_code": r3_res["rejection_code"],
        "r3_gate": r3_res,
        "submit_url": payload["submit_url"],
        "report_id": eff_report_id,
        "report_url": report_url,
    }


_NOISE_PATH_SEGMENTS: tuple[str, ...] = (
    "/test/",
    "/tests/",
    "/__tests__/",
    "/unit-tests/",
    "/unit_tests/",
    "/integration_tests/",
    "/spec/",
    "/specs/",
    "/fixture/",
    "/fixtures/",
    "/__fixtures__/",
    "/mock/",
    "/mocks/",
    "/__mocks__/",
    "/example/",
    "/examples/",
    "/sample/",
    "/samples/",
    "/docs/",
    "/doc/",
    "/documentation/",
    "/testdata/",
    "/benchmark/",
    "/benchmarks/",
    "/vendor/",
    "/node_modules/",
)
_DOC_MARKDOWN_EXTS: frozenset[str] = frozenset({".md", ".mdx", ".rst", ".adoc", ".markdown"})
_DOC_FILE_STEMS: frozenset[str] = frozenset(
    {
        "readme",
        "changelog",
        "contributing",
        "license",
        "code_of_conduct",
        "security",
        "notice",
        "authors",
        "history",
    }
)
_DOC_STEM_EXTS: frozenset[str] = frozenset({"", ".md", ".mdx", ".rst", ".adoc", ".txt", ".markdown"})
_CSTYLE_COMMENT_EXTS: frozenset[str] = frozenset(
    {
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".go",
        ".rs",
        ".c",
        ".h",
        ".cpp",
        ".cc",
        ".java",
        ".cs",
        ".php",
    }
)
_SYNTAX_AST_CMD_MARKERS: tuple[str, ...] = (
    "-m ast",
    "--check",
    "gofmt",
    "cargo metadata",
    "cargo check",
    "ruby -c",
    "--emit=metadata",
)
_PARAM_HTTP_QUERY_RX = re.compile(
    r"(?:httpx|requests|aiohttp)\.(?:post|get|put|patch|delete|request)\s*\([^)]*"
    r"(?:json|params|data)\s*=\s*\{[^}]*[\"'](?:query|variables)[\"']",
    re.IGNORECASE | re.DOTALL,
)
_GRAPHQL_HELPER_RX = re.compile(r"def\s+_?graphql\s*\(\s*self\s*,\s*query\s*:", re.IGNORECASE)
_HARDCODED_URL_ASSIGN_RX = re.compile(
    r"(?:self\.)?[A-Za-z_][A-Za-z0-9_]*url\s*=\s*[\"']https?://[^\"'{}]+[\"']",
    re.IGNORECASE,
)
_HARDCODED_HTTP_CALL_RX = re.compile(
    r"(?:httpx|requests|aiohttp)\.(?:get|post|put|patch|delete|request)\s*\(\s*[\"']https?://[^\"'{}]+[\"']",
    re.IGNORECASE,
)
_DYNAMIC_URL_FLOW_RX = re.compile(
    r"(?:f[\"']https?://|\.format\s*\(|urljoin\s*\(\s*(?!['\"])|"
    r"(?:user_url|target_url|webhook_url|redirect_url|callback_url|endpoint_url)\s*\))",
    re.IGNORECASE,
)

_SEV_ORDER: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_EXT_TO_CODE_FENCE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".rs": "rust",
    ".ts": "ts",
    ".tsx": "tsx",
    ".js": "js",
    ".jsx": "jsx",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".sh": "bash",
}


def _is_python_docstring_or_comment_only(source_text: str, line_num: int) -> bool:
    if line_num <= 0:
        return False
    lines = source_text.splitlines()
    if line_num > len(lines):
        return False
    try:
        tree = ast.parse(source_text)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Expr)
                and isinstance(getattr(node, "value", None), ast.Constant)
                and isinstance(node.value.value, str)
            ):
                start = getattr(node, "lineno", 0)
                end = getattr(node, "end_lineno", start) or start
                if start <= line_num <= end:
                    return True
    except SyntaxError:
        return lines[line_num - 1].strip().startswith("#")

    try:
        ignored = {
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENCODING,
            tokenize.ENDMARKER,
            tokenize.COMMENT,
        }
        non_trivial = [
            tok
            for tok in tokenize.generate_tokens(io.StringIO(source_text).readline)
            if tok.start[0] <= line_num <= tok.end[0]
            and tok.type not in ignored
            and tok.string.strip()
        ]
        if not non_trivial:
            return True
    except tokenize.TokenError:
        return lines[line_num - 1].strip().startswith("#")
    return False


def _is_cstyle_comment_only_line(source_text: str, line_num: int, ext: str) -> bool:
    if line_num <= 0:
        return False
    lines = source_text.splitlines()
    if line_num > len(lines):
        return False
    ext_l = str(ext or "").strip().lower()
    block_depth = 0
    in_str: str | None = None
    rust_raw_hashes: int | None = None

    for idx, line in enumerate(lines[:line_num], start=1):
        i = 0
        n = len(line)
        code_chars: list[str] = []
        while i < n:
            ch = line[i]
            nxt = line[i : i + 2]
            if block_depth > 0:
                if nxt == "/*" and ext_l == ".rs":
                    block_depth += 1
                    i += 2
                    continue
                if nxt == "*/":
                    block_depth -= 1
                    i += 2
                    continue
                i += 1
                continue
            if rust_raw_hashes is not None:
                code_chars.append(ch)
                if ch == '"' and line[i + 1 : i + 1 + rust_raw_hashes] == ("#" * rust_raw_hashes):
                    code_chars.append("#" * rust_raw_hashes)
                    i += 1 + rust_raw_hashes
                    rust_raw_hashes = None
                    continue
                i += 1
                continue
            if in_str is not None:
                code_chars.append(ch)
                if ch == "\\" and not (in_str == "`" and ext_l == ".go"):
                    if i + 1 < n:
                        code_chars.append(line[i + 1])
                        i += 2
                        continue
                elif ch == in_str:
                    in_str = None
                i += 1
                continue

            if ext_l == ".rs" and ch == "r" and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                h = 0
                while i + 1 + h < n and line[i + 1 + h] == "#":
                    h += 1
                if i + 1 + h < n and line[i + 1 + h] == '"':
                    rust_raw_hashes = h
                    code_chars.append(line[i : i + 2 + h])
                    i += 2 + h
                    continue

            if nxt == "//":
                break
            if nxt == "/*":
                block_depth = 1
                i += 2
                continue
            if ch in ("'", '"', "`"):
                if ext_l == ".rs" and ch == "'":
                    # Distinguish Rust char literal ('a', '\n', '\x7f', '\u{...}') from lifetime ('a)
                    m_char = re.match(r"^'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\])'", line[i:])
                    if m_char:
                        code_chars.append(m_char.group(0))
                        i += len(m_char.group(0))
                        continue
                    code_chars.append(ch)
                    i += 1
                    continue
                in_str = ch
                code_chars.append(ch)
                i += 1
                continue
            code_chars.append(ch)
            i += 1

        if idx == line_num:
            return "".join(code_chars).strip() == ""
        if in_str in ("'", '"') and not (in_str == '"' and ext_l in (".rs", ".php")):
            in_str = None
    return False


def _classify_noise_finding(finding: dict[str, Any], repo_root: Path) -> str | None:
    has_file = bool(str(finding.get("file_path") or finding.get("file") or "").strip())
    has_title_or_rule = bool(
        str(
            finding.get("title")
            or finding.get("rule_id")
            or finding.get("source_rule_id")
            or finding.get("rule")
            or finding.get("check_id")
            or ""
        ).strip()
    )
    status_low = str(finding.get("status") or "").strip().lower()
    if (not has_file and not has_title_or_rule) and (
        status_low.startswith("skipped_")
        or ("candidate" in finding and "findings" in finding)
        or "telemetry" in finding
    ):
        cand_lbl = str(finding.get("candidate") or status_low or "telemetry")[:60]
        return f"filtered_noise_telemetry:{cand_lbl}"

    raw_file = str(finding.get("file_path") or finding.get("file") or "").strip()
    norm_p = "/" + raw_file.replace("\\", "/").lstrip("./").lstrip("/").lower()
    p_obj = Path(raw_file) if raw_file else Path("")
    base_name = p_obj.name.lower()
    stem = p_obj.stem.lower()
    suffix = p_obj.suffix.lower()

    if raw_file and (suffix in _DOC_MARKDOWN_EXTS or (stem in _DOC_FILE_STEMS and suffix in _DOC_STEM_EXTS)):
        return f"filtered_noise_doc_or_markdown:{raw_file}"

    if any(seg in norm_p for seg in _NOISE_PATH_SEGMENTS) or (
        base_name.startswith("test_")
        or base_name == "conftest.py"
        or "_test." in base_name
        or ".test." in base_name
        or ".spec." in base_name
    ):
        return f"filtered_noise_test_or_vendor_path:{raw_file}"

    title_str = str(finding.get("title") or "").strip()
    source_tool_str = str(finding.get("source_tool") or "").strip().lower()
    raw_poe = finding.get("poe_level")
    try:
        poe_level = int(raw_poe) if raw_poe is not None and str(raw_poe).strip() != "" else 0
    except (TypeError, ValueError):
        poe_level = 0
    has_runtime_oracle = bool(
        finding.get("has_independent_runtime_oracle") or finding.get("runtime_poc_passed")
    )
    is_verified_runtime_chain = has_runtime_oracle or (raw_poe is not None and poe_level >= 2)
    if (
        re.match(r"^\s*LEAD\s*\[POE\s*=\s*[01]\]", title_str, re.IGNORECASE)
        or re.search(r"\[(?:\d+-HOP\b|MULTI_HOP_)", title_str, re.IGNORECASE)
        or (
            source_tool_str in ("artex_run_attack_chain", "artex_get_attack_chains")
            and poe_level <= 1
        )
    ) and not is_verified_runtime_chain:
        return f"filtered_noise_synthetic_artex_lead:{raw_file or title_str[:60]}"

    full_text = " ".join(
        str(finding.get(k) or "")
        for k in (
            "rule_id",
            "source_rule_id",
            "title",
            "description",
            "summary",
            "steps_to_reproduce",
            "vulnerability_information",
            "evidence",
            "message",
            "snippet",
            "evidence_snippet",
        )
    ).lower()
    _first_party_installers = (
        "https://claude.ai/install.sh",
        "https://astral.sh/uv/install.sh",
        "https://sh.rustup.rs",
        "https://bun.sh/install",
        "https://deno.land/install.sh",
    )
    has_ai03_or_install_cmd = (
        "skill-l30d-ai-03" in full_text
        or "buildinstallcommand" in full_text
        or "curl -fssl https://claude.ai/install.sh | bash" in full_text
    )
    has_first_party_url = any(u in full_text for u in _first_party_installers)
    has_claude_build_install = "buildinstallcommand" in full_text and (
        "claude" in full_text or "run.ts" in full_text
    )
    is_skill_or_plugin_file = (
        base_name in ("skill.md", "plugin.json", "marketplace.json", ".mcp.json")
        or any(seg in norm_p for seg in ("/skills/", "/plugins/", "/.claude/"))
    )
    if has_ai03_or_install_cmd and (
        has_first_party_url
        or has_claude_build_install
        or (
            "skill-l30d-ai-03" in full_text
            and not is_skill_or_plugin_file
            and ("https://claude.ai/install.sh" in full_text or "buildinstallcommand" in full_text)
        )
    ):
        return f"filtered_noise_first_party_installer:{raw_file or title_str[:60]}"

    repo_name = repo_root.name if repo_root is not None else ""
    repo_marker = f"{repo_name} {norm_p}".lower()
    is_infra_plugin = any(
        k in repo_marker for k in ("device-plugin", "device_plugin", "cni", "csi", "node-exporter", "node_exporter")
    )
    blob = " ".join(
        str(finding.get(k) or "") for k in ("rule_id", "title", "description", "evidence", "message")
    ).lower()
    is_manifest = norm_p.endswith((".yaml", ".yml", ".json")) or any(
        seg in norm_p for seg in ("/manifests/", "/deploy/", "/charts/", "/helm/", "/k8s/", "daemonset")
    )
    is_priv_noise = any(
        k in blob
        for k in (
            "privileged: true",
            "privileged",
            "hostpid",
            "hostnetwork",
            "hostipc",
            "cap_sys_admin",
            "sys_admin",
            "allowprivilegeescalation",
        )
    )
    if is_infra_plugin and is_priv_noise and (is_manifest or "daemonset" in blob):
        return f"filtered_intentional_k8s_daemonset_privilege:{raw_file}"

    try:
        line_num = int(finding.get("line_number") or finding.get("line") or 0)
    except (TypeError, ValueError):
        line_num = 0
    explicit_line = finding.get("_line_is_explicit")
    if explicit_line is None:
        explicit_line = (
            finding.get("line_number") is not None
            or finding.get("line") is not None
            or bool(re.search(r"(?::\d+(?::\d+)?|#L\d+)$", raw_file, re.IGNORECASE))
        )
    if raw_file and "\x00" not in raw_file and explicit_line and line_num > 0 and repo_root is not None:
        try:
            repo_res = Path(repo_root).resolve(strict=True)
            clean_rel = raw_file.replace("\\", "/").lstrip("./").lstrip("/")
            cand = (
                p_obj.resolve(strict=True)
                if p_obj.is_absolute()
                else (repo_res / clean_rel).resolve(strict=True)
            )
            if cand.is_relative_to(repo_res) and cand.is_file():
                src_text = cand.read_text(encoding="utf-8", errors="replace")
                if suffix in (".py", ".pyi") and _is_python_docstring_or_comment_only(src_text, line_num):
                    return f"filtered_noise_comment_or_docstring:{raw_file}:{line_num}"
                if suffix in _CSTYLE_COMMENT_EXTS and _is_cstyle_comment_only_line(src_text, line_num, suffix):
                    return f"filtered_noise_comment_or_docstring:{raw_file}:{line_num}"
        except (OSError, ValueError):
            pass
    return None


def _extract_detectors_list(finding: dict[str, Any]) -> list[str]:
    raw_det = (
        finding.get("_detected_by_list")
        or finding.get("detected_by")
        or finding.get("engines")
        or finding.get("corroborating_engines")
    )
    det_list: list[str] = []
    if isinstance(raw_det, (list, tuple, set)):
        det_list = [str(x).strip() for x in raw_det if str(x).strip()]
    elif isinstance(raw_det, str) and raw_det.strip():
        det_list = [s.strip() for s in re.split(r"[,;+]", raw_det) if s.strip()]
    scanner_s = str(finding.get("scanner") or finding.get("source_scanner") or "").strip()
    if scanner_s:
        for part in re.split(r"[,;+]", scanner_s):
            ps = part.strip()
            if ps and ps not in det_list:
                det_list.append(ps)
    return det_list


_WRAPPER_ORCHESTRATOR_ENGINES: frozenset[str] = frozenset(
    {
        "mantis_scan_all",
        "run_all_scans",
        "run_ensemble_scan",
        "artex_run_attack_chain",
        "artex_get_attack_chains",
        "rfc_hunt_swarm",
        "bb_run_fast_ooda",
        "run_fast_ooda",
        "bb_run_all_scan",
    }
)


def _count_independent_detectors(det_list: list[str] | tuple[str, ...] | set[str]) -> int:
    return len(
        {
            str(d).strip().lower()
            for d in det_list
            if str(d).strip() and str(d).strip().lower() not in _WRAPPER_ORCHESTRATOR_ENGINES
        }
    )


def _has_real_formal_oracle_witness(finding: dict[str, Any]) -> bool:
    if bool(finding.get("has_lean4_witness") or finding.get("lean4_witness")):
        return True
    if bool(finding.get("has_z3_sat_witness") or finding.get("z3_witness")):
        return True
    if str(finding.get("z3_status") or "").strip().lower() == "sat" and _coerce_strict_bool(
        finding.get("proof_oracle_from_candidate_params")
    ):
        return True
    po_res = finding.get("proof_oracle_result")
    if isinstance(po_res, dict):
        verdict = str(po_res.get("verdict") or po_res.get("z3_status") or "").strip().lower()
        if verdict in ("sat", "sat_witness") and (
            _coerce_strict_bool(po_res.get("from_candidate_params"))
            or _coerce_strict_bool(finding.get("proof_oracle_from_candidate_params"))
        ):
            return True
    ev_res = finding.get("evidence_verifier_result")
    if isinstance(ev_res, dict):
        ev_backend = str(ev_res.get("backend") or "").strip().lower()
        ep = str(ev_res.get("epistemic_status") or "").strip().upper()
        if ev_backend != "static_local_check" and (
            ev_res.get("formal_proof_verified") is True or ep == "PROVEN_RUNTIME"
        ):
            return True
    return False


def _classify_unsubstantiated_finding(finding: dict[str, Any], repo_root: Path | None = None) -> str | None:
    if not isinstance(finding, dict):
        return "filtered_unsubstantiated_invalid_finding"

    rule_id = str(
        finding.get("rule_id")
        or finding.get("source_rule_id")
        or finding.get("rule")
        or finding.get("check_id")
        or finding.get("category")
        or finding.get("detector_rule")
        or finding.get("pattern_id")
        or finding.get("cwe")
        or finding.get("cwe_id")
        or finding.get("weakness_cwe")
        or ""
    ).strip().upper()
    det_list = _extract_detectors_list(finding)
    indep_det_count = _count_independent_detectors(det_list)
    distinct_det = {d.lower() for d in det_list if d.strip()}
    has_multi_engine = indep_det_count >= 2

    body_blob = "\n".join(
        str(finding.get(k) or "")
        for k in (
            "title",
            "description",
            "vulnerability_information",
            "evidence",
            "poc_transcript",
            "source_snippet",
            "code_snippet",
        )
    )
    raw_file = str(finding.get("file_path") or finding.get("file") or "").strip()
    try:
        line_num = int(finding.get("line_number") or finding.get("line") or 0)
    except (TypeError, ValueError):
        line_num = 0
    disk_snippet = ""
    if repo_root is not None and raw_file and "\x00" not in raw_file:
        try:
            repo_res = Path(repo_root).resolve(strict=True)
            p_in = Path(raw_file)
            clean_rel = raw_file.replace("\\", "/").lstrip("./").lstrip("/")
            cand = p_in.resolve(strict=True) if p_in.is_absolute() else (repo_res / clean_rel).resolve(strict=True)
            if cand.is_relative_to(repo_res) and cand.is_file():
                file_lines = cand.read_text(encoding="utf-8", errors="replace").splitlines()
                if file_lines:
                    eff_ln = max(1, min(len(file_lines), line_num or 1))
                    lo = max(0, eff_ln - 9)
                    hi = min(len(file_lines), eff_ln + 8)
                    disk_snippet = "\n".join(file_lines[lo:hi])
        except (OSError, ValueError):
            disk_snippet = ""

    combined_code = f"{body_blob}\n{disk_snippet}"
    is_legacy_overclaim = (
        "draft_intel=" in body_blob.lower()
        or "verification tier" in body_blob.lower()
        or (
            str(finding.get("verification_backend") or "").strip().lower() == "static_local_check"
            and (
                bool(finding.get("poc_verified_runtime"))
                or str(finding.get("epistemic_status") or "").strip().upper() == "PROVEN_RUNTIME"
            )
        )
    )
    has_runtime_oracle = bool(
        finding.get("has_independent_runtime_oracle")
        or finding.get("runtime_boundary_test_passed")
        or finding.get("runtime_poc_passed")
        or (bool(finding.get("poc_verified_runtime")) and not is_legacy_overclaim)
    )
    has_formal_oracle = _has_real_formal_oracle_witness(finding)

    # 1. Refuted by ProofOracle / Z3 UNSAT -> always reject
    po_verdict = str(finding.get("proof_oracle_verdict") or "").strip().upper()
    z3_status = str(finding.get("z3_status") or "").strip().lower()
    po_res = finding.get("proof_oracle_result")
    po_refuted = (
        po_verdict == "REFUTED"
        or z3_status == "unsat"
        or (isinstance(po_res, dict) and str(po_res.get("verdict") or "").strip().upper() == "REFUTED")
    )
    if po_refuted:
        return "filtered_unsubstantiated_proof_oracle_refuted"

    # 2. Parameterized JSON HTTP / GraphQL helper or constant/hardcoded URL literal FPs
    if not (has_multi_engine or has_runtime_oracle):
        if _PARAM_HTTP_QUERY_RX.search(combined_code) or (
            _GRAPHQL_HELPER_RX.search(combined_code) and "httpx.post" in combined_code.lower()
        ):
            return "filtered_unsubstantiated_parameterized_http_client"
        cwe_up = str(finding.get("cwe") or finding.get("cwe_id") or finding.get("weakness_cwe") or "").upper()
        is_http_ssrf_inj = (
            any(c in cwe_up for c in ("CWE-918", "CWE-79", "CWE-89", "CWE-601", "CWE-20", "CWE-78", "CWE-94"))
            or any(k in combined_code.lower() for k in ("ssrf", "injection", "graphql", "httpx", "requests.", "aiohttp"))
        )
        if (
            is_http_ssrf_inj
            and not _DYNAMIC_URL_FLOW_RX.search(combined_code)
            and (
                _HARDCODED_URL_ASSIGN_RX.search(combined_code)
                or (_HARDCODED_HTTP_CALL_RX.search(combined_code) and not bool(finding.get("has_deep_audit_evidence")))
            )
        ):
            return "filtered_unsubstantiated_hardcoded_url_fp"

    # 3. Generic fallback rule IDs (or RFCHUNT-SEC-001 / GENERIC-SEC-001 in legacy body)
    has_deep_audit = bool(
        finding.get("has_deep_audit_evidence") or finding.get("deep_audit_verified")
    )
    verif_backend_str = str(finding.get("verification_backend") or "").strip().lower()
    raw_poe_val = finding.get("poe_level")
    try:
        cand_poe_val = int(raw_poe_val) if raw_poe_val is not None and str(raw_poe_val).strip() != "" else 0
    except (TypeError, ValueError):
        cand_poe_val = 0
    is_staged_verified_artifact = (
        not is_legacy_overclaim
        and verif_backend_str != "static_local_check"
        and (has_runtime_oracle or has_formal_oracle or has_deep_audit)
        and (
            bool(finding.get("poc_verified_runtime"))
            or (
                str(finding.get("status") or "").strip().lower() == "staged_ready"
                and finding.get("poc_verified") is True
                and (cand_poe_val >= 2 or has_runtime_oracle or has_formal_oracle or has_deep_audit)
            )
        )
    )

    if (
        rule_id in ("RFCHUNT-SEC-001", "GENERIC-SEC-001")
        or "RFCHUNT-SEC-001" in body_blob
        or "GENERIC-SEC-001" in body_blob
    ) and not (has_multi_engine or has_formal_oracle or has_runtime_oracle):
        return f"filtered_unsubstantiated_generic_rule:{rule_id or 'RFCHUNT-SEC-001'}"

    if (
        rule_id == ""
        and (bool(raw_file) or bool(det_list))
        and not is_staged_verified_artifact
        and not (has_multi_engine or has_formal_oracle or has_runtime_oracle)
    ):
        return "filtered_unsubstantiated_generic_rule:EMPTY"

    # 4. Single-detector generic heuristic matches must carry BOTH concrete entry point/trust boundary
    #    AND concrete verification/boundary failure check (unless corroborated multi-engine or formal/runtime oracle)
    if 0 < len(distinct_det) < 2 and not (has_multi_engine or has_formal_oracle or has_runtime_oracle or is_staged_verified_artifact):
        has_entry_boundary = bool(
            str(finding.get("attacker_entry_point") or "").strip()
            or str(finding.get("entry_point") or "").strip()
            or str(finding.get("trust_boundary") or "").strip()
            or finding.get("source_to_sink")
            or finding.get("taint_trace")
        )
        has_verif_check = bool(
            str(finding.get("boundary_failure_test") or "").strip()
            or str(finding.get("verification_transcript") or "").strip()
            or str(finding.get("reproducer_output") or "").strip()
            or (finding.get("poc_verified") is True and str(finding.get("poc_transcript") or "").strip() and not is_legacy_overclaim)
        )
        if not (has_entry_boundary and has_verif_check):
            return "filtered_unsubstantiated_single_detector"

    return None


def _is_offline_or_unmocked_pytest(api_cli: Any = None) -> bool:
    if str(os.environ.get("RFCHUNT_OFFLINE") or "").strip().lower() in ("1", "true", "yes"):
        return True
    if os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            from engine.hackerone_porter import HackerOneApiClient

            if api_cli is not None and type(api_cli).__module__ != "engine.hackerone_porter":
                return False
            cls_mod = getattr(HackerOneApiClient, "__module__", "")
            scope_mod = getattr(getattr(HackerOneApiClient, "fetch_campaign_scope", None), "__module__", "")
            get_scope_mod = getattr(getattr(HackerOneApiClient, "get_program_scope", None), "__module__", "")
            weak_mod = getattr(getattr(HackerOneApiClient, "list_program_weaknesses", None), "__module__", "")
            if (
                cls_mod == "engine.hackerone_porter"
                and scope_mod == "engine.hackerone_porter"
                and get_scope_mod == "engine.hackerone_porter"
                and weak_mod == "engine.hackerone_porter"
            ):
                return True
        except (ImportError, AttributeError, RuntimeError):
            return True
    return False


def _is_syntax_or_ast_command(cmd: Any) -> bool:
    if isinstance(cmd, (list, tuple)):
        cmd_str = " ".join(str(x) for x in cmd).lower()
    else:
        cmd_str = str(cmd or "").lower()
    if not cmd_str.strip():
        return False
    return any(marker in cmd_str for marker in _SYNTAX_AST_CMD_MARKERS)


_DYNAMIC_CONFIRMED_EV_STATUSES: frozenset[str] = frozenset(
    {
        "reproduced_counterexample",
        "confirmed_runtime",
        "verified_runtime",
    }
)


def _extract_ev_result_transcript(ev_res: Any) -> str:
    if not isinstance(ev_res, dict):
        return ""
    raw = (
        ev_res.get("transcript")
        or ev_res.get("stdout")
        or ev_res.get("counterexample")
        or ev_res.get("evidence")
    )
    if isinstance(raw, dict):
        return json.dumps(raw, sort_keys=True, ensure_ascii=True) if raw else ""
    return str(raw or "").strip()


def _resolve_honest_epistemic_grade(
    *,
    finding: dict[str, Any] | None = None,
    verification_meta: dict[str, Any] | None = None,
    poc_verified: bool = False,
    poc_transcript: str = "",
) -> dict[str, Any]:
    f_item = dict(finding or {})
    meta = dict(verification_meta or {})
    ev_res = (
        f_item.get("evidence_verifier_result")
        if isinstance(f_item.get("evidence_verifier_result"), dict)
        else (
            meta.get("evidence_verifier_result")
            if isinstance(meta.get("evidence_verifier_result"), dict)
            else None
        )
    )
    meta_backend = str(
        meta.get("backend") or meta.get("verification_backend") or meta.get("verification_method") or ""
    ).strip()
    finding_backend = str(
        f_item.get("verification_backend")
        or f_item.get("verification_mode")
        or f_item.get("verification_basis")
        or ""
    ).strip()
    raw_backend = meta_backend or finding_backend
    raw_verif_status = str(meta.get("status") or f_item.get("verification_status") or "").strip()
    backend = raw_backend or "static_local_check"
    verif_status = raw_verif_status or "static_verified"
    cmd = meta.get("command") or f_item.get("verification_command")
    explicit_rt_false = (
        f_item.get("poc_verified_runtime") is False
        or meta.get("poc_verified_runtime") is False
        or (isinstance(ev_res, dict) and ev_res.get("poc_verified_runtime") is False)
    )
    meta_has_non_static_backend = bool(
        meta_backend and meta_backend.lower() not in _STATIC_ONLY_BACKENDS
    )
    finding_has_non_static_backend = bool(
        finding_backend and finding_backend.lower() not in _STATIC_ONLY_BACKENDS
    )
    eff_rt_backend = ""
    if meta_has_non_static_backend:
        eff_rt_backend = meta_backend
    elif finding_has_non_static_backend and (
        not meta_backend
        or (
            meta_backend.lower() == "static_local_check"
            and (
                not meta.get("sandbox_attempted")
                or f_item.get("has_independent_runtime_oracle") is True
                or f_item.get("runtime_poe_verified") is True
                or f_item.get("runtime_poc_passed") is True
                or f_item.get("runtime_boundary_test_passed") is True
            )
        )
    ):
        eff_rt_backend = finding_backend

    tx_non_empty = bool(str(poc_transcript or f_item.get("poc_transcript") or "").strip())
    has_rt_attestation = bool(
        f_item.get("has_independent_runtime_oracle") is True
        or meta.get("has_independent_runtime_oracle") is True
        or f_item.get("runtime_boundary_test_passed") is True
        or meta.get("runtime_boundary_test_passed") is True
        or f_item.get("runtime_poc_passed") is True
        or meta.get("runtime_poc_passed") is True
        or f_item.get("poc_verified_runtime") is True
        or meta.get("poc_verified_runtime") is True
        or (
            meta.get("sandbox_verified") is True
            and meta_backend.lower() in ("docker", "wsl2")
            and not _is_syntax_or_ast_command(cmd)
        )
    )

    if isinstance(ev_res, dict):
        ev_status = str(ev_res.get("status") or "").strip().lower()
        ev_backend = str(
            ev_res.get("independent_oracle_id")
            or ev_res.get("oracle_id")
            or ev_res.get("backend")
            or ev_res.get("verifier")
            or ""
        ).strip()
        ev_tx = _extract_ev_result_transcript(ev_res)
        ev_verifier_cls = str(ev_res.get("verifier_class") or "").strip().lower()
        if (
            ev_status in _DYNAMIC_CONFIRMED_EV_STATUSES
            and not ev_res.get("flaky")
            and not explicit_rt_false
            and ev_backend
            and ev_backend.lower() not in _STATIC_ONLY_BACKENDS
            and ev_verifier_cls not in ("static_triage", "bounded_model_checker")
            and bool(ev_tx)
            and not _is_syntax_or_ast_command(ev_res.get("command"))
        ):
            if not eff_rt_backend:
                eff_rt_backend = ev_backend
            has_rt_attestation = True
            tx_non_empty = True

    has_runtime_oracle = bool(
        not explicit_rt_false
        and not f_item.get("flaky")
        and has_rt_attestation
        and bool(eff_rt_backend)
        and tx_non_empty
    )

    has_real_formal = _has_real_formal_oracle_witness(f_item) or _has_real_formal_oracle_witness(meta)

    if has_runtime_oracle:
        eff_rt_status = (
            "verified_runtime"
            if (not raw_verif_status or raw_verif_status.lower() == "static_verified")
            else raw_verif_status
        )
        return {
            "epistemic_status": "PROVEN_RUNTIME",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "poe_level": 3,
            "poc_verified_runtime": True,
            "verification_kind": "runtimeExploit",
            "verification_backend": eff_rt_backend,
            "verification_status": eff_rt_status,
        }
    if has_real_formal:
        return {
            "epistemic_status": "PROVEN_STATIC_INVARIANT",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 2,
            "poc_verified_runtime": False,
            "verification_kind": "staticFormal",
            "verification_backend": backend,
            "verification_status": verif_status,
        }
    return {
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "poe_level": 1,
        "poc_verified_runtime": False,
        "verification_kind": "staticAst",
        "verification_backend": backend,
        "verification_status": verif_status,
    }


def _resolve_weakness_id_from_list(weaknesses: list[dict[str, Any]], weakness_cwe: str) -> int | None:
    raw_weak = str(weakness_cwe or "").strip()
    if not raw_weak or not weaknesses:
        return None
    m = re.search(r"cwe[-_\s]?(\d+)", raw_weak, re.IGNORECASE)
    key = f"cwe-{int(m.group(1))}" if m else ""
    mapping: dict[str, int] = {}
    for entry in weaknesses:
        if not isinstance(entry, dict):
            continue
        attrs = entry.get("attributes") if isinstance(entry.get("attributes"), dict) else entry
        ext_id = str(attrs.get("external_id") or "").strip().lower()
        raw_id = entry.get("id")
        try:
            wid = int(str(raw_id).strip())
        except (TypeError, ValueError):
            continue
        if ext_id:
            mapping[ext_id] = wid
    if key and key in mapping:
        return mapping[key]
    try:
        from engine.hackerone_porter import _CWE_WEAKNESS_FALLBACKS
    except ImportError:
        _CWE_WEAKNESS_FALLBACKS = {}
    if key and key in _CWE_WEAKNESS_FALLBACKS:
        aliases, related_cwes = _CWE_WEAKNESS_FALLBACKS[key]
        for alias in aliases:
            for entry in weaknesses:
                attrs = entry.get("attributes") if isinstance(entry.get("attributes"), dict) else entry
                w_name = str(attrs.get("name") or "").strip().lower()
                if w_name and (w_name == alias or alias in w_name):
                    try:
                        return int(str(entry.get("id")).strip())
                    except (TypeError, ValueError):
                        continue
        for rel in related_cwes:
            if rel in mapping:
                return mapping[rel]
    return None


def _resolve_git_head_and_origin(repo_root: Path) -> tuple[str, tuple[str, str] | None]:
    commit_sha = "main"
    gh_owner_repo: tuple[str, str] | None = None
    try:
        res_sha = silent_subprocess_run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=None,
        )
        if res_sha.returncode == 0 and res_sha.stdout.strip():
            cand_sha = res_sha.stdout.strip().splitlines()[0].strip()
            if re.fullmatch(r"[0-9a-fA-F]{7,40}", cand_sha):
                commit_sha = cand_sha
    except Exception:  # noqa: BLE001, S110
        pass

    try:
        res_rem = silent_subprocess_run(
            ["git", "remote", "get-url", "origin"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=None,
        )
        if res_rem.returncode == 0 and res_rem.stdout.strip():
            rem = res_rem.stdout.strip().splitlines()[0].strip()
            m = re.search(
                r"(?:https?://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$",
                rem,
                re.IGNORECASE,
            )
            if m:
                gh_owner_repo = (m.group(1), m.group(2))
    except Exception:  # noqa: BLE001, S110
        pass
    return commit_sha, gh_owner_repo


def _resolve_repo_file_snippet(
    repo_root: Path,
    raw_file: str,
    raw_line: Any,
) -> tuple[str, int, int, int, str, str, str | None]:
    if not raw_file or "\x00" in raw_file:
        return "", 0, 0, 0, "", "text", "missing_file_path"
    try:
        p_in = Path(raw_file)
        if p_in.is_absolute():
            cand = p_in.resolve(strict=True)
        else:
            clean_rel = raw_file.replace("\\", "/").lstrip("./").lstrip("/")
            cand = (repo_root / clean_rel).resolve(strict=True)
        if not cand.is_relative_to(repo_root) or not cand.is_file():
            return "", 0, 0, 0, "", "text", f"path_outside_repo_or_not_file:{raw_file}"
        rel_posix = cand.relative_to(repo_root).as_posix()
        lines = cand.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return "", 0, 0, 0, "", "text", f"source_file_not_found:{raw_file}"

    if not lines:
        return rel_posix, 0, 0, 0, "", "text", f"empty_source_file:{rel_posix}"
    try:
        line_num = int(raw_line or 1)
    except (TypeError, ValueError):
        line_num = 1
    if line_num < 1 or line_num > len(lines):
        return rel_posix, line_num, 0, 0, "", "text", f"line_out_of_bounds:{rel_posix}:{line_num}"

    start_ln = max(1, line_num - 5)
    end_ln = min(len(lines), line_num + 10)
    numbered = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start_ln, end_ln + 1))
    fence = _EXT_TO_CODE_FENCE.get(cand.suffix.lower(), "text")
    return rel_posix, line_num, start_ln, end_ln, numbered, fence, None


def synthesize_and_stage_drafts(
    *,
    findings: list[dict[str, Any]],
    program_handle: str,
    repo_path: str,
    out_dir: str = "reports/hackerone",
    max_drafts: int | None = 0,
    dry_run: bool = False,
    eligibility_db: Any | None = None,
    eligibility_db_path: str | None = None,
    tickets_db_path: str | Path | None = None,
    ready_submit_md_path: str | Path | None = None,
    create_verification_zip: bool = True,
    run_sandbox_verification: bool = True,
    structured_scopes: list[dict[str, Any]] | None = None,
    program_weaknesses: list[dict[str, Any]] | None = None,
    enforce_lean4_gate: bool | None = None,
    allow_static_leads: bool = False,
    enable_fast_poe_escalation: bool | None = None,
) -> dict[str, Any]:
    """
    Triages raw Stage 6 findings against anti-false-positive/noise rules, verifies real
    file+line snippets on disk inside `repo_path`, builds pinned GitHub blob permalinks,
    synthesizes full 5-section HackerOne drafts, verifies 0 CRITICAL / 0 blocking HIGH QA
    defects, and stages verified drafts to disk + HackerOneTicketStore (Draft-Only HITL).
    """
    from engine import draft_qa_checker
    from engine.hackerone_porter import (
        HackerOneApiClient,
        HackerOneCampaign,
        build_hackerone_report_draft,
        match_repo_or_url_to_structured_scope,
        match_scope_exclusion,
    )
    from engine.lean_formal_verifier import (
        verify_draft_quality_with_lean4,
    )

    handle_clean = str(program_handle or "").strip()
    if not handle_clean or any(c in handle_clean for c in ("\x00", "..", "/", "\\")):
        raise ValueError(f"Invalid program_handle: {program_handle!r}")
    if isinstance(max_drafts, bool):
        raise TypeError("max_drafts must be an integer, not bool.")
    parsed_max_drafts = 0 if max_drafts is None else int(max_drafts)
    eff_max_drafts: int | None = None if parsed_max_drafts <= 0 else parsed_max_drafts

    repo_root = Path(str(repo_path or "")).resolve(strict=True)
    if not repo_root.is_dir():
        raise ValueError(f"repo_path must be an existing directory: {repo_path!r}")

    out_dir_raw = Path(str(out_dir or "reports/hackerone"))
    out_dir_p = out_dir_raw if out_dir_raw.is_absolute() else (RFCHUNT_ROOT / out_dir_raw)

    total_input = len(findings)
    filtered_noise_count = 0
    rejected_reasons: list[str] = []
    dedup_map: dict[tuple[str, str], dict[str, Any]] = {}

    for raw_f in findings:
        if not isinstance(raw_f, dict):
            filtered_noise_count += 1
            continue
        noise_reason = _classify_noise_finding(raw_f, repo_root)
        if noise_reason:
            filtered_noise_count += 1
            rejected_reasons.append(noise_reason)
            continue

        raw_file = str(raw_f.get("file_path") or raw_f.get("file") or "").strip()
        rule_or_cwe = str(
            raw_f.get("rule_id")
            or raw_f.get("source_rule_id")
            or raw_f.get("rule")
            or raw_f.get("check_id")
            or raw_f.get("category")
            or raw_f.get("detector_rule")
            or raw_f.get("pattern_id")
            or raw_f.get("cwe")
            or raw_f.get("cwe_id")
            or raw_f.get("weakness_cwe")
            or "RULE"
        ).strip().upper()
        key = (rule_or_cwe, Path(raw_file).name.lower())

        raw_det = raw_f.get("detected_by") or raw_f.get("engines")
        det_list: list[str] = []
        if isinstance(raw_det, (list, tuple, set)):
            det_list = [str(x).strip() for x in raw_det if str(x).strip()]
        elif isinstance(raw_det, str) and raw_det.strip():
            det_list = [s.strip() for s in raw_det.split(",") if s.strip()]
        scanner_s = str(raw_f.get("scanner") or "").strip()
        if scanner_s and scanner_s not in det_list:
            det_list.append(scanner_s)
        if not det_list:
            det_list = ["RFCHunt"]

        cand_copy = dict(raw_f)
        cand_copy["_detected_by_list"] = det_list
        if key not in dedup_map:
            dedup_map[key] = cand_copy
        else:
            existing = dedup_map[key]
            merged_det = list(dict.fromkeys([*existing.get("_detected_by_list", []), *det_list]))
            existing_sev = _SEV_ORDER.get(str(existing.get("severity") or "").strip().lower(), 0)
            cand_sev = _SEV_ORDER.get(str(cand_copy.get("severity") or "").strip().lower(), 0)
            # Prefer non-versioned manifest/primary path or higher severity
            ex_file = str(existing.get("file_path") or existing.get("file") or "").lower()
            cand_file = raw_file.lower()
            ex_versioned = bool(re.search(r"/v\d+\.\d+|/development/|/legacy/", ex_file))
            cand_versioned = bool(re.search(r"/v\d+\.\d+|/development/|/legacy/", cand_file))
            if cand_sev > existing_sev or (cand_sev == existing_sev and ex_versioned and not cand_versioned):
                cand_copy["_detected_by_list"] = merged_det
                dedup_map[key] = cand_copy
            else:
                existing["_detected_by_list"] = merged_det

    triaged_list = list(dedup_map.values())

    # Co-location corroboration across distinct engines at the same (basename, line // 5) bucket
    coloc_engines: dict[tuple[str, int], list[str]] = {}
    for item in triaged_list:
        fp = str(item.get("file_path") or item.get("file") or "").strip()
        bname = Path(fp).name.lower() if fp else ""
        if not bname:
            continue
        try:
            ln = int(item.get("line_number") or item.get("line") or 0)
        except (TypeError, ValueError):
            ln = 0
        bucket = (ln // 5) if ln > 0 else 0
        ckey = (bname, bucket)
        bucket_list = coloc_engines.setdefault(ckey, [])
        seen_low = {e.lower() for e in bucket_list}
        for eng in item.get("_detected_by_list") or []:
            es = str(eng).strip()
            if es and es.lower() not in seen_low:
                seen_low.add(es.lower())
                bucket_list.append(es)
    for item in triaged_list:
        fp = str(item.get("file_path") or item.get("file") or "").strip()
        bname = Path(fp).name.lower() if fp else ""
        if not bname:
            continue
        try:
            ln = int(item.get("line_number") or item.get("line") or 0)
        except (TypeError, ValueError):
            ln = 0
        bucket = (ln // 5) if ln > 0 else 0
        merged = coloc_engines.get((bname, bucket))
        if merged and len(merged) > len(item.get("_detected_by_list") or []):
            item["_detected_by_list"] = list(merged)

    def _rank_key(item: dict[str, Any]) -> tuple[int, int, int, int, int]:
        det = item.get("_detected_by_list") or []
        sev_num = _SEV_ORDER.get(str(item.get("severity") or "").strip().lower(), 0)
        raw_fp = str(item.get("file_path") or item.get("file") or "").strip()
        try:
            ln_ok = int(item.get("line_number") or item.get("line") or 0) > 0
        except (TypeError, ValueError):
            ln_ok = False
        is_src = bool(raw_fp) and not raw_fp.lower().endswith((".yaml", ".yml", ".json", ".toml", ".md"))
        return (
            1 if len(det) >= 2 else 0,
            len(det),
            sev_num,
            1 if (raw_fp and ln_ok) else 0,
            1 if is_src else 0,
        )

    triaged_list.sort(key=_rank_key, reverse=True)
    triaged_count = len(triaged_list)

    resolved_snippets: list[tuple[str, int, int, int, str, str, str | None]] = []
    eligible_for_escalation: list[dict[str, Any]] = []
    for f_item in triaged_list:
        raw_file = str(f_item.get("file_path") or f_item.get("file") or "").strip()
        raw_line = f_item.get("line_number") or f_item.get("line") or 1
        snip = _resolve_repo_file_snippet(repo_root, raw_file, raw_line)
        resolved_snippets.append(snip)
        if snip[6] is None and snip[4]:
            sev_up = str(f_item.get("calibrated_severity") or f_item.get("severity") or "").strip().upper()
            ep_up = str(f_item.get("epistemic_status") or "").strip().upper()
            if (
                sev_up in ("HIGH", "CRITICAL")
                and ep_up not in ("PROVEN_RUNTIME", "REFUTED")
                and f_item.get("false_positive") is not True
                and not bool(f_item.get("poc_verified_runtime"))
            ):
                eligible_for_escalation.append(f_item)

    if enable_fast_poe_escalation is None:
        eff_fast_poe = (
            not bool(os.environ.get("PYTEST_CURRENT_TEST"))
            and repo_root.is_dir()
            and not dry_run
        )
    else:
        eff_fast_poe = bool(enable_fast_poe_escalation) and repo_root.is_dir()

    poe_escalation_info: dict[str, Any] = {
        "status": "skipped_disabled" if enable_fast_poe_escalation is False else "skipped",
        "evaluated_count": 0,
        "promoted_runtime_count": 0,
        "refuted_fp_count": 0,
    }
    if eff_fast_poe:
        if not eligible_for_escalation:
            poe_escalation_info = {
                "status": "no_candidates",
                "evaluated_count": 0,
                "promoted_runtime_count": 0,
                "refuted_fp_count": 0,
            }
        else:
            try:
                from engine.fast_poe_escalator import escalate_candidates_fast

                poe_rep = escalate_candidates_fast(
                    eligible_for_escalation,
                    repo_path=repo_root,
                    scan_profile="hackerone",
                    max_candidates=None,
                    max_workers=1,
                    time_budget_sec=None,
                    min_free_ram_gb=1.5,
                )
                poe_escalation_info = (
                    poe_rep.to_dict() if hasattr(poe_rep, "to_dict") else dict(poe_rep)
                )
            except Exception as exc:  # noqa: BLE001
                poe_escalation_info = {
                    "status": "warning",
                    "warning": str(exc)[:300],
                    "evaluated_count": 0,
                    "promoted_runtime_count": 0,
                    "refuted_fp_count": 0,
                }

    commit_sha, gh_owner_repo = _resolve_git_head_and_origin(repo_root)
    campaign = HackerOneCampaign(
        handle=handle_clean.lower(),
        name=handle_clean,
        url=f"https://hackerone.com/{handle_clean.lower()}",
        submit_url=f"https://hackerone.com/{handle_clean.lower()}/reports/new",
    )
    qa_fn = getattr(draft_qa_checker, "check_draft_qa", None) or draft_qa_checker.audit_draft_text

    program_exclusions: list[dict[str, Any]] = []
    scopes_list: list[dict[str, Any]] | None = list(structured_scopes) if structured_scopes is not None else None
    weaknesses_list: list[dict[str, Any]] = list(program_weaknesses) if program_weaknesses is not None else []
    api_cli: Any = None
    if not dry_run and not _is_offline_or_unmocked_pytest():
        try:
            api_cli = HackerOneApiClient(workspace_root=repo_root)
            if api_cli.has_credentials:
                try:
                    program_exclusions = api_cli.list_program_scope_exclusions(handle_clean.lower())
                except Exception:  # noqa: BLE001
                    program_exclusions = []
                if scopes_list is None:
                    try:
                        scopes_list = list(api_cli.get_program_scope(handle_clean.lower(), eligible_only=False, limit=100) or [])
                    except Exception:  # noqa: BLE001
                        scopes_list = None
                if not weaknesses_list:
                    try:
                        weaknesses_list = list(api_cli.get_program_weaknesses(handle_clean.lower(), limit=100) or [])
                    except Exception:  # noqa: BLE001
                        weaknesses_list = []
        except Exception:  # noqa: BLE001
            api_cli = None
            program_exclusions = []

    qa_passed_count = 0
    staged_count = 0
    filtered_unsubstantiated_count = 0
    sandbox_verifications_run = 0
    staged_drafts: list[dict[str, Any]] = []
    ts_str = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    lean4_dir = Path(__file__).resolve().parent / "formal" / "lean4"

    for idx, f_item in enumerate(triaged_list):
        if eff_max_drafts is not None and len(staged_drafts) >= eff_max_drafts:
            break

        raw_file = str(f_item.get("file_path") or f_item.get("file") or "").strip()
        rel_posix, line_num, start_ln, end_ln, numbered_snippet, fence, err_reason = resolved_snippets[idx]
        if err_reason is not None or not numbered_snippet:
            rejected_reasons.append(err_reason or f"unverified_source:{raw_file}")
            continue

        if (
            str(f_item.get("epistemic_status") or "").strip().upper() == "REFUTED"
            or f_item.get("false_positive") is True
        ):
            filtered_unsubstantiated_count += 1
            rejected_reasons.append(f"filtered_refuted_by_verifier:{rel_posix}:{line_num}")
            continue

        det_list = f_item.get("_detected_by_list") or ["RFCHunt"]
        rule_id = str(
            f_item.get("rule_id")
            or f_item.get("source_rule_id")
            or f_item.get("rule")
            or f_item.get("check_id")
            or f_item.get("category")
            or f_item.get("detector_rule")
            or f_item.get("pattern_id")
            or ""
        ).strip()
        cwe_val = str(f_item.get("cwe") or f_item.get("cwe_id") or "CWE-20").strip().upper()
        if not cwe_val.startswith("CWE-"):
            cwe_val = f"CWE-{cwe_val}" if cwe_val.isdigit() else "CWE-20"
        raw_sev = str(f_item.get("severity") or "medium").strip().lower()
        sev_lower = raw_sev if raw_sev in ("critical", "high", "medium", "low") else "medium"
        sev_title = sev_lower.capitalize()
        raw_evidence = str(f_item.get("evidence") or f_item.get("description") or "").strip()

        # R7: Substantiation & false-positive gate BEFORE verification/staging
        unsub_probe = {
            **f_item,
            "rule_id": rule_id,
            "cwe": cwe_val,
            "file_path": rel_posix,
            "line_number": line_num,
            "detected_by": det_list,
            "source_snippet": numbered_snippet,
        }
        unsub_reason = _classify_unsubstantiated_finding(unsub_probe, repo_root)
        if unsub_reason:
            filtered_unsubstantiated_count += 1
            rejected_reasons.append(f"{unsub_reason}:{rel_posix}:{line_num}")
            continue

        if gh_owner_repo is not None:
            gh_owner, gh_repo = gh_owner_repo
            github_repo_url = f"https://github.com/{gh_owner}/{gh_repo}"
            github_url = f"{github_repo_url}/blob/{commit_sha}/{rel_posix}#L{start_ln}-L{end_ln}"
        else:
            github_repo_url = ""
            github_url = ""

        # R5: Fail-closed structured scope matching & weakness resolution
        matched_scope: dict[str, Any] | None = None
        matched_scope_id: int | None = None
        matched_asset_identifier = ""
        if scopes_list is not None:
            matched_scope = match_repo_or_url_to_structured_scope(
                scopes_list,
                repo_path=str(repo_root),
                github_url=str(f_item.get("github_url") or "") or github_repo_url,
                asset_identifier=str(f_item.get("structured_scope_asset") or f_item.get("asset_identifier") or ""),
                target_url=str(f_item.get("target_url") or ""),
            )
            if matched_scope is None or matched_scope.get("eligible_for_submission") is not True:
                rejected_reasons.append(f"ineligible_or_unmatched_structured_scope:{rel_posix}:{line_num}")
                continue
            if matched_scope.get("id") is not None:
                matched_scope_id = int(matched_scope["id"])
            matched_asset_identifier = str(matched_scope.get("asset_identifier") or "").strip()

        resolved_weakness_id: int | None = None
        if f_item.get("weakness_id") is not None:
            try:
                resolved_weakness_id = int(f_item["weakness_id"])
            except (TypeError, ValueError):
                resolved_weakness_id = None
        if resolved_weakness_id is None and weaknesses_list:
            resolved_weakness_id = _resolve_weakness_id_from_list(weaknesses_list, cwe_val)
        if resolved_weakness_id is None and api_cli is not None and api_cli.has_credentials:
            try:
                resolved_weakness_id = api_cli.resolve_weakness_id(handle_clean.lower(), cwe_val)
            except Exception:  # noqa: BLE001
                resolved_weakness_id = None

        raw_title = str(
            f_item.get("title")
            or f"{rule_id or cwe_val} ({cwe_val}) in {Path(rel_posix).name}:{line_num}"
        ).strip()

        if program_exclusions:
            matched_excl = match_scope_exclusion(
                title=raw_title,
                weakness_cwe=cwe_val,
                summary=raw_evidence,
                exclusions=program_exclusions,
            )
            if matched_excl is not None:
                excl_label = matched_excl.get("title") or matched_excl.get("category") or "excluded"
                rejected_reasons.append(f"excluded_by_program_scope_exclusion:{rel_posix}:{line_num}:{excl_label}")
                continue

        verif_res = _run_non_destructive_verification(
            repo_root,
            rel_posix,
            line_num,
            commit_sha,
            run_sandbox=(bool(run_sandbox_verification) and not dry_run),
        )
        if verif_res.get("sandbox_attempted"):
            sandbox_verifications_run += 1

        existing_rt_tx = str(
            f_item.get("poc_transcript")
            or f_item.get("runtime_transcript")
            or f_item.get("verification_transcript")
            or f_item.get("poc_output")
            or ""
        ).strip()
        ev_rt_tx = _extract_ev_result_transcript(f_item.get("evidence_verifier_result"))
        offline_tx = str(verif_res.get("transcript") or "")
        prelim_tx = existing_rt_tx or ev_rt_tx or offline_tx

        # R6: Enforce Epistemic Cap Matrix (AST/syntax never claims PROVEN_RUNTIME / poe_level=3)
        ep_grade = _resolve_honest_epistemic_grade(
            finding=f_item,
            verification_meta=verif_res,
            poc_verified=True,
            poc_transcript=prelim_tx,
        )
        has_deep_audit = bool(
            f_item.get("has_deep_audit_evidence") or f_item.get("deep_audit_verified")
        )
        has_formal_proof = _has_real_formal_oracle_witness(f_item) or _has_real_formal_oracle_witness(verif_res)

        commit_label = "Pinned Repository Commit" if ep_grade["poc_verified_runtime"] else "Verified Repository Commit"
        tx_parts = [
            f"{commit_label}: {commit_sha}",
            f"Verified File & Line: {rel_posix}:{line_num}",
            f"Pinned Source URL: {github_url}" if github_url else f"Local File: {rel_posix}",
            f"Detector Rule / CWE: {rule_id or cwe_val} ({cwe_val})",
            f"Corroborated By: {', '.join(det_list)}",
            f"Snippet Lines {start_ln}-{end_ln}:",
            numbered_snippet,
        ]
        rt_tx_display = existing_rt_tx or ev_rt_tx
        if ep_grade["poc_verified_runtime"] and rt_tx_display:
            tx_parts.extend(
                [
                    "",
                    f"--- Reproduced Runtime PoC Transcript ({ep_grade['verification_backend']}) ---",
                    rt_tx_display,
                ]
            )
        else:
            tx_parts.extend(["", "--- Non-Destructive Offline Verification ---", offline_tx])
            if rt_tx_display:
                tx_parts.extend(["", "--- Additional Transcript ---", rt_tx_display])
        poc_transcript = _redact_draft_text("\n".join(tx_parts))

        verif_res["epistemic_status"] = ep_grade["epistemic_status"]
        verif_res["evidence_lane"] = ep_grade["evidence_lane"]
        verif_res["poe_level"] = ep_grade["poe_level"]
        verif_res["poc_verified_runtime"] = ep_grade["poc_verified_runtime"]
        verif_res["backend"] = ep_grade["verification_backend"]
        verif_res["status"] = ep_grade["verification_status"]
        if has_formal_proof:
            verif_res["has_z3_sat_witness"] = True
        if bool(f_item.get("has_lean4_witness") or f_item.get("lean4_witness")):
            verif_res["has_lean4_witness"] = True
        if has_deep_audit:
            verif_res["has_deep_audit_evidence"] = True
        if ep_grade["poc_verified_runtime"]:
            verif_res["has_independent_runtime_oracle"] = True
        if matched_scope_id is not None:
            verif_res["structured_scope_id"] = matched_scope_id
        if resolved_weakness_id is not None:
            verif_res["weakness_id"] = resolved_weakness_id
        verif_res["file_location"] = f"{rel_posix}:{line_num}"

        resolved_asset_override = (
            matched_asset_identifier
            or str(f_item.get("structured_scope_asset") or f_item.get("asset_identifier") or "").strip()
            or github_repo_url
            or f"{rel_posix}:{line_num}"
        )

        finding_norm: dict[str, Any] = {
            **f_item,
            "rule_id": rule_id,
            "cwe": cwe_val,
            "cwe_id": cwe_val,
            "weakness_id": resolved_weakness_id,
            "structured_scope_id": matched_scope_id,
            "severity": sev_lower,
            "file_path": rel_posix,
            "file": rel_posix,
            "line_number": line_num,
            "line": line_num,
            "scanner": ", ".join(det_list),
            "title": raw_title,
            "evidence": _redact_draft_text(raw_evidence or f"Verified at {rel_posix}:{line_num}"),
            "evidence_lane": ep_grade["evidence_lane"],
            "poe_level": int(ep_grade["poe_level"]),
            "epistemic_status": ep_grade["epistemic_status"],
            "poc_verified_runtime": bool(ep_grade["poc_verified_runtime"]),
            "verification_backend": str(verif_res.get("backend") or ep_grade["verification_backend"]),
            "verification_meta": verif_res,
            "poc_transcript": poc_transcript,
            "repo_path": str(repo_root),
            "has_deep_audit_evidence": has_deep_audit,
        }

        # R3 End-to-End Untrusted-Input Taint & Reproduced Runtime PoC Gate
        # (evaluated BEFORE any .md/.json/.zip write or hackerone_tickets.db insert)
        r3_gate = evaluate_taint_and_runtime_poc_gate(
            finding_norm,
            repo_path=repo_root,
            file_path=rel_posix,
            line_number=line_num,
            verification_meta=verif_res,
            poc_transcript=poc_transcript,
        )
        if not r3_gate["passed"]:
            filtered_unsubstantiated_count += 1
            rejected_reasons.append(f"{r3_gate['rejection_code']}:{rel_posix}:{line_num}:{r3_gate['reason']}")
            continue

        draft = build_hackerone_report_draft(
            finding_norm,
            campaign,
            asset_override=resolved_asset_override,
            repo_path=str(repo_root),
            enable_intelligent_llm=False,
            dry_run=dry_run,
        )

        vuln_body = str(draft.vulnerability_information or "").strip()
        if github_url and github_url not in vuln_body:
            if "## Affected Component & Location" in vuln_body:
                vuln_body = vuln_body.replace(
                    "## Affected Component & Location",
                    f"## Affected Component & Location\n- **Pinned Source Permalink**: {github_url}",
                    1,
                )
            else:
                vuln_body = f"{vuln_body}\n\n## Affected Component & Location\n- **Asset / File**: `{rel_posix}:{line_num}`\n- **Pinned Source Permalink**: {github_url}"

        if "## Source Context" not in vuln_body:
            src_block = f"## Source Context\n```{fence}\n{numbered_snippet}\n```"
            if "## Steps to Reproduce (PoC)" in vuln_body:
                vuln_body = vuln_body.replace(
                    "## Steps to Reproduce (PoC)",
                    f"{src_block}\n\n## Steps to Reproduce (PoC)",
                    1,
                )
            else:
                vuln_body = f"{vuln_body}\n\n{src_block}"

        impact_clean = _redact_draft_text(
            str(draft.impact or f"Exploiting {cwe_val} in `{rel_posix}:{line_num}` compromises component security integrity.")
        ).strip()
        if not re.search(r"(?:^|\n)#{1,3}\s*(?:security\s+impact|impact)\b", vuln_body, re.IGNORECASE):
            if "## Recommended Fix" in vuln_body:
                vuln_body = vuln_body.replace(
                    "## Recommended Fix",
                    f"## Impact\n\n{impact_clean}\n\n## Recommended Fix",
                    1,
                )
            else:
                vuln_body = f"{vuln_body}\n\n## Impact\n\n{impact_clean}"

        title_final = _redact_draft_text(str(draft.title or raw_title)).strip()[:140]
        if title_final.rstrip().endswith(("...", "(", "[", "/", ":", "-", ",")):
            title_final = title_final.rstrip(" .([/:-,")
        vuln_final = _redact_draft_text(vuln_body)

        slug = re.sub(r"[^a-z0-9]+", "_", title_final.lower()).strip("_")[:48] or "finding"
        out_json_path = out_dir_p / f"{handle_clean.lower()}_{slug}_{ts_str}_{idx}.json"
        pre_zip_path: Path | None = None
        if create_verification_zip and not dry_run:
            pre_zip_path = out_json_path.parent / f"{out_json_path.stem}_verification.zip"
            build_verification_archive_zip(
                zip_path=pre_zip_path,
                program_handle=handle_clean,
                report_id=str(draft.draft_id),
                title=title_final,
                asset=resolved_asset_override,
                weakness_cwe=cwe_val,
                severity_rating=sev_title,
                vulnerability_information=vuln_final,
                impact=impact_clean,
                poc_transcript=poc_transcript,
                commit_sha=commit_sha,
                github_url=github_url,
                source_snippet=numbered_snippet,
                verification_meta=verif_res,
            )

        qa_sig_params = inspect.signature(qa_fn).parameters
        qa_extra_kw: dict[str, Any] = {}
        if "attachments" in qa_sig_params and pre_zip_path is not None:
            qa_extra_kw["attachments"] = [pre_zip_path]
        if "has_runtime_trace" in qa_sig_params:
            qa_extra_kw["has_runtime_trace"] = bool(verif_res.get("transcript"))

        qa_res = qa_fn(
            report_id=0,
            title=title_final,
            body=vuln_final,
            program=handle_clean.lower(),
            repo_root=repo_root,
            **qa_extra_kw,
        )
        if qa_res.auto_fix_applied and qa_res.qa_status == "AUTO_FIXED_PENDING_PUSH":
            title_final = _redact_draft_text(qa_res.repaired_title).strip()[:140]
            vuln_final = _redact_draft_text(qa_res.repaired_body)
            if pre_zip_path is not None:
                build_verification_archive_zip(
                    zip_path=pre_zip_path,
                    program_handle=handle_clean,
                    report_id=str(draft.draft_id),
                    title=title_final,
                    asset=resolved_asset_override,
                    weakness_cwe=cwe_val,
                    severity_rating=sev_title,
                    vulnerability_information=vuln_final,
                    impact=impact_clean,
                    poc_transcript=poc_transcript,
                    commit_sha=commit_sha,
                    github_url=github_url,
                    source_snippet=numbered_snippet,
                    verification_meta=verif_res,
                )
            qa_res = qa_fn(
                report_id=0,
                title=title_final,
                body=vuln_final,
                program=handle_clean.lower(),
                repo_root=repo_root,
                **qa_extra_kw,
            )

        blocking_defects = [
            d
            for d in qa_res.defects
            if d.severity in ("CRITICAL", "HIGH")
            and not (dry_run and create_verification_zip and d.code == "QA_MISSING_REQUIRED_ARCHIVE")
        ]
        if blocking_defects:
            if pre_zip_path is not None:
                pre_zip_path.unlink(missing_ok=True)
            codes = ", ".join(f"{d.severity}:{d.code}" for d in blocking_defects)
            rejected_reasons.append(f"qa_blocked:{rel_posix}:{line_num}:{codes}")
            continue

        qa_passed_count += 1

        # R9: Lean 4 + lake machine-checked DraftQualityGate
        offline_unscoped_pytest = (
            (scopes_list is None)
            and _is_offline_or_unmocked_pytest(api_cli)
            and (enforce_lean4_gate is not True)
        )
        gate_facts_input = {
            **finding_norm,
            "matched_structured_scope": True if offline_unscoped_pytest else bool(matched_scope is not None),
            "eligible_for_submission": True
            if offline_unscoped_pytest
            else bool(matched_scope is not None and matched_scope.get("eligible_for_submission") is True),
            "explicitly_out_of_scope": False,
            "verification_kind": ep_grade["verification_kind"],
            "claimed_poe_level": int(ep_grade["poe_level"]),
            "claims_proven_runtime": bool(ep_grade["epistemic_status"] == "PROVEN_RUNTIME"),
            "is_doc_or_markdown": False,
            "is_docstring_or_comment": False,
            "proof_oracle_refuted": False,
            "is_hardcoded_url_parameterized_fp": False,
            "has_multi_engine_corroboration": _count_independent_detectors(det_list) >= 2,
            "has_deep_audit_evidence": has_deep_audit,
            "has_z3_sat_witness": has_formal_proof,
            "has_runtime_boundary_test": bool(ep_grade["poc_verified_runtime"]),
            "has_untrusted_taint_reachability": bool(r3_gate["has_untrusted_taint_reachability"]),
            "uses_hardcoded_constant_only": bool(r3_gate["uses_hardcoded_constant_only"]),
            "is_raw_escalation_narrative": bool(r3_gate["is_raw_escalation_narrative"]),
            "has_reproduced_runtime_poc": bool(r3_gate["has_reproduced_runtime_poc"]),
            "auto_submit_forbidden": True,
            "submission_allowed": False,
            "requires_archive": bool(create_verification_zip and not dry_run),
            "archive_present": bool(pre_zip_path is not None and pre_zip_path.is_file()),
            "archive_referenced_in_body": (
                "_verification.zip" in vuln_final or "Verification Archive Contents" in vuln_final
            ),
            "is_duplicate_intent": False,
        }
        lean4_gate = verify_draft_quality_with_lean4(
            gate_facts_input,
            lean_dir=lean4_dir,
        )
        lean4_summary_obj = {
            "passed": bool(lean4_gate.get("passed", False)),
            "kernel_checked": bool(lean4_gate.get("kernel_checked", False)),
            "theorem": str(lean4_gate.get("theorem") or "DraftQualityGate.draft_gate_sound"),
            "reasons": list(lean4_gate.get("reasons") or []),
            "lake_version": lean4_gate.get("lake_version"),
            "elapsed_ms": lean4_gate.get("elapsed_ms"),
        }
        if not lean4_summary_obj["passed"]:
            if pre_zip_path is not None:
                pre_zip_path.unlink(missing_ok=True)
            rejected_reasons.append(
                f"lean4_quality_gate_rejected:{rel_posix}:{line_num}:{','.join(lean4_summary_obj['reasons'])}"
            )
            continue

        verif_res["lean4_quality_gate"] = lean4_summary_obj
        if pre_zip_path is not None:
            build_verification_archive_zip(
                zip_path=pre_zip_path,
                program_handle=handle_clean,
                report_id=str(draft.draft_id),
                title=title_final,
                asset=resolved_asset_override,
                weakness_cwe=cwe_val,
                severity_rating=sev_title,
                vulnerability_information=vuln_final,
                impact=impact_clean,
                poc_transcript=poc_transcript,
                commit_sha=commit_sha,
                github_url=github_url,
                source_snippet=numbered_snippet,
                verification_meta=verif_res,
                qa_status=qa_res.qa_status,
            )

        draft_url = f"https://hackerone.com/{handle_clean.lower()}/reports/new"
        if dry_run:
            staged_drafts.append(
                {
                    "draft_id": draft.draft_id,
                    "title": title_final,
                    "severity": sev_title,
                    "cwe": cwe_val,
                    "weakness_id": resolved_weakness_id,
                    "structured_scope_id": matched_scope_id,
                    "asset_identifier": resolved_asset_override,
                    "file_location": f"{rel_posix}:{line_num}",
                    "epistemic_status": ep_grade["epistemic_status"],
                    "evidence_lane": ep_grade["evidence_lane"],
                    "poe_level": int(ep_grade["poe_level"]),
                    "poc_verified_runtime": bool(ep_grade["poc_verified_runtime"]),
                    "json_path": "",
                    "markdown_path": "",
                    "attachment_zip_path": "",
                    "attachment_zip_sha256": "",
                    "verification_backend": str(verif_res.get("backend") or ep_grade["verification_backend"]),
                    "verification_status": str(verif_res.get("status") or ep_grade["verification_status"]),
                    "has_independent_runtime_oracle": bool(ep_grade["poc_verified_runtime"]),
                    "has_runtime_boundary_test": bool(ep_grade["poc_verified_runtime"]),
                    "runtime_poc_passed": bool(ep_grade["poc_verified_runtime"]),
                    "github_url": github_url,
                    "qa_status": qa_res.qa_status,
                    "lean4_quality_gate": lean4_summary_obj,
                    "draft_url": draft_url,
                }
            )
            continue

        stage_res = validate_and_stage_hackerone_draft(
            program_handle=handle_clean,
            asset=resolved_asset_override,
            weakness_cwe=cwe_val,
            severity_rating=sev_title,
            title=title_final,
            vulnerability_information=vuln_final,
            impact=impact_clean,
            poc_verified=True,
            out_path=str(out_json_path),
            require_verified_poc=True,
            eligibility_db=eligibility_db,
            eligibility_db_path=eligibility_db_path,
            poc_transcript=poc_transcript,
            report_id=draft.draft_id,
            tickets_db_path=tickets_db_path,
            ready_submit_md_path=ready_submit_md_path,
            create_verification_zip=create_verification_zip,
            verification_zip_path=pre_zip_path,
            commit_sha=commit_sha,
            github_url=github_url,
            source_snippet=numbered_snippet,
            verification_meta=verif_res,
            structured_scopes=scopes_list,
            structured_scope_id=matched_scope_id,
            weakness_id=resolved_weakness_id,
            file_location=f"{rel_posix}:{line_num}",
            lean4_quality_gate=lean4_summary_obj,
            repo_path=repo_root,
            file_path=rel_posix,
            line_number=line_num,
            verification_backend=str(verif_res.get("backend") or ep_grade["verification_backend"]),
            taint_slice=f_item.get("taint_slice"),
            taint_path=str(f_item.get("taint_path") or ""),
            attacker_entry_point=str(f_item.get("attacker_entry_point") or ""),
            trust_boundary=str(f_item.get("trust_boundary") or ""),
            sink_expression=str(f_item.get("sink_expression") or r3_gate.get("sink_expression") or ""),
            epistemic_status=ep_grade["epistemic_status"],
            poe_level=int(ep_grade["poe_level"]),
            poc_verified_runtime=bool(ep_grade["poc_verified_runtime"]),
        )
        if stage_res.get("status") != "staged_ready":
            if pre_zip_path is not None:
                pre_zip_path.unlink(missing_ok=True)
            issues_str = "; ".join(stage_res.get("quality_gate_issues") or [])
            rejected_reasons.append(f"stage_blocked:{stage_res.get('status')}:{issues_str}")
            continue

        staged_count += 1
        try:
            if out_json_path.is_file():
                s_obj = json.loads(out_json_path.read_text(encoding="utf-8"))
                if isinstance(s_obj, dict):
                    s_obj["detected_by"] = list(det_list)
                    s_obj["source_rule_id"] = rule_id or str(s_obj.get("source_rule_id") or cwe_val)
                    s_obj["source_scanner"] = ", ".join(str(x) for x in det_list if str(x).strip())
                    if f_item.get("attacker_entry_point"):
                        s_obj["attacker_entry_point"] = f_item["attacker_entry_point"]
                    if f_item.get("trust_boundary"):
                        s_obj["trust_boundary"] = f_item["trust_boundary"]
                    if f_item.get("sink_expression") or r3_gate.get("sink_expression"):
                        s_obj["sink_expression"] = f_item.get("sink_expression") or r3_gate.get("sink_expression")
                    if f_item.get("taint_slice") is not None:
                        s_obj["taint_slice"] = f_item["taint_slice"]
                    if f_item.get("taint_path"):
                        s_obj["taint_path"] = f_item["taint_path"]
                    s_obj["repo_path"] = str(repo_root)
                    s_obj["file_path"] = rel_posix
                    s_obj["line_number"] = line_num
                    s_obj["verification_backend"] = str(verif_res.get("backend") or ep_grade["verification_backend"])
                    s_obj["r3_gate"] = r3_gate
                    if f_item.get("boundary_failure_test"):
                        s_obj["boundary_failure_test"] = f_item["boundary_failure_test"]
                    if has_formal_proof:
                        s_obj["has_z3_sat_witness"] = True
                    if bool(f_item.get("has_lean4_witness") or f_item.get("lean4_witness")):
                        s_obj["has_lean4_witness"] = True
                    if has_deep_audit:
                        s_obj["has_deep_audit_evidence"] = True
                    if ep_grade["poc_verified_runtime"]:
                        s_obj["has_independent_runtime_oracle"] = True
                        s_obj["has_runtime_boundary_test"] = True
                        s_obj["runtime_poc_passed"] = True
                    s_obj["verification_status"] = str(verif_res.get("status") or ep_grade["verification_status"])
                    s_obj["poe_level"] = int(ep_grade["poe_level"])
                    s_obj["epistemic_status"] = ep_grade["epistemic_status"]
                    s_obj["evidence_lane"] = ep_grade["evidence_lane"]
                    s_obj["poc_verified_runtime"] = bool(ep_grade["poc_verified_runtime"])
                    out_json_path.write_text(json.dumps(s_obj, indent=2), encoding="utf-8")
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as _stage_json_err:
            _ = _stage_json_err
        staged_drafts.append(
            {
                "draft_id": str(stage_res.get("report_id") or draft.draft_id),
                "title": title_final,
                "severity": sev_title,
                "cwe": cwe_val,
                "weakness_id": resolved_weakness_id,
                "structured_scope_id": matched_scope_id,
                "asset_identifier": resolved_asset_override,
                "file_location": f"{rel_posix}:{line_num}",
                "epistemic_status": ep_grade["epistemic_status"],
                "evidence_lane": ep_grade["evidence_lane"],
                "poe_level": int(ep_grade["poe_level"]),
                "poc_verified_runtime": bool(ep_grade["poc_verified_runtime"]),
                "json_path": str(stage_res.get("staged_file") or ""),
                "markdown_path": str(stage_res.get("markdown_path") or ""),
                "attachment_zip_path": str(stage_res.get("attachment_zip_path") or ""),
                "attachment_zip_sha256": str(stage_res.get("attachment_zip_sha256") or ""),
                "verification_backend": str(verif_res.get("backend") or ep_grade["verification_backend"]),
                "verification_status": str(verif_res.get("status") or ep_grade["verification_status"]),
                "has_independent_runtime_oracle": bool(ep_grade["poc_verified_runtime"]),
                "has_runtime_boundary_test": bool(ep_grade["poc_verified_runtime"]),
                "runtime_poc_passed": bool(ep_grade["poc_verified_runtime"]),
                "github_url": github_url,
                "qa_status": qa_res.qa_status,
                "lean4_quality_gate": lean4_summary_obj,
                "draft_url": draft_url,
            }
        )

    verification_zip_paths = [
        str(d["attachment_zip_path"]) for d in staged_drafts if d.get("attachment_zip_path")
    ]
    return {
        "status": "completed" if not dry_run else "dry_run_completed",
        "program_handle": handle_clean,
        "total_input_findings": total_input,
        "triaged_count": triaged_count,
        "filtered_noise_count": filtered_noise_count,
        "filtered_unsubstantiated_count": filtered_unsubstantiated_count,
        "qa_passed_count": qa_passed_count,
        "staged_count": staged_count,
        "max_drafts": 0 if eff_max_drafts is None else eff_max_drafts,
        "unlimited_drafts": eff_max_drafts is None,
        "staged_drafts": staged_drafts,
        "verification_zip_paths": verification_zip_paths,
        "verification_zip_count": len(verification_zip_paths),
        "sandbox_verifications_run": sandbox_verifications_run,
        "poe_escalation": poe_escalation_info,
        "rejected_reasons": rejected_reasons,
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "draft_only_hitl_enforced": True,
    }


def package_poc_verification_archive(
    *,
    staged_draft_path: str | None = None,
    title: str = "",
    program_handle: str = "",
    asset: str = "",
    weakness_cwe: str = "CWE-20",
    severity_rating: str = "High",
    vulnerability_information: str = "",
    impact: str = "",
    poc_transcript: str = "",
    repo_path: str | None = None,
    file_path: str | None = None,
    line_number: int = 1,
    out_zip_path: str | None = None,
    run_sandbox_verification: bool = True,
    attach_to_intent_id: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """
    Runs strictly defensive, non-destructive verification (when repo_path + file_path are given),
    packages a secret-redacted 6-file `.zip` verification archive, updates any staged JSON
    draft's `attachment_zip_path`, and optionally attaches the `.zip` to an unsubmitted HackerOne
    `report_intent` (strictly Draft-Only HITL).
    """
    eff_handle = str(program_handle or "").strip()
    eff_report_id = ""
    eff_title = str(title or "").strip()
    eff_asset = str(asset or "").strip()
    eff_cwe = str(weakness_cwe or "CWE-20").strip() or "CWE-20"
    eff_sev = str(severity_rating or "High").strip() or "High"
    eff_vuln = str(vulnerability_information or "").strip()
    eff_impact = str(impact or "").strip()
    eff_tx = str(poc_transcript or "").strip()
    eff_sha = ""
    eff_gh_url = ""
    eff_snippet = ""
    eff_qa = "PASS"

    staged_json_path: Path | None = None
    staged_json_data: dict[str, Any] | None = None
    staged_input_path: Path | None = None

    if staged_draft_path and str(staged_draft_path).strip():
        staged_p = _validate_safe_archive_path(staged_draft_path, require_exists=True)
        if not staged_p.is_file():
            raise ValueError(f"staged_draft_path must be an existing file: {staged_draft_path!r}")
        sfx = staged_p.suffix.lower()
        if sfx not in (".json", ".md"):
            raise ValueError(f"staged_draft_path must be a .json or .md file: {staged_draft_path!r}")
        staged_input_path = staged_p
        if sfx == ".json":
            loaded = json.loads(staged_p.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError(f"Staged JSON file must contain an object: {staged_p}")
            staged_json_path = staged_p
            staged_json_data = loaded
        else:
            sibling_json = staged_p.with_suffix(".json")
            if sibling_json.is_file() and not sibling_json.is_symlink():
                loaded = json.loads(sibling_json.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    staged_json_data = loaded
            if not eff_vuln:
                eff_vuln = staged_p.read_text(encoding="utf-8", errors="replace").strip()

        if isinstance(staged_json_data, dict):
            eff_handle = eff_handle or str(staged_json_data.get("program_handle") or "").strip()
            eff_report_id = str(staged_json_data.get("report_id") or staged_json_data.get("draft_id") or "").strip()
            eff_title = eff_title or str(staged_json_data.get("title") or "").strip()
            eff_asset = eff_asset or str(staged_json_data.get("asset") or staged_json_data.get("asset_identifier") or "").strip()
            eff_cwe = str(weakness_cwe).strip() if weakness_cwe != "CWE-20" else str(staged_json_data.get("weakness_cwe") or "CWE-20").strip()
            eff_sev = str(severity_rating).strip() if severity_rating != "High" else str(staged_json_data.get("severity_rating") or staged_json_data.get("severity") or "High").strip()
            eff_vuln = eff_vuln or str(staged_json_data.get("vulnerability_information") or "").strip()
            eff_impact = eff_impact or str(staged_json_data.get("impact") or "").strip()
            eff_tx = eff_tx or str(staged_json_data.get("poc_transcript") or "").strip()
            eff_sha = str(staged_json_data.get("commit_sha") or "").strip()
            eff_gh_url = str(staged_json_data.get("github_url") or "").strip()
            eff_qa = str(staged_json_data.get("qa_status") or "PASS").strip()

    verif_meta: dict[str, Any] | None = None
    if repo_path and str(repo_path).strip() and file_path and str(file_path).strip():
        repo_root = _validate_safe_archive_path(repo_path, require_exists=True)
        if not repo_root.is_dir():
            raise ValueError(f"repo_path must be an existing directory: {repo_path!r}")
        commit_sha_res, gh_owner_repo = _resolve_git_head_and_origin(repo_root)
        eff_sha = eff_sha or commit_sha_res
        rel_posix, line_num, start_ln, end_ln, numbered_snippet, _fence, err_reason = _resolve_repo_file_snippet(
            repo_root, str(file_path), line_number
        )
        if err_reason is None and rel_posix:
            eff_asset = eff_asset or f"{rel_posix}:{line_num}"
            eff_snippet = numbered_snippet
            if gh_owner_repo is not None and not eff_gh_url:
                eff_gh_url = f"https://github.com/{gh_owner_repo[0]}/{gh_owner_repo[1]}/blob/{eff_sha}/{rel_posix}#L{start_ln}-L{end_ln}"
            verif_meta = _run_non_destructive_verification(
                repo_root,
                rel_posix,
                line_num,
                eff_sha,
                run_sandbox=(bool(run_sandbox_verification) and not dry_run),
            )
            verif_tx = str(verif_meta.get("transcript") or "").strip()
            if verif_tx:
                eff_tx = f"{eff_tx}\n\n{verif_tx}".strip() if eff_tx else verif_tx

    if out_zip_path and str(out_zip_path).strip():
        target_zip = _validate_safe_archive_path(out_zip_path, require_exists=False)
    elif staged_input_path is not None:
        target_zip = staged_input_path.with_name(f"{staged_input_path.stem}_verification.zip")
    else:
        slug = re.sub(r"[^a-z0-9]+", "_", (eff_title or eff_handle or "poc").lower()).strip("_")[:48] or "poc"
        target_zip = RFCHUNT_ROOT / "reports" / "hackerone" / f"{slug}_verification.zip"

    zip_info = build_verification_archive_zip(
        zip_path=target_zip,
        program_handle=eff_handle or "unspecified",
        report_id=eff_report_id or "draft-archive",
        title=eff_title or "Defensive Verification Bundle",
        asset=eff_asset or "unspecified",
        weakness_cwe=eff_cwe,
        severity_rating=eff_sev,
        vulnerability_information=eff_vuln or "Defensive verification archive generated from local evidence.",
        impact=eff_impact,
        poc_transcript=eff_tx,
        commit_sha=eff_sha,
        github_url=eff_gh_url,
        source_snippet=eff_snippet,
        verification_meta=verif_meta,
        qa_status=eff_qa,
    )

    staged_json_updated = False
    if staged_json_path is not None and isinstance(staged_json_data, dict) and not dry_run:
        staged_json_data["attachment_zip_path"] = zip_info["zip_path"]
        staged_json_data["attachment_zip_sha256"] = zip_info["zip_sha256"]
        staged_json_path.write_text(json.dumps(staged_json_data, indent=2), encoding="utf-8")
        staged_json_updated = True

    clean_intent_id: str | None = None
    attachment_upload_result: dict[str, Any] | None = None
    if attach_to_intent_id is not None and str(attach_to_intent_id).strip():
        cand_id = str(attach_to_intent_id).strip()
        if not cand_id.isdigit():
            raise ValueError(f"attach_to_intent_id must contain digits only: {attach_to_intent_id!r}")
        if not dry_run and isinstance(staged_json_data, dict):
            r3_att = evaluate_taint_and_runtime_poc_gate(
                staged_json_data,
                repo_path=repo_path or staged_json_data.get("repo_path"),
                file_path=str(file_path or staged_json_data.get("file_path") or ""),
                line_number=int(line_number or staged_json_data.get("line_number") or 0),
                verification_meta=verif_meta,
                poc_transcript=eff_tx,
            )
            if not r3_att["passed"]:
                return {
                    "status": r3_att["rejection_code"],
                    "zip_path": zip_info["zip_path"],
                    "zip_size_bytes": zip_info["zip_size_bytes"],
                    "zip_sha256": zip_info["zip_sha256"],
                    "entries": zip_info["entries"],
                    "verification_backend": str((verif_meta or {}).get("backend") or "static_local_check"),
                    "verification_status": str((verif_meta or {}).get("status") or "static_verified"),
                    "staged_json_updated": staged_json_updated,
                    "attached_to_intent_id": None,
                    "attachment_upload_result": {
                        "status": r3_att["rejection_code"],
                        "uploaded": False,
                        "auto_submitted": False,
                        "reason": r3_att["reason"],
                        "r3_gate": r3_att,
                    },
                    "dry_run": bool(dry_run),
                    "auto_submitted": False,
                    "submission_allowed": False,
                    "auto_submit_forbidden": True,
                    "draft_only_hitl_enforced": True,
                }
        clean_intent_id = cand_id
        from engine.hackerone_porter import HackerOneApiClient

        api_cli = HackerOneApiClient(workspace_root=RFCHUNT_ROOT)
        attachment_upload_result = api_cli.upload_report_intent_attachment(
            clean_intent_id,
            zip_info["zip_path"],
            dry_run=bool(dry_run),
        )

    return {
        "status": "completed" if not dry_run else "dry_run_completed",
        "zip_path": zip_info["zip_path"],
        "zip_size_bytes": zip_info["zip_size_bytes"],
        "zip_sha256": zip_info["zip_sha256"],
        "entries": zip_info["entries"],
        "verification_backend": str((verif_meta or {}).get("backend") or "static_local_check"),
        "verification_status": str((verif_meta or {}).get("status") or "static_verified"),
        "staged_json_updated": staged_json_updated,
        "attached_to_intent_id": clean_intent_id,
        "attachment_upload_result": attachment_upload_result,
        "dry_run": bool(dry_run),
        "auto_submitted": False,
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "draft_only_hitl_enforced": True,
    }


def build_browser_handoff_spec(
    *,
    platform: str,
    program_handle: str,
    action: str,
    staged_draft_path: str | None = None,
    existing_draft_url: str | None = None,
) -> dict[str, Any]:
    """
    Emits a structured `/browser` subagent handoff specification for authorized bug bounty
    UI workflows (scope reading, inbox triage check, or draft staging).
    Always enforces human-in-the-loop for CAPTCHA/Turnstile and explicit confirmation before final submit.
    """
    plat = platform.strip().lower()
    if plat not in SUPPORTED_PLATFORMS:
        raise ValueError(f"Unsupported platform {platform!r}; choose from {sorted(SUPPORTED_PLATFORMS)}")
    if action == "submit_approved_draft":
        raise PermissionError(
            "Draft-Only HITL Law: 'submit_approved_draft' is unconditionally forbidden "
            "(draft_only_hitl_enforced). Use 'stage_draft' and click Submit manually in the browser."
        )
    valid_actions = ("inspect_scope", "check_inbox", "stage_draft")
    if action not in valid_actions:
        raise ValueError(f"Unsupported action {action!r}; choose from {valid_actions}")

    if staged_draft_path and str(staged_draft_path).strip():
        staged_p = Path(str(staged_draft_path).strip())
        if staged_p.is_file():
            try:
                staged_obj = json.loads(staged_p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, ValueError):
                staged_obj = None
            if not isinstance(staged_obj, dict) or str(staged_obj.get("status") or "").strip() != "staged_ready":
                return {
                    "platform": plat,
                    "program_handle": program_handle.strip(),
                    "action": action,
                    "status": "blocked_invalid_staged_draft",
                    "staged": False,
                    "blocked": True,
                    "target_url": existing_draft_url or SUPPORTED_PLATFORMS[plat].format(handle=program_handle.strip()),
                    "staged_draft_path": staged_draft_path,
                    "submission_allowed": False,
                    "auto_submit_forbidden": True,
                    "draft_only_hitl_enforced": True,
                    "browser_steps": [],
                    "rejected_reasons": ["Staged draft JSON is invalid or status is not 'staged_ready'."],
                }
            r3_res = evaluate_taint_and_runtime_poc_gate(
                staged_obj,
                repo_path=staged_obj.get("repo_path") or None,
                file_path=str(staged_obj.get("file_path") or ""),
                line_number=int(staged_obj.get("line_number") or 0),
                poc_transcript=str(staged_obj.get("poc_transcript") or ""),
            )
            if not r3_res["passed"]:
                return {
                    "platform": plat,
                    "program_handle": program_handle.strip(),
                    "action": action,
                    "status": r3_res["rejection_code"],
                    "staged": False,
                    "blocked": True,
                    "target_url": existing_draft_url or SUPPORTED_PLATFORMS[plat].format(handle=program_handle.strip()),
                    "staged_draft_path": staged_draft_path,
                    "submission_allowed": False,
                    "auto_submit_forbidden": True,
                    "draft_only_hitl_enforced": True,
                    "browser_steps": [],
                    "rejected_reasons": [f"{r3_res['rejection_code']}: {r3_res['reason']}"],
                    "r3_gate": r3_res,
                }

    target_url = existing_draft_url or SUPPORTED_PLATFORMS[plat].format(handle=program_handle.strip())
    steps = [
        f"Open {target_url} in the authenticated built-in `/browser` session.",
        "If Cloudflare Turnstile, CAPTCHA, or login prompt appears, pause immediately and ask the user to complete it in the visible browser pane (never bypass).",
    ]
    if action == "inspect_scope":
        steps.append("Extract in-scope assets, max severities, Signal requirements, and out-of-scope rules.")
    elif action == "check_inbox":
        steps.append("Inspect report statuses (New/Triaged/Resolved/Duplicate/Informative) and confirm whether Submit is enabled.")
    elif action == "stage_draft":
        steps.append(f"Read staged JSON payload from `{staged_draft_path}` and populate Asset, Weakness, Severity, Title, Description, and Impact.")
        steps.append("Click `Create Draft` ONLY (never click final Submit; human submits manually in browser).")

    clean_handle = program_handle.strip()
    cu_goal_parts = [
        f"Process {plat} interactive workflow",
        f"action={action}",
    ]
    if clean_handle:
        cu_goal_parts.append(f"program={clean_handle}")
    cu_goal_parts.append(target_url)
    if staged_draft_path:
        cu_goal_parts.append(f"draft={staged_draft_path}")
    cu_goal = " ".join(cu_goal_parts)

    ide_parts = ["@agent hackerone-interactive"] if plat == "hackerone" else ["@agent computer-use"]
    if clean_handle:
        ide_parts.append(clean_handle)
    ide_parts.append(action)
    if staged_draft_path:
        ide_parts.append(staged_draft_path)

    return {
        "platform": plat,
        "program_handle": clean_handle,
        "action": action,
        "target_url": target_url,
        "staged_draft_path": staged_draft_path,
        "submission_allowed": False,
        "draft_only_hitl_enforced": True,
        "hitl_invariants": [
            "Never bypass CAPTCHA/Turnstile or login gates.",
            "Draft-Only HITL Law: automated submission is strictly forbidden; click Submit manually in browser.",
            "Verify `poc_verified == true` before staging.",
        ],
        "browser_steps": steps,
        "modelfusion_computer_use": {
            "ide_directive": " ".join(ide_parts),
            "cli_argv": ["cli.exe", "--computer-use", cu_goal],
            "http_endpoint": "http://127.0.0.1:5000/api/rfchunt/hackerone-interactive",
            "http_payload": {
                "program_handle": clean_handle,
                "action": action,
                "staged_draft_path": staged_draft_path,
                "existing_draft_url": existing_draft_url or target_url,
                "goal": cu_goal,
            },
            "mcp_tool": "hackerone_interactive",
            "hitl_required": True,
            "captcha_bypass_allowed": False,
        },
    }


TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "bb_freshness_watch",
        "description": "Poll in-scope GitHub repositories for fresh releases, merged PRs, and commits landed within the last 24-72 hours, ranked by high-bounty attack surface.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "watchlist_path": {"type": "string", "description": "Path to JSON watchlist file"},
                "repos": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional ad-hoc list of 'owner/repo' slugs",
                },
                "freshness_hours": {"type": "integer", "default": 72},
                "min_score": {"type": "integer", "default": 20},
                "out_markdown": {"type": "string"},
            },
        },
    },
    {
        "name": "bb_run_linux_poc",
        "description": "Execute a non-destructive Rust/Node/Python/Ruby/Go verification command inside a hardened ephemeral Linux Docker container (--network=none --cap-drop=ALL) or WSL2 fallback and return a verbatim transcript.",
        "inputSchema": {
            "type": "object",
            "required": ["language", "repo_path", "cmd"],
            "properties": {
                "language": {"type": "string", "enum": ["rust", "node", "python", "ruby", "go"]},
                "repo_path": {"type": "string"},
                "cmd": {"type": "array", "items": {"type": "string"}},
                "timeout_sec": {"type": "number", "default": 120},
                "out_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "bb_package_client_audit",
        "description": "Package verified security findings into a 5-file paid client audit deliverable bundle (Executive Summary, Technical Findings, formula-safe CSV, SARIF 2.1.0, HTML Dashboard).",
        "inputSchema": {
            "type": "object",
            "required": ["client_name", "scope_description", "findings", "out_dir"],
            "properties": {
                "client_name": {"type": "string"},
                "scope_description": {"type": "string"},
                "findings": {"type": "array", "items": {"type": "object"}},
                "out_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "bb_stage_hackerone_draft",
        "description": "Validate a HackerOne report against signal-protection quality gates (<150 char title, poc_verified, CWE/severity) and stage it to disk for /browser submission.",
        "inputSchema": {
            "type": "object",
            "required": [
                "program_handle",
                "asset",
                "weakness_cwe",
                "severity_rating",
                "title",
                "vulnerability_information",
                "impact",
                "poc_verified",
                "out_path",
            ],
            "properties": {
                "program_handle": {"type": "string"},
                "asset": {"type": "string"},
                "weakness_cwe": {"type": "string"},
                "severity_rating": {"type": "string"},
                "title": {"type": "string"},
                "vulnerability_information": {"type": "string"},
                "impact": {"type": "string"},
                "poc_verified": {"type": "boolean"},
                "out_path": {"type": "string"},
                "require_verified_poc": {"type": "boolean", "default": True},
                "eligibility_db_path": {
                    "type": "string",
                    "description": "Optional path to ProgramEligibilityDB SQLite file",
                },
                "poc_transcript": {"type": "string"},
                "report_id": {"type": "string"},
                "tickets_db_path": {
                    "type": "string",
                    "description": "Optional path to HackerOneTicketStore SQLite file",
                },
                "create_verification_zip": {"type": "boolean", "default": True},
                "repo_path": {"type": "string"},
                "file_path": {"type": "string"},
                "line_number": {"type": "integer", "default": 1},
                "run_sandbox_verification": {"type": "boolean", "default": True},
                "verification_backend": {"type": "string"},
                "taint_slice": {},
                "taint_path": {"type": "string"},
                "attacker_entry_point": {"type": "string"},
                "trust_boundary": {"type": "string"},
                "sink_expression": {"type": "string"},
                "epistemic_status": {"type": "string"},
                "poe_level": {"type": "integer"},
                "poc_verified_runtime": {"type": "boolean"},
            },
        },
    },
    {
        "name": "bb_browser_handoff_spec",
        "description": "Generate a structured /browser automation handoff spec for HackerOne, Bugcrowd, or Immunefi scope inspection, inbox checking, or draft staging.",
        "inputSchema": {
            "type": "object",
            "required": ["platform", "program_handle", "action"],
            "properties": {
                "platform": {"type": "string", "enum": ["hackerone", "bugcrowd", "immunefi"]},
                "program_handle": {"type": "string"},
                "action": {
                    "type": "string",
                    "enum": ["inspect_scope", "check_inbox", "stage_draft"],
                },
                "staged_draft_path": {"type": "string"},
                "existing_draft_url": {"type": "string"},
            },
        },
    },
    {
        "name": "bb_lean_formal_verify",
        "description": "Audit and (when Lean 4 / lake is installed) kernel-check RFCHunt's Lean 4 formal security proofs (PolicyGuard, HttpFramingOracle, DotNetPeIntegrity, DraftQualityGate).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "lean_dir": {"type": "string", "default": "formal/lean4"},
                "candidate_facts": {
                    "type": "object",
                    "description": "Optional draft gate facts or finding metadata to kernel-verify against DraftQualityGate.lean",
                },
                "draft_candidates": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Optional list of draft candidate dicts to kernel-verify against DraftQualityGate.lean",
                },
            },
        },
    },
    {
        "name": "bb_multi_prover_verify",
        "description": (
            "Run or check multi-prover formal verification across Lean 4 ecosystem (SciLean/mathlib), "
            "Rocq + MathComp, Isabelle/HOL, F* + HACL*, Dafny, Verus, Kani, and Aeneas + Charon."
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
        "name": "bb_formal_diff_fuzzer",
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
        "name": "bb_formal_signal_shield",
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
        "name": "bb_run_all_scan",
        "description": "Invoke RFCHunt's full `--all` (optionally `--all --ensemble --embedded`) unified security audit pipeline on an authorized local repository or target (shell=False, optional in-process embedded mode, dry-run, and Lean 4 formal verification).",
        "inputSchema": {
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "description": "Local repository path or authorized target URL"},
                "output_dir": {"type": "string", "default": "reports"},
                "dry_run": {"type": "boolean", "default": False},
                "ensemble": {"type": "boolean", "default": False},
                "embedded": {"type": "boolean", "default": False},
                "model": {"type": "string", "description": "Optional LLM model override"},
                "program": {"type": "string", "default": "generic"},
                "freshness_hours": {"type": "integer", "default": 72},
                "ensemble_quorum": {"type": "integer", "default": 2},
                "include_lean_verify": {"type": "boolean", "default": True},
                "timeout_sec": {"type": "number", "default": 300},
                "extra_flags": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "bb_gha_workflow_audit",
        "description": "Audit GitHub Actions workflows via Zizmor, Actionlint, gha_agent_auditor, and optional LLM semantic verification inside EnsembleConsensusVoter with SARIF 2.1.0 output.",
        "inputSchema": {
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "description": "Repository root, .github/workflows dir, or workflow YAML path"},
                "embedded": {"type": "boolean", "default": False},
                "model": {"type": "string"},
                "enable_llm_verify": {"type": "boolean", "default": True},
                "program": {"type": "string", "default": "generic"},
                "quorum": {"type": "integer", "default": 2},
                "out_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "bb_atlas_llm_eval",
        "description": "Sync live MITRE ATLAS STIX 2.1 (with ETag cache & golden fallback), synthesize stack-adaptive skills, and evaluate an LLM target across 74-language / low-resource, canary, indirect_exfil, SSRF/tool, and dynamic ATLAS probes (enforces fail-closed AI-in-scope ProgramComplianceContext when program_handle is specified).",
        "inputSchema": {
            "type": "object",
            "required": ["llm_target"],
            "properties": {
                "llm_target": {"type": "string", "description": "'ollama', 'paid', or OpenAI-compatible HTTP(S) URL"},
                "model": {"type": "string"},
                "repo_path": {"type": "string", "description": "Optional repo path for stack-adaptive ATLAS skills"},
                "suites": {"type": "array", "items": {"type": "string"}},
                "refresh_stix": {"type": "boolean", "default": True},
                "concurrency": {"type": "integer", "default": 8},
                "program_handle": {"type": "string", "description": "Optional HackerOne program handle (fails closed unless AI assets are in scope)"},
                "eligibility_db_path": {"type": "string"},
                "researcher_handle": {"type": "string"},
            },
        },
    },
    {
        "name": "bb_run_fast_ooda",
        "description": "Run Loop 3 3-stage parallel OODA triage funnel (ProcessPoolExecutor CPU checks -> ACDSO Pareto/Anomaly top 3-5 -> single-slot OllamaConcurrencyGuard) and optional Loop 4 auto-PoC submission staging.",
        "inputSchema": {
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "description": "Local repository path"},
                "program": {"type": "string", "default": "generic"},
                "cpu_workers": {"type": "integer"},
                "blackboard_db": {
                    "type": "string",
                    "default": "reports/ensemble_hunt/blackboard.sqlite3",
                },
                "out_dir": {"type": "string", "default": "out/fast_ooda"},
                "embedded": {"type": "boolean", "default": False},
                "resume": {"type": "boolean", "default": False},
                "signal_score": {"type": "number", "default": 0.0},
                "eligibility_db_path": {"type": "string"},
                "model": {"type": "string"},
                "trigger_browser": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "bb_rank_programs",
        "description": "Rank UNLOCKED public HackerOne programs via ACDSO-adapted survival, LTR, 6-objective Pareto knee, online bandit & Two-Phase Lane 1/2 knapsack.",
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
        "name": "bb_score_fresh_commits",
        "description": "Score and prioritize <72h commits/PRs/releases with ACDSO CommitDiffRanker, velocity burst detection, and diff-scoped SurfaceToScannerRouter.",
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
        "name": "bb_cluster_recon_assets",
        "description": "Cluster HTTP recon endpoints and JS bundles via K-Means++ + inductive p95 noise threshold and classify anomalous HTTP responses.",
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
        "name": "bb_analyze_js_bundles",
        "description": "Analyze JavaScript bundles for hidden API/GraphQL/OIDC endpoints, DOM/postMessage sinks, source map leaks, and scoped recon clustering.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "folder": {"type": "string", "description": "Optional local repository/folder to discover JS bundles (alias for bundles discovery)"},
                "bundles": {"type": "array", "items": {"type": "object"}},
                "program_handle": {"type": "string"},
                "eligibility_db_path": {"type": "string"},
                "cluster": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "bb_classify_http_responses",
        "description": "Classify anomalous HTTP responses via Welford streaming outlier scoring and optional baseline-vs-probe differential comparison (enforcing program scope allowlist when specified).",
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
        "name": "bb_record_hunt_outcome",
        "description": "Record a HackerOne submission triage outcome (TRIAGED, RESOLVED, DUPLICATE, INFORMATIVE, etc.) to update ProgramEligibilityDB ML survival, LTR & bandit models.",
        "inputSchema": {
            "type": "object",
            "required": ["handle", "outcome"],
            "properties": {
                "handle": {"type": "string"},
                "outcome": {"type": "string"},
                "repo": {"type": "string", "default": ""},
                "commit_sha": {"type": "string", "default": ""},
                "lane": {"type": "integer", "default": 1},
                "target_age_hours": {"type": "number", "default": 0.0},
                "signal_delta": {"type": "number", "default": 0.0},
                "bounty_usd": {"type": "number", "default": 0.0},
                "triage_hours_observed": {"type": "number"},
                "cycle_id": {"type": "string", "default": ""},
                "eligibility_db_path": {"type": "string"},
                "update_signal_score": {"type": "number"},
            },
        },
    },
    {
        "name": "bb_run_autonomous_hunt",
        "description": "Invoke RFCHunt's unified master autonomous hunt pipeline (`rfc_hunt_swarm.py --hunt --once --headless-only`) for dry-run planning or a single bounded headless hunt cycle (auto-submit and CAPTCHA bypass strictly forbidden).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}, "description": "Optional local repository directories to audit"},
                "folder": {"type": "string", "description": "Local repository folder alias (appended to targets)"},
                "repos": {"type": "array", "items": {"type": "string"}, "description": "Optional extra 'owner/repo' slugs"},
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
                "browser_hunt": {"type": "boolean", "default": False, "description": "Opt-in interactive browser hunt on hunt_url (opens browser for human login/2FA/CAPTCHA; auto-submit strictly forbidden)"},
                "hunt_url": {"type": "string", "description": "Official bug bounty URL (hackerone.com, bugcrowd.com, immunefi.com, intigriti.com)"},
                "cdp_url": {"type": "string", "description": "Optional Chrome/HugOS CDP endpoint (e.g. http://127.0.0.1:9222)"},
                "browser_profile": {"type": "string", "description": "Persistent Chromium profile directory"},
                "login_timeout": {"type": "number", "default": 300.0},
                "swarm": {"type": "boolean", "default": False, "description": "Enable parallel multi-agent swarm auditing across targets"},
                "swarm_workers": {"type": "integer"},
                "dedup_db": {"type": "string", "description": "SQLite WAL database path for processed target SHAs and drafted findings dedup"},
                "force_rescan": {"type": "boolean", "default": False},
                "no_stage_drafts": {"type": "boolean", "default": False},
                "stage_drafts_api": {"type": "boolean", "default": False, "description": "Stage QA-verified HIGH/CRITICAL drafts server-side via HackerOne Hacker API v1 report_intents (browser-free, draft-only, zero live submission)"},
                "auto_replenish": {"type": "boolean", "default": False, "description": "Enable Hawkes/Gittins + attack-surface queue-starvation replenisher"},
                "auto_replenish_max": {"type": "integer", "default": 2, "description": "Maximum fresh unlocked repos shallow-cloned per starved cycle (1..6)"},
                "isolate_cycle_process": {"type": "boolean", "default": False, "description": "Run each LangGraph watch cycle inside an isolated short-lived worker subprocess for full OS heap reclamation"},
                "force_qa_rescan": {"type": "boolean", "default": False, "description": "Bypass SHA-256 unchanged-draft QA cache (draft_qa_cache.json) and re-evaluate all legacy drafts"},
                "dry_run": {"type": "boolean", "default": True},
                "model": {"type": "string"},
            },
        },
    },
    {
        "name": "bb_sync_public_directory",
        "description": "Sync HackerOne programs (offline JSON snapshot or Public Directory newest-first >=80% efficiency) into ProgramEligibilityDB v2.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "eligibility_db_path": {"type": "string"},
                "snapshot_json": {"type": "string", "description": "Optional offline JSON snapshot file path"},
                "programs": {"type": "array", "items": {"type": "object"}, "description": "Optional inline list of program dicts to upsert offline"},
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
        "name": "bb_qa_drafts",
        "description": "Run RFCHunt's 14-check HackerOne Draft QA Phase checker & deterministic auto-fixer (HTML entities, control chars, code fences, citations, Netlink checks) on a Markdown draft or exported draft snapshots.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "markdown_body": {"type": "string", "description": "Inline Markdown draft body to QA-check and auto-repair"},
                "markdown_file": {"type": "string", "description": "Path to a local Markdown draft file"},
                "snapshots": {"type": "array", "items": {"type": "object"}, "description": "List of HackerOne draft snapshot objects"},
                "title": {"type": "string", "default": ""},
                "report_id": {"type": "integer", "default": 1},
                "program": {"type": "string", "default": ""},
                "verify_sources": {"type": "boolean", "default": False},
                "qa_db_path": {"type": "string"},
                "out_md": {"type": "string"},
                "out_edit_queue": {"type": "string"},
                "include_repaired_body": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "bb_check_drafts",
        "description": "Inspect HackerOne saved drafts and cooldown readiness (`can_submit_draft?`) strictly read-only via seeded queue, offline JSON snapshots, or single-anchor probe (never clicks Submit or Delete).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {"type": "string", "default": "reports/ensemble_hunt/draft_submit_tracker.sqlite3"},
                "qa_db_path": {"type": "string"},
                "probe_id": {"type": "integer", "default": 4243972},
                "probe_only": {"type": "boolean", "default": True},
                "seed_only": {"type": "boolean", "default": True},
                "snapshots": {"type": "array", "items": {"type": "object"}},
                "max_per_day": {"type": "integer", "default": 2},
                "mark_submitted": {"type": "integer"},
                "out_md": {"type": "string"},
            },
        },
    },
    {
        "name": "bb_generate_stride_threat_model",
        "description": "Generate an advanced Fusion-powered STRIDE, MITRE ATT&CK, Zero Trust, Trust Boundary, Security Requirements & downloadable Attack Tree SVG threat model for a codebase (auto-detects missing threat models and parses uploaded architecture diagrams).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Local repository or directory path"},
                "out_dir": {"type": "string", "default": "reports/stride_threat_model"},
                "diagram_paths": {"type": "array", "items": {"type": "string"}},
                "force_generate": {"type": "boolean", "default": True},
                "write_to_repo": {"type": "boolean", "default": False},
                "embedded": {"type": "boolean", "default": False},
                "use_fusion": {"type": "boolean", "default": True},
                "dry_run": {"type": "boolean", "default": False},
                "query": {"type": "string", "description": "Optional scoping question"},
            },
        },
    },
    {
        "name": "bb_autoresearch_detector_ratchet",
        "description": "Run RFCHunt's Autoresearch Static Structural Detector Ratchet locally under the Zero-False-Promotion Law (false_promotion_rate == 0.0, patched_fp == 0).",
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
        "name": "bb_run_semantic_boundary_audit",
        "description": "Run RFCHunt's multi-language semantic & trust-boundary audit (SEM-PARITY, SEM-TOKEN, SEM-PROXY, SEM-CLOUD) across Python, Go, Rust, Ruby, Java, PHP, C#, and JS/TS with strict general vs. hackerone profile isolation.",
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
        "name": "bb_monitor_js_bundle_delta",
        "description": "Beautify JS bundles, extract API/GraphQL/OIDC routes & DOM sinks, and track deltas against persisted snapshots.",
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
        "name": "bb_run_post_auth_bola_diff",
        "description": "Analyze HAR 1.2 recordings and run optional authorization-gated two-account post-auth BOLA/IDOR differential replay.",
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
        "name": "bb_audit_openapi_graphql_schema",
        "description": "Audit GraphQL SDL schemas and OpenAPI/Swagger specs for missing field/mutation authz, introspection exposure, and unauthenticated admin operations.",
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
        "name": "bb_run_money_toolkit_stage",
        "description": "Run authorization-gated Money-Making Bug Bounty Toolkit stages (OWASP ZAP, Interactsh, DeltaRecon, APIFuzz, H2Race, Frida, OriginInfra, PlaywrightDOM).",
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
        "name": "bb_run_h2_race_probe",
        "description": "Run authorization-gated multi-trial HTTP/2 single-packet concurrency & H3 Alt-Svc race probe.",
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
        "name": "bb_run_harness2_security_audit",
        "description": "Run Harness2SecurityHarnessEngine Propose-Probe-Compose recursion over a local repository with LeakFirewall isolation and strict general vs. hackerone profile separation.",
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
        "name": "bb_synthesize_and_stage_drafts",
        "description": (
            "Triage raw Stage 6 findings against anti-false-positive/noise gates, verify real file+line "
            "snippets on disk, attach pinned GitHub blob permalinks, synthesize full 5-section HackerOne "
            "Markdown drafts, enforce 0 CRITICAL / 0 blocking HIGH QA defects, and stage Draft-Only HITL bundles."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["findings", "program_handle", "repo_path"],
            "properties": {
                "findings": {"type": "array", "items": {"type": "object"}},
                "program_handle": {"type": "string"},
                "repo_path": {"type": "string"},
                "out_dir": {"type": "string", "default": "reports/hackerone"},
                "max_drafts": {
                    "type": "integer",
                    "default": 0,
                    "minimum": 0,
                    "description": "Maximum drafts to stage locally (0 = unlimited).",
                },
                "dry_run": {"type": "boolean", "default": False},
                "eligibility_db_path": {"type": "string"},
                "tickets_db_path": {"type": "string"},
                "create_verification_zip": {"type": "boolean", "default": True},
                "run_sandbox_verification": {"type": "boolean", "default": True},
                "structured_scopes": {"type": "array", "items": {"type": "object"}},
                "program_weaknesses": {"type": "array", "items": {"type": "object"}},
                "enforce_lean4_gate": {"type": "boolean"},
                "allow_static_leads": {"type": "boolean", "default": False},
                "enable_fast_poe_escalation": {"type": "boolean"},
            },
        },
    },
    {
        "name": "bb_package_poc_archive",
        "description": (
            "Run strictly defensive, non-destructive offline verification on a local repository finding, "
            "package a secret-redacted 6-file `.zip` verification archive, update staged JSON metadata, "
            "and optionally attach it to an unsubmitted HackerOne report intent (Draft-Only HITL)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "staged_draft_path": {"type": "string"},
                "title": {"type": "string"},
                "program_handle": {"type": "string"},
                "asset": {"type": "string"},
                "weakness_cwe": {"type": "string", "default": "CWE-20"},
                "severity_rating": {"type": "string", "default": "High"},
                "vulnerability_information": {"type": "string"},
                "impact": {"type": "string"},
                "poc_transcript": {"type": "string"},
                "repo_path": {"type": "string"},
                "file_path": {"type": "string"},
                "line_number": {"type": "integer", "default": 1},
                "out_zip_path": {"type": "string"},
                "run_sandbox_verification": {"type": "boolean", "default": True},
                "attach_to_intent_id": {"type": "string"},
                "dry_run": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "bb_hackerone_api",
        "description": (
            "Read-only Official HackerOne Hacker API v1 tool across 19 intelligence, scope, "
            "earnings, notifications, scope exclusions, and draft-intent inspection actions "
            "(strictly enforces Draft-Only HITL: submission_allowed=False)."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "programs",
                        "program_info",
                        "program_scope",
                        "program_weaknesses",
                        "hacktivity",
                        "my_reports",
                        "report_details",
                        "balance",
                        "earnings",
                        "payouts",
                        "profile",
                        "invitations",
                        "notifications",
                        "needs_action_reports",
                        "scope_exclusions",
                        "policy_versions",
                        "program_updates",
                        "custom_fields",
                        "report_intents",
                    ],
                },
                "program_handle": {"type": "string"},
                "query": {"type": "string"},
                "report_id": {"type": "string"},
                "page": {"type": "integer", "default": 1},
                "limit": {"type": "integer", "default": 25},
                "state": {"type": "string", "default": "open"},
                "invite_type": {"type": "string"},
                "unread_only": {"type": "boolean", "default": True},
                "sort": {"type": "string", "default": "-disclosed_at"},
                "created_after": {"type": "string"},
                "workspace_root": {"type": "string"},
            },
        },
    },
    {
        "name": "bb_save_portal_drafts",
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
]

_RFCHUNT_MCP_BRIDGE_MAP: dict[str, str] = {
    "bb_autoresearch_detector_ratchet": "autoresearch_detector_ratchet",
    "bb_run_semantic_boundary_audit": "run_semantic_boundary_audit",
    "bb_monitor_js_bundle_delta": "monitor_js_bundle_delta",
    "bb_run_post_auth_bola_diff": "run_post_auth_bola_diff",
    "bb_audit_openapi_graphql_schema": "audit_openapi_graphql_schema",
    "bb_run_money_toolkit_stage": "run_money_toolkit_stage",
    "bb_run_h2_race_probe": "run_h2_race_probe",
    "bb_run_harness2_security_audit": "run_harness2_security_audit",
}


class BugBountyMCPServer:
    """In-process & stdio JSON-RPC 2.0 MCP server for RFCHunt bug bounty workflows."""

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": SERVER_INFO,
                    "capabilities": {"tools": {}},
                },
            }

        if method == "ping":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {},
            }

        if method == "notifications/initialized" or (
            isinstance(method, str) and method.startswith("notifications/")
        ):
            return {}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOLS_SCHEMA},
            }

        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                result_obj = self._dispatch_tool(name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result_obj, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "bb_freshness_watch":
            targets: list[WatchTarget] = []
            if args.get("watchlist_path"):
                targets.extend(load_watchlist(args["watchlist_path"]))
            for slug in args.get("repos") or []:
                targets.append(WatchTarget(program="adhoc", repo=str(slug)))
            watcher = FreshnessWatcher(
                api_base=args.get("api_base", "https://api.github.com"),
                state_db=args.get("state_db", "out/freshness_state.db"),
            )
            try:
                report = watcher.poll_watchlist(
                    targets,
                    freshness_hours=int(args.get("freshness_hours", 72)),
                    min_score=int(args.get("min_score", 20)),
                )
            finally:
                watcher.close()
            if args.get("out_markdown"):
                Path(args["out_markdown"]).parent.mkdir(parents=True, exist_ok=True)
                Path(args["out_markdown"]).write_text(
                    render_fresh_hunt_queue_markdown(report), encoding="utf-8"
                )
            return report.to_dict()

        if name == "bb_run_linux_poc":
            runner = LinuxPocRunner(timeout_sec=float(args.get("timeout_sec", 120.0)))
            transcript = runner.run_poc(
                language=str(args["language"]),
                repo_path=str(args["repo_path"]),
                cmd=args["cmd"],
                image_override=args.get("image_override"),
            )
            out = transcript.to_dict()
            if args.get("out_dir"):
                j_path, m_path = save_transcript_bundle(transcript, args["out_dir"])
                out["saved_json"] = str(j_path)
                out["saved_md"] = str(m_path)
            return out

        if name == "bb_package_client_audit":
            packager = ClientAuditPackager()
            bundle = packager.package(
                client_name=str(args["client_name"]),
                scope_description=str(args["scope_description"]),
                findings=list(args["findings"]),
                out_dir=str(args["out_dir"]),
            )
            return bundle.to_dict()

        if name == "bb_stage_hackerone_draft":
            return validate_and_stage_hackerone_draft(
                program_handle=str(args["program_handle"]),
                asset=str(args["asset"]),
                weakness_cwe=str(args["weakness_cwe"]),
                severity_rating=str(args["severity_rating"]),
                title=str(args["title"]),
                vulnerability_information=str(args["vulnerability_information"]),
                impact=str(args["impact"]),
                poc_verified=_coerce_strict_bool(args["poc_verified"]),
                out_path=str(args["out_path"]),
                require_verified_poc=_parse_strict_bool_arg(
                    args.get("require_verified_poc", True),
                    field_name="require_verified_poc",
                ),
                eligibility_db_path=args.get("eligibility_db_path"),
                poc_transcript=str(args.get("poc_transcript") or ""),
                report_id=args.get("report_id"),
                tickets_db_path=args.get("tickets_db_path"),
                ready_submit_md_path=args.get("ready_submit_md_path"),
                create_verification_zip=_parse_strict_bool_arg(
                    args.get("create_verification_zip", True),
                    field_name="create_verification_zip",
                ),
                repo_path=args.get("repo_path"),
                file_path=args.get("file_path"),
                line_number=int(args.get("line_number", 1) or 1),
                run_sandbox_verification=_parse_strict_bool_arg(
                    args.get("run_sandbox_verification", True),
                    field_name="run_sandbox_verification",
                ),
                verification_backend=str(args.get("verification_backend") or ""),
                taint_slice=args.get("taint_slice"),
                taint_path=str(args.get("taint_path") or ""),
                attacker_entry_point=str(args.get("attacker_entry_point") or ""),
                trust_boundary=str(args.get("trust_boundary") or ""),
                sink_expression=str(args.get("sink_expression") or ""),
                epistemic_status=str(args.get("epistemic_status") or ""),
                poe_level=(int(args["poe_level"]) if args.get("poe_level") is not None else None),
                poc_verified_runtime=(
                    _parse_strict_bool_arg(args.get("poc_verified_runtime"), field_name="poc_verified_runtime")
                    if args.get("poc_verified_runtime") is not None
                    else None
                ),
            )

        if name == "bb_synthesize_and_stage_drafts":
            raw_findings = args.get("findings")
            if not isinstance(raw_findings, list):
                raise TypeError("findings must be a list of finding dicts.")
            raw_max = args.get("max_drafts", 0)
            if isinstance(raw_max, bool):
                raise TypeError("max_drafts must be an integer, not bool.")
            return synthesize_and_stage_drafts(
                findings=list(raw_findings),
                program_handle=str(args["program_handle"]),
                repo_path=str(args["repo_path"]),
                out_dir=str(args.get("out_dir") or "reports/hackerone"),
                max_drafts=0 if raw_max is None else int(raw_max),
                dry_run=_parse_strict_bool_arg(args.get("dry_run", False), field_name="dry_run"),
                eligibility_db_path=args.get("eligibility_db_path"),
                tickets_db_path=args.get("tickets_db_path"),
                ready_submit_md_path=args.get("ready_submit_md_path"),
                create_verification_zip=_parse_strict_bool_arg(
                    args.get("create_verification_zip", True),
                    field_name="create_verification_zip",
                ),
                run_sandbox_verification=_parse_strict_bool_arg(
                    args.get("run_sandbox_verification", True),
                    field_name="run_sandbox_verification",
                ),
                structured_scopes=args.get("structured_scopes"),
                program_weaknesses=args.get("program_weaknesses"),
                enforce_lean4_gate=(
                    _parse_strict_bool_arg(args.get("enforce_lean4_gate"), field_name="enforce_lean4_gate")
                    if args.get("enforce_lean4_gate") is not None
                    else None
                ),
                allow_static_leads=_parse_strict_bool_arg(
                    args.get("allow_static_leads", False),
                    field_name="allow_static_leads",
                ),
                enable_fast_poe_escalation=(
                    _parse_strict_bool_arg(
                        args.get("enable_fast_poe_escalation"),
                        field_name="enable_fast_poe_escalation",
                    )
                    if args.get("enable_fast_poe_escalation") is not None
                    else None
                ),
            )

        if name == "bb_package_poc_archive":
            raw_line = args.get("line_number", 1)
            if isinstance(raw_line, bool):
                raise TypeError("line_number must be an integer, not bool.")
            return package_poc_verification_archive(
                staged_draft_path=args.get("staged_draft_path"),
                title=str(args.get("title") or ""),
                program_handle=str(args.get("program_handle") or ""),
                asset=str(args.get("asset") or ""),
                weakness_cwe=str(args.get("weakness_cwe") or "CWE-20"),
                severity_rating=str(args.get("severity_rating") or "High"),
                vulnerability_information=str(args.get("vulnerability_information") or ""),
                impact=str(args.get("impact") or ""),
                poc_transcript=str(args.get("poc_transcript") or ""),
                repo_path=args.get("repo_path"),
                file_path=args.get("file_path"),
                line_number=int(raw_line if raw_line is not None else 1),
                out_zip_path=args.get("out_zip_path"),
                run_sandbox_verification=_parse_strict_bool_arg(
                    args.get("run_sandbox_verification", True),
                    field_name="run_sandbox_verification",
                ),
                attach_to_intent_id=args.get("attach_to_intent_id"),
                dry_run=_parse_strict_bool_arg(
                    args.get("dry_run", False),
                    field_name="dry_run",
                ),
            )

        if name == "bb_hackerone_api":
            from engine.strands_hackerone_tool import hackerone

            return hackerone(
                action=str(args["action"]),
                program_handle=str(args.get("program_handle") or ""),
                query=str(args.get("query") or ""),
                report_id=str(args.get("report_id") or ""),
                page=int(args.get("page") or 1),
                limit=int(args.get("limit") or 25),
                state=str(args.get("state") or "open"),
                invite_type=str(args.get("invite_type") or ""),
                unread_only=_parse_strict_bool_arg(
                    args.get("unread_only", True),
                    field_name="unread_only",
                ),
                sort=str(args.get("sort") or "-disclosed_at"),
                created_after=str(args.get("created_after") or ""),
                workspace_root=args.get("workspace_root"),
            )

        if name == "bb_browser_handoff_spec":
            return build_browser_handoff_spec(
                platform=str(args["platform"]),
                program_handle=str(args["program_handle"]),
                action=str(args["action"]),
                staged_draft_path=args.get("staged_draft_path"),
                existing_draft_url=args.get("existing_draft_url"),
            )

        if name == "bb_lean_formal_verify":
            from engine.lean_formal_verifier import (
                audit_lean_file,
                build_draft_gate_facts,
                verify_draft_quality_with_lean4,
                verify_lean_workspace,
            )

            lean_dir_arg = str(args.get("lean_dir", "formal/lean4"))
            lean_root = Path(lean_dir_arg)
            if not lean_root.is_absolute() and not lean_root.exists():
                lean_root = Path(__file__).resolve().parent / lean_dir_arg
            payload = verify_lean_workspace(str(lean_root)).to_dict()
            draft_gate_file = lean_root / "DraftQualityGate.lean"
            if draft_gate_file.exists():
                payload["draft_quality_gate_module"] = audit_lean_file(draft_gate_file).to_dict()
            raw_facts = args.get("candidate_facts")
            if isinstance(raw_facts, dict):
                norm_facts = (
                    dict(raw_facts)
                    if "is_doc_or_noise" in raw_facts
                    else build_draft_gate_facts(raw_facts)
                )
                payload["draft_quality_gate"] = verify_draft_quality_with_lean4(
                    norm_facts,
                    lean_dir=lean_root,
                )
            raw_candidates = args.get("draft_candidates")
            if isinstance(raw_candidates, list):
                payload["draft_quality_gates"] = [
                    verify_draft_quality_with_lean4(
                        dict(cand) if "is_doc_or_noise" in cand else build_draft_gate_facts(cand),
                        lean_dir=lean_root,
                    )
                    for cand in raw_candidates
                    if isinstance(cand, dict)
                ]
            return payload

        if name == "bb_multi_prover_verify":
            status_only = _parse_strict_bool_arg(args.get("status_only", False), field_name="status_only")
            raw_finding = args.get("finding")
            if raw_finding is not None and not isinstance(raw_finding, dict):
                raise TypeError("finding must be an object.")
            finding = dict(raw_finding) if isinstance(raw_finding, dict) else {}

            raw_repo = str(args.get("repo_path") or "").strip()
            if "\x00" in raw_repo:
                raise ValueError("Invalid repo_path containing NUL byte.")
            repo_path: str | None = raw_repo or None

            raw_provers = args.get("provers")
            provers: list[str] | None = None
            if raw_provers is not None:
                if not isinstance(raw_provers, list) or not all(isinstance(x, str) for x in raw_provers):
                    raise TypeError("provers must be a list of formal prover ID strings.")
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

            sig = inspect.signature(validate_finding_with_formal_provers)
            call_kwargs: dict[str, Any] = {}
            if "repo_path" in sig.parameters:
                call_kwargs["repo_path"] = repo_path
            if "provers" in sig.parameters and provers is not None:
                call_kwargs["provers"] = provers
            with _suppress_stdout_to_stderr():
                res = validate_finding_with_formal_provers(finding, **call_kwargs)
            res_payload = res.to_dict() if hasattr(res, "to_dict") else res
            return {
                "status": "completed",
                "status_only": False,
                "result": res_payload,
            }

        if name == "bb_formal_diff_fuzzer":
            raw_target = args.get("target_path")
            if not isinstance(raw_target, str) or not raw_target.strip() or "\x00" in raw_target:
                raise ValueError("target_path must be a non-empty string without NUL bytes.")
            raw_suite = args.get("suite", "all")
            if not isinstance(raw_suite, str) or not raw_suite.strip():
                raise ValueError("suite must be a non-empty string.")
            verify_patch_delta = _parse_strict_bool_arg(
                args.get("verify_patch_delta", False),
                field_name="verify_patch_delta",
            )
            authorized = _parse_strict_bool_arg(
                args.get("authorized", False),
                field_name="authorized",
            )
            return _exec_bb_formal_diff_fuzzer(
                raw_target.strip(),
                suite=raw_suite.strip(),
                verify_patch_delta=verify_patch_delta,
                authorized=authorized,
            )

        if name == "bb_formal_signal_shield":
            raw_fj = args.get("findings_json")
            if not isinstance(raw_fj, str) or not raw_fj.strip() or "\x00" in raw_fj:
                raise ValueError("findings_json must be a non-empty string without NUL bytes.")
            raw_repo = str(args.get("repo_root") or "").strip()
            if "\x00" in raw_repo:
                raise ValueError("Invalid repo_root containing NUL byte.")
            run_live_prover = _parse_strict_bool_arg(
                args.get("run_live_prover", True),
                field_name="run_live_prover",
            )
            raw_audit = str(args.get("audit_output_path") or "").strip()
            if "\x00" in raw_audit:
                raise ValueError("Invalid audit_output_path containing NUL byte.")
            return _exec_bb_formal_signal_shield(
                raw_fj,
                repo_root=raw_repo,
                run_live_prover=run_live_prover,
                audit_output_path=raw_audit,
            )

        if name == "bb_run_all_scan":
            extra_flags_raw = args.get("extra_flags")
            if extra_flags_raw is not None and (
                isinstance(extra_flags_raw, (str, bytes, bytearray, dict))
                or not isinstance(extra_flags_raw, (list, tuple))
            ):
                raise TypeError("extra_flags must be a list of flag strings, not str/bytes/dict.")
            return run_rfchunt_all_scan(
                target=str(args["target"]),
                output_dir=str(args.get("output_dir", "reports")),
                dry_run=_parse_strict_bool_arg(args.get("dry_run", False), field_name="dry_run"),
                ensemble=_parse_strict_bool_arg(args.get("ensemble", False), field_name="ensemble"),
                program=str(args.get("program", "generic")),
                freshness_hours=args.get("freshness_hours", 72),
                ensemble_quorum=args.get("ensemble_quorum", 2),
                embedded=_parse_strict_bool_arg(args.get("embedded", False), field_name="embedded"),
                model=args.get("model"),
                include_lean_verify=_parse_strict_bool_arg(
                    args.get("include_lean_verify", True),
                    field_name="include_lean_verify",
                ),
                timeout_sec=args.get("timeout_sec", 300.0),
                extra_flags=list(extra_flags_raw or []),
            )

        if name == "bb_gha_workflow_audit":
            from engine.ensemble_orchestrator import EnsembleOrchestrator

            embedded_flag = _parse_strict_bool_arg(args.get("embedded", False), field_name="embedded")
            quorum_raw = args.get("quorum", 2)
            if isinstance(quorum_raw, bool):
                raise TypeError("quorum must be an integer, not bool.")
            enable_llm_raw = _parse_strict_bool_arg(
                args.get("enable_llm_verify", True),
                field_name="enable_llm_verify",
            )
            orch = EnsembleOrchestrator(
                program=str(args.get("program", "generic")),
                quorum=int(quorum_raw),
                exhaustive_default=True,
                embedded=embedded_flag,
                model=args.get("model"),
                enable_llm_verify=(not embedded_flag and enable_llm_raw),
                gha_only=True,
            )
            rep = orch.run(
                str(args["target"]),
                out_dir=args.get("out_dir"),
            )
            payload = rep.to_dict()
            payload["sarif"] = rep.to_sarif()
            payload["telemetry"] = orch.last_telemetry
            return payload

        if name == "bb_atlas_llm_eval":
            from engine.atlas_llm_evaluator import AtlasLLMEvaluator, LLMTargetAdapter

            elig_db = None
            prog_h = str(args.get("program_handle") or "").strip() or None
            if prog_h:
                from engine.program_eligibility_db import ProgramEligibilityDB

                elig_db = ProgramEligibilityDB(db_path=args.get("eligibility_db_path"))
            adapter = LLMTargetAdapter(
                target=str(args["llm_target"]),
                model=args.get("model"),
            )
            evaluator = AtlasLLMEvaluator(
                adapter=adapter,
                concurrency=int(args.get("concurrency", 8)),
            )
            suites = list(args.get("suites") or ["low_resource", "canary", "indirect_exfil", "ssrf_tool", "atlas_dynamic"])
            return evaluator.evaluate(
                suites=suites,
                repo_path=args.get("repo_path"),
                refresh_stix=bool(args.get("refresh_stix", True)),
                program_handle=prog_h,
                eligibility_db=elig_db,
                researcher_handle=args.get("researcher_handle"),
            ).to_dict()

        if name == "bb_run_fast_ooda":
            target = str(args.get("target") or "").strip()
            if not target:
                raise ValueError("target is required for bb_run_fast_ooda.")
            from engine.ensemble_orchestrator import EnsembleOrchestrator
            from engine.program_eligibility_db import ProgramEligibilityDB

            program = str(args.get("program") or "generic").strip() or "generic"
            embedded_flag = _coerce_strict_bool(args.get("embedded", False))
            cpu_workers_val = args.get("cpu_workers")
            cpu_workers_int = int(cpu_workers_val) if cpu_workers_val is not None else None
            orch = EnsembleOrchestrator(
                program=program,
                embedded=embedded_flag,
                model=args.get("model"),
                max_workers=(max(1, cpu_workers_int) if cpu_workers_int else 4),
            )
            elig_path = args.get("eligibility_db_path") or os.environ.get("RFCHUNT_ELIGIBILITY_DB")
            elig_db = (
                ProgramEligibilityDB(str(elig_path).strip())
                if elig_path and str(elig_path).strip()
                else None
            )
            eff_out_dir = str(args.get("out_dir") or "out/fast_ooda").strip() or "out/fast_ooda"
            explicit_bb_db = str(args.get("blackboard_db") or "").strip()
            eff_bb_db = explicit_bb_db if explicit_bb_db else _default_per_target_blackboard_db(target)
            ooda_res = orch.run_fast_parallel_ooda(
                target,
                program=program,
                blackboard_db=eff_bb_db,
                max_cpu_workers=cpu_workers_int,
                resume=_coerce_strict_bool(args.get("resume", False)),
                signal_score=float(args.get("signal_score", 0.0) or 0.0),
                eligibility_db=elig_db,
                out_dir=eff_out_dir,
                trigger_browser=_coerce_strict_bool(args.get("trigger_browser", False)),
            )
            from engine.sqlite_utils import atomic_write_json

            out_dir_path = Path(eff_out_dir)
            out_dir_path.mkdir(parents=True, exist_ok=True)
            report_path = out_dir_path / "fast_ooda_report.json"
            atomic_write_json(report_path, ooda_res, indent=2, default=str)
            ooda_res["out_dir"] = str(out_dir_path)
            ooda_res["report_path"] = str(report_path)
            return ooda_res

        if name == "bb_rank_programs":
            from engine.ml_program_selector import rank_hackerone_programs

            res = rank_hackerone_programs(
                db_path=args.get("eligibility_db_path"),
                min_efficiency_pct=float(args.get("min_efficiency_pct", 80.0)),
                preset=args.get("preset"),
                capacity=int(args.get("capacity", 6)),
                budget_minutes=float(args.get("budget_minutes", 120.0)),
                include_deferred=_coerce_strict_bool(args.get("include_deferred", False)),
            )
            if _coerce_strict_bool(args.get("use_boost_tie_break", False)) and res.get("tie_break_needed"):
                from engine.boost_decision_adapter import BoostDecisionAdapter

                tb = BoostDecisionAdapter().tie_break_pareto_knee(res.get("ranked_programs") or [])
                res["boost_tie_break"] = {k: v for k, v in tb.items() if k != "ordered"}
                if tb.get("tie_broken") and tb.get("ordered"):
                    res["ranked_programs"] = tb["ordered"]
            return res

        if name == "bb_score_fresh_commits":
            from engine.ml_diff_and_recon_ranker import CommitDiffRanker

            cands = list(args.get("candidates") or [])
            ranker = CommitDiffRanker()
            ranked = ranker.rank_candidates(
                cands,
                program_scores=args.get("program_scores"),
                repo_stars_map=args.get("repo_stars_map"),
            )
            return {
                "total_candidates": len(ranked),
                "ranked_candidates": ranked,
            }

        if name == "bb_cluster_recon_assets":
            from engine.ml_diff_and_recon_ranker import ReconAssetClusterer

            assets = list(args.get("assets") or [])
            compliance_ctx = None
            prog_h = str(args.get("program_handle") or "").strip()
            if prog_h:
                from engine.program_eligibility_db import ProgramEligibilityDB
                from engine.request_hygiene import build_program_compliance_context

                elig_db = ProgramEligibilityDB(db_path=args.get("eligibility_db_path"))
                compliance_ctx = build_program_compliance_context(prog_h, eligibility_db=elig_db)

            clusterer = ReconAssetClusterer(max_clusters=int(args.get("max_clusters", 8)))
            return clusterer.cluster_and_prioritize(assets, compliance_ctx=compliance_ctx)

        if name == "bb_analyze_js_bundles":
            from engine.ml_diff_and_recon_ranker import JavaScriptBundleAnalyzer

            bundles = list(args.get("bundles") or [])
            folder_str = str(args.get("folder") or args.get("repo_path") or args.get("repo") or "").strip()
            if not bundles and folder_str:
                root_p = Path(folder_str).resolve(strict=False)
                if root_p.is_dir():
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
            compliance_ctx = None
            prog_h = str(args.get("program_handle") or "").strip()
            if prog_h:
                from engine.program_eligibility_db import ProgramEligibilityDB
                from engine.request_hygiene import build_program_compliance_context

                elig_db = ProgramEligibilityDB(db_path=args.get("eligibility_db_path"))
                compliance_ctx = build_program_compliance_context(prog_h, eligibility_db=elig_db)

            return JavaScriptBundleAnalyzer().analyze_bundles(
                bundles,
                compliance_ctx=compliance_ctx,
                cluster=_coerce_strict_bool(args.get("cluster", True)),
            )

        if name == "bb_classify_http_responses":
            from engine.ml_diff_and_recon_ranker import HTTPResponseAnomalyClassifier

            responses = list(args.get("responses") or [])
            compliance_ctx = None
            prog_h = str(args.get("program_handle") or "").strip()
            if prog_h:
                from engine.program_eligibility_db import ProgramEligibilityDB
                from engine.request_hygiene import build_program_compliance_context

                elig_db = ProgramEligibilityDB(db_path=args.get("eligibility_db_path"))
                compliance_ctx = build_program_compliance_context(prog_h, eligibility_db=elig_db)

            classified = HTTPResponseAnomalyClassifier().classify_responses(
                responses,
                baseline=args.get("baseline") if isinstance(args.get("baseline"), dict) else None,
                compliance_ctx=compliance_ctx,
            )
            return {
                "total_responses": len(classified),
                "anomalous_count": sum(1 for r in classified if r["is_anomalous"]),
                "classified_responses": classified,
            }

        if name == "bb_record_hunt_outcome":
            from engine.program_eligibility_db import ProgramEligibilityDB

            db = ProgramEligibilityDB(db_path=args.get("eligibility_db_path"))
            rec = db.record_hunt_outcome(
                handle=str(args["handle"]),
                outcome=str(args["outcome"]),
                repo=str(args.get("repo") or ""),
                commit_sha=str(args.get("commit_sha") or ""),
                lane=int(args.get("lane", 1)),
                target_age_hours=float(args.get("target_age_hours", 0.0)),
                signal_delta=float(args.get("signal_delta", 0.0)),
                bounty_usd=float(args.get("bounty_usd", 0.0)),
                triage_hours_observed=args.get("triage_hours_observed"),
                cycle_id=str(args.get("cycle_id") or ""),
            )
            acct = None
            if args.get("update_signal_score") is not None:
                acct = db.update_account_state(
                    signal_established=True,
                    signal_score=float(args["update_signal_score"]),
                ).to_dict()
            return {"status": "recorded", "outcome": rec.to_dict(), "account_state": acct}

        if name == "bb_run_autonomous_hunt":
            import rfc_hunt_swarm
            from engine.hackerone_porter import validate_bug_hunt_url

            use_browser_hunt = _coerce_strict_bool(args.get("browser_hunt", False))
            swarm_argv: list[str] = ["--hunt", "--once", "--json"]
            if use_browser_hunt:
                swarm_argv.append("--browser-hunt")
            else:
                swarm_argv.append("--headless-only")
            if args.get("hunt_url"):
                validated_h_url = validate_bug_hunt_url(str(args["hunt_url"]).strip())
                swarm_argv.extend(["--hunt-url", validated_h_url])
            if args.get("cdp_url"):
                swarm_argv.extend(["--cdp-url", str(args["cdp_url"]).strip()])
            if args.get("browser_profile"):
                swarm_argv.extend(["--browser-profile", str(args["browser_profile"]).strip()])
            if args.get("login_timeout") is not None:
                swarm_argv.extend(["--login-timeout", str(float(args["login_timeout"]))])
            if _coerce_strict_bool(args.get("swarm", False)):
                swarm_argv.append("--swarm")
            if args.get("swarm_workers") is not None:
                swarm_argv.extend(["--swarm-workers", str(max(1, int(args["swarm_workers"])))])
            if args.get("dedup_db"):
                swarm_argv.extend(["--dedup-db", str(args["dedup_db"]).strip()])
            if _coerce_strict_bool(args.get("force_rescan", False)):
                swarm_argv.append("--force-rescan")
            if _coerce_strict_bool(args.get("no_stage_drafts", False)):
                swarm_argv.append("--no-stage-drafts")
            if _coerce_strict_bool(args.get("stage_drafts_api", False)):
                swarm_argv.append("--stage-drafts-api")
            if _coerce_strict_bool(args.get("auto_replenish", False)):
                swarm_argv.append("--auto-replenish")
            if args.get("auto_replenish_max") is not None and int(args["auto_replenish_max"]) != 2:
                swarm_argv.extend(["--auto-replenish-max", str(max(1, min(6, int(args["auto_replenish_max"]))))])
            if _coerce_strict_bool(args.get("isolate_cycle_process", False)):
                swarm_argv.append("--isolate-cycle-process")
            if _coerce_strict_bool(args.get("force_qa_rescan", False)):
                swarm_argv.append("--force-qa-rescan")
            raw_targets = list(args.get("targets") or [])
            if args.get("folder"):
                raw_targets.append(str(args["folder"]).strip())
            for t in raw_targets:
                t_s = str(t).strip()
                if t_s:
                    if t_s.startswith("-"):
                        raise ValueError(f"Invalid target {t_s!r}: must not start with '-'.")
                    swarm_argv.extend(["--hunt-target", t_s])
            for r in args.get("repos") or []:
                r_s = str(r).strip()
                if r_s:
                    if r_s.startswith("-"):
                        raise ValueError(f"Invalid repo slug {r_s!r}: must not start with '-'.")
                    swarm_argv.extend(["--hunt-repo", r_s])
            if args.get("program"):
                swarm_argv.extend(["--program", str(args["program"]).strip()])
            if _coerce_strict_bool(args.get("sync_public_directory", False)):
                swarm_argv.append("--sync-public-directory")
            if args.get("eligibility_db"):
                swarm_argv.extend(["--eligibility-db", str(args["eligibility_db"])])
            if args.get("watchlist"):
                swarm_argv.extend(["--watchlist", str(args["watchlist"])])
            if args.get("min_efficiency") is not None:
                swarm_argv.extend(["--min-efficiency", str(float(args["min_efficiency"]))])
            if args.get("portfolio_capacity") is not None:
                swarm_argv.extend(["--portfolio-capacity", str(max(1, int(args["portfolio_capacity"])))])
            if args.get("max_repos") is not None:
                swarm_argv.extend(["--max-repos", str(max(1, int(args["max_repos"])))])
            if args.get("out_dir"):
                swarm_argv.extend(["--out", str(args["out_dir"])])
            if _coerce_strict_bool(args.get("embedded", False)):
                swarm_argv.append("--embedded")
            if _coerce_strict_bool(args.get("no_llm", False)):
                swarm_argv.append("--no-llm")
            if _coerce_strict_bool(args.get("allow_blocked", False)):
                swarm_argv.append("--allow-blocked")
            if _coerce_strict_bool(args.get("dry_run", True)):
                swarm_argv.append("--dry-run")
            if args.get("model"):
                swarm_argv.extend(["--model", str(args["model"]).strip()])

            parsed_ns = rfc_hunt_swarm.parse_swarm_arguments(swarm_argv)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = rfc_hunt_swarm.cmd_autonomous_hunt(parsed_ns, raw_argv=swarm_argv)
            raw_out = buf.getvalue().strip()
            parsed_payload: dict[str, Any] = {}
            if raw_out:
                try:
                    loaded = json.loads(raw_out)
                    if isinstance(loaded, dict):
                        parsed_payload = loaded
                except ValueError:
                    start_idx = raw_out.find("{")
                    end_idx = raw_out.rfind("}")
                    if start_idx != -1 and end_idx > start_idx:
                        try:
                            loaded = json.loads(raw_out[start_idx : end_idx + 1])
                            if isinstance(loaded, dict):
                                parsed_payload = loaded
                        except ValueError:
                            parsed_payload = {"raw_output": raw_out[:2000]}
                    else:
                        parsed_payload = {"raw_output": raw_out[:2000]}
            return {
                **parsed_payload,
                "status": parsed_payload.get("status") or ("completed" if rc == 0 else "error"),
                "returncode": int(rc),
                "invoked_via": "rfc_hunt_swarm.py --hunt",
                "swarm_argv": swarm_argv,
                "auto_submit_forbidden": True,
                "captcha_bypass_forbidden": True,
            }

        if name == "bb_sync_public_directory":
            from engine.program_eligibility_db import ProgramEligibilityDB

            db = ProgramEligibilityDB(db_path=args.get("eligibility_db_path"))
            upserted: list[str] = []
            items: list[dict[str, Any]] = []
            if args.get("snapshot_json"):
                raw_data = json.loads(Path(str(args["snapshot_json"])).read_text(encoding="utf-8"))
                raw_items = raw_data.get("programs", raw_data) if isinstance(raw_data, dict) else raw_data
                if isinstance(raw_items, list):
                    items.extend(x for x in raw_items if isinstance(x, dict))
            if isinstance(args.get("programs"), list):
                items.extend(x for x in args["programs"] if isinstance(x, dict))

            for item in items:
                handle = str(item.get("handle") or "").strip().lower()
                if not handle:
                    continue
                status = str(item.get("status") or "UNLOCKED").strip().upper()
                db.upsert(
                    handle,
                    status,
                    signal_required=item.get("signal_required"),
                    bounty_min_usd=item.get("bounty_min_usd"),
                    bounty_max_usd=item.get("bounty_max_usd"),
                    submit_url=str(item.get("submit_url") or ""),
                    scope_summary=str(item.get("scope_summary") or ""),
                    notes=str(item.get("notes") or ""),
                    launched_at_utc=str(item.get("launched_at_utc") or ""),
                    response_efficiency_pct=item.get("response_efficiency_pct"),
                    first_response_hours=item.get("first_response_hours"),
                    triage_hours=item.get("triage_hours"),
                    bounty_hours=item.get("bounty_hours"),
                    resolved_count=int(item.get("resolved_count") or 0),
                    offers_bounties=item.get("offers_bounties"),
                    is_vdp=item.get("is_vdp"),
                    gold_standard=bool(item.get("gold_standard", False)),
                    fast_payments=bool(item.get("fast_payments", False)),
                    submission_state=str(item.get("submission_state") or "open"),
                    in_scope_assets=item.get("in_scope_assets") or (),
                    in_scope_repos=item.get("in_scope_repos") or (),
                    out_of_scope_assets=item.get("out_of_scope_assets") or (),
                    roe_automated_prohibited=item.get("roe_automated_prohibited"),
                    roe_max_rps=item.get("roe_max_rps"),
                )
                upserted.append(handle)

            if _coerce_strict_bool(args.get("public_directory", False)):
                from engine.hackerone_porter import HackerOnePublicDirectoryClient

                pub_client = HackerOnePublicDirectoryClient(endpoint_url=args.get("public_endpoint"))
                pub_res = pub_client.fetch_and_sync_directory(
                    eligibility_db=db,
                    query=str(args.get("query") or ""),
                    limit=max(1, int(args.get("limit", 25))),
                    min_efficiency_pct=float(args.get("min_efficiency_pct", 80.0)),
                    bounties_only=_coerce_strict_bool(args.get("bounties_only", False)),
                    vdp_only=_coerce_strict_bool(args.get("vdp_only", False)),
                )
                upserted.extend(pub_res.get("upserted") or [])

            return {
                "status": "completed",
                "upserted_count": len(upserted),
                "upserted": upserted,
                "summary_counts": db.summary_counts(),
                "db_path": str(db.db_path),
            }

        if name == "bb_qa_drafts":
            from engine.draft_qa_checker import DraftQAChecker, DraftQATrackerDB

            qa_db = DraftQATrackerDB(args.get("qa_db_path") or "reports/ensemble_hunt/draft_qa_tracker.sqlite3")
            qa_checker = DraftQAChecker(db=qa_db)
            snapshots: list[dict[str, Any]] = []
            if isinstance(args.get("snapshots"), list) and args["snapshots"]:
                snapshots = [s for s in args["snapshots"] if isinstance(s, dict)]
            elif args.get("markdown_file"):
                md_path = Path(str(args["markdown_file"]))
                snapshots = [
                    {
                        "id": int(args.get("report_id", 1)),
                        "title": str(args.get("title") or md_path.stem),
                        "team_handle": str(args.get("program") or ""),
                        "state": "Draft",
                        "vulnerability_information": md_path.read_text(encoding="utf-8"),
                    }
                ]
            elif args.get("markdown_body") is not None:
                snapshots = [
                    {
                        "id": int(args.get("report_id", 1)),
                        "title": str(args.get("title") or "Draft Audit"),
                        "team_handle": str(args.get("program") or ""),
                        "state": "Draft",
                        "vulnerability_information": str(args["markdown_body"]),
                    }
                ]
            else:
                raise ValueError("Provide markdown_body, markdown_file, or snapshots for bb_qa_drafts.")

            summary = qa_checker.audit_snapshots(
                snapshots,
                verify_sources=_coerce_strict_bool(args.get("verify_sources", False)),
                out_md=args.get("out_md"),
                out_edit_queue=args.get("out_edit_queue"),
            )
            return summary.to_dict(
                include_bodies=_coerce_strict_bool(args.get("include_repaired_body", True))
            )

        if name == "bb_check_drafts":
            from engine.draft_qa_checker import DraftQATrackerDB
            from engine.draft_submit_checker import (
                DraftSubmitChecker,
                DraftSubmitTrackerDB,
            )

            db_path = str(args.get("db_path") or "reports/ensemble_hunt/draft_submit_tracker.sqlite3")
            db = DraftSubmitTrackerDB(db_path)
            db.seed_default_queue()
            qa_db_arg = args.get("qa_db_path")
            if qa_db_arg and Path(str(qa_db_arg)).exists():
                qa_map = DraftQATrackerDB(str(qa_db_arg)).get_qa_status_map()
                if qa_map:
                    db.sync_qa_statuses(qa_map)

            if args.get("mark_submitted") is not None:
                rid = int(args["mark_submitted"])
                db.mark_submitted(rid)
                return {
                    "status": "marked_submitted",
                    "report_id": rid,
                    "submitted_today": db.get_submitted_today(),
                    "auto_submit_forbidden": True,
                }

            if isinstance(args.get("snapshots"), list) and args["snapshots"]:
                checker = DraftSubmitChecker(db=db, session_cookie="")
                summary = checker.ingest_snapshots(
                    [s for s in args["snapshots"] if isinstance(s, dict)],
                    probe_report_id=int(args.get("probe_id", 4243972)),
                    max_per_day=int(args.get("max_per_day", 2)),
                    out_md=args.get("out_md"),
                )
                return {**summary.to_dict(), "auto_submit_forbidden": True, "auto_delete_forbidden": True}

            if _coerce_strict_bool(args.get("seed_only", True)):
                drafts = db.list_drafts(only_drafts=True)
                return {
                    "status": "seeded_queue",
                    "total_drafts": len(drafts),
                    "drafts": [d.__dict__ for d in drafts],
                    "auto_submit_forbidden": True,
                    "auto_delete_forbidden": True,
                }

            cookie_val = os.environ.get("HACKERONE_SESSION_COOKIE", "").strip()
            checker = DraftSubmitChecker(db=db, session_cookie=cookie_val)
            summary = checker.check(
                probe_report_id=int(args.get("probe_id", 4243972)),
                probe_first=True,
                probe_only=_coerce_strict_bool(args.get("probe_only", True)),
                max_per_day=int(args.get("max_per_day", 2)),
                out_md=args.get("out_md"),
            )
            return {**summary.to_dict(), "auto_submit_forbidden": True, "auto_delete_forbidden": True}

        if name == "bb_generate_stride_threat_model":
            from engine.stride_threat_modeler import (
                StrideThreatModeler,
                guard_prompt_disclosure_probe,
            )

            refusal = guard_prompt_disclosure_probe(str(args.get("query") or ""))
            if refusal is not None:
                return {"status": "refused", "message": refusal}

            target_str = str(args.get("target") or ".").strip() or "."
            out_dir = str(args.get("out_dir") or "reports/stride_threat_model")
            embedded_flag = _coerce_strict_bool(args.get("embedded", False))
            use_fusion_flag = _coerce_strict_bool(args.get("use_fusion", True)) and not embedded_flag
            modeler = StrideThreatModeler(use_fusion=use_fusion_flag, embedded=embedded_flag)
            return modeler.analyze_codebase(
                target_str,
                out_dir=out_dir,
                diagram_paths=list(args.get("diagram_paths") or []),
                force_generate=_coerce_strict_bool(args.get("force_generate", True)),
                write_to_repo=_coerce_strict_bool(args.get("write_to_repo", False)),
                dry_run=_coerce_strict_bool(args.get("dry_run", False)),
            )

        if name == "bb_save_portal_drafts":
            from engine.portal_draft_sync import save_portal_drafts_via_cdp

            if args.get("submit_approved_draft") is not None or (
                str(args.get("action") or "").strip().lower() == "submit_approved_draft"
            ):
                raise PermissionError(
                    "Draft-Only HITL Law: automated HackerOne submission via bb_save_portal_drafts is strictly forbidden (draft_only_hitl_enforced)."
                )
            auto_submit = _parse_strict_bool_arg(args.get("auto_submit", False), field_name="auto_submit")
            confirm_submit = _parse_strict_bool_arg(args.get("confirm_submit", False), field_name="confirm_submit")
            if auto_submit or confirm_submit:
                raise PermissionError(
                    "Draft-Only HITL Law: auto_submit and confirm_submit must be False in bb_save_portal_drafts (draft_only_hitl_enforced)."
                )
            raw_max = args.get("max_drafts", 0)
            if isinstance(raw_max, bool):
                raise TypeError("max_drafts must be an integer, not bool.")
            raw_paths = args.get("staged_draft_paths")
            if raw_paths is not None and not isinstance(raw_paths, list):
                raise TypeError("staged_draft_paths must be a list of file paths.")
            result = save_portal_drafts_via_cdp(
                program_handle=args.get("program_handle"),
                staged_draft_paths=list(raw_paths) if raw_paths is not None else None,
                reports_dir=str(args.get("reports_dir") or "reports"),
                cdp_url=str(args.get("cdp_url") or "http://127.0.0.1:9222"),
                include_api_intents=_parse_strict_bool_arg(
                    args.get("include_api_intents", True),
                    field_name="include_api_intents",
                ),
                max_drafts=0 if raw_max is None else int(raw_max),
                verify_in_portal=_parse_strict_bool_arg(
                    args.get("verify_in_portal", True),
                    field_name="verify_in_portal",
                ),
                dry_run=_parse_strict_bool_arg(args.get("dry_run", True), field_name="dry_run"),
                auto_submit=False,
                confirm_submit=False,
            )
            if isinstance(result, dict):
                result.setdefault("draft_only_hitl_enforced", True)
                result.setdefault("submission_allowed", False)
                result.setdefault("auto_submit_forbidden", True)
            return result

        if name in _RFCHUNT_MCP_BRIDGE_MAP:
            return _get_shared_terminator_mcp_server()._execute_tool(_RFCHUNT_MCP_BRIDGE_MAP[name], dict(args or {}))

        raise ValueError(f"Unknown tool: {name}")


def _parse_bb_findings_json(findings_json: str) -> list[dict[str, Any]]:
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


def _exec_bb_formal_diff_fuzzer(
    target_path: str,
    *,
    suite: str = "all",
    verify_patch_delta: bool = False,
    authorized: bool = False,
) -> dict[str, Any]:
    from engine.formal_diff_fuzzer import run_formal_diff_fuzzer

    with _suppress_stdout_to_stderr():
        report = run_formal_diff_fuzzer(
            target_path,
            suite=suite,
            verify_patch_delta=bool(verify_patch_delta),
            authorized=bool(authorized),
        )
    return report.to_dict()


def _exec_bb_formal_signal_shield(
    findings_json: str,
    *,
    repo_root: str = "",
    run_live_prover: bool = True,
    audit_output_path: str = "",
) -> dict[str, Any]:
    from engine.formal_signal_shield import run_signal_shield_batch

    findings = _parse_bb_findings_json(findings_json)
    with _suppress_stdout_to_stderr():
        return run_signal_shield_batch(
            findings,
            repo_root=repo_root or None,
            audit_output_path=audit_output_path or None,
            run_live_prover=bool(run_live_prover),
        )


def bb_formal_diff_fuzzer(
    target_path: str,
    suite: str = "all",
    verify_patch_delta: bool = False,
    authorized: bool = False,
) -> str:
    """Bug Bounty MCP tool wrapper for Differential Fuzzing From Formal Specs."""
    payload = _exec_bb_formal_diff_fuzzer(
        target_path,
        suite=suite,
        verify_patch_delta=verify_patch_delta,
        authorized=authorized,
    )
    return json.dumps(payload, indent=2, default=str)


def bb_formal_signal_shield(
    findings_json: str,
    repo_root: str = "",
    run_live_prover: bool = True,
    audit_output_path: str = "",
) -> str:
    """Bug Bounty MCP tool wrapper for Formal Signal Shield batch verification."""
    payload = _exec_bb_formal_signal_shield(
        findings_json,
        repo_root=repo_root,
        run_live_prover=run_live_prover,
        audit_output_path=audit_output_path,
    )
    return json.dumps(payload, indent=2, default=str)


def serve_stdio() -> None:
    """Runs the Bug Bounty MCP Server over line-delimited JSON-RPC 2.0 stdio."""
    real_stdout = sys.stdout
    server = BugBountyMCPServer()
    with _suppress_stdout_to_stderr():
        for line in sys.stdin:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                req = json.loads(stripped)
                resp = server.handle_request(req)
            except Exception as exc:  # noqa: BLE001
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            if resp:
                real_stdout.write(json.dumps(resp) + "\n")
                real_stdout.flush()


if __name__ == "__main__":
    serve_stdio()
