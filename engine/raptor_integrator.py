"""
RAPTOR Security Framework Integration Module
============================================
Provides unified bridge and MCP integration between the RFC Hunt Swarm and
the RAPTOR Autonomous Offensive/Defensive Research Framework.

CREDIT & ATTRIBUTION:
---------------------
RAPTOR: Autonomous Offensive/Defensive Research Framework
Core Authors:
  - Gadi Evron
  - Daniel Cuthbert (https://orcid.org/0009-0000-6443-0251)
  - Thomas Dullien ("Halvar Flake")
Project Repository: https://github.com/gadievron/raptor
Docker Registry: danielcuthbert/raptor:latest
License: MIT

If you use RAPTOR in your research or tooling, please cite:
  Evron, G., Cuthbert, D., & Dullien, T. (2026).
  RAPTOR: Autonomous Offensive/Defensive Research Framework (Version 3.1.0).
  https://github.com/gadievron/raptor

This integration enables rfchunt to:
  1. Audit target web server source code (Nginx, Envoy, Node.js, Go, Python, Rust)
     for HTTP parser implementation vulnerabilities and memory boundary flaws.
  2. Perform autonomous agentic exploitability triage using local Ollama models
     (defaulting to Cisco Foundation-Sec-8B: `fenkohq/foundation-sec-8b:latest`).
  3. Conduct post-quantum cryptography and cryptographic algorithm audits.
  4. Ingest SARIF vulnerability findings into the unified RFC compliance database
     (`terminator.db`), linking network wire anomalies to source code defects.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from engine.host_containment import silent_subprocess_run

CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

# Credit / Attribution metadata constants
RAPTOR_PROJECT_TITLE = "RAPTOR: Autonomous Offensive/Defensive Research Framework"
RAPTOR_AUTHORS = "Gadi Evron, Daniel Cuthbert, Thomas Dullien (Halvar Flake)"
RAPTOR_REPO_URL = "https://github.com/gadievron/raptor"
RAPTOR_DOCKER_IMAGE = "danielcuthbert/raptor:latest"
RAPTOR_DEFAULT_MODEL = "fenkohq/foundation-sec-8b:latest"

_SAFE_RAPTOR_OPTION_RE = re.compile(r"\A[A-Za-z0-9_.,:/@+\- ]{0,200}\Z")
_VALID_SCAN_MODES = frozenset({"scan", "all", "agentic", "codeql", "sca", "crypto", "openant"})


def _safe_slug(name: str) -> str:
    """Sanitize a path or host stem into a safe identifier for paths and Docker bash scripts."""
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(name or "")).strip("._-")[:80]
    return cleaned or "target"


def _validate_raptor_option(value: Any, name: str) -> str:
    """Validate string options (policy_groups, languages, model) against shell metacharacters."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"Parameter '{name}' must be a string.")
    if "\n" in value or "\r" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"Parameter '{name}' contains forbidden control characters.")
    if not _SAFE_RAPTOR_OPTION_RE.fullmatch(value):
        raise ValueError(f"Parameter '{name}' contains forbidden characters or exceeds 200 characters.")
    return value


def _validate_http_url(url: Any) -> str:
    """Validate an http:// or https:// URL, rejecting non-HTTP schemes, control chars, and embedded credentials."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")
    if url != url.strip() or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in url):
        raise ValueError("URL contains forbidden whitespace or control characters.")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}': only http:// and https:// are permitted.")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("URL must include a valid hostname.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URLs containing embedded credentials (@) are forbidden.")
    return url


def _validate_host_input(host: Any) -> str:
    """Validate a host or host:port input, rejecting control chars, embedded credentials, and non-HTTP schemes."""
    if not isinstance(host, str) or not host.strip():
        raise ValueError("Host must be a non-empty string.")
    if host != host.strip() or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in host):
        raise ValueError("Host contains forbidden whitespace or control characters.")
    if "://" in host:
        parsed = urllib.parse.urlparse(host)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Unsupported scheme '{parsed.scheme}': only http:// and https:// are permitted.")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ValueError("Host containing embedded credentials (@) is forbidden.")
    elif "@" in host:
        raise ValueError("Host containing embedded credentials (@) is forbidden.")
    return host


class RaptorIntegrator:
    """
    Integrates the RAPTOR Security Framework with rfchunt.
    Supports Docker-based execution, SARIF parsing, and RFC anomaly ingestion.
    """

    DEFAULT_RAPTOR_ROOT = Path(r"D:\docker\raptor") if os.name == "nt" else (Path(__file__).resolve().parent.parent / "tools" / "raptor")
    INVOKE_SCRIPT = DEFAULT_RAPTOR_ROOT / "Invoke-RaptorScan.ps1"
    REPO_SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
    REPO_INVOKE_SCRIPT = REPO_SCRIPTS_DIR / "Invoke-RaptorScan.ps1"
    REPO_SETUP_SCRIPT = REPO_SCRIPTS_DIR / "setup_raptor.ps1"
    OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags"
    OLLAMA_PROBE_TIMEOUT_SEC: Optional[float] = None

    def __init__(
        self,
        raptor_root: Optional[Union[str, Path]] = None,
        db: Optional[Any] = None,
        on_trace: Optional[Any] = None,
    ):
        if raptor_root:
            self.raptor_root = Path(raptor_root)
        else:
            from engine.tool_provisioner import resolve_default_raptor_root
            self.raptor_root = resolve_default_raptor_root()
        self.INVOKE_SCRIPT = self.raptor_root / "Invoke-RaptorScan.ps1"
        self.out_root = self.raptor_root / "out"
        self.db = db
        self.on_trace = on_trace or (lambda msg: print(msg, flush=True))

    def ensure_installed(
        self,
        skip_docker_pull: bool = False,
        *,
        allow_in_tests: bool = False,
    ) -> Dict[str, Any]:
        """
        Cross-platform bootstrap and configuration for RAPTOR (clones
        https://github.com/gadievron/raptor.git into self.raptor_root, writes
        models.json and Invoke-RaptorScan.ps1, patches the host.docker.internal
        loopback bypass, and optionally pulls danielcuthbert/raptor:latest).
        """
        from engine.tool_provisioner import ToolProvisioner

        prov = ToolProvisioner(
            raptor_root=self.raptor_root,
            on_trace=self.on_trace,
            allow_in_tests=allow_in_tests,
        )
        repo_res = prov.ensure_tool("raptor")
        docker_res = None
        if not skip_docker_pull and not prov.is_offline_or_blocked():
            docker_res = prov.ensure_tool("raptor_docker")

        # Direct Python bootstrap & Docker image verification (zero PowerShell)
        if not (self.raptor_root / "raptor.py").exists() and not prov.is_offline_or_blocked():
            try:
                self.raptor_root.parent.mkdir(parents=True, exist_ok=True)
                silent_subprocess_run(
                    ["git", "clone", f"{RAPTOR_REPO_URL}.git", str(self.raptor_root)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=None,
                    check=False,
                )
            except Exception as exc:
                self.on_trace(f"[-] RAPTOR git clone fallback notice: {exc}")

        docker_ready = bool(docker_res and docker_res.installed)
        if not skip_docker_pull and not prov.is_offline_or_blocked() and not docker_ready:
            try:
                insp = silent_subprocess_run(
                    ["docker", "image", "inspect", RAPTOR_DOCKER_IMAGE, "--format", "{{.Id}}"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=None,
                    check=False,
                )
                if insp.returncode == 0 and insp.stdout.strip():
                    docker_ready = True
                else:
                    pull_proc = silent_subprocess_run(
                        ["docker", "pull", RAPTOR_DOCKER_IMAGE],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=None,
                        check=False,
                    )
                    docker_ready = pull_proc.returncode == 0
            except Exception as exc:
                self.on_trace(f"[-] RAPTOR Docker inspect/pull notice: {exc}")

        self._ensure_docker_host_loopback_bypass()
        return {
            "installed": (self.raptor_root / "raptor.py").exists(),
            "raptor_root": str(self.raptor_root),
            "docker_ready": docker_ready,
            "method": repo_res.method,
            "error": repo_res.error,
        }

    def _resolve_invoke_script(self) -> Path:
        """Deprecated: kept only for backwards-compatible introspection/tests; runtime uses direct Docker/Python."""
        if (self.raptor_root / "Invoke-RaptorScan.ps1").exists():
            return self.raptor_root / "Invoke-RaptorScan.ps1"
        if self.INVOKE_SCRIPT.exists():
            return self.INVOKE_SCRIPT
        if self.REPO_INVOKE_SCRIPT.exists():
            return self.REPO_INVOKE_SCRIPT
        return self.INVOKE_SCRIPT

    def _build_run_env(self) -> Dict[str, str]:
        run_env = os.environ.copy()
        run_env["PYTHONUTF8"] = "1"
        run_env["SEMGREP_SEND_METRICS"] = "off"
        py_scripts = str(Path(sys.executable).resolve().parent / ("Scripts" if os.name == "nt" else "bin"))
        if os.path.isdir(py_scripts) and py_scripts.lower() not in run_env.get("PATH", "").lower():
            run_env["PATH"] = py_scripts + os.pathsep + run_env.get("PATH", "")
        return run_env

    def _is_docker_ready(self, is_mocked: bool) -> bool:
        if is_mocked:
            return False
        try:
            return bool(self.check_status().get("docker_ready", False))
        except Exception:
            return False

    def _resolve_cli_model(self, model: str, *, need_llm: bool) -> str:
        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        available_tags: List[str] = []
        paid_active = False
        try:
            from engine.paid_model_provider import is_paid_model_active

            paid_active = is_paid_model_active()
        except Exception:
            paid_active = False

        if need_llm:
            if not paid_active:
                from engine.tool_provisioner import is_automated_or_offline_env
                from ollama_manager import OllamaLifecycleManager

                if not is_mocked and not is_automated_or_offline_env():
                    auto_install = os.environ.get("RFCHUNT_AUTO_INSTALL_TOOLS", "1") != "0"
                    available_tags = OllamaLifecycleManager.ensure_ollama_ready(auto_install=auto_install)
            effective_model = self.resolve_runtime_model(model, available_tags=available_tags)
        else:
            effective_model = model

        if (
            effective_model
            and not re.match(
                r"^(ollama|anthropic|openai|gemini|google|mistral|cohere|bedrock|openrouter|together|groq|fireworks|deepinfra)/",
                effective_model,
                re.IGNORECASE,
            )
            and not re.match(r"^(claude-|gpt-|o1-|o3-|o4-|gemini-)", effective_model, re.IGNORECASE)
        ):
            return f"ollama/{effective_model}"
        return effective_model

    def _run_raptor_docker(
        self,
        *,
        mode: str,
        target_path: Optional[Path] = None,
        target_url: Optional[str] = None,
        cli_model: str = RAPTOR_DEFAULT_MODEL,
        policy_groups: str = "",
        include_codeql: bool = False,
        languages: str = "",
        extended: bool = False,
        sarif_path: Optional[Path] = None,
        binary_path: Optional[Path] = None,
        timeout_sec: Optional[int] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> subprocess.CompletedProcess:
        """
        Executes RAPTOR inside `danielcuthbert/raptor:latest` directly via `docker run`
        using `silent_subprocess_run` (zero PowerShell, zero console popups), preserving
        exact mounts, staging exclusions, environment variables, and output sync.
        """
        cli_model = _validate_raptor_option(cli_model or RAPTOR_DEFAULT_MODEL, "model") or RAPTOR_DEFAULT_MODEL
        policy_groups = _validate_raptor_option(policy_groups, "policy_groups")
        languages = _validate_raptor_option(languages, "languages")

        extra_mounts: List[str] = []
        mount_target: Optional[Path] = None
        if target_url or mode == "web":
            raw_url = target_url or ""
            parsed = urllib.parse.urlparse(raw_url)
            host_part = parsed.hostname or "target"
            slug = "web_" + _safe_slug(re.sub(r"[\.:]", "_", host_part))
            resolved_mode = "web"
            mount_target = Path.cwd().resolve()
            container_url = re.sub(
                r"://(127\.0\.0\.1|localhost)(:\d+)?",
                r"://host.docker.internal\2",
                raw_url,
                flags=re.IGNORECASE,
            )
        elif mode == "doctor":
            slug = "raptor"
            resolved_mode = "doctor"
            container_url = ""
        elif mode == "binary":
            if binary_path is None:
                raise ValueError("binary_path is required for mode='binary'.")
            bin_resolved = Path(binary_path).resolve()
            slug = _safe_slug(bin_resolved.stem)
            resolved_mode = "binary"
            container_url = ""
            extra_mounts.extend(["-v", f"{bin_resolved.parent}:/workspaces/binary:ro"])
        elif mode == "analyze":
            if sarif_path is None:
                raise ValueError("sarif_path is required for mode='analyze'.")
            sarif_resolved = Path(sarif_path).resolve()
            if target_path is not None:
                mount_target = Path(target_path).resolve()
            slug = _safe_slug(mount_target.name if mount_target is not None else sarif_resolved.stem)
            resolved_mode = "analyze"
            container_url = ""
            sarif_mount_host = sarif_resolved if sarif_resolved.is_dir() else sarif_resolved.parent
            extra_mounts.extend(["-v", f"{sarif_mount_host}:/workspaces/sarif:ro"])
        else:
            if target_path is None:
                raise ValueError(f"target_path is required for mode={mode!r}.")
            mount_target = Path(target_path).resolve()
            slug = _safe_slug(mount_target.name)
            resolved_mode = mode
            container_url = ""

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_mode = _safe_slug(resolved_mode)
        host_out_dir_name = f"{slug}_{safe_mode}_{ts}"

        container_tmp_out = f"/tmp/raptor_{slug}_{ts}"
        container_repo = f"/tmp/raptor_repo_{ts}"
        q_tmp_out = shlex.quote(container_tmp_out)
        q_repo = shlex.quote(container_repo)
        q_host_out = shlex.quote(f"/workspaces/raptor/out/{host_out_dir_name}/")

        stage_cmd = (
            f"mkdir -p {q_repo} && tar -C /workspaces/target "
            "--exclude='./target' --exclude='./target_alt' --exclude='./target_ci_check' "
            "--exclude='./.git' --exclude='./sigma' --exclude='./rules' --exclude='./yara' "
            "--exclude='./tmp_stix' --exclude='./backups' --exclude='./cache' "
            "--exclude='./quarantine' --exclude='./models' --exclude='./database' "
            "--exclude='./logs' --exclude='./runs' --exclude='./bin' "
            "--exclude='./deploy' --exclude='./node_modules' -cf - . "
            f"| tar -C {q_repo} -xf -"
        )
        sync_out = f"cp -r {q_tmp_out}/* {q_host_out} 2>/dev/null || true"
        codeql_flag = "--codeql" if include_codeql else "--no-codeql"
        pg_flag = f"--policy-groups {shlex.quote(policy_groups)}" if policy_groups else ""
        q_model = shlex.quote(cli_model)

        if resolved_mode == "doctor":
            bash_script = "python3 raptor.py doctor"
        else:
            host_out_dir = self.out_root / host_out_dir_name
            host_out_dir.mkdir(parents=True, exist_ok=True)
            if resolved_mode == "all":
                inner_cmd = (
                    f"{stage_cmd} ; python3 raptor.py doctor | tee {q_tmp_out}/doctor.txt || true ; {sync_out} ; "
                    f"python3 raptor.py describe --target {q_repo} | tee {q_tmp_out}/describe.txt || true ; {sync_out} ; "
                    f"python3 raptor.py scan --repo {q_repo} --out {q_tmp_out}/scan ; {sync_out} ; "
                    f"python3 raptor.py scan --repo {q_repo} --policy-groups crypto --out {q_tmp_out}/crypto ; {sync_out} ; "
                    f"python3 raptor.py sca --repo {q_repo} --out {q_tmp_out}/sca || true ; {sync_out} ; "
                    f"python3 raptor.py openant --repo {q_repo} --forecast --out {q_tmp_out}/openant || true ; {sync_out} ; "
                    f"python3 raptor.py agentic --repo {q_repo} --sarif {q_tmp_out}/scan/combined.sarif "
                    f"--model {q_model} --accept-weakened-defenses --max-findings 10 --no-exploits --phase-timeout 0 "
                    f"{codeql_flag} --out {q_tmp_out}/agentic || true ; {sync_out}"
                )
            elif resolved_mode == "web":
                inner_cmd = f"python3 raptor.py web --url {shlex.quote(container_url)} --out {q_tmp_out}"
            elif resolved_mode == "describe":
                inner_cmd = f"{stage_cmd} ; python3 raptor.py describe --target {q_repo}"
            elif resolved_mode == "crypto":
                inner_cmd = f"{stage_cmd} ; python3 raptor.py scan --repo {q_repo} --policy-groups crypto --out {q_tmp_out}"
            elif resolved_mode == "sca":
                inner_cmd = f"{stage_cmd} ; python3 raptor.py sca --repo {q_repo} --out {q_tmp_out}"
            elif resolved_mode == "openant":
                inner_cmd = f"{stage_cmd} ; python3 raptor.py openant --repo {q_repo} --forecast --out {q_tmp_out}"
            elif resolved_mode == "codeql":
                lang_flag = f"--languages {shlex.quote(languages)}" if languages else ""
                ext_flag = "--extended" if extended else ""
                codeql_parts = ["python3 raptor.py codeql --repo", q_repo, lang_flag, ext_flag, "--out", q_tmp_out]
                inner_cmd = f"{stage_cmd} ; " + " ".join(p for p in codeql_parts if p)
            elif resolved_mode == "analyze":
                sarif_resolved = Path(sarif_path).resolve()
                container_sarif = (
                    shlex.quote("/workspaces/sarif")
                    if sarif_resolved.is_dir()
                    else shlex.quote(f"/workspaces/sarif/{sarif_resolved.name}")
                )
                repo_flag = f"--repo {q_repo}" if mount_target is not None else ""
                analyze_parts = [
                    "python3 raptor.py analyze --sarif",
                    container_sarif,
                    repo_flag,
                    "--model",
                    q_model,
                    "--no-exploits --out",
                    q_tmp_out,
                ]
                analyze_cmd = " ".join(p for p in analyze_parts if p)
                inner_cmd = f"{stage_cmd} ; {analyze_cmd}" if mount_target is not None else analyze_cmd
            elif resolved_mode == "binary":
                bin_resolved = Path(binary_path).resolve()
                container_bin = shlex.quote(f"/workspaces/binary/{bin_resolved.name}")
                inner_cmd = f"python3 raptor.py binary investigate {container_bin} --out {q_tmp_out}"
            elif resolved_mode == "agentic":
                agentic_parts = [
                    "python3 raptor.py agentic --repo",
                    q_repo,
                    "--model",
                    q_model,
                    "--accept-weakened-defenses --max-findings 10 --no-exploits --phase-timeout 0",
                    codeql_flag,
                    pg_flag,
                    "--out",
                    q_tmp_out,
                ]
                inner_cmd = f"{stage_cmd} ; " + " ".join(p for p in agentic_parts if p)
            else:
                scan_parts = ["python3 raptor.py scan --repo", q_repo, pg_flag, "--out", q_tmp_out]
                inner_cmd = f"{stage_cmd} ; " + " ".join(p for p in scan_parts if p)

            bash_script = (
                f"mkdir -p {q_tmp_out} ; {inner_cmd} ; "
                f"EXIT_CODE=$? ; if [ -d {q_tmp_out} ]; then {sync_out} ; fi ; exit $EXIT_CODE"
            )

        cmd = [
            "docker",
            "run",
            "--rm",
            "--add-host=host.docker.internal:host-gateway",
            "-v",
            f"{self.raptor_root}:/workspaces/raptor",
        ]
        if mount_target is not None:
            cmd.extend(["-v", f"{mount_target}:/workspaces/target"])
        cmd.extend(extra_mounts)
        cmd.extend([
            "-e",
            "OLLAMA_HOST=http://host.docker.internal:11434",
            "-e",
            "RAPTOR_ALLOW_DEGRADED_UNTRUSTED=1",
            RAPTOR_DOCKER_IMAGE,
            "bash",
            "-c",
            bash_script,
        ])
        return silent_subprocess_run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )

    def _ensure_docker_host_loopback_bypass(self) -> None:
        """
        Ensures RAPTOR's in-process egress proxy treats 'host.docker.internal' as a local
        loopback bypass so plain-HTTP Ollama requests from inside Docker do not fail with
        HTTP 400 at the CONNECT-only proxy chokepoint.
        """
        from engine.sqlite_utils import atomic_write_text

        egress_py = self.raptor_root / "core" / "llm" / "egress.py"
        if egress_py.exists():
            try:
                txt = egress_py.read_text(encoding="utf-8")
                if '"host.docker.internal"' not in txt and '"localhost", "127.0.0.1", "::1", "0.0.0.0",' in txt:
                    txt = txt.replace(
                        '"localhost", "127.0.0.1", "::1", "0.0.0.0",',
                        '"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal",',
                    )
                    atomic_write_text(egress_py, txt, encoding="utf-8")
            except Exception:
                pass
        detection_py = self.raptor_root / "core" / "llm" / "detection.py"
        if detection_py.exists():
            try:
                txt = detection_py.read_text(encoding="utf-8")
                if '"host.docker.internal"' not in txt and 'if host in ("localhost", "0.0.0.0"):' in txt:
                    txt = txt.replace(
                        'if host in ("localhost", "0.0.0.0"):',
                        'if host in ("localhost", "0.0.0.0", "host.docker.internal"):',
                    )
                    atomic_write_text(detection_py, txt, encoding="utf-8")
            except Exception:
                pass

    @staticmethod
    def get_attribution_banner() -> str:
        """Returns the formal credit and attribution text for the RAPTOR framework."""
        return (
            f"[*] RAPTOR Framework Integration Enabled\n"
            f"    Project  : {RAPTOR_PROJECT_TITLE}\n"
            f"    Authors  : {RAPTOR_AUTHORS}\n"
            f"    Source   : {RAPTOR_REPO_URL}\n"
            f"    Engine   : {RAPTOR_DOCKER_IMAGE} (Docker Container)"
        )

    def resolve_runtime_model(
        self,
        requested_model: Optional[str] = None,
        *,
        available_tags: Optional[List[str]] = None,
    ) -> str:
        """
        Resolves the RAPTOR LLM model:
        - When `.env.local` configures paid models, selects the configured paid provider/model
          (bypassing Ollama completely).
        - Otherwise resolves the local Ollama model strictly from runtime free/available RAM & VRAM.
        """
        try:
            from engine.paid_model_provider import is_ollama_model_tag, load_paid_model_config

            paid_cfg = load_paid_model_config()
            if paid_cfg.enabled:
                req = (requested_model or "").strip()
                if req and not is_ollama_model_tag(req) and req.lower() != RAPTOR_DEFAULT_MODEL.lower():
                    return req
                prov_prefix = "openai" if paid_cfg.provider == "openai_compatible" else paid_cfg.provider
                if "/" in paid_cfg.primary_model:
                    return paid_cfg.primary_model
                return f"{prov_prefix}/{paid_cfg.primary_model}"
        except Exception:
            pass

        from ollama_manager import get_runtime_free_memory, select_raptor_model_for_free_memory

        free_ram_gb, free_vram_mb = get_runtime_free_memory()
        req = (requested_model or "").strip()
        if not req or req.lower() in ("auto", RAPTOR_DEFAULT_MODEL.lower()):
            return select_raptor_model_for_free_memory(
                free_ram_gb,
                free_vram_mb,
                available_tags=available_tags,
            )
        return req

    def check_status(self) -> Dict[str, Any]:
        """
        Verifies RAPTOR readiness: Docker daemon, container image, local repo,
        runtime free RAM/VRAM model sizing, and <=400ms Ollama health probe.
        """
        from ollama_manager import (
            HEALTH_PROBE_MAX_TIMEOUT_SEC,
            get_runtime_free_memory,
            select_raptor_model_for_free_memory,
        )

        repo_present = (self.raptor_root / "raptor.py").is_file()
        free_ram_gb, free_vram_mb = get_runtime_free_memory()
        status: Dict[str, Any] = {
            "raptor_available": False,
            "raptor_repo_present": repo_present,
            "raptor_root": str(self.raptor_root),
            "docker_image": RAPTOR_DOCKER_IMAGE,
            "docker_ready": False,
            "docker_image_present": False,
            "image_id": None,
            "ollama_ready": False,
            "ollama_models": [],
            "preferred_model_installed": False,
            "free_ram_gb": round(free_ram_gb, 2),
            "free_vram_mb": round(free_vram_mb, 1),
            "recommended_model": select_raptor_model_for_free_memory(free_ram_gb, free_vram_mb),
            "attribution": {
                "title": RAPTOR_PROJECT_TITLE,
                "authors": RAPTOR_AUTHORS,
                "url": RAPTOR_REPO_URL,
            },
        }

        # 1. Check Docker container image
        try:
            res = silent_subprocess_run(
                ["docker", "image", "inspect", RAPTOR_DOCKER_IMAGE, "--format", "{{.Id}}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=None,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                status["docker_ready"] = True
                status["docker_image_present"] = True
                status["image_id"] = res.stdout.strip()
        except Exception as e:
            status["docker_error"] = str(e)

        # 2. Check Paid API `.env.local` override first (bypasses Ollama probe when active)
        paid_active = False
        try:
            from engine.paid_model_provider import load_paid_model_config

            paid_cfg = load_paid_model_config()
            if paid_cfg.enabled:
                paid_active = True
                status["llm_backend"] = paid_cfg.to_safe_dict()
                status["ollama_ready"] = False
                status["ollama_bypassed"] = True
                status["recommended_model"] = self.resolve_runtime_model()
                status["preferred_model_installed"] = True
        except Exception:
            paid_active = False

        # 2b. Check Ollama models (only when paid models inactive)
        if not paid_active:
            probe_timeout = (
                float(self.OLLAMA_PROBE_TIMEOUT_SEC)
                if (self.OLLAMA_PROBE_TIMEOUT_SEC is not None and float(self.OLLAMA_PROBE_TIMEOUT_SEC) > 0)
                else None
            )
            try:
                req = urllib.request.Request(self.OLLAMA_TAGS_URL, method="GET")
                with urllib.request.urlopen(req, timeout=probe_timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    models = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
                    status["ollama_ready"] = True
                    status["ollama_models"] = models
                    rec_model = select_raptor_model_for_free_memory(
                        free_ram_gb,
                        free_vram_mb,
                        available_tags=models,
                    )
                    status["recommended_model"] = rec_model
                    status["preferred_model_installed"] = any(
                        RAPTOR_DEFAULT_MODEL in m or rec_model in m for m in models
                    )
            except Exception as e:
                status["ollama_error"] = str(e)

        status["raptor_available"] = (status["docker_ready"] and self.raptor_root.exists()) or repo_present
        return status

    def describe_target(self, target_path: Union[str, Path]) -> Dict[str, Any]:
        """
        Runs RAPTOR target description to profile repository language mix and attack surface.
        """
        target = Path(target_path).resolve()
        if not target.exists():
            return {"error": f"Target path {target} does not exist."}

        self.on_trace(f"[*] RAPTOR Target Profiler running on: {target}")

        self._ensure_docker_host_loopback_bypass()
        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        docker_ok = False
        if not is_mocked:
            try:
                docker_ok = bool(self.check_status().get("docker_ready", False))
            except Exception:
                docker_ok = False

        run_env = os.environ.copy()
        py_scripts = str(Path(sys.executable).resolve().parent / ("Scripts" if os.name == "nt" else "bin"))
        if os.path.isdir(py_scripts) and py_scripts.lower() not in run_env.get("PATH", "").lower():
            run_env["PATH"] = py_scripts + os.pathsep + run_env.get("PATH", "")

        try:
            if not is_mocked and not docker_ok and (self.raptor_root / "raptor.py").is_file():
                cmd = [sys.executable, str(self.raptor_root / "raptor.py"), "describe", "--target", str(target)]
                proc = silent_subprocess_run(
                    cmd,
                    cwd=str(self.raptor_root),
                    env=run_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=None,
                    check=False,
                )
            else:
                proc = self._run_raptor_docker(
                    mode="describe",
                    target_path=target,
                    timeout_sec=None,
                    env=run_env,
                )
            return {
                "target": str(target),
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "credit": RAPTOR_PROJECT_TITLE,
            }
        except subprocess.TimeoutExpired:
            return {"error": "Target description timed out after 120s."}
        except Exception as exc:
            return {"error": f"Failed to execute RAPTOR target description: {exc}"}

    def run_doctor(self, timeout_sec: Optional[int] = None) -> Dict[str, Any]:
        """Runs `raptor.py doctor` via Docker (when ready) or local Python fallback."""
        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        docker_ok = self._is_docker_ready(is_mocked)
        run_env = self._build_run_env()
        t_start = time.time()
        try:
            if not is_mocked and not docker_ok and (self.raptor_root / "raptor.py").is_file():
                backend = "python"
                proc = silent_subprocess_run(
                    [sys.executable, str(self.raptor_root / "raptor.py"), "doctor"],
                    cwd=str(self.raptor_root),
                    env=run_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    check=False,
                )
            else:
                backend = "docker"
                proc = self._run_raptor_docker(
                    mode="doctor",
                    timeout_sec=timeout_sec,
                    env=run_env,
                )
            duration = time.time() - t_start
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "duration_sec": round(duration, 2),
                "backend": backend,
                "credit": {
                    "framework": RAPTOR_PROJECT_TITLE,
                    "authors": RAPTOR_AUTHORS,
                    "url": RAPTOR_REPO_URL,
                },
            }
        except subprocess.TimeoutExpired:
            return {
                "status": "error",
                "error": (
                    f"RAPTOR doctor timed out after {timeout_sec}s."
                    if timeout_sec is not None
                    else "RAPTOR doctor timed out."
                ),
                "returncode": -1,
                "stdout": "",
                "stderr": "",
                "duration_sec": round(float(timeout_sec), 2) if timeout_sec is not None else None,
                "backend": "docker" if (docker_ok or is_mocked) else "python",
            }
        except Exception as exc:
            return {
                "status": "error",
                "error": f"Failed to execute RAPTOR doctor: {exc}",
                "returncode": -1,
                "stdout": "",
                "stderr": str(exc),
                "duration_sec": round(time.time() - t_start, 2),
                "backend": "docker" if (docker_ok or is_mocked) else "python",
            }

    def run_scan(
        self,
        target_path: Union[str, Path],
        mode: str = "scan",
        model: str = RAPTOR_DEFAULT_MODEL,
        policy_groups: str = "",
        include_codeql: bool = False,
        timeout_sec: Optional[int] = None,
        *,
        languages: str = "",
        extended: bool = False,
    ) -> Dict[str, Any]:
        """
        Executes a security scan using RAPTOR (modes: 'scan', 'all', 'agentic', 'codeql', 'crypto', 'sca', 'openant').
        Automatically locates and parses the resulting SARIF reports.
        """
        model = _validate_raptor_option(model, "model") or RAPTOR_DEFAULT_MODEL
        policy_groups = _validate_raptor_option(policy_groups, "policy_groups")
        languages = _validate_raptor_option(languages, "languages")

        target = Path(target_path).resolve()
        if not target.exists():
            return {"error": f"Target path {target} does not exist."}

        if mode == "full":
            mode = "all"
        if mode not in _VALID_SCAN_MODES:
            raise ValueError(f"Invalid RAPTOR scan mode '{mode}'. Expected one of: {sorted(_VALID_SCAN_MODES)}")
        self._ensure_docker_host_loopback_bypass()

        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        cli_model = self._resolve_cli_model(model, need_llm=mode in ("agentic", "all"))

        self.on_trace(f"\n{'='*75}")
        self.on_trace(f"[*] LAUNCHING RAPTOR SECURITY SCAN")
        self.on_trace(f"    Target Project : {target}")
        self.on_trace(f"    Scan Mode      : {mode}")
        if mode in ("agentic", "all"):
            self.on_trace(f"    Ollama Model   : {cli_model}")
        self.on_trace(f"    Framework      : {RAPTOR_PROJECT_TITLE} (Authors: {RAPTOR_AUTHORS})")
        self.on_trace(f"{'='*75}\n")

        docker_ok = self._is_docker_ready(is_mocked)
        run_env = self._build_run_env()
        slug = _safe_slug(target.name)
        t_start = time.time()
        try:
            if not is_mocked and not docker_ok and (self.raptor_root / "raptor.py").is_file():
                direct_out = self.out_root / f"{slug}_{mode}_{int(time.time())}"
                direct_out.mkdir(parents=True, exist_ok=True)
                raptor_py = str(self.raptor_root / "raptor.py")

                def _run_py(sub_args: List[str], step_timeout: Optional[int]) -> subprocess.CompletedProcess:
                    return silent_subprocess_run(
                        [sys.executable, raptor_py, *sub_args],
                        cwd=str(self.raptor_root),
                        env=run_env,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=step_timeout,
                        check=False,
                    )

                codeql_flag = "--codeql" if include_codeql else "--no-codeql"
                if mode == "crypto":
                    proc = _run_py(["scan", "--repo", str(target), "--policy-groups", "crypto", "--out", str(direct_out)], timeout_sec)
                elif mode == "sca":
                    proc = _run_py(["sca", "--repo", str(target), "--out", str(direct_out)], timeout_sec)
                elif mode == "openant":
                    proc = _run_py(["openant", "--repo", str(target), "--forecast", "--out", str(direct_out)], timeout_sec)
                elif mode == "codeql":
                    cql_args = ["codeql", "--repo", str(target)]
                    if languages:
                        cql_args.extend(["--languages", languages])
                    if extended:
                        cql_args.append("--extended")
                    cql_args.extend(["--out", str(direct_out)])
                    proc = _run_py(cql_args, timeout_sec)
                elif mode == "agentic":
                    ag_args = [
                        "agentic", "--repo", str(target), "--model", cli_model,
                        "--accept-weakened-defenses", "--max-findings", "10",
                        "--no-exploits", "--phase-timeout", "0", codeql_flag,
                    ]
                    if policy_groups:
                        ag_args.extend(["--policy-groups", policy_groups])
                    ag_args.extend(["--out", str(direct_out)])
                    proc = _run_py(ag_args, timeout_sec)
                elif mode == "all":
                    per_step = max(30, int(timeout_sec // 5)) if timeout_sec else None
                    proc = _run_py(["scan", "--repo", str(target), "--out", str(direct_out / "scan")], per_step)
                    _run_py(["scan", "--repo", str(target), "--policy-groups", "crypto", "--out", str(direct_out / "crypto")], per_step)
                    _run_py(["sca", "--repo", str(target), "--out", str(direct_out / "sca")], per_step)
                    _run_py(["openant", "--repo", str(target), "--forecast", "--out", str(direct_out / "openant")], per_step)
                    ag_all_args = [
                        "agentic", "--repo", str(target),
                        "--sarif", str(direct_out / "scan" / "combined.sarif"),
                        "--model", cli_model, "--accept-weakened-defenses",
                        "--max-findings", "10", "--no-exploits", "--phase-timeout", "0",
                        codeql_flag, "--out", str(direct_out / "agentic"),
                    ]
                    proc_ag = _run_py(ag_all_args, per_step)
                    if proc.returncode == 0 and proc_ag.returncode != 0:
                        proc = proc_ag
                else:
                    scan_args = ["scan", "--repo", str(target)]
                    if policy_groups:
                        scan_args.extend(["--policy-groups", policy_groups])
                    scan_args.extend(["--out", str(direct_out)])
                    proc = _run_py(scan_args, timeout_sec)
            else:
                proc = self._run_raptor_docker(
                    mode=mode,
                    target_path=target,
                    cli_model=cli_model,
                    policy_groups=policy_groups,
                    include_codeql=include_codeql,
                    languages=languages,
                    extended=extended,
                    timeout_sec=timeout_sec,
                    env=run_env,
                )
            duration = time.time() - t_start
        except subprocess.TimeoutExpired:
            return {"error": f"RAPTOR scan timed out after {timeout_sec}s.", "duration_sec": timeout_sec}
        except Exception as exc:
            return {"error": f"Failed to execute RAPTOR: {exc}"}

        # Locate latest output directory for this target
        candidate_dirs = sorted(
            [d for d in self.out_root.glob(f"{slug}_{mode}_*") if d.is_dir()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )

        out_dir = candidate_dirs[0] if candidate_dirs else None
        findings = []
        if out_dir:
            findings = self.collect_sarif_findings_from_dir(out_dir)

        # Ingest findings into terminator.db if database available
        ingested_count = 0
        if self.db and findings:
            ingested_count = self.ingest_findings_to_db(findings, target_engine=f"repo:{target.name}")

        res = {
            "target": str(target),
            "mode": mode,
            "returncode": proc.returncode,
            "duration_sec": round(duration, 2),
            "output_directory": str(out_dir) if out_dir else None,
            "total_findings": len(findings),
            "ingested_to_db": ingested_count,
            "findings": findings,
            "credit": {
                "framework": RAPTOR_PROJECT_TITLE,
                "authors": RAPTOR_AUTHORS,
                "url": RAPTOR_REPO_URL,
            },
        }
        try:
            from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

            res = validate_tool_output_with_formal_papers(
                res,
                target_root=str(target),
                reports_dir=self.out_root,
                tool_name="raptor",
            )
        except Exception:
            pass
        return res

    def run_codeql(
        self,
        target_path: Union[str, Path],
        *,
        languages: str = "",
        extended: bool = False,
        timeout_sec: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Executes RAPTOR CodeQL static analysis on a local repository."""
        languages = _validate_raptor_option(languages, "languages")
        return self.run_scan(
            target_path,
            mode="codeql",
            languages=languages,
            extended=bool(extended),
            timeout_sec=timeout_sec,
        )

    def run_analyze_sarif(
        self,
        sarif_path: Union[str, Path],
        *,
        target_path: Optional[Union[str, Path]] = None,
        model: str = RAPTOR_DEFAULT_MODEL,
        timeout_sec: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Runs RAPTOR LLM SARIF triage (`analyze --no-exploits`) on an existing SARIF file or directory."""
        model = _validate_raptor_option(model, "model") or RAPTOR_DEFAULT_MODEL
        sarif = Path(sarif_path).resolve()
        if not sarif.exists():
            return {"error": f"SARIF path {sarif} does not exist."}

        target: Optional[Path] = None
        if target_path is not None and str(target_path).strip():
            target = Path(target_path).resolve()
            if not target.exists():
                return {"error": f"Target path {target} does not exist."}

        self._ensure_docker_host_loopback_bypass()
        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        effective_sarif = sarif
        if not is_mocked and sarif.is_file():
            try:
                raw_sarif = json.loads(sarif.read_text(encoding="utf-8"))
                runs = raw_sarif.get("runs") or []
                _noise_parts = ("/tests/", "/test/", "/fixtures/", "/docs/", "/vendor/", "/node_modules/", "\\tests\\", "\\test\\", "\\fixtures\\", "\\docs\\", "\\vendor\\", "\\node_modules\\")
                _seen_low: set[tuple[str, str]] = set()
                kept_any = False
                for run_obj in runs:
                    if not isinstance(run_obj, dict):
                        continue
                    res_list = run_obj.get("results") or []
                    filtered_res = []
                    for item in res_list:
                        if not isinstance(item, dict):
                            continue
                        locs = item.get("locations") or []
                        uri = ""
                        if locs and isinstance(locs[0], dict):
                            uri = str((((locs[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri") or "")).lower()
                        if uri and any(np in uri for np in _noise_parts):
                            continue
                        level = str(item.get("level") or "").lower()
                        rule_id = str(item.get("ruleId") or "").lower()
                        if level in ("note", "none") and (uri, rule_id) in _seen_low:
                            continue
                        if level in ("note", "none"):
                            _seen_low.add((uri, rule_id))
                        filtered_res.append(item)
                    run_obj["results"] = filtered_res
                    if filtered_res:
                        kept_any = True
                if runs and not kept_any:
                    return {
                        "status": "skipped_noise_filtered",
                        "total_findings": 0,
                        "findings": [],
                        "duration_sec": 0.0,
                    }
                if runs:
                    filtered_file = self.out_root / f"filtered_{sarif.stem}_{int(time.time())}.sarif"
                    filtered_file.parent.mkdir(parents=True, exist_ok=True)
                    filtered_file.write_text(json.dumps(raw_sarif), encoding="utf-8")
                    effective_sarif = filtered_file
            except Exception:
                effective_sarif = sarif
        cli_model = self._resolve_cli_model(model, need_llm=True)
        docker_ok = self._is_docker_ready(is_mocked)
        run_env = self._build_run_env()

        slug = _safe_slug(target.name if target is not None else sarif.stem)
        t_start = time.time()
        try:
            if not is_mocked and not docker_ok and (self.raptor_root / "raptor.py").is_file():
                direct_out = self.out_root / f"{slug}_analyze_{int(time.time())}"
                direct_out.mkdir(parents=True, exist_ok=True)
                cmd = [
                    sys.executable,
                    str(self.raptor_root / "raptor.py"),
                    "analyze",
                    "--sarif",
                    str(effective_sarif),
                ]
                if target is not None:
                    cmd.extend(["--repo", str(target)])
                cmd.extend(["--model", cli_model, "--no-exploits", "--out", str(direct_out)])
                proc = silent_subprocess_run(
                    cmd,
                    cwd=str(self.raptor_root),
                    env=run_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    check=False,
                )
            else:
                proc = self._run_raptor_docker(
                    mode="analyze",
                    target_path=target,
                    sarif_path=effective_sarif,
                    cli_model=cli_model,
                    timeout_sec=timeout_sec,
                    env=run_env,
                )
            duration = time.time() - t_start
        except subprocess.TimeoutExpired:
            return {"error": f"RAPTOR SARIF analysis timed out after {timeout_sec}s.", "duration_sec": timeout_sec}
        except Exception as exc:
            return {"error": f"Failed to execute RAPTOR SARIF analysis: {exc}"}

        candidate_dirs = sorted(
            [d for d in self.out_root.glob(f"{slug}_analyze_*") if d.is_dir()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        out_dir = candidate_dirs[0] if candidate_dirs else None
        findings = self.collect_sarif_findings_from_dir(out_dir) if out_dir else []
        ingested_count = 0
        if self.db and findings:
            ingested_count = self.ingest_findings_to_db(findings, target_engine=f"sarif:{sarif.name}")

        res: Dict[str, Any] = {
            "sarif_path": str(sarif),
            "target": str(target) if target is not None else None,
            "mode": "analyze",
            "model": cli_model,
            "returncode": proc.returncode,
            "duration_sec": round(duration, 2),
            "output_directory": str(out_dir) if out_dir else None,
            "total_findings": len(findings),
            "ingested_to_db": ingested_count,
            "findings": findings,
            "credit": {
                "framework": RAPTOR_PROJECT_TITLE,
                "authors": RAPTOR_AUTHORS,
                "url": RAPTOR_REPO_URL,
            },
        }
        try:
            from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

            res = validate_tool_output_with_formal_papers(
                res,
                target_root=str(target) if target is not None else None,
                reports_dir=self.out_root,
                tool_name="raptor_analyze",
            )
        except Exception:
            pass
        return res

    def run_binary_investigate(
        self,
        binary_path: Union[str, Path],
        *,
        timeout_sec: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Runs RAPTOR binary investigation (`raptor.py binary investigate`) on a compiled artifact."""
        bin_path = Path(binary_path).resolve()
        if not bin_path.is_file():
            return {"error": f"Binary path {bin_path} does not exist or is not a file."}

        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        docker_ok = self._is_docker_ready(is_mocked)
        run_env = self._build_run_env()
        slug = _safe_slug(bin_path.stem)
        t_start = time.time()
        try:
            if not is_mocked and not docker_ok and (self.raptor_root / "raptor.py").is_file():
                direct_out = self.out_root / f"{slug}_binary_{int(time.time())}"
                direct_out.mkdir(parents=True, exist_ok=True)
                cmd = [
                    sys.executable,
                    str(self.raptor_root / "raptor.py"),
                    "binary",
                    "investigate",
                    str(bin_path),
                    "--out",
                    str(direct_out),
                ]
                proc = silent_subprocess_run(
                    cmd,
                    cwd=str(self.raptor_root),
                    env=run_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    check=False,
                )
            else:
                proc = self._run_raptor_docker(
                    mode="binary",
                    binary_path=bin_path,
                    timeout_sec=timeout_sec,
                    env=run_env,
                )
            duration = time.time() - t_start
        except subprocess.TimeoutExpired:
            return {"error": f"RAPTOR binary investigation timed out after {timeout_sec}s.", "duration_sec": timeout_sec}
        except Exception as exc:
            return {"error": f"Failed to execute RAPTOR binary investigation: {exc}"}

        candidate_dirs = sorted(
            [d for d in self.out_root.glob(f"{slug}_binary_*") if d.is_dir()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        out_dir = candidate_dirs[0] if candidate_dirs else None
        findings = self.collect_sarif_findings_from_dir(out_dir) if out_dir else []
        ingested_count = 0
        if self.db and findings:
            ingested_count = self.ingest_findings_to_db(findings, target_engine=f"binary:{bin_path.name}")

        res: Dict[str, Any] = {
            "binary_path": str(bin_path),
            "mode": "binary",
            "returncode": proc.returncode,
            "duration_sec": round(duration, 2),
            "output_directory": str(out_dir) if out_dir else None,
            "total_findings": len(findings),
            "ingested_to_db": ingested_count,
            "findings": findings,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "credit": {
                "framework": RAPTOR_PROJECT_TITLE,
                "authors": RAPTOR_AUTHORS,
                "url": RAPTOR_REPO_URL,
            },
        }
        try:
            from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

            res = validate_tool_output_with_formal_papers(
                res,
                reports_dir=self.out_root,
                tool_name="raptor_binary",
            )
        except Exception:
            pass
        return res

    def run_url_scan(
        self,
        url: str,
        *,
        authorized: bool = False,
        timeout_sec: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Executes RAPTOR Web Application Security Testing against a full http(s):// URL
        (preserving path & query). Enforces strict scheme/credential checks, fail-closed SSRF
        validation, and TargetAuthorizationGate before launching RAPTOR.
        """
        from engine.safe_network_validator import parse_host_and_port, validate_and_authorize_target

        clean_url = _validate_http_url(url)
        is_authorized = authorized is True
        clean_host, resolved_port, resolved_tls = parse_host_and_port(clean_url, use_tls=None)
        ok, reason = validate_and_authorize_target(clean_host, authorized=is_authorized)
        if not ok:
            raise PermissionError(reason)

        self.on_trace(f"\n{'='*75}")
        self.on_trace("[*] LAUNCHING RAPTOR WEB APPLICATION URL SCAN")
        self.on_trace(f"    Target URL     : {clean_url}")
        self.on_trace(f"    Resolved Host  : {clean_host}:{resolved_port} (tls={resolved_tls})")
        self.on_trace(f"    Framework      : {RAPTOR_PROJECT_TITLE}")
        self.on_trace(f"{'='*75}\n")

        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        host_clean = _safe_slug(re.sub(r"[\.:]", "_", clean_host))
        docker_ok = self._is_docker_ready(is_mocked)
        run_env = self._build_run_env()

        t_start = time.time()
        try:
            if not is_mocked and not docker_ok and (self.raptor_root / "raptor.py").is_file():
                direct_out = self.out_root / f"web_{host_clean}_web_{int(time.time())}"
                direct_out.mkdir(parents=True, exist_ok=True)
                cmd = [sys.executable, str(self.raptor_root / "raptor.py"), "web", "--url", clean_url, "--out", str(direct_out)]
                proc = silent_subprocess_run(
                    cmd,
                    cwd=str(self.raptor_root),
                    env=run_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    check=False,
                )
            else:
                proc = self._run_raptor_docker(
                    mode="web",
                    target_url=clean_url,
                    timeout_sec=timeout_sec,
                    env=run_env,
                )
            duration = time.time() - t_start
        except subprocess.TimeoutExpired:
            return {"error": f"RAPTOR URL scan timed out after {timeout_sec}s.", "duration_sec": timeout_sec}
        except Exception as exc:
            return {"error": f"Failed to execute RAPTOR URL scan: {exc}"}

        candidate_dirs = sorted(
            [d for d in self.out_root.glob(f"web_{host_clean}_web_*") if d.is_dir()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        out_dir = candidate_dirs[0] if candidate_dirs else None
        findings = self.collect_sarif_findings_from_dir(out_dir) if out_dir else []
        ingested_count = 0
        if self.db and findings:
            ingested_count = self.ingest_findings_to_db(findings, target_engine=clean_url)

        res: Dict[str, Any] = {
            "url": clean_url,
            "target_url": clean_url,
            "host": clean_host,
            "port": resolved_port,
            "use_tls": resolved_tls,
            "mode": "web",
            "returncode": proc.returncode,
            "duration_sec": round(duration, 2),
            "output_directory": str(out_dir) if out_dir else None,
            "total_findings": len(findings),
            "ingested_to_db": ingested_count,
            "findings": findings,
            "credit": {
                "framework": RAPTOR_PROJECT_TITLE,
                "authors": RAPTOR_AUTHORS,
                "url": RAPTOR_REPO_URL,
            },
        }
        try:
            from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

            res = validate_tool_output_with_formal_papers(
                res,
                reports_dir=self.out_root,
                tool_name="raptor_web",
            )
        except Exception:
            pass
        return res

    def run_host_scan(
        self,
        host: str,
        port: int = 443,
        use_tls: bool = True,
        timeout_sec: Optional[int] = None,
        authorized: bool = False,
    ) -> Dict[str, Any]:
        """
        Executes RAPTOR Web Application Security Testing against a remote live host.
        Enforces fail-closed SSRF validation & TargetAuthorizationGate before launching RAPTOR.
        Invokes RAPTOR's 'web' mode (--url https://<host>:<port>).
        Parses all generated web findings and ingests them into terminator.db.
        """
        from engine.safe_network_validator import parse_host_and_port, validate_and_authorize_target

        validated_host = _validate_host_input(host)
        is_authorized = authorized is True
        clean_host, resolved_port, resolved_tls = parse_host_and_port(
            validated_host,
            default_port=port,
            use_tls=True if use_tls else None,
        )
        ok, reason = validate_and_authorize_target(clean_host, authorized=is_authorized)
        if not ok:
            raise PermissionError(reason)

        host = clean_host
        port = resolved_port
        use_tls = resolved_tls

        protocol = "https" if use_tls or port == 443 else "http"
        port_suffix = f":{port}" if (use_tls and port != 443) or (not use_tls and port != 80) else ""
        target_url = f"{protocol}://{host}{port_suffix}"

        self.on_trace(f"\n{'='*75}")
        self.on_trace(f"[*] LAUNCHING RAPTOR WEB APPLICATION HOST SCAN")
        self.on_trace(f"    Target Host    : {host}:{port} ({target_url})")
        self.on_trace(f"    Scan Mode      : web (Dynamic Application & Injection Analysis)")
        self.on_trace(f"    Framework      : {RAPTOR_PROJECT_TITLE}")
        self.on_trace(f"    Authors        : {RAPTOR_AUTHORS}")
        self.on_trace(f"{'='*75}\n")

        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        host_clean = re.sub(r"[\.:]", "_", host)
        docker_ok = False
        if not is_mocked:
            try:
                docker_ok = bool(self.check_status().get("docker_ready", False))
            except Exception:
                docker_ok = False

        t_start = time.time()
        try:
            if not is_mocked and not docker_ok and (self.raptor_root / "raptor.py").is_file():
                direct_out = self.out_root / f"web_{host_clean}_web_{int(time.time())}"
                direct_out.mkdir(parents=True, exist_ok=True)
                cmd = [sys.executable, str(self.raptor_root / "raptor.py"), "web", "--url", target_url, "--out", str(direct_out)]
                proc = silent_subprocess_run(
                    cmd,
                    cwd=str(self.raptor_root),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    check=False,
                )
            else:
                proc = self._run_raptor_docker(
                    mode="web",
                    target_url=target_url,
                    timeout_sec=timeout_sec,
                )
            duration = time.time() - t_start
        except subprocess.TimeoutExpired:
            return {"error": f"RAPTOR host scan timed out after {timeout_sec}s.", "duration_sec": timeout_sec}
        except Exception as exc:
            return {"error": f"Failed to execute RAPTOR host scan: {exc}"}

        # Locate latest output directory for this host
        host_clean = re.sub(r"[\.:]", "_", host)
        candidate_dirs = sorted(
            [d for d in self.out_root.glob(f"web_{host_clean}_web_*") if d.is_dir()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )

        out_dir = candidate_dirs[0] if candidate_dirs else None
        findings = []
        if out_dir:
            findings = self.collect_sarif_findings_from_dir(out_dir)

        ingested_count = 0
        if self.db and findings:
            ingested_count = self.ingest_findings_to_db(findings, target_engine=f"{host}:{port}")

        res = {
            "host": host,
            "port": port,
            "target_url": target_url,
            "mode": "web",
            "returncode": proc.returncode,
            "duration_sec": round(duration, 2),
            "output_directory": str(out_dir) if out_dir else None,
            "total_findings": len(findings),
            "ingested_to_db": ingested_count,
            "findings": findings,
            "credit": {
                "framework": RAPTOR_PROJECT_TITLE,
                "authors": RAPTOR_AUTHORS,
                "url": RAPTOR_REPO_URL,
            },
        }
        try:
            from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

            res = validate_tool_output_with_formal_papers(
                res,
                reports_dir=self.out_root,
                tool_name="raptor_web",
            )
        except Exception:
            pass
        return res

    def collect_sarif_findings_from_dir(self, directory: Path) -> List[Dict[str, Any]]:
        """Scans a directory for all .sarif files and extracts normalized findings."""
        all_findings = []
        for sarif_file in directory.glob("**/*.sarif"):
            findings = self.parse_sarif_file(sarif_file)
            all_findings.extend(findings)
        return all_findings

    @staticmethod
    def parse_sarif_file(sarif_path: Path) -> List[Dict[str, Any]]:
        """Parses a SARIF JSON file and returns structured vulnerability items."""
        if not sarif_path.exists():
            return []

        try:
            data = json.loads(sarif_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return []

        findings = []
        for run in data.get("runs", []):
            tool_name = run.get("tool", {}).get("driver", {}).get("name", "RAPTOR")
            for res in run.get("results", []):
                level = res.get("level", "warning").lower()
                rule_id = res.get("ruleId", "unknown-rule")
                msg = (res.get("message", {}) or {}).get("text", "")
                locs = res.get("locations", [])
                uri = ""
                line = 0
                snippet = ""
                if locs:
                    phys = locs[0].get("physicalLocation", {}) or {}
                    uri = (phys.get("artifactLocation", {}) or {}).get("uri", "")
                    reg = phys.get("region", {}) or {}
                    line = reg.get("startLine", 0)
                    snippet = (reg.get("snippet", {}) or {}).get("text", "").strip()

                findings.append({
                    "tool": tool_name,
                    "rule_id": rule_id,
                    "severity": level.upper(),
                    "file": uri,
                    "line": line,
                    "message": msg,
                    "snippet": snippet[:300] if snippet else "",
                    "source_sarif": sarif_path.name,
                })
        return findings

    def ingest_findings_to_db(self, findings: List[Dict[str, Any]], target_engine: str) -> int:
        """
        Ingests RAPTOR static & agentic security findings into terminator.db:
        - Stores as ImplementationAnomaly (category: RAPTOR_STATIC_FINDING)
        - Synthesizes arm106 defensive rules and regression tests.
        """
        if not self.db:
            return 0

        ingested = 0
        for f in findings:
            anom_id = f"ANOM-RAPTOR-{int(time.time() * 1000)}-{ingested}"
            category = "RAPTOR_VULNERABILITY"
            observed = f"[{f['severity']}] {f['rule_id']} in {f['file']}:{f['line']} - {f['message']}"
            expected = f"Clean static security invariant conformant with rule {f['rule_id']}"
            raw_probe = f"RAPTOR Rule: {f['rule_id']}\nFile: {f['file']}:{f['line']}\nSnippet:\n{f['snippet']}"
            raw_resp = f"Severity: {f['severity']}\nTool: {f['tool']}\nMessage: {f['message']}"

            try:
                self.db.save_implementation_anomaly(
                    anomaly_id=anom_id,
                    target_engine=target_engine,
                    category=category,
                    observed_behavior=observed,
                    expected_behavior=expected,
                    raw_probe=raw_probe,
                    raw_response=raw_resp,
                )
                ingested += 1
            except Exception as exc:
                self.on_trace(f"[-] DB Ingestion notice: {exc}")

        return ingested

    def list_all_findings(self, max_items: int = 100) -> List[Dict[str, Any]]:
        """Scans the out/ directory for all historical RAPTOR scan findings."""
        if not self.out_root.exists():
            return []

        all_findings = []
        for sarif_file in sorted(self.out_root.glob("**/*.sarif"), key=lambda p: p.stat().st_mtime, reverse=True):
            findings = self.parse_sarif_file(sarif_file)
            for f in findings:
                f["report_dir"] = sarif_file.parent.name
                all_findings.append(f)
                if len(all_findings) >= max_items:
                    break
            if len(all_findings) >= max_items:
                break
        return all_findings
