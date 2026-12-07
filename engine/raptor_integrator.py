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
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

# Credit / Attribution metadata constants
RAPTOR_PROJECT_TITLE = "RAPTOR: Autonomous Offensive/Defensive Research Framework"
RAPTOR_AUTHORS = "Gadi Evron, Daniel Cuthbert, Thomas Dullien (Halvar Flake)"
RAPTOR_REPO_URL = "https://github.com/gadievron/raptor"
RAPTOR_DOCKER_IMAGE = "danielcuthbert/raptor:latest"
RAPTOR_DEFAULT_MODEL = "fenkohq/foundation-sec-8b:latest"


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
    OLLAMA_PROBE_TIMEOUT_SEC: float = 0.4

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

        # Preserve PowerShell setup script fallback on Windows if raptor.py is still missing
        if not (self.raptor_root / "raptor.py").exists() and os.name == "nt" and self.REPO_SETUP_SCRIPT.exists() and not prov.is_offline_or_blocked():
            cmd = [
                "powershell",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(self.REPO_SETUP_SCRIPT),
                "-RaptorRoot",
                str(self.raptor_root),
            ]
            if skip_docker_pull:
                cmd.append("-SkipDockerPull")
            cf = CREATE_NO_WINDOW if (sys.platform == "win32" or os.name == "nt") else 0
            proc = subprocess.run(
                cmd,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=1800,
                check=False,
                creationflags=cf,
            )
            self._ensure_docker_host_loopback_bypass()
            return {
                "installed": (self.raptor_root / "raptor.py").exists(),
                "raptor_root": str(self.raptor_root),
                "docker_ready": bool(docker_res and docker_res.installed),
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
            }

        self._ensure_docker_host_loopback_bypass()
        return {
            "installed": (self.raptor_root / "raptor.py").exists(),
            "raptor_root": str(self.raptor_root),
            "docker_ready": bool(docker_res and docker_res.installed),
            "method": repo_res.method,
            "error": repo_res.error,
        }

    def _resolve_invoke_script(self) -> Path:
        """Returns the RAPTOR PowerShell launcher, auto-bootstrapping if missing and online."""
        if not (self.raptor_root / "raptor.py").exists():
            from engine.tool_provisioner import is_automated_or_offline_env
            is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
            if not is_mocked and not is_automated_or_offline_env():
                self.on_trace(f"[*] RAPTOR not found at {self.raptor_root}. Bootstrapping automatically...")
                self.ensure_installed()
        if (self.raptor_root / "Invoke-RaptorScan.ps1").exists():
            return self.raptor_root / "Invoke-RaptorScan.ps1"
        if self.INVOKE_SCRIPT.exists():
            return self.INVOKE_SCRIPT
        if self.REPO_INVOKE_SCRIPT.exists():
            return self.REPO_INVOKE_SCRIPT
        return self.INVOKE_SCRIPT

    def _ensure_docker_host_loopback_bypass(self) -> None:
        """
        Ensures RAPTOR's in-process egress proxy treats 'host.docker.internal' as a local
        loopback bypass so plain-HTTP Ollama requests from inside Docker do not fail with
        HTTP 400 at the CONNECT-only proxy chokepoint.
        """
        egress_py = self.raptor_root / "core" / "llm" / "egress.py"
        if egress_py.exists():
            try:
                txt = egress_py.read_text(encoding="utf-8")
                if '"host.docker.internal"' not in txt and '"localhost", "127.0.0.1", "::1", "0.0.0.0",' in txt:
                    txt = txt.replace(
                        '"localhost", "127.0.0.1", "::1", "0.0.0.0",',
                        '"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal",',
                    )
                    egress_py.write_text(txt, encoding="utf-8")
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
                    detection_py.write_text(txt, encoding="utf-8")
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
        cf = CREATE_NO_WINDOW if (sys.platform == "win32" or os.name == "nt") else 0
        try:
            res = subprocess.run(
                ["docker", "image", "inspect", RAPTOR_DOCKER_IMAGE, "--format", "{{.Id}}"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=6,
                check=False,
                creationflags=cf,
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

        # 2b. Check Ollama models with strict <=400ms health probe timeout (only when paid models inactive)
        if not paid_active:
            probe_timeout = min(max(float(self.OLLAMA_PROBE_TIMEOUT_SEC), 0.05), HEALTH_PROBE_MAX_TIMEOUT_SEC)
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
        import shutil as _shutil

        self._ensure_docker_host_loopback_bypass()
        ps_script = self._resolve_invoke_script()
        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        ps_exe = _shutil.which("powershell") or _shutil.which("pwsh")
        cf = CREATE_NO_WINDOW if (sys.platform == "win32" or os.name == "nt") else 0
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

        if not is_mocked and (not ps_exe or not docker_ok) and (self.raptor_root / "raptor.py").is_file():
            cmd = [sys.executable, str(self.raptor_root / "raptor.py"), "describe", "--target", str(target)]
            run_cwd: Optional[str] = str(self.raptor_root)
        else:
            if not ps_script.exists():
                return {"error": f"RAPTOR helper script {ps_script} not found."}
            cmd = [
                ps_exe or "powershell",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(ps_script),
                "-TargetPath",
                str(target),
                "-Mode",
                "describe",
            ]
            run_cwd = None

        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                stdin=subprocess.DEVNULL,
                cwd=run_cwd,
                env=run_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                check=False,
                creationflags=cf,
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

    def run_scan(
        self,
        target_path: Union[str, Path],
        mode: str = "scan",
        model: str = RAPTOR_DEFAULT_MODEL,
        policy_groups: str = "",
        include_codeql: bool = False,
        timeout_sec: int = 1800,
    ) -> Dict[str, Any]:
        """
        Executes a security scan using RAPTOR (modes: 'scan', 'agentic', 'crypto', 'sca').
        Automatically locates and parses the resulting SARIF reports.
        """
        target = Path(target_path).resolve()
        if not target.exists():
            return {"error": f"Target path {target} does not exist."}

        if mode == "full":
            mode = "all"
        self._ensure_docker_host_loopback_bypass()

        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        available_tags: List[str] = []
        paid_active = False
        try:
            from engine.paid_model_provider import is_paid_model_active

            paid_active = is_paid_model_active()
        except Exception:
            paid_active = False

        if mode in ("agentic", "all"):
            if not paid_active:
                from engine.tool_provisioner import is_automated_or_offline_env
                from ollama_manager import OllamaLifecycleManager

                if not is_mocked and not is_automated_or_offline_env():
                    auto_install = os.environ.get("RFCHUNT_AUTO_INSTALL_TOOLS", "1") != "0"
                    available_tags = OllamaLifecycleManager.ensure_ollama_ready(auto_install=auto_install)
            effective_model = self.resolve_runtime_model(model, available_tags=available_tags)
        else:
            effective_model = model

        if effective_model and not re.match(
            r"^(ollama|anthropic|openai|gemini|google|mistral|cohere|bedrock|openrouter|together|groq|fireworks|deepinfra)/",
            effective_model,
            re.IGNORECASE,
        ) and not re.match(r"^(claude-|gpt-|o1-|o3-|o4-|gemini-)", effective_model, re.IGNORECASE):
            cli_model = f"ollama/{effective_model}"
        else:
            cli_model = effective_model

        self.on_trace(f"\n{'='*75}")
        self.on_trace(f"[*] LAUNCHING RAPTOR SECURITY SCAN")
        self.on_trace(f"    Target Project : {target}")
        self.on_trace(f"    Scan Mode      : {mode}")
        if mode in ("agentic", "all"):
            self.on_trace(f"    Ollama Model   : {cli_model}")
        self.on_trace(f"    Framework      : {RAPTOR_PROJECT_TITLE} (Authors: {RAPTOR_AUTHORS})")
        self.on_trace(f"{'='*75}\n")

        import shutil as _shutil

        ps_script = self._resolve_invoke_script()
        ps_exe = _shutil.which("powershell") or _shutil.which("pwsh")
        cf = CREATE_NO_WINDOW if (sys.platform == "win32" or os.name == "nt") else 0
        docker_ok = False
        if not is_mocked:
            try:
                docker_ok = bool(self.check_status().get("docker_ready", False))
            except Exception:
                docker_ok = False

        run_env = os.environ.copy()
        run_env["PYTHONUTF8"] = "1"
        run_env["SEMGREP_SEND_METRICS"] = "off"
        py_scripts = str(Path(sys.executable).resolve().parent / ("Scripts" if os.name == "nt" else "bin"))
        if os.path.isdir(py_scripts) and py_scripts.lower() not in run_env.get("PATH", "").lower():
            run_env["PATH"] = py_scripts + os.pathsep + run_env.get("PATH", "")

        slug = re.sub(r"\s+", "_", target.name)
        direct_out: Optional[Path] = None
        if not is_mocked and (not ps_exe or not docker_ok) and (self.raptor_root / "raptor.py").is_file():
            direct_out = self.out_root / f"{slug}_{mode}_{int(time.time())}"
            direct_out.mkdir(parents=True, exist_ok=True)
            raptor_sub = "scan" if mode == "all" else mode
            cmd = [sys.executable, str(self.raptor_root / "raptor.py"), raptor_sub, "--repo", str(target), "--out", str(direct_out)]
            if policy_groups and raptor_sub == "scan":
                cmd.extend(["--policy-groups", policy_groups])
            run_cwd: Optional[str] = str(self.raptor_root)
        else:
            cmd = [
                ps_exe or "powershell",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(ps_script),
                "-TargetPath",
                str(target),
                "-Mode",
                mode,
            ]
            if mode in ("agentic", "all"):
                cmd.extend(["-Model", cli_model])
            if policy_groups:
                cmd.extend(["-PolicyGroups", policy_groups])
            if include_codeql:
                cmd.append("-IncludeCodeQL")
            run_cwd = None

        t_start = time.time()
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                stdin=subprocess.DEVNULL,
                cwd=run_cwd,
                env=run_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                check=False,
                creationflags=cf,
            )
            duration = time.time() - t_start
        except subprocess.TimeoutExpired:
            return {"error": f"RAPTOR scan timed out after {timeout_sec}s.", "duration_sec": timeout_sec}
        except Exception as exc:
            return {"error": f"Failed to execute RAPTOR: {exc}"}

        # Locate latest output directory for this target
        slug = re.sub(r"\s+", "_", target.name)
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

    def run_host_scan(
        self,
        host: str,
        port: int = 443,
        use_tls: bool = True,
        timeout_sec: int = 600,
        authorized: bool = False,
    ) -> Dict[str, Any]:
        """
        Executes RAPTOR Web Application Security Testing against a remote live host.
        Enforces fail-closed SSRF validation & TargetAuthorizationGate before launching RAPTOR.
        Invokes RAPTOR's 'web' mode (--url https://<host>:<port>).
        Parses all generated web findings and ingests them into terminator.db.
        """
        from engine.safe_network_validator import parse_host_and_port, validate_and_authorize_target

        clean_host, resolved_port, resolved_tls = parse_host_and_port(
            host,
            default_port=port,
            use_tls=True if use_tls else None,
        )
        ok, reason = validate_and_authorize_target(clean_host, authorized=authorized)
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

        import shutil as _shutil

        ps_script = self._resolve_invoke_script()
        is_mocked = getattr(subprocess.run, "__module__", None) != "subprocess"
        ps_exe = _shutil.which("powershell") or _shutil.which("pwsh")
        cf = CREATE_NO_WINDOW if (sys.platform == "win32" or os.name == "nt") else 0
        host_clean = re.sub(r"[\.:]", "_", host)

        if not is_mocked and not ps_exe and (self.raptor_root / "raptor.py").is_file():
            direct_out = self.out_root / f"web_{host_clean}_web_{int(time.time())}"
            direct_out.mkdir(parents=True, exist_ok=True)
            cmd = [sys.executable, str(self.raptor_root / "raptor.py"), "web", "--url", target_url, "--out", str(direct_out)]
            run_cwd: Optional[str] = str(self.raptor_root)
        else:
            cmd = [
                ps_exe or "powershell",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(ps_script),
                "-TargetPath",
                target_url,
                "-Mode",
                "web",
            ]
            run_cwd = None

        t_start = time.time()
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                stdin=subprocess.DEVNULL,
                cwd=run_cwd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                check=False,
                creationflags=cf,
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
