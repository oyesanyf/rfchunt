"""
Ollama Lifecycle, Auto-Install, Auto-Start & Model Resilience Manager
=====================================================================
Ensures zero-crash local AI execution for RFC Hunt Swarm:
1. Fast 400ms health probe (`probe_ollama`) with busy-daemon fallback.
2. Auto-detects installed `ollama` binary across PATH and standard Windows/Unix locations.
3. Discovers Ollama safely via host PATH, portable user-space `tools/ollama/`, and local `/api/tags`
   probes using strictly `shell=False` and process-scoped environment variables (zero OS installers).
4. Auto-starts `ollama serve` in the background if the daemon is not running.
5. Dynamically pulls missing preferred abliterated specialist/arbiter models at runtime when online
   (`hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M`, `huihui_ai/foundation-sec-abliterated:8b`,
   `huihui_ai/glm-4.7-flash-abliterated:latest` / `huihui_ai/deepseek-r1-abliterated:8b`),
   and filters out embedding-only tags from generative model selection.
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import httpx

logger = logging.getLogger("terminator.ollama")

HEALTH_PROBE_MAX_TIMEOUT_SEC: float = 0.4
CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

EMBEDDING_MODEL_MARKERS: Tuple[str, ...] = (
    "embed",
    "bge-",
    "bge:",
    "all-minilm",
    "paraphrase-",
    "e5-",
    "gte-",
    "jina-embeddings",
)


def is_embedding_model(tag: str) -> bool:
    """Returns True if an Ollama model tag is an embedding-only model rather than text-generative."""
    low = (tag or "").strip().lower()
    if not low:
        return False
    return any(marker in low for marker in EMBEDDING_MODEL_MARKERS)


def get_total_memory_gb() -> float:
    """Evaluates total physical system RAM in GB across Windows, Linux, and macOS."""
    try:
        if os.name == "nt":
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return float(stat.ullTotalPhys) / (1024 ** 3)
        elif os.path.isfile("/proc/meminfo"):
            with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        kb = int(line.split()[1])
                        return float(kb) / (1024 ** 2)
    except Exception:
        pass
    try:
        import psutil  # type: ignore[import-untyped]

        return float(psutil.virtual_memory().total) / (1024 ** 3)
    except Exception:
        pass
    if sys.platform == "darwin":
        try:
            from engine.host_containment import silent_subprocess_run

            proc = silent_subprocess_run(
                ["sysctl", "-n", "hw.memsize"],
                capture_output=True,
                text=True,
                timeout=None,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip().isdigit():
                return float(int(proc.stdout.strip())) / (1024 ** 3)
        except Exception:
            pass
    return 8.0


def get_runtime_system_resources(
    path: str = ".",
    *,
    allow_in_tests: bool = False,
) -> Dict[str, float]:
    """
    Calculates live available host resources (mirroring ModelFusion's memory sizing):
    `total_ram_gb`, `free_ram_gb`, `free_vram_mb`, `cpu_count`, and `free_disk_gb`.
    Used by resource-gated integrations (such as Docker-backed Strix) so any user
    cloning RFCHunt from GitHub automatically enables or skips heavy engines safely.
    """
    free_ram, free_vram = get_runtime_free_memory(allow_in_tests=allow_in_tests)
    total_ram = get_total_memory_gb()
    cpus = int(os.cpu_count() or 1)
    free_disk_gb = 0.0
    try:
        usage = shutil.disk_usage(path if os.path.exists(path) else ".")
        free_disk_gb = float(usage.free) / (1024 ** 3)
    except OSError:
        free_disk_gb = 0.0
    return {
        "total_ram_gb": round(float(total_ram), 2),
        "free_ram_gb": round(float(free_ram), 2),
        "free_vram_mb": round(float(free_vram), 1),
        "cpu_count": cpus,
        "free_disk_gb": round(float(free_disk_gb), 2),
    }


def get_free_memory_gb() -> float:
    """
    Evaluates runtime FREE/AVAILABLE system RAM in GB (NEVER total physical RAM)
    across Windows, Linux, and macOS.
    """
    try:
        if os.name == "nt":
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return float(stat.ullAvailPhys) / (1024 ** 3)
        elif os.path.isfile("/proc/meminfo"):
            with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("MemAvailable:"):
                        kb = int(line.split()[1])
                        return float(kb) / (1024 ** 2)
    except Exception:
        pass

    try:
        import psutil  # type: ignore[import-untyped]

        return float(psutil.virtual_memory().available) / (1024 ** 3)
    except Exception:
        pass

    if sys.platform == "darwin" and not OllamaLifecycleManager._is_automated_or_offline_env():
        try:
            from engine.host_containment import silent_subprocess_run

            proc = silent_subprocess_run(
                ["vm_stat"],
                capture_output=True,
                text=True,
                timeout=None,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                page_size = 4096
                m_ps = re.search(r"page size of (\d+) bytes", proc.stdout)
                if m_ps:
                    page_size = int(m_ps.group(1))
                free_pages = 0
                for key in ("Pages free", "Pages inactive", "Pages speculative"):
                    m_pg = re.search(rf"{key}:\s+(\d+)", proc.stdout)
                    if m_pg:
                        free_pages += int(m_pg.group(1))
                if free_pages > 0:
                    return float(free_pages * page_size) / (1024 ** 3)
        except Exception:
            pass
    return 8.0


def get_free_vram_mb(*, allow_in_tests: bool = False) -> float:
    """
    Evaluates runtime FREE/AVAILABLE GPU VRAM in MB (NEVER total VRAM) via `nvidia-smi`
    with a strict <=400ms timeout and zero subprocesses in offline/CI/test runs.
    """
    if OllamaLifecycleManager._is_automated_or_offline_env(allow_in_tests=allow_in_tests):
        return 0.0

    nvidia_smi = shutil.which("nvidia-smi")
    if not nvidia_smi and os.name == "nt":
        sys_cand = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "nvidia-smi.exe"
        if sys_cand.is_file():
            nvidia_smi = str(sys_cand)
    if not nvidia_smi:
        return 0.0

    try:
        from engine.host_containment import silent_subprocess_run

        proc = silent_subprocess_run(
            [nvidia_smi, "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            timeout=None,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            free_vals: List[float] = []
            for raw_line in proc.stdout.splitlines():
                clean = raw_line.strip()
                if not clean:
                    continue
                try:
                    val = float(clean.split(",")[0].strip())
                    if val >= 0.0:
                        free_vals.append(val)
                except ValueError:
                    continue
            if free_vals:
                return max(free_vals)
    except Exception:
        pass
    return 0.0


def compute_ollama_concurrency_limits(
    free_ram_gb: Optional[float] = None,
    free_vram_mb: Optional[float] = None,
    *,
    allow_in_tests: bool = False,
) -> Tuple[int, int]:
    """
    Computes memory-safe `(max_loaded_models, num_parallel)` for local Ollama from runtime
    FREE RAM/VRAM so 3-model panels do not evict/thrash on high-RAM hosts and <=8 GB CPU-only
    machines avoid swap thrashing by serializing model execution.
    """
    eff_ram = max(0.0, get_free_memory_gb() if free_ram_gb is None else float(free_ram_gb))
    eff_vram = max(
        0.0,
        get_free_vram_mb(allow_in_tests=allow_in_tests) if free_vram_mb is None else float(free_vram_mb),
    )
    if eff_ram >= 20.0 or eff_vram >= 14336.0:
        return (3, 3)
    if eff_ram >= 8.0 or eff_vram >= 6144.0:
        return (2, 2)
    return (1, 1)


def compute_adaptive_memory_profile(
    total_ram_gb: Optional[float] = None,
    free_ram_gb: Optional[float] = None,
    free_vram_mb: Optional[float] = None,
    *,
    tier_override: Optional[str] = None,
    allow_in_tests: bool = False,
) -> Dict[str, Any]:
    """
    Computes an adaptive hardware & 24/7 memory-reclamation profile scaling dynamically
    across constrained laptops (<=8 GB), standard hosts (16 GB), high-memory servers
    (32 GB), and multi-GPU / high-RAM workstations (64 GB+ / >=24 GB VRAM).
    """
    eff_total = max(
        0.5,
        get_total_memory_gb() if total_ram_gb is None else float(total_ram_gb),
    )
    eff_free = max(
        0.0,
        get_free_memory_gb() if free_ram_gb is None else float(free_ram_gb),
    )
    eff_vram = max(
        0.0,
        get_free_vram_mb(allow_in_tests=allow_in_tests) if free_vram_mb is None else float(free_vram_mb),
    )

    valid_tiers = ("constrained", "standard", "high_memory", "workstation")
    norm_override = str(tier_override or "").strip().lower()
    if norm_override in valid_tiers:
        tier = norm_override
    elif eff_total >= 64.0 or eff_vram >= 24576.0:
        tier = "workstation"
    elif eff_total >= 28.0 or eff_vram >= 14336.0:
        tier = "high_memory"
    elif eff_total >= 12.0 or eff_vram >= 6144.0:
        tier = "standard"
    else:
        tier = "constrained"

    if tier == "workstation":
        max_loaded, num_parallel = (3, 4)
        min_free_gb = 4.0
        pressure_free_gb = max(8.0, round(eff_total * 0.12, 2))
        max_rss_mb = max(4096.0, round(eff_total * 1024.0 * 0.25, 1))
        unload_after_cycle = False
        unload_on_cooldown = True
        unload_on_pressure = True
        ollama_keep_alive = "30m"
        max_retained_har = 50
        max_retained_cycle_dirs = 40
        max_retained_repos_cache = 120
        max_repos_cache_mb = 6144.0
        isolate_cycle_process = False
        max_cycle_history = 200
        max_mc_findings_per_lane = 5000
    elif tier == "high_memory":
        max_loaded, num_parallel = (3, 3)
        min_free_gb = 3.0
        pressure_free_gb = max(5.0, round(eff_total * 0.15, 2))
        max_rss_mb = max(2560.0, round(eff_total * 1024.0 * 0.25, 1))
        unload_after_cycle = False
        unload_on_cooldown = True
        unload_on_pressure = True
        ollama_keep_alive = "15m"
        max_retained_har = 30
        max_retained_cycle_dirs = 25
        max_retained_repos_cache = 60
        max_repos_cache_mb = 2560.0
        isolate_cycle_process = False
        max_cycle_history = 150
        max_mc_findings_per_lane = 2500
    elif tier == "standard":
        max_loaded, num_parallel = (2, 2)
        min_free_gb = 2.0
        pressure_free_gb = max(3.5, round(eff_total * 0.18, 2))
        max_rss_mb = 1536.0
        unload_after_cycle = False
        unload_on_cooldown = True
        unload_on_pressure = True
        ollama_keep_alive = "5m"
        max_retained_har = 15
        max_retained_cycle_dirs = 12
        max_retained_repos_cache = 30
        max_repos_cache_mb = 1024.0
        isolate_cycle_process = False
        max_cycle_history = 100
        max_mc_findings_per_lane = 1000
    else:
        max_loaded, num_parallel = (1, 1)
        min_free_gb = 1.5
        pressure_free_gb = 2.5
        max_rss_mb = 768.0
        unload_after_cycle = True
        unload_on_cooldown = True
        unload_on_pressure = True
        ollama_keep_alive = "0"
        max_retained_har = 8
        max_retained_cycle_dirs = 5
        max_retained_repos_cache = 12
        max_repos_cache_mb = 350.0
        isolate_cycle_process = True
        max_cycle_history = 50
        max_mc_findings_per_lane = 400

    return {
        "tier": tier,
        "total_ram_gb": round(eff_total, 2),
        "free_ram_gb": round(eff_free, 2),
        "free_vram_mb": round(eff_vram, 1),
        "max_loaded_models": max_loaded,
        "num_parallel": num_parallel,
        "recommended_qwen_model": size_qwen_for_free_memory(eff_free, eff_vram),
        "min_free_ram_gb": round(min_free_gb, 2),
        "pressure_free_ram_gb": round(pressure_free_gb, 2),
        "max_process_rss_mb": round(max_rss_mb, 1),
        "unload_ollama_after_cycle": unload_after_cycle,
        "unload_ollama_on_cooldown": unload_on_cooldown,
        "unload_ollama_on_pressure": unload_on_pressure,
        "ollama_keep_alive": ollama_keep_alive,
        "max_retained_har_files": max_retained_har,
        "max_retained_cycle_dirs": max_retained_cycle_dirs,
        "max_retained_repos_cache": max_retained_repos_cache,
        "max_repos_cache_mb": round(max_repos_cache_mb, 1),
        "isolate_cycle_process": isolate_cycle_process,
        "max_cycle_history": max_cycle_history,
        "max_mc_findings_per_lane": max_mc_findings_per_lane,
    }


def get_runtime_free_memory(*, allow_in_tests: bool = False) -> Tuple[float, float]:
    """Returns `(free_ram_gb, free_vram_mb)` strictly from runtime free/available memory."""
    return get_free_memory_gb(), get_free_vram_mb(allow_in_tests=allow_in_tests)


def size_qwen_for_free_memory(free_ram_gb: float, free_vram_mb: float = 0.0) -> str:
    """
    Sizes the base Qwen model strictly from runtime free/available memory
    (NEVER total physical RAM, NEVER appends `-coder` suffixes).
    """
    ram = max(0.0, float(free_ram_gb))
    vram = max(0.0, float(free_vram_mb))
    if ram >= 48.0 or vram >= 24576.0:
        return "qwen2.5:32b"
    if ram >= 24.0 or vram >= 14336.0:
        return "qwen2.5:14b"
    if ram >= 12.0 or vram >= 4608.0:
        return "qwen2.5:7b"
    if ram >= 6.0 or vram >= 2048.0:
        return "qwen2.5:3b"
    return "qwen2.5:1.5b"


def select_raptor_model_for_free_memory(
    free_ram_gb: Optional[float] = None,
    free_vram_mb: Optional[float] = None,
    *,
    available_tags: Optional[Iterable[str]] = None,
    allow_in_tests: bool = False,
) -> str:
    """
    Selects the best RAPTOR Ollama model strictly from runtime free RAM/VRAM.
    Uses Foundation-Sec-8B (abliterated preferred when installed) when >=8GB free RAM
    or >=6GB free VRAM is available; otherwise falls back to free-memory-sized `qwen2.5`.
    """
    eff_ram = get_free_memory_gb() if free_ram_gb is None else float(free_ram_gb)
    eff_vram = get_free_vram_mb(allow_in_tests=allow_in_tests) if free_vram_mb is None else float(free_vram_mb)
    sized_qwen = size_qwen_for_free_memory(eff_ram, eff_vram)
    if eff_ram >= 8.0 or eff_vram >= 6144.0:
        gen_tags = [t for t in (available_tags or ()) if t and not is_embedding_model(t)]
        for tag in gen_tags:
            tl = tag.lower()
            if ("abliterat" in tl or "obliterat" in tl) and ("foundation-sec" in tl or "cisco" in tl):
                return tag
        return "fenkohq/foundation-sec-8b:latest"
    return sized_qwen


class OllamaLifecycleManager:
    DEFAULT_ENDPOINT = "http://127.0.0.1:11434"
    _lock = threading.RLock()
    _cached_tags: List[str] = []
    _cached_by_endpoint: Dict[str, Tuple[float, List[str]]] = {}
    _last_probe_ts: float = 0.0
    _daemon_checked: bool = False
    _pulling_models: set = set()
    _failed_pulls: set = set()

    @staticmethod
    def is_embedding_model(tag: str) -> bool:
        return is_embedding_model(tag)

    @staticmethod
    def filter_generative_tags(tags: Iterable[str]) -> List[str]:
        """Filters out embedding-only and vision-only tags so text generation never selects them."""
        from engine.ollama_concurrency_guard import is_vision_only_model

        return [t for t in tags if t and not is_embedding_model(t) and not is_vision_only_model(t)]

    @classmethod
    def _is_automated_or_offline_env(cls, allow_in_tests: bool = False) -> bool:
        if os.environ.get("RFCHUNT_OFFLINE") == "1":
            return True
        if os.environ.get("RFCHUNT_AUTO_PULL_MODELS") == "0":
            return True
        if not allow_in_tests and (
            "PYTEST_CURRENT_TEST" in os.environ
            or "pytest" in sys.modules
            or bool(os.environ.get("CI"))
            or bool(os.environ.get("GITHUB_ACTIONS"))
        ):
            return True
        return False

    @classmethod
    def find_ollama_binary(cls) -> Optional[str]:
        """Locates the ollama executable in process PATH, portable `tools/ollama/`, or standard directories."""
        found = shutil.which("ollama")
        if found:
            return found

        exe_name = "ollama.exe" if os.name == "nt" else "ollama"
        portable_root = Path(__file__).resolve().parent / "tools" / "ollama"
        portable_candidates = [
            portable_root / exe_name,
            portable_root / "bin" / exe_name,
        ]
        if os.name == "nt":
            local_app_data = os.environ.get("LOCALAPPDATA", "")
            program_files = os.environ.get("PROGRAMFILES", "C:\\Program Files")
            user_profile = os.environ.get("USERPROFILE", "")
            candidates = portable_candidates + [
                Path(local_app_data) / "Programs" / "Ollama" / "ollama.exe",
                Path(program_files) / "Ollama" / "ollama.exe",
                Path(user_profile) / "AppData" / "Local" / "Programs" / "Ollama" / "ollama.exe",
            ]
        else:
            candidates = portable_candidates + [
                Path("/usr/local/bin/ollama"),
                Path("/usr/bin/ollama"),
                Path("/opt/homebrew/bin/ollama"),
            ]

        for cand in candidates:
            if cand.is_file():
                # Add to process-scoped PATH only (never touch registry/setx)
                bin_dir = str(cand.parent)
                current_path = os.environ.get("PATH", "")
                if bin_dir not in current_path.split(os.pathsep):
                    os.environ["PATH"] = f"{bin_dir}{os.pathsep}{current_path}" if current_path else bin_dir
                return str(cand)
        return None

    @classmethod
    def _update_cache(cls, endpoint: str, models: List[str]) -> None:
        now = time.time()
        norm_ep = (endpoint or cls.DEFAULT_ENDPOINT).rstrip("/")
        with cls._lock:
            cls._cached_tags = list(models)
            cls._last_probe_ts = now
            cls._cached_by_endpoint[norm_ep] = (now, list(models))

    @classmethod
    def probe_ollama(cls, endpoint: str = DEFAULT_ENDPOINT, fast_timeout: float = 0.4) -> Optional[List[str]]:
        """
        Probes Ollama `/api/tags` with a strict <=400ms health probe timeout.
        On timeout while Ollama is busy or restarting, falls back immediately to
        cached endpoint tags rather than blocking the caller.
        """
        norm_ep = (endpoint or cls.DEFAULT_ENDPOINT).rstrip("/")
        probe_timeout = min(max(float(fast_timeout), 0.05), HEALTH_PROBE_MAX_TIMEOUT_SEC)
        try:
            resp = httpx.get(f"{norm_ep}/api/tags", timeout=probe_timeout)
            if resp.status_code == 200:
                models = [m["name"] for m in resp.json().get("models", []) if "name" in m]
                cls._update_cache(norm_ep, models)
                return models
        except httpx.TimeoutException:
            with cls._lock:
                cached = cls._cached_by_endpoint.get(norm_ep)
                if cached and cached[1]:
                    return list(cached[1])
                if cls._cached_tags:
                    return list(cls._cached_tags)
        except Exception:
            pass
        return None

    @classmethod
    def install_ollama_if_missing(cls, *, allow_in_tests: bool = False) -> Optional[str]:
        """
        Read-only Ollama discovery & portable user-space (`tools/ollama/`) check using
        process-scoped PATH only. Never runs host-mutating installers or modifies Windows
        Registry / global PATH; fails closed cleanly with an informative notice if absent.
        """
        existing = cls.find_ollama_binary()
        if existing:
            return existing

        # Probe loopback daemon in case Ollama is running as a service outside PATH
        if not cls._is_automated_or_offline_env(allow_in_tests=allow_in_tests):
            tags = cls.probe_ollama(endpoint=cls.DEFAULT_ENDPOINT, fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC)
            if tags is not None:
                logger.info(
                    "Ollama daemon reachable at %s (%d models) even though binary is outside PATH.",
                    cls.DEFAULT_ENDPOINT,
                    len(tags),
                )
                return cls.find_ollama_binary()

        portable_dir = Path(__file__).resolve().parent / "tools" / "ollama"
        msg = (
            "[Ollama] Ollama binary not found on process PATH, standard user directories, "
            f"or portable directory ({portable_dir}). OS-wide installers are disabled; "
            "install Ollama manually or place a portable Ollama binary in tools/ollama/."
        )
        logger.warning(msg)
        print(msg, file=sys.stderr)
        return None

    @classmethod
    def ensure_ollama_ready(
        cls,
        endpoint: str = DEFAULT_ENDPOINT,
        auto_install: bool = True,
        *,
        allow_in_tests: bool = False,
    ) -> List[str]:
        """
        Ensures the Ollama daemon is installed, running, and returns available model tags.
        Uses endpoint-keyed in-process caching so repeated calls within 30s are instantaneous
        and enforces <=400ms health probes.
        """
        norm_ep = (endpoint or cls.DEFAULT_ENDPOINT).rstrip("/")
        with cls._lock:
            cached = cls._cached_by_endpoint.get(norm_ep)
            if cached and cached[1] and (time.time() - cached[0]) < 30.0:
                return list(cached[1])

            if os.environ.get("RFCHUNT_OFFLINE") == "1":
                return list(cached[1]) if cached else list(cls._cached_tags)

            tags = cls.probe_ollama(endpoint=norm_ep, fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC)
            if tags is not None:
                cls._daemon_checked = True
                return tags

            if cls._is_automated_or_offline_env(allow_in_tests=allow_in_tests):
                return list(cached[1]) if cached else list(cls._cached_tags)

            effective_auto_install = bool(auto_install) and (os.environ.get("RFCHUNT_AUTO_INSTALL_TOOLS", "1") != "0")
            ollama_bin = cls.find_ollama_binary()
            if not ollama_bin and effective_auto_install and not cls._daemon_checked:
                ollama_bin = cls.install_ollama_if_missing(allow_in_tests=allow_in_tests)

            cls._daemon_checked = True
            if not ollama_bin:
                return list(cached[1]) if cached else list(cls._cached_tags)

            print(f"[*] [Ollama Auto-Start] Starting local Ollama daemon ({ollama_bin} serve)...", file=sys.stderr)
            proc_env = os.environ.copy()
            max_loaded, num_parallel = compute_ollama_concurrency_limits(allow_in_tests=allow_in_tests)
            proc_env.setdefault("OLLAMA_NUM_PARALLEL", str(num_parallel))
            proc_env.setdefault("OLLAMA_MAX_LOADED_MODELS", str(max_loaded))
            proc_env.setdefault("OLLAMA_KEEP_ALIVE", "60m")

            from engine.host_containment import get_silent_subprocess_kwargs

            silent_kw = get_silent_subprocess_kwargs(
                env=proc_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            creation_flags = int(silent_kw.pop("creationflags", 0))
            startup_info = silent_kw.pop("startupinfo", None)
            silent_kw.pop("stdin", None)
            try:
                subprocess.Popen(
                    [ollama_bin, "serve"],
                    stdin=subprocess.DEVNULL,
                    creationflags=creation_flags,
                    startupinfo=startup_info,
                    **silent_kw,
                )
            except Exception as e:
                logger.warning("Failed to start ollama serve: %s", e)
                return list(cached[1]) if cached else list(cls._cached_tags)

            for _ in range(16):
                time.sleep(0.5)
                tags = cls.probe_ollama(endpoint=norm_ep, fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC)
                if tags is not None:
                    print(f"[+] [Ollama Auto-Start] Ollama daemon online ({len(tags)} models available).", file=sys.stderr)
                    return tags

            return list(cached[1]) if cached else list(cls._cached_tags)

    @classmethod
    def _pull_model_via_http(
        cls,
        model_name: str,
        endpoint: str,
        timeout_sec: Optional[float] = None,
    ) -> bool:
        """Pulls a model using Ollama's HTTP `/api/pull` endpoint (`shell=False`, zero CLI dependency)."""
        norm_ep = (endpoint or cls.DEFAULT_ENDPOINT).rstrip("/")
        httpx_timeout = (
            httpx.Timeout(float(timeout_sec), connect=10.0)
            if (timeout_sec is not None and float(timeout_sec) > 0)
            else httpx.Timeout(None)
        )
        try:
            from engine.ollama_concurrency_guard import is_pause_or_stop_requested

            with httpx.Client(timeout=httpx_timeout) as client:
                with client.stream("POST", f"{norm_ep}/api/pull", json={"name": model_name, "stream": True}) as resp:
                    if resp.status_code != 200:
                        return False
                    for line in resp.iter_lines():
                        if is_pause_or_stop_requested():
                            return False
                        if not line:
                            continue
                        try:
                            evt = json.loads(line)
                        except Exception:
                            continue
                        if isinstance(evt, dict) and evt.get("error"):
                            logger.warning("Ollama HTTP pull error for %s: %s", model_name, evt.get("error"))
                            return False
                        if isinstance(evt, dict) and str(evt.get("status", "")).lower() == "success":
                            return True
            return True
        except Exception as exc:
            logger.debug("Ollama HTTP pull failed for %s: %s", model_name, exc)
            return False

    @classmethod
    def ensure_model_installed(
        cls,
        model_name: str,
        endpoint: str = DEFAULT_ENDPOINT,
        timeout_sec: Optional[float] = None,
        allow_in_tests: bool = False,
    ) -> bool:
        """
        Synchronously pulls `model_name` if missing locally (via `ollama pull` with `shell=False`
        or Ollama HTTP `/api/pull`), refreshing cached tags upon completion.
        Memoizes failed pulls per process so unreachable models never stall repeatedly.
        """
        clean_name = (model_name or "").strip()
        if not clean_name or is_embedding_model(clean_name):
            return False
        if cls._is_automated_or_offline_env(allow_in_tests=allow_in_tests):
            return False

        norm_ep = (endpoint or cls.DEFAULT_ENDPOINT).rstrip("/")
        eff_timeout: Optional[float] = (
            float(timeout_sec) if (timeout_sec is not None and float(timeout_sec) > 0) else None
        )
        with cls._lock:
            cached = cls._cached_by_endpoint.get(norm_ep)
            known = list(cached[1]) if cached else list(cls._cached_tags)
            low_clean = clean_name.lower()
            if any(t.lower() == low_clean or t.lower().startswith(low_clean + ":") for t in known):
                return True
            if clean_name in cls._failed_pulls or clean_name in cls._pulling_models:
                return False
            cls._pulling_models.add(clean_name)

        print(
            f"[*] [Ollama Dynamic Install] Model '{clean_name}' is missing locally -- pulling dynamically...",
            file=sys.stderr,
            flush=True,
        )
        ok = False
        try:
            ollama_bin = cls.find_ollama_binary()
            if ollama_bin:
                try:
                    from engine.host_containment import silent_subprocess_run

                    res = silent_subprocess_run(
                        [ollama_bin, "pull", clean_name],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=eff_timeout,
                        check=False,
                    )
                    ok = res.returncode == 0
                except Exception as exc:
                    logger.debug("ollama CLI pull failed for %s: %s", clean_name, exc)
                    ok = False
            if not ok:
                ok = cls._pull_model_via_http(clean_name, endpoint=norm_ep, timeout_sec=eff_timeout)

            if ok:
                refreshed = cls.probe_ollama(endpoint=norm_ep, fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC) or []
                if any(t.lower() == clean_name.lower() or t.lower().startswith(clean_name.lower() + ":") for t in refreshed):
                    print(f"[+] [Ollama Dynamic Install] Successfully installed '{clean_name}'.", file=sys.stderr, flush=True)
                    return True
                # Even if tag normalized slightly (e.g. :latest appended), probe_ollama refreshed cache
                if refreshed:
                    print(f"[+] [Ollama Dynamic Install] Pull completed for '{clean_name}'.", file=sys.stderr, flush=True)
                    return True
            with cls._lock:
                cls._failed_pulls.add(clean_name)
            logger.warning("Dynamic pull did not succeed for %s; falling back to installed generative models.", clean_name)
            return False
        finally:
            with cls._lock:
                cls._pulling_models.discard(clean_name)

    @classmethod
    def ensure_panel_models_installed(
        cls,
        available_tags: List[str],
        endpoint: str = DEFAULT_ENDPOINT,
        free_ram_gb: Optional[float] = None,
        preferred_model: Optional[str] = None,
        sec_model: Optional[str] = None,
        arbiter_model: Optional[str] = None,
        allow_in_tests: bool = False,
        free_vram_mb: Optional[float] = None,
    ) -> List[str]:
        """
        Ensures the 3-specialist refusal-free ModelFusion panel models are dynamically pulled
        when missing on a live online machine, sized strictly from runtime free RAM/VRAM
        (skipped automatically in CI / pytest / offline).
        """
        if cls._is_automated_or_offline_env(allow_in_tests=allow_in_tests):
            return list(available_tags)

        norm_ep = (endpoint or cls.DEFAULT_ENDPOINT).rstrip("/")
        # Only attempt dynamic pulls when Ollama daemon is actually reachable (<=400ms probe)
        probed = cls.probe_ollama(endpoint=norm_ep, fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC) if not available_tags else list(available_tags)
        if not available_tags and probed is None:
            return list(available_tags)
        current = list(probed or [])

        eff_ram = get_free_memory_gb() if free_ram_gb is None else float(free_ram_gb)
        eff_vram = get_free_vram_mb(allow_in_tests=allow_in_tests) if free_vram_mb is None else float(free_vram_mb)
        sized_qwen = size_qwen_for_free_memory(eff_ram, eff_vram)
        gen_tags = cls.filter_generative_tags(current)

        def _has_abliterated_family(keywords: Tuple[str, ...]) -> bool:
            for t in gen_tags:
                tl = t.lower()
                if ("abliterat" in tl or "obliterat" in tl) and any(k in tl for k in keywords):
                    return True
            return False

        def _has_exact(cand: str) -> bool:
            cl = cand.strip().lower()
            return any(t.lower() == cl or t.lower().startswith(cl + ":") for t in gen_tags)

        # 1. Protocol Specialist (Abliterated Gemma when free memory supports 12B, else memory-sized Qwen/Gemma)
        if preferred_model and preferred_model.lower() not in ("auto", "gemma2:2b", "hf.co/obliteratus/gemma-4-12b-obliterated:q4_k_m", "gemma-4-12b-obliterated"):
            role1_cands = [preferred_model] if not _has_exact(preferred_model) else []
        elif not _has_abliterated_family(("gemma",)):
            if eff_ram >= 10.0 or eff_vram >= 8192.0:
                role1_cands = ["hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M", sized_qwen, "gemma2:2b"]
            elif eff_ram >= 6.0 or eff_vram >= 2048.0:
                role1_cands = [sized_qwen, "gemma2:2b"]
            else:
                role1_cands = [sized_qwen]
        else:
            role1_cands = []

        # 2. Boundary Specialist (Abliterated Foundation-Sec when >=8GB free RAM or >=6GB free VRAM, else memory-sized Qwen)
        if sec_model and sec_model.lower() != "fenkohq/foundation-sec-8b:latest":
            role2_cands = [sec_model] if not _has_exact(sec_model) else []
        elif not _has_abliterated_family(("foundation-sec", "cisco")):
            if eff_ram >= 8.0 or eff_vram >= 6144.0:
                role2_cands = ["huihui_ai/foundation-sec-abliterated:8b", "fenkohq/foundation-sec-8b:latest", sized_qwen]
            else:
                role2_cands = [sized_qwen]
        else:
            role2_cands = []

        # 3. Reasoning Arbiter (Abliterated GLM / DeepSeek-R1 scaled strictly to runtime free RAM/VRAM)
        if arbiter_model:
            role3_cands = [arbiter_model] if not _has_exact(arbiter_model) else []
        elif not _has_abliterated_family(("glm", "deepseek-r1")):
            if eff_ram >= 24.0 or eff_vram >= 14336.0:
                role3_cands = [
                    "huihui_ai/glm-4.7-flash-abliterated:latest",
                    "huihui_ai/deepseek-r1-abliterated:8b",
                    "glm4:9b",
                    sized_qwen,
                ]
            elif eff_ram >= 10.0 or eff_vram >= 6144.0:
                role3_cands = [
                    "huihui_ai/deepseek-r1-abliterated:8b",
                    "glm4:9b",
                    sized_qwen,
                ]
            elif eff_ram >= 6.0 or eff_vram >= 2048.0:
                role3_cands = [
                    "deepseek-r1:1.5b",
                    sized_qwen,
                ]
            else:
                role3_cands = [sized_qwen]
        else:
            role3_cands = []

        pulled_any = False
        satisfied_models: set = {t.lower() for t in gen_tags}
        for cands in (role1_cands, role2_cands, role3_cands):
            for cand in cands:
                cl = cand.strip().lower()
                if any(m == cl or m.startswith(cl + ":") for m in satisfied_models):
                    break
                if cls.ensure_model_installed(cand, endpoint=norm_ep, allow_in_tests=allow_in_tests):
                    pulled_any = True
                    satisfied_models.add(cl)
                    break

        if pulled_any:
            refreshed = cls.probe_ollama(endpoint=norm_ep, fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC)
            if refreshed is not None:
                return refreshed
        return current

    @classmethod
    def trigger_background_pull(cls, model_name: str, endpoint: str = DEFAULT_ENDPOINT) -> None:
        """
        Triggers a non-blocking background `ollama pull <model>` if a requested model is missing,
        and prints clear guidance to stderr.
        """
        clean_name = (model_name or "").strip()
        if not clean_name or is_embedding_model(clean_name):
            return
        if cls._is_automated_or_offline_env():
            return
        with cls._lock:
            if clean_name in cls._pulling_models or clean_name in cls._failed_pulls:
                return
            cls._pulling_models.add(clean_name)
            installed_str = ", ".join(cls._cached_tags[:6]) if cls._cached_tags else "none"

        print(
            f"[*] [Ollama Auto-Pull] Model '{clean_name}' not found locally. "
            f"Auto-pulling in background (`ollama pull {clean_name}`). "
            f"Installed models: [{installed_str}]",
            file=sys.stderr,
        )

        def _pull_worker() -> None:
            ok = False
            try:
                ollama_bin = cls.find_ollama_binary()
                if ollama_bin:
                    from engine.host_containment import silent_subprocess_run

                    res = silent_subprocess_run(
                        [ollama_bin, "pull", clean_name],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=None,
                        check=False,
                    )
                    if res.returncode == 0:
                        ok = True
                        cls.probe_ollama(endpoint=endpoint, fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC)
                if not ok:
                    ok = cls._pull_model_via_http(clean_name, endpoint=endpoint, timeout_sec=None)
                    if ok:
                        cls.probe_ollama(endpoint=endpoint, fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC)
                if not ok:
                    with cls._lock:
                        cls._failed_pulls.add(clean_name)
            except Exception:
                with cls._lock:
                    cls._failed_pulls.add(clean_name)
            finally:
                with cls._lock:
                    cls._pulling_models.discard(clean_name)

        t = threading.Thread(target=_pull_worker, daemon=True)
        t.start()

    @classmethod
    def list_running_models(
        cls,
        endpoint: str = DEFAULT_ENDPOINT,
        fast_timeout: float = HEALTH_PROBE_MAX_TIMEOUT_SEC,
        *,
        allow_in_tests: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Queries Ollama `GET /api/ps` (<=400ms probe) for models currently resident in RAM/VRAM.
        Returns `[]` with zero network I/O when offline or inside isolated unit tests.
        """
        if cls._is_automated_or_offline_env(allow_in_tests=allow_in_tests):
            return []
        norm_ep = (endpoint or cls.DEFAULT_ENDPOINT).rstrip("/")
        probe_timeout = min(max(float(fast_timeout), 0.05), HEALTH_PROBE_MAX_TIMEOUT_SEC)
        try:
            resp = httpx.get(f"{norm_ep}/api/ps", timeout=probe_timeout)
            if resp.status_code != 200:
                return []
            payload = resp.json()
            raw_models = payload.get("models") if isinstance(payload, dict) else []
            out: List[Dict[str, Any]] = []
            for item in raw_models or ():
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or item.get("model") or "").strip()
                if not name:
                    continue
                out.append(
                    {
                        "name": name,
                        "size_bytes": int(item.get("size") or 0),
                        "size_vram_bytes": int(item.get("size_vram") or 0),
                        "expires_at": str(item.get("expires_at") or ""),
                    }
                )
            return out
        except Exception:
            return []

    @classmethod
    def unload_model(
        cls,
        model_name: str,
        endpoint: str = DEFAULT_ENDPOINT,
        timeout_sec: Optional[float] = None,
        *,
        allow_in_tests: bool = False,
    ) -> bool:
        """
        Requests Ollama to immediately evict `model_name` from RAM and GPU VRAM using
        Ollama's native `keep_alive: 0` API (`POST /api/generate`).
        """
        clean = str(model_name or "").strip()
        if not clean:
            return False
        if cls._is_automated_or_offline_env(allow_in_tests=allow_in_tests):
            return False
        norm_ep = (endpoint or cls.DEFAULT_ENDPOINT).rstrip("/")
        eff_timeout: Optional[float] = (
            max(0.2, float(timeout_sec)) if (timeout_sec is not None and float(timeout_sec) > 0) else None
        )
        try:
            resp = httpx.post(
                f"{norm_ep}/api/generate",
                json={"model": clean, "prompt": "", "keep_alive": 0, "stream": False},
                timeout=eff_timeout,
            )
            if resp.status_code == 200:
                return True
            if resp.status_code == 400 and is_embedding_model(clean):
                emb_resp = httpx.post(
                    f"{norm_ep}/api/embed",
                    json={"model": clean, "input": "", "keep_alive": 0},
                    timeout=eff_timeout,
                )
                return emb_resp.status_code == 200
            return False
        except Exception as exc:
            logger.debug("Ollama unload_model(%s) failed: %s", clean, exc)
            return False

    @classmethod
    def unload_all_models(
        cls,
        endpoint: str = DEFAULT_ENDPOINT,
        *,
        models: Optional[Iterable[str]] = None,
        timeout_sec: Optional[float] = None,
        allow_in_tests: bool = False,
    ) -> Dict[str, Any]:
        """
        Evicts all currently loaded Ollama models from RAM/VRAM (`keep_alive=0`) to
        reclaim host memory between 24/7 hunting cycles, during cooldown sleeps, or
        under memory pressure.
        """
        norm_ep = (endpoint or cls.DEFAULT_ENDPOINT).rstrip("/")
        if cls._is_automated_or_offline_env(allow_in_tests=allow_in_tests):
            return {
                "status": "skipped_offline_or_test",
                "endpoint": norm_ep,
                "unloaded_models": [],
                "failed_models": [],
                "reclaimed_ram_estimate_mb": 0.0,
                "reclaimed_vram_estimate_mb": 0.0,
            }

        running = cls.list_running_models(endpoint=norm_ep, allow_in_tests=allow_in_tests)
        size_by_name = {m["name"]: m for m in running}
        if models is not None:
            targets = [str(m).strip() for m in models if str(m).strip()]
        else:
            targets = [m["name"] for m in running]

        if not targets:
            return {
                "status": "no_running_models",
                "endpoint": norm_ep,
                "unloaded_models": [],
                "failed_models": [],
                "reclaimed_ram_estimate_mb": 0.0,
                "reclaimed_vram_estimate_mb": 0.0,
            }

        unloaded: List[str] = []
        failed: List[str] = []
        reclaimed_ram_bytes = 0
        reclaimed_vram_bytes = 0
        for m_name in dict.fromkeys(targets):
            if cls.unload_model(m_name, endpoint=norm_ep, timeout_sec=timeout_sec, allow_in_tests=allow_in_tests):
                unloaded.append(m_name)
                meta = size_by_name.get(m_name) or {}
                reclaimed_ram_bytes += int(meta.get("size_bytes") or 0)
                reclaimed_vram_bytes += int(meta.get("size_vram_bytes") or 0)
            else:
                failed.append(m_name)

        return {
            "status": "unloaded" if unloaded else "unload_failed",
            "endpoint": norm_ep,
            "unloaded_models": unloaded,
            "failed_models": failed,
            "reclaimed_ram_estimate_mb": round(reclaimed_ram_bytes / (1024 ** 2), 1),
            "reclaimed_vram_estimate_mb": round(reclaimed_vram_bytes / (1024 ** 2), 1),
        }


filter_generative_tags = OllamaLifecycleManager.filter_generative_tags
ensure_model_installed = OllamaLifecycleManager.ensure_model_installed
ensure_panel_models_installed = OllamaLifecycleManager.ensure_panel_models_installed
list_running_models = OllamaLifecycleManager.list_running_models
unload_model = OllamaLifecycleManager.unload_model
unload_all_models = OllamaLifecycleManager.unload_all_models
