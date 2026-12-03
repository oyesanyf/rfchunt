"""
Android Studio, Android SDK & ADB Physical/Emulator Bridge (`engine/android_studio_bridge.py`).
===============================================================================================

Provides zero-Registry, zero-global-PATH discovery and safe execution wrappers around:
  - Android Studio IDE installs (`https://developer.android.com/studio/install`) and
    Android Studio's bundled Java 21 JetBrains Runtime (`jbr/bin/java.exe`).
  - Android SDK tools (`adb`, `apkanalyzer`, `apksigner`, `aapt2`, `sdkmanager`,
    `avdmanager`, `emulator`) from `%LOCALAPPDATA%/Android/Sdk`, `$ANDROID_HOME`,
    `$ANDROID_SDK_ROOT`, or repo-local portable `tools/android/`.
  - Portable APK decompilation & analysis tools (`tools/jadx/`, `tools/apktool/`,
    `tools/droid-llm-hunter/dlh.py`).
  - Fast, bounded Android target-surface detection (`detect_android_target_surface`)
    driving strictly conditional activation of `Droid-LLM-Hunter` and mobile `--proxy`
    (`adb reverse`) workflows.

Safety Invariants:
  - Strictly `shell=False` with explicit argv arrays and `CREATE_NO_WINDOW` on Windows.
  - Zero Windows Registry or global `PATH` mutations (`JAVA_HOME` / `ANDROID_HOME` /
    `PATH` are injected strictly into child subprocess env dicts).
  - Active ADB actions (`adb pull`, `adb reverse`, `adb logcat`) require explicit
    `authorized=True` and strict package-name / port validation.
  - Heavy Android AVD Emulator execution is dynamically resource-gated via
    `RESOURCE_BUDGET_PROFILES["android_emulator"]` so 8 GB laptops safely prefer
    physical USB ADB devices + static APK analysis.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
REPO_ROOT: Path = Path(__file__).resolve().parent.parent

_PACKAGE_NAME_RX = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_ANDROID_ARTIFACT_EXTS = frozenset({".apk", ".xapk", ".apks", ".aab"})
_ANDROID_GRADLE_PLUGIN_RX = re.compile(
    r"(?:com\.android\.(?:application|library|dynamic-feature)|android\s*\{|compileSdk(?:Version)?|minSdk(?:Version)?)",
    re.IGNORECASE,
)
_HTTP_URL_RX = re.compile(r"https?://[A-Za-z0-9._-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?", re.IGNORECASE)
_CUSTOM_SCHEME_RX = re.compile(r'android:scheme\s*=\s*["\']([A-Za-z][A-Za-z0-9+.-]{1,32})["\']', re.IGNORECASE)
_EXCLUDED_WALK_DIRS = frozenset({
    ".git", ".gradle", "build", "node_modules", ".idea", "__pycache__",
    ".pytest_cache", ".pytest_temp", "tools", "bin", "reports", "runs", "rfcs",
})


@dataclass
class AndroidToolchainStatus:
    """Snapshot of discovered Android Studio, bundled JBR Java, SDK, and APK reverse-engineering tools."""

    android_studio_dir: str = ""
    sdk_root: str = ""
    java_home: str = ""
    java_exe: str = ""
    adb_exe: str = ""
    emulator_exe: str = ""
    sdkmanager_exe: str = ""
    avdmanager_exe: str = ""
    apkanalyzer_exe: str = ""
    apksigner_exe: str = ""
    aapt2_exe: str = ""
    jadx_exe: str = ""
    apktool_exe: str = ""
    apktool_jar: str = ""
    dlh_script: str = ""
    dlh_dir: str = ""

    @property
    def has_android_studio(self) -> bool:
        return bool(self.android_studio_dir)

    @property
    def has_java(self) -> bool:
        return bool(self.java_exe)

    @property
    def has_adb(self) -> bool:
        return bool(self.adb_exe)

    @property
    def has_decompilers(self) -> bool:
        return bool(self.java_exe and (self.jadx_exe or self.apktool_exe or self.apktool_jar))

    @property
    def has_dlh(self) -> bool:
        return bool(self.dlh_script)

    def to_dict(self) -> Dict[str, Any]:
        out = asdict(self)
        out["has_android_studio"] = self.has_android_studio
        out["has_java"] = self.has_java
        out["has_adb"] = self.has_adb
        out["has_decompilers"] = self.has_decompilers
        out["has_dlh"] = self.has_dlh
        return out


def _is_windows() -> bool:
    return os.name == "nt" or platform.system().lower() == "windows"


def _first_existing_file(candidates: Sequence[Optional[Path]]) -> str:
    for p in candidates:
        if p is not None:
            try:
                if p.is_file():
                    return str(p)
            except OSError:
                continue
    return ""


def _first_existing_dir(candidates: Sequence[Optional[Path]]) -> str:
    for p in candidates:
        if p is not None:
            try:
                if p.is_dir():
                    return str(p)
            except OSError:
                continue
    return ""


def _newest_subdir_tool(parent_dir: Path, rel_candidates: Sequence[str]) -> str:
    if not parent_dir.is_dir():
        return ""
    try:
        subdirs = sorted(
            (d for d in parent_dir.iterdir() if d.is_dir()),
            key=lambda d: d.name,
            reverse=True,
        )
    except OSError:
        return ""
    for sd in subdirs:
        for rel in rel_candidates:
            cand = sd / rel
            if cand.is_file():
                return str(cand)
    return ""


def discover_android_studio_toolchain(
    *,
    repo_root: Optional[Union[str, Path]] = None,
    extra_sdk_dirs: Optional[Sequence[Union[str, Path]]] = None,
    extra_studio_dirs: Optional[Sequence[Union[str, Path]]] = None,
) -> AndroidToolchainStatus:
    """
    Pure read-only discovery of Android Studio, its bundled Java 21 JBR, the Android SDK,
    and repo-local portable tools (`tools/android`, `tools/jadx`, `tools/apktool`,
    `tools/droid-llm-hunter`). Never mutates Registry or global PATH.
    """
    root = Path(repo_root) if repo_root else REPO_ROOT
    tools_dir = root / "tools"
    is_win = _is_windows()
    exe_s = ".exe" if is_win else ""
    bat_s = ".bat" if is_win else ""

    local_app = Path(os.environ.get("LOCALAPPDATA", "")) if os.environ.get("LOCALAPPDATA") else None
    prog_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    home = Path.home()

    # 1. Android Studio install directory
    studio_candidates: List[Optional[Path]] = [Path(d) for d in (extra_studio_dirs or ())]
    if os.environ.get("ANDROID_STUDIO_HOME"):
        studio_candidates.append(Path(os.environ["ANDROID_STUDIO_HOME"]))
    if is_win:
        studio_candidates.append(prog_files / "Android" / "Android Studio")
        if local_app:
            studio_candidates.append(local_app / "Programs" / "Android Studio")
            tb_root = local_app / "JetBrains" / "Toolbox" / "apps"
            if tb_root.is_dir():
                try:
                    for p in sorted(tb_root.glob("AndroidStudio*"), reverse=True):
                        studio_candidates.append(p)
                except OSError:
                    pass
    else:
        studio_candidates.extend([
            Path("/Applications/Android Studio.app/Contents"),
            Path("/opt/android-studio"),
            home / "android-studio",
        ])
    studio_dir = _first_existing_dir(studio_candidates)

    # 2. Android SDK root (explicit env -> default OS install -> repo-local portable tools/android)
    sdk_candidates: List[Optional[Path]] = [Path(d) for d in (extra_sdk_dirs or ())]
    for env_k in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(env_k):
            sdk_candidates.append(Path(os.environ[env_k]))
    if is_win and local_app:
        sdk_candidates.append(local_app / "Android" / "Sdk")
    else:
        sdk_candidates.extend([home / "Android" / "Sdk", home / "Library" / "Android" / "sdk"])
    sdk_candidates.append(tools_dir / "android")
    sdk_root = _first_existing_dir(sdk_candidates)

    # 3. Java runtime (Android Studio bundled JBR Java 21 first -> JAVA_HOME -> PATH)
    java_cands: List[Optional[Path]] = []
    if studio_dir:
        s_p = Path(studio_dir)
        java_cands.extend([
            s_p / "jbr" / "bin" / f"java{exe_s}",
            s_p / "jbr" / "Contents" / "Home" / "bin" / "java",
            s_p / "jre" / "bin" / f"java{exe_s}",
        ])
    if os.environ.get("JAVA_HOME"):
        java_cands.append(Path(os.environ["JAVA_HOME"]) / "bin" / f"java{exe_s}")
    which_java = shutil.which("java")
    if which_java:
        java_cands.append(Path(which_java))
    java_exe = _first_existing_file(java_cands)
    java_home = str(Path(java_exe).parent.parent) if java_exe else ""

    # 4. Android SDK CLI binaries (check sdk_root + repo-local tools/android + PATH)
    sdk_search_roots = [Path(r) for r in (sdk_root, str(tools_dir / "android")) if r and Path(r).is_dir()]

    def _find_sdk_bin(rel_paths: Sequence[str], fallback_cmd: str) -> str:
        cands: List[Optional[Path]] = []
        for sr in sdk_search_roots:
            for rp in rel_paths:
                cands.append(sr / rp)
        found = _first_existing_file(cands)
        if found:
            return found
        w = shutil.which(fallback_cmd)
        return w or ""

    adb_exe = _find_sdk_bin([f"platform-tools/adb{exe_s}"], "adb")
    emulator_exe = _find_sdk_bin([f"emulator/emulator{exe_s}"], "emulator")
    sdkmanager_exe = _find_sdk_bin(
        [
            f"cmdline-tools/latest/bin/sdkmanager{bat_s}",
            f"cmdline-tools/bin/sdkmanager{bat_s}",
            f"tools/bin/sdkmanager{bat_s}",
        ],
        "sdkmanager",
    )
    avdmanager_exe = _find_sdk_bin(
        [
            f"cmdline-tools/latest/bin/avdmanager{bat_s}",
            f"cmdline-tools/bin/avdmanager{bat_s}",
            f"tools/bin/avdmanager{bat_s}",
        ],
        "avdmanager",
    )
    apkanalyzer_exe = _find_sdk_bin(
        [
            f"cmdline-tools/latest/bin/apkanalyzer{bat_s}",
            f"cmdline-tools/bin/apkanalyzer{bat_s}",
            f"tools/bin/apkanalyzer{bat_s}",
        ],
        "apkanalyzer",
    )

    apksigner_exe = ""
    aapt2_exe = ""
    for sr in sdk_search_roots:
        bt = sr / "build-tools"
        if not apksigner_exe:
            apksigner_exe = _newest_subdir_tool(bt, [f"apksigner{bat_s}", "apksigner"])
        if not aapt2_exe:
            aapt2_exe = _newest_subdir_tool(bt, [f"aapt2{exe_s}", "aapt2"])
    if not apksigner_exe:
        apksigner_exe = shutil.which("apksigner") or ""
    if not aapt2_exe:
        aapt2_exe = shutil.which("aapt2") or ""

    # 5. Portable JADX, Apktool & Droid-LLM-Hunter
    jadx_exe = _first_existing_file([
        tools_dir / "jadx" / "bin" / f"jadx{bat_s}",
        tools_dir / "jadx" / "bin" / "jadx",
        Path(shutil.which("jadx")) if shutil.which("jadx") else None,
    ])
    apktool_jar = _first_existing_file([
        tools_dir / "apktool" / "apktool.jar",
    ])
    apktool_exe = _first_existing_file([
        tools_dir / "apktool" / f"apktool{bat_s}",
        tools_dir / "apktool" / "apktool",
        Path(shutil.which("apktool")) if shutil.which("apktool") else None,
    ])
    dlh_script = _first_existing_file([
        tools_dir / "droid-llm-hunter" / "dlh.py",
    ])
    dlh_dir = str(Path(dlh_script).parent) if dlh_script else ""

    return AndroidToolchainStatus(
        android_studio_dir=studio_dir,
        sdk_root=sdk_root,
        java_home=java_home,
        java_exe=java_exe,
        adb_exe=adb_exe,
        emulator_exe=emulator_exe,
        sdkmanager_exe=sdkmanager_exe,
        avdmanager_exe=avdmanager_exe,
        apkanalyzer_exe=apkanalyzer_exe,
        apksigner_exe=apksigner_exe,
        aapt2_exe=aapt2_exe,
        jadx_exe=jadx_exe,
        apktool_exe=apktool_exe,
        apktool_jar=apktool_jar,
        dlh_script=dlh_script,
        dlh_dir=dlh_dir,
    )


def build_android_subprocess_env(
    toolchain: AndroidToolchainStatus,
    base_env: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """
    Builds a process-scoped environment dict injecting Android Studio's JBR `JAVA_HOME`,
    `ANDROID_HOME`, and discovered tool bin folders into `PATH` without ever mutating
    Windows Registry or global environment variables.
    """
    env = dict(base_env if base_env is not None else os.environ)
    extra_dirs: List[str] = []
    if toolchain.java_home:
        env["JAVA_HOME"] = toolchain.java_home
        extra_dirs.append(str(Path(toolchain.java_home) / "bin"))
    if toolchain.sdk_root:
        env["ANDROID_HOME"] = toolchain.sdk_root
        env["ANDROID_SDK_ROOT"] = toolchain.sdk_root
    for exe_path in (
        toolchain.adb_exe,
        toolchain.apkanalyzer_exe,
        toolchain.apksigner_exe,
        toolchain.jadx_exe,
        toolchain.apktool_exe,
    ):
        if exe_path:
            parent = str(Path(exe_path).parent)
            if parent not in extra_dirs:
                extra_dirs.append(parent)
    if extra_dirs:
        cur_path = env.get("PATH", "")
        env["PATH"] = os.pathsep.join(extra_dirs + ([cur_path] if cur_path else []))
    return env


def validate_android_package_name(package_name: str) -> str:
    pkg = str(package_name or "").strip()
    if not pkg or not _PACKAGE_NAME_RX.match(pkg):
        raise ValueError(f"Invalid Android package name: {package_name!r}")
    return pkg


_FORBIDDEN_ADB_LATERAL_SUBCOMMANDS = frozenset({
    "connect",
    "tcpip",
    "push",
    "install",
    "install-multiple",
    "root",
    "remount",
})


def _run_adb_argv(
    toolchain: AndroidToolchainStatus,
    args: Sequence[str],
    *,
    serial: Optional[str] = None,
    timeout: float = 15.0,
    allow_network_adb: bool = False,
) -> subprocess.CompletedProcess:
    if not toolchain.adb_exe:
        raise FileNotFoundError("Android SDK `adb` executable not found. Install Android Studio or run `--setup --tools android_studio_sdk`.")
    argv: List[str] = [toolchain.adb_exe]
    if serial:
        clean_serial = str(serial).strip()
        if not re.match(r"^[A-Za-z0-9._:-]{1,64}$", clean_serial):
            raise ValueError(f"Invalid ADB device serial: {serial!r}")
        if not allow_network_adb:
            from engine.replicator_shield import is_non_loopback_adb_tcp_serial

            if is_non_loopback_adb_tcp_serial(clean_serial):
                raise PermissionError(
                    f"AI Replicator Stage 1 blocked non-loopback TCP/IP ADB serial '{clean_serial}'. "
                    "Only physical USB serials or loopback emulators are permitted by default."
                )
        argv.extend(["-s", clean_serial])
    clean_args = [str(a) for a in args]
    if clean_args:
        first_sub = clean_args[0].strip().lower()
        if first_sub in _FORBIDDEN_ADB_LATERAL_SUBCOMMANDS:
            raise PermissionError(
                f"AI Replicator Stage 1 blocked forbidden ADB lateral-movement subcommand '{first_sub}'."
            )
    argv.extend(clean_args)
    creationflags = CREATE_NO_WINDOW if _is_windows() else 0
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        env=build_android_subprocess_env(toolchain),
        timeout=timeout,
        shell=False,
        creationflags=creationflags,
        check=False,
    )


def list_adb_devices(
    toolchain: Optional[AndroidToolchainStatus] = None,
    *,
    timeout: float = 8.0,
) -> List[Dict[str, Any]]:
    """Lists connected physical USB Android devices and running emulators via `adb devices -l`."""
    tc = toolchain or discover_android_studio_toolchain()
    if not tc.adb_exe:
        return []
    try:
        proc = _run_adb_argv(tc, ["devices", "-l"], timeout=timeout)
    except Exception:
        return []
    if proc.returncode != 0:
        return []
    devices: List[Dict[str, Any]] = []
    for raw_line in (proc.stdout or "").splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith("list of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        kv: Dict[str, str] = {}
        for tok in parts[2:]:
            if ":" in tok:
                k, v = tok.split(":", 1)
                kv[k] = v
        devices.append({
            "serial": serial,
            "state": state,
            "is_emulator": serial.startswith("emulator-"),
            "model": kv.get("model", ""),
            "product": kv.get("product", ""),
            "transport_id": kv.get("transport_id", ""),
        })
    return devices


def pull_package_apk(
    package_name: str,
    output_dir: Union[str, Path],
    toolchain: Optional[AndroidToolchainStatus] = None,
    *,
    serial: Optional[str] = None,
    authorized: bool = False,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """
    Pulls the installed base APK for an authorized package from a connected ADB device
    into an isolated local output directory for Droid-LLM-Hunter analysis.
    """
    if not authorized:
        raise PermissionError("ADB APK extraction requires explicit `authorized=True` (--authorized).")
    pkg = validate_android_package_name(package_name)
    tc = toolchain or discover_android_studio_toolchain()
    pm_proc = _run_adb_argv(tc, ["shell", "pm", "path", pkg], serial=serial, timeout=timeout)
    if pm_proc.returncode != 0:
        return {"ok": False, "error": f"adb pm path failed: {(pm_proc.stderr or pm_proc.stdout).strip()[:240]}"}
    remote_paths = [
        ln.strip()[len("package:") :].strip()
        for ln in (pm_proc.stdout or "").splitlines()
        if ln.strip().startswith("package:")
    ]
    if not remote_paths:
        return {"ok": False, "error": f"Package `{pkg}` not found on ADB device."}
    base_remote = next((p for p in remote_paths if p.endswith("base.apk")), remote_paths[0])
    out_p = Path(output_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    local_apk = out_p / f"{pkg}.apk"
    pull_proc = _run_adb_argv(tc, ["pull", base_remote, str(local_apk)], serial=serial, timeout=timeout)
    if pull_proc.returncode != 0 or not local_apk.is_file():
        return {"ok": False, "error": f"adb pull failed: {(pull_proc.stderr or pull_proc.stdout).strip()[:240]}"}
    return {
        "ok": True,
        "package_name": pkg,
        "remote_apk_path": base_remote,
        "local_apk_path": str(local_apk),
        "split_apks_count": max(0, len(remote_paths) - 1),
    }


def setup_adb_reverse_proxy(
    local_port: int,
    toolchain: Optional[AndroidToolchainStatus] = None,
    *,
    serial: Optional[str] = None,
    authorized: bool = False,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """
    Configures `adb reverse tcp:<port> tcp:<port>` so an authorized Android device routes
    loopback proxy traffic directly into RFCHunt's `--proxy` / `--embedded-proxy` listener.
    """
    if not authorized:
        raise PermissionError("ADB reverse proxy forwarding requires explicit `authorized=True` (--authorized).")
    port = int(local_port)
    if not (1024 <= port <= 65535):
        raise ValueError(f"ADB reverse proxy port must be in 1024..65535, got: {local_port}")
    tc = toolchain or discover_android_studio_toolchain()
    proc = _run_adb_argv(tc, ["reverse", f"tcp:{port}", f"tcp:{port}"], serial=serial, timeout=timeout)
    return {
        "ok": proc.returncode == 0,
        "port": port,
        "serial": serial or "default",
        "stdout": (proc.stdout or "").strip()[:240],
        "stderr": (proc.stderr or "").strip()[:240],
    }


def remove_adb_reverse_proxy(
    local_port: int,
    toolchain: Optional[AndroidToolchainStatus] = None,
    *,
    serial: Optional[str] = None,
    timeout: float = 10.0,
) -> bool:
    port = int(local_port)
    if not (1024 <= port <= 65535):
        return False
    tc = toolchain or discover_android_studio_toolchain()
    if not tc.adb_exe:
        return False
    try:
        proc = _run_adb_argv(tc, ["reverse", "--remove", f"tcp:{port}"], serial=serial, timeout=timeout)
        return proc.returncode == 0
    except Exception:
        return False


def capture_adb_logcat_tail(
    toolchain: Optional[AndroidToolchainStatus] = None,
    *,
    serial: Optional[str] = None,
    lines: int = 200,
    authorized: bool = False,
    timeout: float = 12.0,
) -> Dict[str, Any]:
    """Captures bounded read-only `adb logcat -d -t <N>` output for Level 4 on-device verification."""
    if not authorized:
        raise PermissionError("ADB logcat capture requires explicit `authorized=True` (--authorized).")
    tc = toolchain or discover_android_studio_toolchain()
    n_lines = max(10, min(2000, int(lines or 200)))
    proc = _run_adb_argv(tc, ["logcat", "-d", "-t", str(n_lines)], serial=serial, timeout=timeout)
    return {
        "ok": proc.returncode == 0,
        "lines_requested": n_lines,
        "output": (proc.stdout or "")[:32768],
        "stderr": (proc.stderr or "").strip()[:240],
    }


def detect_android_target_surface(
    target_path: Optional[Union[str, Path]] = None,
    *,
    explicit_apk: Optional[Union[str, Path]] = None,
    android_package: Optional[str] = None,
    max_files_scanned: int = 1200,
) -> Dict[str, Any]:
    """
    Fast, bounded read-only detector determining whether a hunt target exposes an Android
    application surface (APK/XAPK/APKS/AAB binary, AndroidManifest.xml, Android Gradle module,
    or explicit `--apk` / `--android-package`). Used to gate `Droid-LLM-Hunter` strictly
    conditionally so non-Android hunts incur zero overhead.
    """
    apk_paths: List[str] = []
    manifest_paths: List[str] = []
    network_security_configs: List[str] = []
    api_base_urls: List[str] = []
    custom_uri_schemes: List[str] = []
    signals: List[str] = []
    has_android_gradle = False

    if explicit_apk:
        ep = Path(explicit_apk)
        if ep.is_file() or ep.suffix.lower() in _ANDROID_ARTIFACT_EXTS:
            apk_paths.append(str(ep))
            signals.append("explicit_apk_argument")

    if android_package and str(android_package).strip():
        signals.append("explicit_android_package")

    if target_path:
        tp = Path(target_path)
        if tp.is_file():
            if tp.suffix.lower() in _ANDROID_ARTIFACT_EXTS:
                if str(tp) not in apk_paths:
                    apk_paths.append(str(tp))
                signals.append("target_is_android_archive")
            elif tp.name == "AndroidManifest.xml":
                manifest_paths.append(str(tp))
                signals.append("target_is_android_manifest")
        elif tp.is_dir():
            files_checked = 0
            for root_str, dirs, files in os.walk(str(tp)):
                dirs[:] = [d for d in dirs if d not in _EXCLUDED_WALK_DIRS]
                for fname in files:
                    files_checked += 1
                    if files_checked > max_files_scanned:
                        break
                    fpath = Path(root_str) / fname
                    low = fname.lower()
                    if fpath.suffix.lower() in _ANDROID_ARTIFACT_EXTS:
                        if str(fpath) not in apk_paths and len(apk_paths) < 10:
                            apk_paths.append(str(fpath))
                            if "apk_artifact_in_repo" not in signals:
                                signals.append("apk_artifact_in_repo")
                    elif fname == "AndroidManifest.xml":
                        if len(manifest_paths) < 10:
                            manifest_paths.append(str(fpath))
                        if "android_manifest_xml" not in signals:
                            signals.append("android_manifest_xml")
                        try:
                            m_txt = fpath.read_text(encoding="utf-8", errors="ignore")[:32768]
                            for sch in _CUSTOM_SCHEME_RX.findall(m_txt):
                                sl = sch.lower()
                                if sl not in ("http", "https") and sl not in custom_uri_schemes:
                                    custom_uri_schemes.append(sl)
                        except OSError:
                            pass
                    elif "network_security_config" in low and low.endswith(".xml"):
                        if len(network_security_configs) < 10:
                            network_security_configs.append(str(fpath))
                        if "network_security_config_xml" not in signals:
                            signals.append("network_security_config_xml")
                    elif low in ("build.gradle", "build.gradle.kts"):
                        try:
                            g_txt = fpath.read_text(encoding="utf-8", errors="ignore")[:16384]
                            if _ANDROID_GRADLE_PLUGIN_RX.search(g_txt):
                                has_android_gradle = True
                                if "android_gradle_module" not in signals:
                                    signals.append("android_gradle_module")
                            for u in _HTTP_URL_RX.findall(g_txt):
                                if not any(skip in u.lower() for skip in ("maven.google.com", "repo.maven.apache.org", "schemas.android.com", "gradle.org", "github.com")):
                                    if u not in api_base_urls and len(api_base_urls) < 15:
                                        api_base_urls.append(u)
                        except OSError:
                            pass
                if files_checked > max_files_scanned:
                    break

    has_surface = bool(apk_paths or manifest_paths or has_android_gradle or (android_package and str(android_package).strip()))
    return {
        "has_android_surface": has_surface,
        "apk_paths": apk_paths,
        "manifest_paths": manifest_paths,
        "network_security_configs": network_security_configs,
        "has_android_gradle": has_android_gradle,
        "android_signals": signals,
        "api_base_urls": api_base_urls,
        "custom_uri_schemes": custom_uri_schemes,
    }


__all__ = [
    "AndroidToolchainStatus",
    "build_android_subprocess_env",
    "capture_adb_logcat_tail",
    "detect_android_target_surface",
    "discover_android_studio_toolchain",
    "list_adb_devices",
    "pull_package_apk",
    "remove_adb_reverse_proxy",
    "setup_adb_reverse_proxy",
    "validate_android_package_name",
]
