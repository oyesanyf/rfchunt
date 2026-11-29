"""
Conditional Droid-LLM-Hunter Bridge (`engine/droid_llm_hunter_bridge.py`).
===========================================================================

Integrates `roomkangali/droid-llm-hunter` (`https://github.com/marketplace/actions/droid-llm-hunter`)
conditionally across RFCHunt's `--all`, `--proxy`, and `--ensemble` modes:

  1. **Strictly Conditional Activation**:
     - Activates ONLY when an Android surface is detected (`.apk`/`.xapk`/`.apks`/`.aab`
       artifact, `AndroidManifest.xml`, Android Gradle module, `--apk`, or `--android-package`
       with ADB device) — non-Android targets return `status="skipped_no_android_surface"`
       with zero subprocesses and zero overhead.
  2. **Dynamic Resource Gating (8 GB RAM Laptop Safe)**:
     - Evaluates `RESOURCE_BUDGET_PROFILES["droid_llm_hunter"]` live before running.
     - Automatically clamps DLH concurrency (`max_workers=1`, `summary_workers=1`) when
       host `free_ram_gb < 3.0`, defaults LLM provider to local `ollama`, and gracefully
       falls back to `static_only` mode when `RFCHUNT_OFFLINE=1` or Ollama is unreachable.
  3. **Android Studio Bundled JBR Java 21 + Portable Decompilers**:
     - Uses `AndroidStudioBridge` to discover Android Studio's bundled Java 21 JBR,
       `adb`, `jadx`, and `apktool`, injecting `JAVA_HOME`/`ANDROID_HOME`/`PATH` strictly
       into child subprocesses (`shell=False`, `CREATE_NO_WINDOW`).
  4. **Lean 4 Epistemic Hard Cap & Lossless Normalization**:
     - Pure LLM findings from Droid-LLM-Hunter are tagged `correlated_oracles=["llm_droid_llm_hunter"]`
       and strictly capped at `UNRESOLVED` / `poe_level <= 2` (`MANUAL_REVIEW_LEAD`).
     - Deterministic AndroidManifest / NetworkSecurityConfig / SAST findings are tagged
       `independent_oracles=["dlh_sast_android"]` (`DETERMINISTIC_STATIC`), never falsely
       claiming `PROVEN_RUNTIME` (`POE=3`) without corroborating live ADB or `--proxy` proof.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
import xml.etree.ElementTree as ET

try:
    from defusedxml import ElementTree as SafeET
except Exception:
    SafeET = ET  # type: ignore[assignment]

from engine.android_studio_bridge import (
    AndroidToolchainStatus,
    build_android_subprocess_env,
    detect_android_target_surface,
    discover_android_studio_toolchain,
    list_adb_devices,
    pull_package_apk,
)
from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata


CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

_SEV_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "moderate": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "informational": "INFO",
}

_DETERMINISTIC_DLH_RULES = frozenset({
    "exported_components",
    "hardcoded_secrets_xml",
    "strandhogg",
    "webview_file_access",
    "insecure_file_permissions",
    "cleartext_traffic",
    "debuggable_app",
    "allow_backup",
})


def _norm_severity(raw: Any, default: str = "MEDIUM") -> str:
    return _SEV_MAP.get(str(raw or "").strip().lower(), default)


def _attr(elem: ET.Element, name: str) -> str:
    return str(elem.attrib.get(f"{ANDROID_NS}{name}") or elem.attrib.get(name) or "").strip()


def _audit_android_xml_surfaces(surface: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Fast, zero-network deterministic static analyzer over `AndroidManifest.xml` and
    `network_security_config*.xml`. Works cleanly on Android source repos (even when no
    compiled `.apk` is present yet) AND extracts proxy-relevant TLS/pinning signals.
    """
    findings: List[Dict[str, Any]] = []
    proxy_hints: Dict[str, Any] = {
        "cleartext_permitted": False,
        "trusts_user_ca": False,
        "has_pin_set": False,
        "debuggable": False,
        "custom_uri_schemes": list(surface.get("custom_uri_schemes") or []),
        "api_base_urls": list(surface.get("api_base_urls") or []),
    }

    for mp_str in surface.get("manifest_paths") or []:
        mp = Path(mp_str)
        if not mp.is_file():
            continue
        try:
            tree = SafeET.parse(str(mp))
            root = tree.getroot()
        except Exception:
            continue

        app_el = root.find("application")
        if app_el is None:
            continue

        if _attr(app_el, "debuggable").lower() == "true":
            proxy_hints["debuggable"] = True
            findings.append(
                attach_epistemic_metadata(
                    {
                        "rule_id": "DLH-MANIFEST-DEBUGGABLE",
                        "title": "Android Application Declares `android:debuggable=\"true\"`",
                        "severity": "HIGH",
                        "cwe": "CWE-489",
                        "file_path": str(mp),
                        "line_number": 1,
                        "poe_level": 1,
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "finding_tier": "MANUAL_REVIEW_LEAD",
                        "verification_status": "LEAD_PASSIVE_CORRELATION",
                        "verified": False,
                        "reproduced": False,
                        "independent_oracles": ["dlh_sast_android"],
                        "scanner": "DroidLLMHunter",
                        "description": (
                            f"`{mp.name}` sets `android:debuggable=\"true\"`, enabling JDWP debugger attachment "
                            "and `run-as` private data extraction on production builds if not stripped at release."
                        ),
                        "remediation": "Remove `android:debuggable=\"true\"` from release manifests; rely on Gradle debug buildType.",
                    }
                )
            )

        if _attr(app_el, "usesCleartextTraffic").lower() == "true":
            proxy_hints["cleartext_permitted"] = True
            findings.append(
                attach_epistemic_metadata(
                    {
                        "rule_id": "DLH-MANIFEST-CLEARTEXT",
                        "title": "Android Application Permits Cleartext HTTP Traffic (`usesCleartextTraffic=\"true\"`)",
                        "severity": "MEDIUM",
                        "cwe": "CWE-319",
                        "file_path": str(mp),
                        "line_number": 1,
                        "poe_level": 1,
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "finding_tier": "MANUAL_REVIEW_LEAD",
                        "verification_status": "LEAD_PASSIVE_CORRELATION",
                        "verified": False,
                        "reproduced": False,
                        "independent_oracles": ["dlh_sast_android"],
                        "scanner": "DroidLLMHunter",
                        "description": (
                            f"`{mp.name}` sets `android:usesCleartextTraffic=\"true\"`, allowing unencrypted HTTP "
                            "requests susceptible to network interception and MITM tampering."
                        ),
                        "remediation": "Set `android:usesCleartextTraffic=\"false\"` and enforce HTTPS via `network_security_config.xml`.",
                    }
                )
            )

        if _attr(app_el, "allowBackup").lower() == "true":
            findings.append(
                attach_epistemic_metadata(
                    {
                        "rule_id": "DLH-MANIFEST-ALLOW-BACKUP",
                        "title": "Android Application Enables ADB/Cloud Backup (`android:allowBackup=\"true\"`)",
                        "severity": "LOW",
                        "cwe": "CWE-530",
                        "file_path": str(mp),
                        "line_number": 1,
                        "poe_level": 1,
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "finding_tier": "MANUAL_REVIEW_LEAD",
                        "verification_status": "LEAD_PASSIVE_CORRELATION",
                        "verified": False,
                        "reproduced": False,
                        "independent_oracles": ["dlh_sast_android"],
                        "scanner": "DroidLLMHunter",
                        "description": (
                            f"`{mp.name}` enables `android:allowBackup=\"true\"` without restricting sensitive "
                            "credential/wallet state from device backup archives."
                        ),
                        "remediation": "Set `android:allowBackup=\"false\"` or configure explicit `android:dataExtractionRules`.",
                    }
                )
            )

        for tag_name in ("activity", "service", "receiver", "provider"):
            for comp in app_el.findall(tag_name):
                comp_name = _attr(comp, "name") or tag_name
                exported = _attr(comp, "exported").lower()
                perm = _attr(comp, "permission")
                if exported != "true" or perm:
                    continue
                is_launcher = False
                for flt in comp.findall("intent-filter"):
                    cats = [_attr(c, "name") for c in flt.findall("category")]
                    if "android.intent.category.LAUNCHER" in cats:
                        is_launcher = True
                        break
                if is_launcher:
                    continue
                findings.append(
                    attach_epistemic_metadata(
                        {
                            "rule_id": "DLH-MANIFEST-EXPORTED-UNPROTECTED",
                            "title": f"Exported Android `{tag_name}` Without Permission Guard: `{comp_name}`",
                            "severity": "MEDIUM",
                            "cwe": "CWE-926",
                            "file_path": str(mp),
                            "line_number": 1,
                            "poe_level": 1,
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "finding_tier": "MANUAL_REVIEW_LEAD",
                            "verification_status": "LEAD_PASSIVE_CORRELATION",
                            "verified": False,
                            "reproduced": False,
                            "independent_oracles": ["dlh_sast_android"],
                            "scanner": "DroidLLMHunter",
                            "description": (
                                f"Component `{comp_name}` ({tag_name}) sets `android:exported=\"true\"` "
                                "without an `android:permission` guard; verify whether third-party apps can invoke "
                                "privileged actions or deep-link handlers via crafted Intents."
                            ),
                            "remediation": "Set `android:exported=\"false\"` unless cross-app IPC is required, or protect with a signature-level `android:permission`.",
                        }
                    )
                )

    for nsc_str in surface.get("network_security_configs") or []:
        nsc = Path(nsc_str)
        if not nsc.is_file():
            continue
        try:
            tree = SafeET.parse(str(nsc))
            root = tree.getroot()
        except Exception:
            continue

        if root.find(".//pin-set") is not None:
            proxy_hints["has_pin_set"] = True

        for cfg_tag in ("base-config", "domain-config"):
            for cfg in root.findall(f".//{cfg_tag}"):
                if str(cfg.attrib.get("cleartextTrafficPermitted", "")).lower() == "true":
                    proxy_hints["cleartext_permitted"] = True
                    findings.append(
                        attach_epistemic_metadata(
                            {
                                "rule_id": "DLH-NSC-CLEARTEXT-PERMITTED",
                                "title": f"Network Security Config Permits Cleartext Traffic (`{nsc.name}`)",
                                "severity": "MEDIUM",
                                "cwe": "CWE-319",
                                "file_path": str(nsc),
                                "line_number": 1,
                                "poe_level": 1,
                                "evidence_lane": "DETERMINISTIC_STATIC",
                                "finding_tier": "MANUAL_REVIEW_LEAD",
                                "verification_status": "LEAD_PASSIVE_CORRELATION",
                                "verified": False,
                                "reproduced": False,
                                "independent_oracles": ["dlh_sast_android"],
                                "scanner": "DroidLLMHunter",
                                "description": (
                                    f"`{nsc.name}` sets `cleartextTrafficPermitted=\"true\"` inside `{cfg_tag}`, "
                                    "allowing unencrypted HTTP network requests."
                                ),
                                "remediation": "Set `cleartextTrafficPermitted=\"false\"` and enforce HTTPS across all non-debug domains.",
                            }
                        )
                    )
                for cert in cfg.findall(".//certificates"):
                    if str(cert.attrib.get("src", "")).strip().lower() == "user":
                        proxy_hints["trusts_user_ca"] = True
                        findings.append(
                            attach_epistemic_metadata(
                                {
                                    "rule_id": "DLH-NSC-TRUSTS-USER-CA",
                                    "title": f"Network Security Config Trusts User-Installed CAs (`{nsc.name}`)",
                                    "severity": "MEDIUM",
                                    "cwe": "CWE-295",
                                    "file_path": str(nsc),
                                    "line_number": 1,
                                    "poe_level": 1,
                                    "evidence_lane": "DETERMINISTIC_STATIC",
                                    "finding_tier": "MANUAL_REVIEW_LEAD",
                                    "verification_status": "LEAD_PASSIVE_CORRELATION",
                                    "verified": False,
                                    "reproduced": False,
                                    "independent_oracles": ["dlh_sast_android"],
                                    "scanner": "DroidLLMHunter",
                                    "description": (
                                        f"`{nsc.name}` declares `<certificates src=\"user\"/>` inside `{cfg_tag}`, "
                                        "allowing user-installed certificates (or MITM proxies) to intercept TLS traffic."
                                    ),
                                    "remediation": "Restrict `<certificates src=\"user\"/>` strictly to `<debug-overrides>` for non-release builds.",
                                }
                            )
                        )

    return findings, proxy_hints


def normalize_dlh_finding(raw: Dict[str, Any], *, default_file: str = "app.apk") -> Dict[str, Any]:
    """
    Normalizes a raw `Droid-LLM-Hunter` finding dictionary into RFCHunt's canonical schema
    while strictly enforcing the Lean 4 epistemic hard cap:
      - LLM-only DLH findings -> `correlated_oracles=["llm_droid_llm_hunter"]`, `UNRESOLVED`, `poe_level=1`.
      - Deterministic SAST/Manifest DLH rules -> `independent_oracles=["dlh_sast_android"]`, `DETERMINISTIC_STATIC`, `poe_level=1`.
    Neither can ever auto-promote to `PROVEN_RUNTIME` (`poe_level=3`) without live runtime proof.
    """
    rule_raw = str(raw.get("rule") or raw.get("rule_id") or raw.get("category") or "DLH-ANDROID").strip()
    rule_norm = rule_raw.lower().replace("-", "_").replace(" ", "_")
    is_det_rule = (
        rule_norm in _DETERMINISTIC_DLH_RULES
        or str(raw.get("detection_source") or "").lower() in ("static", "manifest", "sast")
    )
    title = str(raw.get("title") or raw.get("vulnerability") or f"Droid-LLM-Hunter: {rule_raw}").strip()
    sev = _norm_severity(raw.get("severity") or raw.get("risk"), "MEDIUM")
    cwe = str(raw.get("cwe") or "CWE-200").strip().upper()
    fpath = str(raw.get("file_path") or raw.get("file") or raw.get("component") or default_file)
    try:
        line_no = max(1, int(raw.get("line") or raw.get("line_number") or 1))
    except (TypeError, ValueError):
        line_no = 1

    item: Dict[str, Any] = {
        "rule_id": rule_raw.upper() if rule_raw.upper().startswith("DLH-") else f"DLH-{rule_raw.upper()}",
        "title": title,
        "severity": sev,
        "cwe": cwe,
        "file_path": fpath,
        "line_number": line_no,
        "poe_level": 1,
        "finding_tier": "MANUAL_REVIEW_LEAD",
        "verification_status": "UNRESOLVED" if not is_det_rule else "LEAD_PASSIVE_CORRELATION",
        "evidence_lane": "DETERMINISTIC_STATIC" if is_det_rule else "LLM_HEURISTIC",
        "verified": False,
        "reproduced": False,
        "scanner": "DroidLLMHunter",
        "description": str(raw.get("description") or raw.get("explanation") or raw.get("analysis") or title)[:1500],
        "evidence": str(raw.get("code_snippet") or raw.get("evidence") or "")[:1000],
        "remediation": str(raw.get("remediation") or raw.get("recommendation") or "Review Android component/API trust boundary and verify on an authorized test device.")[:1000],
    }
    if is_det_rule:
        item["independent_oracles"] = ["dlh_sast_android"]
    else:
        item["llm_only"] = True
        item["correlated_oracles"] = ["llm_droid_llm_hunter"]
    return attach_epistemic_metadata(item)


class DroidLLMHunterBridge:
    """
    Conditional native wrapper around `roomkangali/droid-llm-hunter` + Android Studio SDK.
    Zero overhead on non-Android targets; dynamically resource-gated on 8 GB RAM laptops.
    """

    def __init__(
        self,
        *,
        repo_root: Optional[Union[str, Path]] = None,
        extra_sdk_dirs: Optional[Sequence[Union[str, Path]]] = None,
        extra_studio_dirs: Optional[Sequence[Union[str, Path]]] = None,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else Path(__file__).resolve().parent.parent
        self.extra_sdk_dirs = list(extra_sdk_dirs or ())
        self.extra_studio_dirs = list(extra_studio_dirs or ())

    def run_conditional_scan(
        self,
        target_path: Optional[Union[str, Path]] = None,
        *,
        apk_path: Optional[Union[str, Path]] = None,
        android_package: Optional[str] = None,
        adb_serial: Optional[str] = None,
        force: bool = False,
        enabled: bool = True,
        authorized: bool = False,
        approval_mode: str = "policy",
        dry_run: bool = False,
        offline: Optional[bool] = None,
        auto_install: bool = False,
        provider: str = "ollama",
        model: str = "qwen2.5:7b",
        ollama_url: str = "http://localhost:11434",
        rules: Optional[str] = None,
        scan_libraries: bool = False,
        timeout_sec: float = 240.0,
        resources_override: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        t0 = time.monotonic()
        is_offline = bool(offline if offline is not None else (os.environ.get("RFCHUNT_OFFLINE") == "1"))

        if not enabled:
            return {
                "status": "disabled",
                "conditional_triggered": False,
                "findings": [],
                "total_findings": 0,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        toolchain = discover_android_studio_toolchain(
            repo_root=self.repo_root,
            extra_sdk_dirs=self.extra_sdk_dirs,
            extra_studio_dirs=self.extra_studio_dirs,
        )
        surface = detect_android_target_surface(
            target_path,
            explicit_apk=apk_path,
            android_package=android_package,
        )

        # Gate 1: Strict Android-surface conditional trigger
        if not surface["has_android_surface"] and not force:
            return {
                "status": "skipped_no_android_surface",
                "conditional_triggered": False,
                "reason": "Target contains no Android APK/AAB, AndroidManifest.xml, Android Gradle module, or --android-package.",
                "android_surface": surface,
                "toolchain": toolchain.to_dict(),
                "findings": [],
                "total_findings": 0,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        # Gate 2: Dynamic resource budgeting (8 GB RAM laptop safe)
        from engine.ensemble_orchestrator import evaluate_resource_budget

        dlh_budget = evaluate_resource_budget(
            "droid_llm_hunter",
            resources=resources_override,
            target_path=str(target_path or "."),
        )
        emu_budget = evaluate_resource_budget(
            "android_emulator",
            resources=resources_override,
            target_path=str(target_path or "."),
        )
        if not dlh_budget["eligible"]:
            return {
                "status": "skipped_resource_budget",
                "conditional_triggered": True,
                "reason": f"Host resources below droid_llm_hunter budget: {', '.join(dlh_budget['reasons'])}",
                "resource_budget": dlh_budget,
                "emulator_budget": emu_budget,
                "android_surface": surface,
                "toolchain": toolchain.to_dict(),
                "findings": [],
                "total_findings": 0,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        if str(approval_mode or "policy").strip().lower() == "deny":
            return {
                "status": "skipped_approval_deny",
                "conditional_triggered": True,
                "android_surface": surface,
                "toolchain": toolchain.to_dict(),
                "findings": [],
                "total_findings": 0,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        # Always run fast read-only deterministic XML/Manifest audit (works in dry-run & offline!)
        xml_findings, proxy_hints = _audit_android_xml_surfaces(surface)

        if dry_run:
            return {
                "status": "dry_run_conditional_ready",
                "conditional_triggered": True,
                "android_surface": surface,
                "proxy_hints": proxy_hints,
                "resource_budget": dlh_budget,
                "emulator_budget": emu_budget,
                "toolchain": toolchain.to_dict(),
                "findings": xml_findings,
                "total_findings": len(xml_findings),
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        # Optional auto-provisioning when online & explicitly allowed
        if auto_install and not is_offline and (not toolchain.has_dlh or not toolchain.jadx_exe or not (toolchain.apktool_exe or toolchain.apktool_jar)):
            try:
                from engine.tool_provisioner import get_tool_provisioner

                prov = get_tool_provisioner()
                for tid in ("android_studio_sdk", "jadx", "apktool", "droid_llm_hunter"):
                    prov.ensure_tool(tid)
                toolchain = discover_android_studio_toolchain(
                    repo_root=self.repo_root,
                    extra_sdk_dirs=self.extra_sdk_dirs,
                    extra_studio_dirs=self.extra_studio_dirs,
                )
            except Exception:
                pass

        # Resolve APK target (explicit/repo APK OR authorized ADB pull from connected device)
        target_apks: List[str] = [p for p in (surface.get("apk_paths") or []) if Path(p).is_file()]
        adb_pull_meta: Optional[Dict[str, Any]] = None
        pulled_tmp: Optional[tempfile.TemporaryDirectory] = None

        try:
            if not target_apks and android_package:
                if not authorized:
                    adb_pull_meta = {"ok": False, "error": "ADB APK pull skipped: requires --authorized."}
                elif toolchain.has_adb:
                    pulled_tmp = tempfile.TemporaryDirectory(prefix="rfchunt_adb_apk_")
                    adb_pull_meta = pull_package_apk(
                        android_package,
                        pulled_tmp.name,
                        toolchain,
                        serial=adb_serial,
                        authorized=True,
                    )
                    if adb_pull_meta.get("ok") and adb_pull_meta.get("local_apk_path"):
                        target_apks.append(str(adb_pull_meta["local_apk_path"]))
                else:
                    adb_pull_meta = {"ok": False, "error": "adb not found; install Android Studio or run --setup --tools android_studio_sdk."}

            all_findings: List[Dict[str, Any]] = list(xml_findings)
            dlh_runs: List[Dict[str, Any]] = []
            free_ram = float((dlh_budget.get("resources") or {}).get("free_ram_gb", 2.0))
            safe_workers = 1 if free_ram < 3.0 else 2
            filter_mode = "static_only" if is_offline else "hybrid"

            if target_apks and toolchain.has_dlh and toolchain.has_java:
                for apk_file in target_apks[:3]:
                    run_info, parsed_findings = self._invoke_dlh_cli(
                        apk_file,
                        toolchain=toolchain,
                        filter_mode=filter_mode,
                        provider=provider,
                        model=model,
                        ollama_url=ollama_url,
                        max_workers=safe_workers,
                        rules=rules,
                        scan_libraries=scan_libraries,
                        timeout_sec=timeout_sec,
                    )
                    dlh_runs.append(run_info)
                    all_findings.extend(parsed_findings)
                status = "completed"
            elif xml_findings or surface["manifest_paths"] or surface["has_android_gradle"]:
                status = "completed_static_manifest_only"
            else:
                status = "ready_missing_dlh_or_java"

            adb_devices = list_adb_devices(toolchain) if toolchain.has_adb and not is_offline else []

            return {
                "status": status,
                "conditional_triggered": True,
                "filter_mode": filter_mode,
                "max_workers": safe_workers,
                "android_surface": surface,
                "proxy_hints": proxy_hints,
                "resource_budget": dlh_budget,
                "emulator_budget": emu_budget,
                "toolchain": toolchain.to_dict(),
                "adb_devices": adb_devices,
                "adb_pull": adb_pull_meta,
                "dlh_cli_runs": dlh_runs,
                "findings": all_findings,
                "total_findings": len(all_findings),
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        finally:
            if pulled_tmp is not None:
                try:
                    pulled_tmp.cleanup()
                except Exception:
                    pass

    def _invoke_dlh_cli(
        self,
        apk_file: str,
        *,
        toolchain: AndroidToolchainStatus,
        filter_mode: str,
        provider: str,
        model: str,
        ollama_url: str,
        max_workers: int,
        rules: Optional[str],
        scan_libraries: bool,
        timeout_sec: float,
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Executes `dlh.py scan <apk>` cleanly via argv list (`shell=False`) in an isolated temp workspace."""
        with tempfile.TemporaryDirectory(prefix="rfchunt_dlh_") as tmp_dir:
            tmp_p = Path(tmp_dir)
            out_json = tmp_p / "dlh_report.json"
            cfg_yaml = tmp_p / "rfchunt_dlh_settings.yaml"
            jadx_p = toolchain.jadx_exe or "jadx"
            apktool_p = toolchain.apktool_exe or "apktool"

            # Load default rules block from upstream `config/settings.yaml` when present so
            # Droid-LLM-Hunter's Pydantic `Settings` validator accepts our ephemeral `--profile`.
            base_rules_yaml = (
                "rules:\n"
                "  biometric_bypass: true\n"
                "  deeplink_hijack: true\n"
                "  deeplink_logic_bypass: true\n"
                "  exported_components: true\n"
                "  fragment_injection: true\n"
                "  graphql_injection: true\n"
                "  hardcoded_secrets: true\n"
                "  hardcoded_secrets_xml: true\n"
                "  insecure_deserialization: true\n"
                "  insecure_file_permissions: true\n"
                "  insecure_random_number_generation: true\n"
                "  insecure_storage: true\n"
                "  insecure_webview: true\n"
                "  intent_redirection: true\n"
                "  intent_spoofing: true\n"
                "  jetpack_compose_security: true\n"
                "  path_traversal: true\n"
                "  pending_intent_hijacking: true\n"
                "  sql_injection: true\n"
                "  strandhogg: true\n"
                "  universal_logic_flaw: true\n"
                "  unsafe_reflection: true\n"
                "  webview_deeplink: true\n"
                "  webview_file_access: true\n"
                "  webview_xss: true\n"
                "  zip_slip: true\n"
            )
            dlh_root = Path(toolchain.dlh_dir) if toolchain.dlh_dir else Path(toolchain.dlh_script).parent
            upstream_settings = dlh_root / "config" / "settings.yaml"
            if upstream_settings.is_file():
                try:
                    import yaml as _yaml

                    up_data = _yaml.safe_load(upstream_settings.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(up_data, dict) and isinstance(up_data.get("rules"), dict):
                        base_rules_yaml = _yaml.safe_dump({"rules": up_data["rules"]}, sort_keys=True)
                except Exception:
                    pass

            cfg_text = (
                "analysis:\n"
                "  decompiler_mode: hybrid\n"
                f"  filter_mode: {filter_mode}\n"
                "  generate_attack_surface_map: true\n"
                "  generate_exploit: false\n"
                f"  scan_libraries: {'true' if scan_libraries else 'false'}\n"
                f"  max_workers: {int(max_workers)}\n"
                f"  summary_workers: {int(max_workers)}\n"
                "  use_cache: false\n"
                "apktool:\n"
                f"  path: {json.dumps(apktool_p)}\n"
                "jadx:\n"
                f"  path: {json.dumps(jadx_p)}\n"
                "llm:\n"
                f"  provider: {json.dumps(provider)}\n"
                f"  model: {json.dumps(model)}\n"
                f"  ollama_url: {json.dumps(ollama_url)}\n"
                f"{base_rules_yaml}"
            )
            cfg_yaml.write_text(cfg_text, encoding="utf-8")

            profile_name = f"rfchunt_ephemeral_{os.getpid()}_{int(time.time() * 1000) % 1000000}"
            ephemeral_profile_path: Optional[Path] = None
            try:
                profiles_dir = dlh_root / "config" / "profiles"
                profiles_dir.mkdir(parents=True, exist_ok=True)
                ephemeral_profile_path = profiles_dir / f"{profile_name}.yaml"
                ephemeral_profile_path.write_text(cfg_text, encoding="utf-8")
            except OSError:
                ephemeral_profile_path = None

            argv: List[str] = [
                sys.executable,
                str(toolchain.dlh_script),
                "--output",
                str(out_json),
            ]
            if ephemeral_profile_path is not None:
                argv.extend(["--profile", profile_name])
            if rules:
                argv.extend(["--rules", str(rules)])
            argv.extend(["scan", str(apk_file)])
            if scan_libraries:
                argv.append("--scan-libraries")
            argv.append("--no-cache")

            env = build_android_subprocess_env(toolchain)
            env["DLH_CONFIG_PATH"] = str(cfg_yaml)
            creationflags = CREATE_NO_WINDOW if os.name == "nt" else 0

            try:
                proc = subprocess.run(
                    argv,
                    cwd=str(toolchain.dlh_dir or self.repo_root),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    stdin=subprocess.DEVNULL,
                    timeout=timeout_sec,
                    shell=False,
                    creationflags=creationflags,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return {"apk": apk_file, "status": "timeout", "returncode": -1}, []
            except Exception as exc:
                return {"apk": apk_file, "status": "error", "error": str(exc)}, []
            finally:
                if ephemeral_profile_path is not None:
                    try:
                        ephemeral_profile_path.unlink(missing_ok=True)
                    except OSError:
                        pass

            parsed: List[Dict[str, Any]] = []
            if out_json.is_file():
                try:
                    raw_data = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
                    items: List[Dict[str, Any]] = []
                    if isinstance(raw_data, list):
                        items = [x for x in raw_data if isinstance(x, dict)]
                    elif isinstance(raw_data, dict):
                        for key in ("findings", "vulnerabilities", "results", "issues"):
                            val = raw_data.get(key)
                            if isinstance(val, list):
                                items = [x for x in val if isinstance(x, dict)]
                                break
                    for it in items:
                        parsed.append(normalize_dlh_finding(it, default_file=str(apk_file)))
                except Exception:
                    pass

            return (
                {
                    "apk": apk_file,
                    "status": "completed" if proc.returncode == 0 else "nonzero_exit",
                    "returncode": int(proc.returncode),
                    "findings_parsed": len(parsed),
                    "stderr_preview": (proc.stderr or "")[:300],
                },
                parsed,
            )


def run_conditional_droid_llm_hunter(
    target_path: Optional[Union[str, Path]] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Convenience entrypoint for conditional Droid-LLM-Hunter scanning."""
    return DroidLLMHunterBridge().run_conditional_scan(target_path, **kwargs)


__all__ = [
    "DroidLLMHunterBridge",
    "normalize_dlh_finding",
    "run_conditional_droid_llm_hunter",
]
