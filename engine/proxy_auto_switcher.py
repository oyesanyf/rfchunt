"""
Adaptive Proxy Auto-Switch Engine (`engine/proxy_auto_switcher.py`).
====================================================================

Gives RFCHunt hunts deterministic situational awareness of **when to switch to `--proxy`**
(and when NOT to), covering both RFCHunt proxy capabilities:

  1. **Loopback Live Proxy Fuzzing (`--proxy` / `--live-proxy-fuzz`)**:
     Triggered during repository/code hunts when the target repository implements an
     HTTP proxy, reverse proxy, gateway, or request-framing parser (`http_proxy_parser`
     trust boundary + concrete proxy/HTTP server implementation patterns), contains a
     compiled proxy entrypoint, has an explicit `--proxy-port`/`--proxy-cmd`, or emits
     Level-1 HTTP framing/smuggling/SSRF/host-confusion leads that need Level-3
     3-trial loopback runtime proof (`PROVEN_RUNTIME`, `POE=3`).
     *Safety invariant*: Never auto-executes target repository code without explicit
     `--allow-repo-exec` / `RFCHUNT_ALLOW_REPO_EXEC=1` (when proxy code is detected
     without repo-exec opt-in, surfaces an actionable `--proxy` advisory instead).

  2. **Embedded Recording MITM Proxy (`--embedded-proxy`, `LocalRecordingMITMProxy`)**:
     Triggered during authorized live web/API/mobile-backend hunts when any of the
     following hold:
       - Two-account / multi-role `--auth-profile` replay (IDOR/BOLA/OIDC/GraphQL)
         that requires bound HTTP `traffic_id` receipts (`runtime_http_traffic_bound`)
         to achieve `PROVEN_RUNTIME` (`POE=3`).
       - Bug bounty Rules of Engagement (RoE) rate caps (`--max-rps`) or attribution
         headers (`--header X-HackerOne:...`, `--user-agent HackerOne/...`) where
         `LocalRecordingMITMProxy` + `NoiseGovernor` enforces compliant pacing and
         header provenance automatically.
       - Observed `429`/`503` Retry-After throttling, WAF/CDN headers (`cf-ray`,
         `x-akamai`, `x-amzn-waf`), OAuth2/OIDC/EUDI/Bearer token flows, or HAR/OpenAPI
         surfaces requiring recorded traffic receipts.
     *Safety invariant*: Strictly fail-closed on Tier-1 automated-scan bans (Safe Harbor),
     unauthorized remote targets, `approval_mode="deny"`, `--dry-run`, `RFCHUNT_OFFLINE=1`
     (for remote targets), and `--no-auto-proxy` / `RFCHUNT_AUTO_PROXY=0`.

  3. **Precision Negative Guard (Knows When NOT to Switch)**:
     Does NOT switch to `--proxy` for non-HTTP targets such as Android/OEM kernel C
     drivers (Netlink/SELinux), pure offline math/crypto libraries with zero HTTP
     proxy/server code, or RoE-prohibited programs.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Union


_PROXY_CODE_SIGNALS_RX = re.compile(
    r"(?:createHttpProxyServer|HTTPProxyServer|httputil\.ReverseProxy|"
    r"http\.createServer|https\.createServer|proxy_pass\b|upstream\s+\w+\s*\{|"
    r"Transfer-Encoding|Content-Length|request_smuggl|CONNECT\s+|"
    r"hyper::server|reqwest::Proxy|aiohttp\.web|mitmproxy|"
    r"http\.HandlerFunc|ReverseProxy|ProxyHandler|WEBrick::HTTPProxyServer|"
    r"forward_request|handleConnect|http_proxy|socks5?Proxy)",
    re.IGNORECASE,
)

_FRAMING_OR_PROXY_FINDING_RX = re.compile(
    r"(?:CWE-444|CWE-436|CWE-113|CWE-918|RFC[- ]?911[02]|"
    r"smuggl|desync|hop[- ]by[- ]hop|host\s+confusion|reverse\s+proxy|"
    r"http\s+proxy|transfer[- ]encoding|content[- ]length|crlf\s+injection|"
    r"ssrf|proxy[- ]bypass|PROXY-|H2-)",
    re.IGNORECASE,
)

_STATEFUL_WEB_API_POLICY_RX = re.compile(
    r"(?:oauth|oidc|openid|eudi|wallet|jwt|bearer|x-hackerone|x-bug-bounty|"
    r"req(?:uests)?\s*/\s*(?:s|sec|min)|rate[- ]?limit|graphql|/v\d+/)",
    re.IGNORECASE,
)

_WAF_HEADER_KEYS = frozenset({
    "cf-ray",
    "cf-mitigated",
    "x-akamai-transformed",
    "akamai-grn",
    "x-amzn-waf-action",
    "x-sucuri-id",
    "x-iinfo",
    "x-cdn",
})

_ANDROID_PROXY_FINDING_RX = re.compile(
    r"(?:DLH-NSC-|DLH-MANIFEST-CLEARTEXT|network_security_config|cleartext|"
    r"trusts_user_ca|webview|ssl[-_ ]?pin|tls|oauth|deep[- ]?link|custom[- ]?uri|"
    r"CWE-319|CWE-295)",
    re.IGNORECASE,
)

_NON_PROXY_KERNEL_EXTS = frozenset({".c", ".h", ".ko", ".te", ".dts", ".dtsi"})


def _is_loopback_target(host: Optional[str]) -> bool:
    if not host:
        return False
    raw = str(host).strip().lower()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0]
    if raw.startswith("["):
        raw = raw.split("]", 1)[0].lstrip("[")
    elif ":" in raw:
        raw = raw.split(":", 1)[0]
    return raw in ("127.0.0.1", "localhost", "::1") or raw.startswith("127.")


@dataclass
class ProxySwitchDecision:
    """Machine-readable hunt decision describing whether/how to switch to `--proxy`."""

    should_switch_to_proxy: bool
    proxy_mode: str  # "none" | "loopback_proxy_fuzz" | "embedded_mitm_proxy" | "both"
    auto_activated: bool
    activate_loopback_proxy_fuzz: bool = False
    activate_embedded_mitm_proxy: bool = False
    activate_android_adb_reverse: bool = False
    resolved_proxy_target: Optional[str] = None
    recommended_cli_flags: List[str] = field(default_factory=list)
    trigger_signals: List[str] = field(default_factory=list)
    suppressed_reasons: List[str] = field(default_factory=list)
    discovered_proxy_files: List[str] = field(default_factory=list)
    compiled_proxy_entrypoint: str = ""
    android_surface: Dict[str, Any] = field(default_factory=dict)
    evidence_upgrade_rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ProxySwitchAdvisor:
    """
    Deterministic advisor that tells RFCHunt hunts exactly when to switch to
    `--proxy` (loopback live proxy fuzzing) and/or `--embedded-proxy` (live
    recording MITM proxy with NoiseGovernor + TrafficCaptureSession).
    """

    @staticmethod
    def _inspect_repo_proxy_surface(repo_path: Optional[Union[str, Path]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "has_proxy_files": False,
            "proxy_files": [],
            "compiled_entrypoint": "",
            "is_kernel_only_repo": False,
        }
        if not repo_path:
            return out
        root = Path(repo_path)
        if not root.is_dir():
            return out

        try:
            from engine.deep_repo_audit import _find_node_proxy_entrypoint, discover_trust_boundary_files

            entry = _find_node_proxy_entrypoint(root)
            if entry is not None:
                try:
                    out["compiled_entrypoint"] = entry.relative_to(root).as_posix()
                except ValueError:
                    out["compiled_entrypoint"] = str(entry)

            tb_files = discover_trust_boundary_files(root, max_files=30)
            verified_proxy_files: List[str] = []
            seen_exts: set[str] = set()
            for fp, cat, _score in tb_files:
                seen_exts.add(fp.suffix.lower())
                if cat != "http_proxy_parser":
                    continue
                try:
                    snippet = fp.read_text(encoding="utf-8", errors="ignore")[:32768]
                except OSError:
                    continue
                if _PROXY_CODE_SIGNALS_RX.search(snippet):
                    try:
                        verified_proxy_files.append(fp.relative_to(root).as_posix())
                    except ValueError:
                        verified_proxy_files.append(str(fp))

            out["proxy_files"] = verified_proxy_files[:10]
            out["has_proxy_files"] = bool(verified_proxy_files or out["compiled_entrypoint"])
            if seen_exts and seen_exts.issubset(_NON_PROXY_KERNEL_EXTS) and not out["has_proxy_files"]:
                out["is_kernel_only_repo"] = True
        except Exception:
            pass
        return out

    @classmethod
    def evaluate(
        cls,
        *,
        repo_path: Optional[Union[str, Path]] = None,
        target_host: Optional[str] = None,
        findings: Optional[Sequence[Dict[str, Any]]] = None,
        explicit_proxy_target: Optional[str] = None,
        explicit_proxy_port: Optional[int] = None,
        explicit_proxy_cmd: Optional[str] = None,
        explicit_embedded_proxy: bool = False,
        explicit_artex_proxy: Optional[str] = None,
        allow_repo_exec: bool = False,
        authorized: bool = False,
        auth_profiles: Optional[Any] = None,
        custom_headers: Optional[Sequence[str]] = None,
        user_agent: Optional[str] = None,
        max_rps: float = 0.0,
        policy_text: str = "",
        automated_scanning_prohibited: bool = False,
        approval_mode: str = "policy",
        dry_run: bool = False,
        offline: bool = False,
        auto_proxy_enabled: bool = True,
        observed_http_signals: Optional[Dict[str, Any]] = None,
        explicit_apk: Optional[Union[str, Path]] = None,
        android_package: Optional[str] = None,
        android_adb_reverse: bool = False,
        droid_llm_hunter_result: Optional[Dict[str, Any]] = None,
    ) -> ProxySwitchDecision:
        triggers: List[str] = []
        suppressed: List[str] = []
        rec_flags: List[str] = []

        env_auto = os.environ.get("RFCHUNT_AUTO_PROXY")
        eff_auto_enabled = bool(auto_proxy_enabled and env_auto != "0")
        eff_allow_repo_exec = bool(allow_repo_exec or os.environ.get("RFCHUNT_ALLOW_REPO_EXEC") == "1")
        is_deny = str(approval_mode or "policy").strip().lower() == "deny"

        if is_deny:
            suppressed.append("approval_mode_deny")
        if dry_run:
            suppressed.append("dry_run_no_live_activation")
        if not eff_auto_enabled and not (explicit_proxy_target or explicit_proxy_port or explicit_proxy_cmd or explicit_embedded_proxy):
            suppressed.append("auto_proxy_disabled_by_user")

        # ------------------------------------------------------------------
        # Track 1: Loopback `--proxy` (Repo HTTP Proxy / Framing Live Fuzz)
        # ------------------------------------------------------------------
        repo_info = cls._inspect_repo_proxy_surface(repo_path)
        loopback_signals: List[str] = []

        if explicit_proxy_target or explicit_proxy_port or explicit_proxy_cmd:
            loopback_signals.append("explicit_loopback_proxy_target")
        if repo_info["compiled_entrypoint"]:
            loopback_signals.append("repo_compiled_proxy_entrypoint")
        if repo_info["proxy_files"]:
            loopback_signals.append("repo_http_proxy_surface")

        # Check static findings for Level-1 HTTP framing/proxy leads needing Level-3 runtime PoE
        framing_leads = 0
        live_leads_need_receipts = 0
        for f in findings or ():
            if not isinstance(f, dict):
                continue
            poe_i = int(f.get("poe_level") or 0)
            ep_st = str(f.get("epistemic_status") or "").upper()
            if poe_i >= 3 and ep_st == "PROVEN_RUNTIME":
                continue
            blob = " ".join([
                str(f.get("rule_id") or ""),
                str(f.get("title") or ""),
                str(f.get("cwe") or ""),
                str(f.get("description") or ""),
            ])
            if _FRAMING_OR_PROXY_FINDING_RX.search(blob):
                framing_leads += 1
            if target_host and poe_i < 3:
                live_leads_need_receipts += 1

        if framing_leads > 0 and (repo_info["has_proxy_files"] or explicit_proxy_port or explicit_proxy_cmd):
            loopback_signals.append(f"static_proxy_or_framing_leads_need_runtime_poe({framing_leads})")

        wants_loopback = bool(loopback_signals) and not repo_info["is_kernel_only_repo"]
        activate_loopback = False
        resolved_proxy_target: Optional[str] = explicit_proxy_target

        if wants_loopback:
            triggers.extend(loopback_signals)
            has_explicit_endpoint = bool(explicit_proxy_port or explicit_proxy_cmd)
            has_spawnable_repo_proxy = bool(repo_info["compiled_entrypoint"])
            if explicit_proxy_target or explicit_proxy_port or explicit_proxy_cmd:
                if not dry_run and not is_deny:
                    activate_loopback = True
                    resolved_proxy_target = explicit_proxy_target or ("auto" if not has_explicit_endpoint else None)
            elif eff_auto_enabled and not dry_run and not is_deny:
                if has_explicit_endpoint or (eff_allow_repo_exec and has_spawnable_repo_proxy):
                    activate_loopback = True
                    resolved_proxy_target = "auto" if not has_explicit_endpoint else None
                else:
                    suppressed.append("requires_allow_repo_exec_or_loopback_proxy_port")
            if not has_explicit_endpoint:
                rec_flags.extend(["--proxy", "auto"])
                if not eff_allow_repo_exec:
                    rec_flags.append("--allow-repo-exec")
            elif explicit_proxy_port:
                rec_flags.extend(["--proxy", f"127.0.0.1:{int(explicit_proxy_port)}"])

        # ------------------------------------------------------------------
        # Track 2: Embedded Recording MITM Proxy (`--embedded-proxy`)
        #          + Android Mobile Proxy Track (`--android-adb-reverse`)
        # ------------------------------------------------------------------
        mitm_signals: List[str] = []
        has_host = bool(target_host and str(target_host).strip())
        is_loopback_host = _is_loopback_target(target_host)
        target_permitted = bool(authorized or is_loopback_host)
        obs = dict(observed_http_signals or {})

        android_surface: Dict[str, Any] = {}
        try:
            from engine.android_studio_bridge import detect_android_target_surface

            android_surface = detect_android_target_surface(
                repo_path,
                explicit_apk=explicit_apk,
                android_package=android_package,
            )
        except Exception:
            android_surface = {"has_android_surface": False}

        dlh_hints = dict((droid_llm_hunter_result or {}).get("proxy_hints") or {})
        dlh_network_findings = 0
        for f in list(findings or ()) + list((droid_llm_hunter_result or {}).get("findings") or ()):
            if not isinstance(f, dict):
                continue
            blob = " ".join([
                str(f.get("rule_id") or ""),
                str(f.get("title") or ""),
                str(f.get("cwe") or ""),
                str(f.get("description") or ""),
            ])
            if _ANDROID_PROXY_FINDING_RX.search(blob):
                dlh_network_findings += 1

        has_android_surface = bool(android_surface.get("has_android_surface")) and not repo_info["is_kernel_only_repo"]
        has_android_api_signals = bool(
            has_android_surface
            and (
                bool(android_surface.get("api_base_urls"))
                or bool(android_surface.get("network_security_configs"))
                or bool(android_surface.get("custom_uri_schemes"))
                or bool(dlh_hints.get("api_base_urls"))
                or bool(dlh_hints.get("cleartext_permitted"))
                or bool(dlh_hints.get("trusts_user_ca"))
                or bool(dlh_hints.get("custom_uri_schemes"))
                or bool(android_package)
                or bool(android_adb_reverse)
                or dlh_network_findings > 0
                or has_host
            )
        )

        if explicit_embedded_proxy:
            mitm_signals.append("explicit_embedded_proxy")
        if has_android_api_signals:
            mitm_signals.append("android_mobile_app_api_surface")
            if android_adb_reverse:
                mitm_signals.append("android_adb_reverse_requested")
            if dlh_network_findings > 0:
                mitm_signals.append(f"android_network_or_tls_leads({dlh_network_findings})")
        if has_host:
            if auth_profiles:
                mitm_signals.append("multi_account_auth_profiles_need_traffic_receipts")
            if float(max_rps or 0.0) > 0.0 or bool(custom_headers) or bool(user_agent):
                mitm_signals.append("roe_rate_cap_or_attribution_headers_active")
            if policy_text and _STATEFUL_WEB_API_POLICY_RX.search(policy_text):
                mitm_signals.append("stateful_web_api_or_roe_policy_detected")
            obs_statuses = {int(s) for s in (obs.get("status_codes") or []) if str(s).isdigit()}
            obs_headers = {str(k).lower() for k in (obs.get("response_headers") or {})}
            if (
                429 in obs_statuses
                or 503 in obs_statuses
                or bool(obs.get("waf_detected"))
                or bool(obs_headers & _WAF_HEADER_KEYS)
            ):
                mitm_signals.append("waf_or_rate_limit_throttle_detected")
            if bool(obs.get("has_oauth_flow")) or bool(obs.get("requires_session_capture")) or bool(obs.get("har_or_openapi_present")):
                mitm_signals.append("stateful_session_or_oauth_capture_required")
            if live_leads_need_receipts > 0:
                mitm_signals.append(f"live_leads_need_poe3_traffic_receipts({live_leads_need_receipts})")

        wants_mitm = False
        activate_mitm = False
        activate_adb_reverse = False
        if mitm_signals:
            if automated_scanning_prohibited:
                suppressed.append("blocked_by_roe_automated_scanning_prohibited")
            elif explicit_artex_proxy:
                suppressed.append("explicit_artex_proxy_already_configured")
            else:
                wants_mitm = True
                triggers.extend(mitm_signals)
                if not target_permitted and has_host:
                    suppressed.append("remote_target_requires_authorized_flag")
                elif offline and has_host and not is_loopback_host:
                    suppressed.append("offline_mode_blocks_remote_mitm")
                elif has_android_api_signals and not has_host and not explicit_embedded_proxy and not android_adb_reverse:
                    suppressed.append("android_device_or_host_required_for_live_mitm")
                elif android_adb_reverse and not authorized:
                    suppressed.append("android_adb_reverse_requires_authorized_flag")
                elif not dry_run and not is_deny and (eff_auto_enabled or explicit_embedded_proxy or android_adb_reverse):
                    activate_mitm = True
                    if android_adb_reverse and authorized:
                        activate_adb_reverse = True
                rec_flags.append("--embedded-proxy")
                if has_android_api_signals:
                    rec_flags.append("--android-adb-reverse")
                    rec_flags.append("--droid-llm-hunter")
                if (has_host and not target_permitted) or (android_adb_reverse and not authorized):
                    rec_flags.append("--authorized")

        # ------------------------------------------------------------------
        # Synthesize Unified Decision
        # ------------------------------------------------------------------
        if wants_loopback and wants_mitm:
            proxy_mode = "both"
        elif wants_loopback:
            proxy_mode = "loopback_proxy_fuzz"
        elif wants_mitm:
            proxy_mode = "embedded_mitm_proxy"
        else:
            proxy_mode = "none"

        should_switch = proxy_mode != "none"
        auto_activated = bool(activate_loopback or activate_mitm)

        if proxy_mode == "both":
            rationale = (
                "Target combines local HTTP proxy/framing code with an authorized live web/API or Android mobile surface: "
                "use `--proxy` for 3-trial loopback RFC 9112 fuzzing AND `--embedded-proxy` to record "
                "rate-limited HTTP traffic receipts (`traffic_id`) required for Level 3 `PROVEN_RUNTIME` (`POE=3`)."
            )
        elif proxy_mode == "loopback_proxy_fuzz":
            rationale = (
                "Repository exposes HTTP proxy/request-framing trust boundaries: switching to `--proxy` "
                "upgrades static Level 1 framing leads to deterministic 3-trial loopback `PROVEN_RUNTIME` (`POE=3`)."
            )
        elif proxy_mode == "embedded_mitm_proxy" and has_android_api_signals and not has_host:
            rationale = (
                "Android mobile surface exposes HTTP APIs, network_security_config, or OAuth URI schemes: "
                "pair `--droid-llm-hunter` with `--embedded-proxy --android-adb-reverse --authorized` to route "
                "authorized USB ADB device traffic into `LocalRecordingMITMProxy` for `PROVEN_RUNTIME` (`POE=3`) receipts."
            )
        elif proxy_mode == "embedded_mitm_proxy":
            rationale = (
                "Live web/API target with RoE pacing, auth profiles, or stateful/WAF signals: switching to "
                "`--embedded-proxy` (`LocalRecordingMITMProxy` + `NoiseGovernor`) enforces rate/header hygiene "
                "and binds verbatim `traffic_id` receipts required for `PROVEN_RUNTIME` (`POE=3`)."
            )
        else:
            rationale = (
                "No HTTP proxy surface or authorized live traffic-capture trigger detected "
                "(e.g., non-HTTP kernel/library target or Safe Harbor scan ban); keep direct scan mode."
            )

        dedup_flags = list(dict.fromkeys(rec_flags))
        return ProxySwitchDecision(
            should_switch_to_proxy=should_switch,
            proxy_mode=proxy_mode,
            auto_activated=auto_activated,
            activate_loopback_proxy_fuzz=activate_loopback,
            activate_embedded_mitm_proxy=activate_mitm,
            activate_android_adb_reverse=activate_adb_reverse,
            resolved_proxy_target=resolved_proxy_target,
            recommended_cli_flags=dedup_flags,
            trigger_signals=list(dict.fromkeys(triggers)),
            suppressed_reasons=list(dict.fromkeys(suppressed)),
            discovered_proxy_files=list(repo_info["proxy_files"]),
            compiled_proxy_entrypoint=str(repo_info["compiled_entrypoint"]),
            android_surface=android_surface if has_android_surface else {},
            evidence_upgrade_rationale=rationale,
        )


def evaluate_proxy_switch(**kwargs: Any) -> ProxySwitchDecision:
    """Convenience wrapper around `ProxySwitchAdvisor.evaluate(...)`."""
    return ProxySwitchAdvisor.evaluate(**kwargs)


__all__ = [
    "ProxySwitchAdvisor",
    "ProxySwitchDecision",
    "evaluate_proxy_switch",
]
