"""
RFCHunt Unified Fail-Closed Outbound Proxy Routing (`engine/proxy_routing.py`)
==============================================================================

Provides a single, process-scoped, loopback-validated outbound proxy routing
layer (`--outbound-proxy` and automatic propagation from `--embedded-proxy` /
`LocalRecordingMITMProxy`) shared across all live RFCHunt network tools:
  - `engine/external_scanners.py` (`httpx`, `katana`, `nuclei`)
  - `engine/kitesurf_cdp.py` (CDP `Target.createBrowserContext` `proxyServer`)
  - `engine/money_toolkit_wrappers.py` (OWASP ZAP, `ffuf`, `dalfox`, Playwright, urllib)
  - `engine/h2_live_authz.py` (`TwoAccountAuthzDiffer` `httpx.Client`)
  - `engine/api_jwt_sdjwt_auditor.py` (live `httpx`/`katana`/`schemathesis` pipeline)
  - `engine/rea_integrator.py` (live same-origin bundle fetch & `rea-agents` CLI)

Security & Environment Invariants:
  - Leaves `--proxy [SPEC]` untouched as the loopback RFC 9112 proxy-desync
    fuzzer target (zero breaking changes).
  - Fail-closed loopback-only proxy validation (`127.0.0.1`, `localhost`, `::1`):
    rejects non-loopback proxies, embedded credentials (`user:pass@`), control
    characters, shell metacharacters, and unsupported schemes to prevent SSRF
    or accidental traffic exfiltration.
  - Strictly process-scoped (`contextvars` + subprocess env copies only); NEVER
    mutates Windows Registry, system `PATH`, or persistent environment variables.
"""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
import os
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple
from urllib.parse import urlparse
import urllib.request

_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_FORBIDDEN_META_CHARS: Tuple[str, ...] = (";", "|", "&", "$(", "`", "\n", "\r", "\x00", ">", "<")

_ACTIVE_OUTBOUND_PROXY: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "rfchunt_active_outbound_proxy", default=None
)
_GLOBAL_OUTBOUND_PROXY: Optional[str] = None


def validate_outbound_proxy_url(
    raw_proxy: Optional[str],
    *,
    allow_none: bool = True,
) -> Optional[str]:
    """
    Validates an outbound proxy URL fail-closed.

    Permits ONLY loopback `http://`, `https://`, `socks5://`, or `socks5h://`
    proxies targeting `127.0.0.1`, `localhost`, or `[::1]` with valid ports
    (`1..65535`), zero userinfo credentials, and zero shell/control characters.
    """
    if raw_proxy is None:
        if allow_none:
            return None
        raise ValueError("Outbound proxy URL cannot be None.")

    text = str(raw_proxy).strip()
    if not text or text.lower() in ("none", "off", "disabled"):
        if allow_none:
            return None
        raise ValueError("Outbound proxy URL cannot be empty or disabled.")

    if len(text) > 512:
        raise ValueError("Outbound proxy URL exceeds maximum length (512).")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise PermissionError(f"Outbound proxy URL contains whitespace or control characters: {raw_proxy!r}")
    if any(meta in text for meta in _FORBIDDEN_META_CHARS):
        raise PermissionError(f"Outbound proxy URL contains forbidden shell metacharacters: {raw_proxy!r}")

    parsed = urlparse(text)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_PROXY_SCHEMES:
        raise ValueError(
            f"Unsupported outbound proxy scheme {scheme!r}; expected http, https, socks5, or socks5h."
        )
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise PermissionError("Embedded credentials in outbound proxy URL are forbidden.")
    if "\\" in (parsed.netloc or ""):
        raise PermissionError("Backslash authority characters in outbound proxy URL are forbidden.")

    host = (parsed.hostname or "").strip().lower()
    if host not in _LOOPBACK_HOSTS:
        raise PermissionError(
            f"Refusing non-loopback outbound proxy host {host!r}; only 127.0.0.1, localhost, or [::1] are permitted."
        )

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in outbound proxy URL {raw_proxy!r}: {exc}") from exc
    if port is None:
        port = 1080 if scheme.startswith("socks5") else (443 if scheme == "https" else 8080)
    if not (1 <= int(port) <= 65535):
        raise ValueError(f"Outbound proxy port out of range: {port}")

    host_fmt = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host_fmt}:{int(port)}"


def set_active_outbound_proxy(proxy_url: Optional[str]) -> Optional[str]:
    """Sets the process-scoped active outbound proxy (validated fail-closed)."""
    global _GLOBAL_OUTBOUND_PROXY
    validated = validate_outbound_proxy_url(proxy_url, allow_none=True)
    _ACTIVE_OUTBOUND_PROXY.set(validated)
    _GLOBAL_OUTBOUND_PROXY = validated
    return validated


def get_active_outbound_proxy(explicit_proxy: Optional[str] = None) -> Optional[str]:
    """
    Resolves the effective validated outbound proxy URL in precedence order:
      1. Explicit caller argument `explicit_proxy`
      2. Active contextvars proxy (`outbound_proxy_context` / `set_active_outbound_proxy`)
      3. Module-scoped active proxy (for worker threads spawned after CLI setup)
      4. Process-scoped `RFCHUNT_OUTBOUND_PROXY` env var (validated fail-closed)
    """
    if explicit_proxy is not None:
        return validate_outbound_proxy_url(explicit_proxy, allow_none=True)
    ctx_val = _ACTIVE_OUTBOUND_PROXY.get()
    if ctx_val:
        return ctx_val
    if _GLOBAL_OUTBOUND_PROXY:
        return _GLOBAL_OUTBOUND_PROXY
    env_val = str(os.environ.get("RFCHUNT_OUTBOUND_PROXY") or "").strip()
    if env_val:
        return validate_outbound_proxy_url(env_val, allow_none=True)
    return None


@contextmanager
def outbound_proxy_context(proxy_url: Optional[str]) -> Iterator[Optional[str]]:
    """Scoped context manager that sets and restores the active outbound proxy cleanly."""
    global _GLOBAL_OUTBOUND_PROXY
    validated = validate_outbound_proxy_url(proxy_url, allow_none=True)
    prev_global = _GLOBAL_OUTBOUND_PROXY
    token = _ACTIVE_OUTBOUND_PROXY.set(validated)
    _GLOBAL_OUTBOUND_PROXY = validated
    try:
        yield validated
    finally:
        _ACTIVE_OUTBOUND_PROXY.reset(token)
        _GLOBAL_OUTBOUND_PROXY = prev_global


def resolve_outbound_proxy_from_args(
    args: Any,
    *,
    embedded_proxy_url: Optional[str] = None,
) -> Optional[str]:
    """Resolves validated outbound proxy from CLI `args` or an active embedded MITM proxy."""
    explicit = getattr(args, "outbound_proxy", None) if args is not None else None
    if explicit:
        return validate_outbound_proxy_url(str(explicit), allow_none=True)
    if embedded_proxy_url:
        return validate_outbound_proxy_url(str(embedded_proxy_url), allow_none=True)
    return get_active_outbound_proxy()


def projectdiscovery_proxy_args(tool_name: str, proxy_url: Optional[str] = None) -> List[str]:
    """
    Returns native ProjectDiscovery proxy flags for `httpx`, `katana`, or `nuclei`:
      - `httpx`  -> `["-http-proxy", url]`
      - `katana` -> `["-proxy", url]`
      - `nuclei` -> `["-proxy", url]`
    """
    eff = get_active_outbound_proxy(proxy_url)
    if not eff:
        return []
    t = str(tool_name or "").strip().lower()
    if t == "httpx":
        return ["-http-proxy", eff]
    if t in ("katana", "nuclei", "ffuf", "dalfox"):
        return ["-proxy", eff] if t != "dalfox" else ["--proxy", eff]
    return []


def build_proxy_env(
    base_env: Optional[Mapping[str, str]] = None,
    proxy_url: Optional[str] = None,
    *,
    bypass_loopback: bool = False,
) -> Dict[str, str]:
    """
    Returns a process-scoped environment dictionary copy with proxy variables
    populated for subprocess execution (`shell=False`). Never mutates `os.environ`
    or Windows Registry.
    """
    env = dict(os.environ if base_env is None else base_env)
    eff = get_active_outbound_proxy(proxy_url)
    if not eff:
        return env
    env["HTTP_PROXY"] = eff
    env["HTTPS_PROXY"] = eff
    env["ALL_PROXY"] = eff
    env["http_proxy"] = eff
    env["https_proxy"] = eff
    env["all_proxy"] = eff
    env["RFCHUNT_OUTBOUND_PROXY"] = eff
    if bypass_loopback:
        env["NO_PROXY"] = "127.0.0.1,localhost,::1"
        env["no_proxy"] = "127.0.0.1,localhost,::1"
    else:
        env.pop("NO_PROXY", None)
        env.pop("no_proxy", None)
    return env


def httpx_client_proxy_kwargs(proxy_url: Optional[str] = None) -> Dict[str, Any]:
    """Returns safe kwargs for `httpx.Client(...)` / `httpx.AsyncClient(...)`."""
    eff = get_active_outbound_proxy(proxy_url)
    if not eff:
        return {"trust_env": False}
    return {"proxy": eff, "trust_env": False}


def build_urllib_opener(proxy_url: Optional[str] = None) -> urllib.request.OpenerDirector:
    """Returns a `urllib.request.OpenerDirector` routed through the validated outbound proxy."""
    eff = get_active_outbound_proxy(proxy_url)
    if not eff:
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": eff, "https": eff})
    )


def cdp_browser_context_proxy_params(proxy_url: Optional[str] = None) -> Dict[str, Any]:
    """Returns CDP `Target.createBrowserContext` params with optional `proxyServer`."""
    params: Dict[str, Any] = {"disposeOnDetach": True}
    eff = get_active_outbound_proxy(proxy_url)
    if eff:
        params["proxyServer"] = eff
    return params


def playwright_proxy_dict(proxy_url: Optional[str] = None) -> Optional[Dict[str, str]]:
    """Returns Playwright `browser.new_context(proxy=...)` dict or `None`."""
    eff = get_active_outbound_proxy(proxy_url)
    return {"server": eff} if eff else None


__all__ = [
    "build_proxy_env",
    "build_urllib_opener",
    "cdp_browser_context_proxy_params",
    "get_active_outbound_proxy",
    "httpx_client_proxy_kwargs",
    "outbound_proxy_context",
    "playwright_proxy_dict",
    "projectdiscovery_proxy_args",
    "resolve_outbound_proxy_from_args",
    "set_active_outbound_proxy",
    "validate_outbound_proxy_url",
]
