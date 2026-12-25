"""
Stateless Kitesurf Chrome DevTools Protocol (CDP) Client
========================================================

Original RFCHunt client for connecting to an existing Cloudflare Kitesurf
(or compatible DevTools/CDP) WebSocket/HTTP endpoint for lightweight, stateless
JS-rendered crawling, DOM/script/link inspection, and HAR 1.2 capture.

Security & Operational Invariants:
- Never launches a local Playwright/Chromium browser (`local_browser_launched=False`).
- Returns `status="disabled"` with zero network I/O when no CDP endpoint is configured.
- Returns `status="unavailable"` cleanly on connection refused / timeout / handshake failure.
- Fails closed (`PermissionError` / `ValueError`) on SSRF, unauthorized hosts,
  non-canonical IPv4, or `ExecutionPolicy` violations for BOTH the CDP endpoint
  and the crawl target URL.
- Strips query tokens and userinfo from `KitesurfCrawlResult.cdp_endpoint`.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse

import httpx
import websockets.asyncio.client
import websockets.exceptions
import websockets.sync.client

from engine.har_capture import CdpHarRecorder, write_har_file

logger = logging.getLogger("terminator.kitesurf_cdp")

_DOM_EXTRACT_JS = """(() => {
  const docEl = document.documentElement;
  const html = docEl ? docEl.outerHTML : '';
  const scriptSrcs = Array.from(document.querySelectorAll('script[src]'))
    .map(s => s.getAttribute('src') || s.src || '')
    .filter(Boolean);
  const inlineScripts = Array.from(document.querySelectorAll('script:not([src])'))
    .map(s => s.textContent || '')
    .filter(t => t.trim().length > 0);
  const links = Array.from(document.querySelectorAll('a[href]'))
    .map(a => a.href || a.getAttribute('href') || '')
    .filter(Boolean);
  return {
    title: document.title || '',
    finalUrl: window.location ? window.location.href : '',
    html: html,
    scriptSrcs: scriptSrcs,
    inlineScripts: inlineScripts,
    links: links
  };
})()"""


class _CdpProtocolError(RuntimeError):
    """Raised when the remote CDP endpoint returns a JSON-RPC error payload."""

    def __init__(self, error_obj: Any):
        if isinstance(error_obj, dict):
            self.code = error_obj.get("code")
            self.cdp_message = str(error_obj.get("message") or error_obj)
        else:
            self.code = None
            self.cdp_message = str(error_obj)
        super().__init__(f"CDP error ({self.code}): {self.cdp_message}")


@dataclass
class KitesurfConfig:
    cdp_url: Optional[str] = None
    auth_token: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    timeout_sec: Optional[float] = None
    settle_ms: int = 800
    max_response_bytes: int = 5 * 1024 * 1024
    max_dom_chars: int = 500_000
    authorized: bool = False
    capture_har: bool = True
    har_output_path: Optional[str] = None
    outbound_proxy: Optional[str] = None


@dataclass
class KitesurfCrawlResult:
    status: str  # "completed" | "disabled" | "unavailable" | "error"
    cdp_endpoint: str
    target_url: str
    title: str = ""
    final_url: str = ""
    dom_html: str = ""
    script_srcs: List[str] = field(default_factory=list)
    inline_scripts: List[str] = field(default_factory=list)
    discovered_links: List[str] = field(default_factory=list)
    har_dict: Optional[Dict[str, Any]] = None
    har_path: Optional[str] = None
    entries_captured: int = 0
    local_browser_launched: bool = False
    error: str = ""
    elapsed_sec: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "cdp_endpoint": self.cdp_endpoint,
            "target_url": self.target_url,
            "title": self.title,
            "final_url": self.final_url,
            "dom_html_chars": len(self.dom_html or ""),
            "script_srcs": list(self.script_srcs),
            "inline_scripts_count": len(self.inline_scripts),
            "discovered_links": list(self.discovered_links),
            "har_path": self.har_path,
            "entries_captured": int(self.entries_captured),
            "local_browser_launched": bool(self.local_browser_launched),
            "error": self.error,
            "elapsed_sec": round(float(self.elapsed_sec), 3),
        }


def resolve_cdp_url(cdp_url: Optional[str] = None) -> str:
    """Resolves the configured Kitesurf CDP URL from arg or environment."""
    raw = (
        cdp_url
        or os.environ.get("RFCHUNT_KITESURF_CDP_URL")
        or os.environ.get("KITESURF_CDP_URL")
        or ""
    )
    return str(raw).strip()


def sanitize_cdp_endpoint(raw_url: str) -> str:
    """Strips userinfo, query parameters (tokens), and fragments from a CDP URL."""
    raw = str(raw_url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
    except ValueError:
        return ""
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    return urlunparse((parsed.scheme, netloc, parsed.path or "", "", "", ""))


def _validate_url_and_policy(
    raw_url: str,
    *,
    allowed_schemes: Tuple[str, ...],
    authorized: bool,
    rationale: str,
    label: str,
) -> Tuple[str, int, str]:
    """
    Validates URL syntax, scheme, SSRF boundaries, authorization gate,
    and `ExecutionPolicy` `NETWORK_SOCKET` intent fail-closed.
    Returns `(host, port, normalized_url)`.
    """
    text = str(raw_url or "").strip()
    if not text:
        raise ValueError(f"{label} URL cannot be empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError(f"{label} URL contains control characters.")

    try:
        parsed = urlparse(text)
    except ValueError as exc:
        raise ValueError(f"Invalid {label} URL '{text}': {exc}") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in allowed_schemes:
        raise ValueError(
            f"{label} URL scheme '{scheme or '<none>'}' is not permitted (allowed: {allowed_schemes})."
        )

    netloc = parsed.netloc or ""
    if "\\" in text or "\\" in netloc or "@" in netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{label} URL contains forbidden authority/backslash characters.")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"{label} URL is missing a valid hostname.")

    try:
        port = int(parsed.port) if parsed.port is not None else (443 if scheme in ("https", "wss") else 80)
    except ValueError as exc:
        raise ValueError(f"{label} URL has an invalid port: {exc}") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"{label} URL port out of range: {port}")

    from engine.execution_policy import (
        ActionType,
        ExecutionPolicy,
        ScannerTask,
        StructuredIntentProposal,
        _is_non_canonical_ipv4_host,
    )
    from engine.safe_network_validator import is_explicit_loopback_host, validate_and_authorize_target

    if _is_non_canonical_ipv4_host(host):
        raise PermissionError(
            f"{label} host '{host}' rejected by SSRF safety boundary: non-canonical IPv4 representation is forbidden."
        )

    is_loopback = is_explicit_loopback_host(host)
    ok, reason = validate_and_authorize_target(host, authorized=bool(authorized) or is_loopback)
    if not ok:
        raise PermissionError(f"{label} '{sanitize_cdp_endpoint(text) or host}' rejected: {reason}")

    ExecutionPolicy.get_instance().validate_intent(
        StructuredIntentProposal(
            task=ScannerTask.KITESURF_CDP,
            action_type=ActionType.NETWORK_SOCKET,
            target_host=host,
            target_port=port,
            http_method="GET",
            rationale=rationale,
        )
    )
    return host, port, text


def _build_upgrade_headers(config: KitesurfConfig) -> Dict[str, str]:
    headers = {str(k): str(v) for k, v in (config.headers or {}).items()}
    if config.auth_token and not any(k.lower() == "authorization" for k in headers):
        headers["Authorization"] = f"Bearer {config.auth_token.strip()}"
    return headers


def _discover_ws_from_http(
    http_cdp_url: str,
    *,
    headers: Dict[str, str],
    timeout_sec: Optional[float],
    authorized: bool,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Fetches `<cdp_http_url>/json/version` to resolve `webSocketDebuggerUrl` and
    re-validates the returned WebSocket endpoint against SSRF & `ExecutionPolicy`.
    Returns `(ws_url, error_message)`.
    """
    parsed = urlparse(http_cdp_url)
    base_path = (parsed.path or "").rstrip("/")
    if base_path.endswith("/json/version"):
        version_url = http_cdp_url
    else:
        version_url = urlunparse((parsed.scheme, parsed.netloc, f"{base_path}/json/version", "", "", ""))

    try:
        with httpx.Client(
            trust_env=False,
            timeout=(min(float(timeout_sec), 10.0) if timeout_sec is not None else None),
            follow_redirects=False,
        ) as client:
            resp = client.get(version_url, headers=headers)
            resp.raise_for_status()
            payload = resp.json()
    except (httpx.HTTPError, OSError, ValueError) as exc:
        return None, f"CDP HTTP discovery failed at {sanitize_cdp_endpoint(version_url)}: {exc}"

    if not isinstance(payload, dict) or not payload.get("webSocketDebuggerUrl"):
        return None, f"CDP /json/version response missing webSocketDebuggerUrl at {sanitize_cdp_endpoint(version_url)}"

    ws_url = str(payload["webSocketDebuggerUrl"]).strip()
    _validate_url_and_policy(
        ws_url,
        allowed_schemes=("ws", "wss"),
        authorized=authorized,
        rationale="Connect to Kitesurf CDP WebSocket resolved from /json/version",
        label="Kitesurf CDP WebSocket",
    )
    return ws_url, None


class _CdpSessionState:
    """Protocol state shared by synchronous and asynchronous CDP transports."""

    def __init__(self, target_url: str, config: KitesurfConfig) -> None:
        self.target_url = target_url
        self.config = config
        self.recorder = CdpHarRecorder()
        self.next_id: int = 1
        self.browser_context_id: Optional[str] = None
        self.target_id: Optional[str] = None
        self.session_id: Optional[str] = None
        self.load_fired: bool = False
        self.title: str = ""
        self.final_url: str = target_url
        self.dom_html: str = ""
        self.script_srcs: List[str] = []
        self.inline_scripts: List[str] = []
        self.discovered_links: List[str] = []

    def alloc_id(self) -> int:
        cid = self.next_id
        self.next_id += 1
        return cid

    def build_command(self, method: str, params: Optional[Dict[str, Any]] = None, session_id: Optional[str] = None) -> Tuple[int, str]:
        cid = self.alloc_id()
        payload: Dict[str, Any] = {
            "id": cid,
            "method": method,
            "params": params or {},
        }
        if session_id:
            payload["sessionId"] = session_id
        return cid, json.dumps(payload)

    def handle_event(self, msg: Dict[str, Any]) -> None:
        method = str(msg.get("method") or "")
        params = msg.get("params") or {}
        msg_session = msg.get("sessionId")
        if self.session_id and msg_session and msg_session != self.session_id:
            return

        if method == "Network.requestWillBeSent":
            self.recorder.on_request_will_be_sent(params)
        elif method == "Network.responseReceived":
            self.recorder.on_response_received(params)
        elif method == "Network.loadingFinished":
            self.recorder.on_loading_finished(params)
        elif method == "Network.loadingFailed":
            self.recorder.on_loading_failed(params)
        elif method == "Page.loadEventFired":
            self.load_fired = True

    def apply_dom_eval_result(self, eval_res: Dict[str, Any]) -> None:
        raw_val = ((eval_res or {}).get("result") or {}).get("value")
        if not isinstance(raw_val, dict):
            return
        self.title = str(raw_val.get("title") or "")
        final_u = str(raw_val.get("finalUrl") or "").strip()
        if final_u:
            self.final_url = final_u
        self.dom_html = str(raw_val.get("html") or "")[: max(0, int(self.config.max_dom_chars))]
        self.script_srcs = [str(s) for s in (raw_val.get("scriptSrcs") or []) if isinstance(s, str) and s.strip()]
        self.inline_scripts = [str(s) for s in (raw_val.get("inlineScripts") or []) if isinstance(s, str) and s.strip()]
        self.discovered_links = [str(s) for s in (raw_val.get("links") or []) if isinstance(s, str) and s.strip()]

    def finalize_result(self, sanitized_cdp: str, t0: float) -> KitesurfCrawlResult:
        har_dict: Optional[Dict[str, Any]] = None
        har_path: Optional[str] = None
        entries_captured = 0
        if self.config.capture_har:
            har_dict = self.recorder.to_har_dict(
                page_url=self.final_url or self.target_url,
                page_title=self.title,
            )
            entries_captured = len((har_dict.get("log") or {}).get("entries") or [])
            if self.config.har_output_path:
                written = write_har_file(har_dict, self.config.har_output_path)
                har_path = str(written)

        return KitesurfCrawlResult(
            status="completed",
            cdp_endpoint=sanitized_cdp,
            target_url=self.target_url,
            title=self.title,
            final_url=self.final_url,
            dom_html=self.dom_html,
            script_srcs=self.script_srcs,
            inline_scripts=self.inline_scripts,
            discovered_links=self.discovered_links,
            har_dict=har_dict,
            har_path=har_path,
            entries_captured=entries_captured,
            local_browser_launched=False,
            elapsed_sec=round(time.perf_counter() - t0, 3),
        )


def _sync_send_cmd(
    ws: Any,
    state: _CdpSessionState,
    method: str,
    params: Optional[Dict[str, Any]] = None,
    *,
    session_id: Optional[str] = None,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    cid, wire = state.build_command(method, params, session_id=session_id)
    ws.send(wire)
    deadline = (time.monotonic() + max(0.5, float(timeout))) if timeout is not None else None
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for CDP response to {method}")
            raw = ws.recv(timeout=remaining)
        else:
            raw = ws.recv()
        try:
            msg = json.loads(raw) if isinstance(raw, (str, bytes)) else {}
        except ValueError:
            continue
        if not isinstance(msg, dict):
            continue
        if msg.get("id") == cid:
            if msg.get("error"):
                raise _CdpProtocolError(msg["error"])
            return msg.get("result") or {}
        if "method" in msg and "id" not in msg:
            state.handle_event(msg)


def _sync_pump_events(ws: Any, state: _CdpSessionState, *, timeout_sec: Optional[float], stop_on_load: bool) -> None:
    deadline = (time.monotonic() + max(0.0, float(timeout_sec))) if timeout_sec is not None else None
    while True:
        if stop_on_load and state.load_fired:
            break
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            wait_chunk = min(remaining, 0.25)
        else:
            wait_chunk = 0.25
        try:
            raw = ws.recv(timeout=wait_chunk)
        except TimeoutError:
            if stop_on_load and not state.load_fired and (deadline is None or time.monotonic() < deadline):
                continue
            break
        except websockets.exceptions.ConnectionClosed:
            break
        try:
            msg = json.loads(raw) if isinstance(raw, (str, bytes)) else {}
        except ValueError:
            continue
        if isinstance(msg, dict) and "method" in msg and "id" not in msg:
            state.handle_event(msg)


def _execute_sync_cdp(ws_url: str, ws_headers: Dict[str, str], state: _CdpSessionState) -> None:
    timeout_sec: Optional[float] = (
        max(1.0, float(state.config.timeout_sec)) if state.config.timeout_sec is not None else None
    )
    cmd_timeout: Optional[float] = min(timeout_sec, 5.0) if timeout_sec is not None else None
    max_ws_size = max(10 * 1024 * 1024, int(state.config.max_response_bytes) * 2)
    with websockets.sync.client.connect(
        ws_url,
        additional_headers=ws_headers or None,
        open_timeout=timeout_sec,
        close_timeout=(2.0 if timeout_sec is not None else None),
        max_size=max_ws_size,
        proxy=None,
    ) as ws:
        try:
            try:
                from engine.proxy_routing import cdp_browser_context_proxy_params
                ctx_res = _sync_send_cmd(
                    ws,
                    state,
                    "Target.createBrowserContext",
                    cdp_browser_context_proxy_params(getattr(state.config, "outbound_proxy", None)),
                    timeout=cmd_timeout,
                )
                state.browser_context_id = ctx_res.get("browserContextId")
            except _CdpProtocolError:
                state.browser_context_id = None

            try:
                create_params: Dict[str, Any] = {"url": "about:blank"}
                if state.browser_context_id:
                    create_params["browserContextId"] = state.browser_context_id
                tgt_res = _sync_send_cmd(ws, state, "Target.createTarget", create_params, timeout=cmd_timeout)
                state.target_id = tgt_res.get("targetId")
                if state.target_id:
                    try:
                        att_res = _sync_send_cmd(
                            ws,
                            state,
                            "Target.attachToTarget",
                            {"targetId": state.target_id, "flatten": True},
                            timeout=cmd_timeout,
                        )
                        state.session_id = att_res.get("sessionId")
                    except _CdpProtocolError:
                        state.session_id = None
            except _CdpProtocolError:
                state.target_id = None
                state.session_id = None

            sid = state.session_id
            for domain_cmd in ("Page.enable", "Network.enable", "Runtime.enable"):
                try:
                    _sync_send_cmd(ws, state, domain_cmd, {}, session_id=sid, timeout=cmd_timeout)
                except _CdpProtocolError:
                    pass

            _sync_send_cmd(ws, state, "Page.navigate", {"url": state.target_url}, session_id=sid, timeout=timeout_sec)

            if not state.load_fired:
                _sync_pump_events(ws, state, timeout_sec=timeout_sec, stop_on_load=True)
            settle_sec = max(0.0, float(state.config.settle_ms) / 1000.0)
            if settle_sec > 0:
                _sync_pump_events(ws, state, timeout_sec=settle_sec, stop_on_load=False)

            for rid in state.recorder.body_eligible_request_ids():
                try:
                    body_res = _sync_send_cmd(
                        ws,
                        state,
                        "Network.getResponseBody",
                        {"requestId": rid},
                        session_id=sid,
                        timeout=cmd_timeout,
                    )
                    raw_body = body_res.get("body")
                    b64_flag = bool(body_res.get("base64Encoded", False))
                    if raw_body is not None:
                        body_str = str(raw_body)
                        if len(body_str) > state.config.max_response_bytes and not b64_flag:
                            body_str = body_str[: state.config.max_response_bytes]
                        state.recorder.attach_response_body(rid, body_str, base64_encoded=b64_flag)
                except (_CdpProtocolError, TimeoutError):
                    pass

            try:
                eval_res = _sync_send_cmd(
                    ws,
                    state,
                    "Runtime.evaluate",
                    {
                        "expression": _DOM_EXTRACT_JS,
                        "returnByValue": True,
                        "awaitPromise": True,
                    },
                    session_id=sid,
                    timeout=cmd_timeout,
                )
                state.apply_dom_eval_result(eval_res)
            except _CdpProtocolError:
                pass
        finally:
            if state.target_id:
                try:
                    _sync_send_cmd(ws, state, "Target.closeTarget", {"targetId": state.target_id}, timeout=cmd_timeout)
                except Exception:
                    pass
            if state.browser_context_id:
                try:
                    _sync_send_cmd(
                        ws,
                        state,
                        "Target.disposeBrowserContext",
                        {"browserContextId": state.browser_context_id},
                        timeout=cmd_timeout,
                    )
                except Exception:
                    pass


async def _async_send_cmd(
    ws: Any,
    state: _CdpSessionState,
    method: str,
    params: Optional[Dict[str, Any]] = None,
    *,
    session_id: Optional[str] = None,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    cid, wire = state.build_command(method, params, session_id=session_id)
    await ws.send(wire)
    loop = asyncio.get_running_loop()
    deadline = (loop.time() + max(0.5, float(timeout))) if timeout is not None else None
    while True:
        if deadline is not None:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for CDP response to {method}")
            raw = await asyncio.wait_for(ws.recv(), timeout=remaining)
        else:
            raw = await ws.recv()
        try:
            msg = json.loads(raw) if isinstance(raw, (str, bytes)) else {}
        except ValueError:
            continue
        if not isinstance(msg, dict):
            continue
        if msg.get("id") == cid:
            if msg.get("error"):
                raise _CdpProtocolError(msg["error"])
            return msg.get("result") or {}
        if "method" in msg and "id" not in msg:
            state.handle_event(msg)


async def _async_pump_events(ws: Any, state: _CdpSessionState, *, timeout_sec: Optional[float], stop_on_load: bool) -> None:
    loop = asyncio.get_running_loop()
    deadline = (loop.time() + max(0.0, float(timeout_sec))) if timeout_sec is not None else None
    while True:
        if stop_on_load and state.load_fired:
            break
        if deadline is not None:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            wait_chunk = min(remaining, 0.25)
        else:
            wait_chunk = 0.25
        try:
            raw = await asyncio.wait_for(ws.recv(), timeout=wait_chunk)
        except asyncio.TimeoutError:
            if stop_on_load and not state.load_fired and (deadline is None or loop.time() < deadline):
                continue
            break
        except websockets.exceptions.ConnectionClosed:
            break
        try:
            msg = json.loads(raw) if isinstance(raw, (str, bytes)) else {}
        except ValueError:
            continue
        if isinstance(msg, dict) and "method" in msg and "id" not in msg:
            state.handle_event(msg)


async def _execute_async_cdp(ws_url: str, ws_headers: Dict[str, str], state: _CdpSessionState) -> None:
    timeout_sec: Optional[float] = (
        max(1.0, float(state.config.timeout_sec)) if state.config.timeout_sec is not None else None
    )
    cmd_timeout: Optional[float] = min(timeout_sec, 5.0) if timeout_sec is not None else None
    max_ws_size = max(10 * 1024 * 1024, int(state.config.max_response_bytes) * 2)
    async with websockets.asyncio.client.connect(
        ws_url,
        additional_headers=ws_headers or None,
        open_timeout=timeout_sec,
        close_timeout=(2.0 if timeout_sec is not None else None),
        max_size=max_ws_size,
        proxy=None,
    ) as ws:
        try:
            try:
                from engine.proxy_routing import cdp_browser_context_proxy_params
                ctx_res = await _async_send_cmd(
                    ws,
                    state,
                    "Target.createBrowserContext",
                    cdp_browser_context_proxy_params(getattr(state.config, "outbound_proxy", None)),
                    timeout=cmd_timeout,
                )
                state.browser_context_id = ctx_res.get("browserContextId")
            except _CdpProtocolError:
                state.browser_context_id = None

            try:
                create_params: Dict[str, Any] = {"url": "about:blank"}
                if state.browser_context_id:
                    create_params["browserContextId"] = state.browser_context_id
                tgt_res = await _async_send_cmd(
                    ws, state, "Target.createTarget", create_params, timeout=cmd_timeout
                )
                state.target_id = tgt_res.get("targetId")
                if state.target_id:
                    try:
                        att_res = await _async_send_cmd(
                            ws,
                            state,
                            "Target.attachToTarget",
                            {"targetId": state.target_id, "flatten": True},
                            timeout=cmd_timeout,
                        )
                        state.session_id = att_res.get("sessionId")
                    except _CdpProtocolError:
                        state.session_id = None
            except _CdpProtocolError:
                state.target_id = None
                state.session_id = None

            sid = state.session_id
            for domain_cmd in ("Page.enable", "Network.enable", "Runtime.enable"):
                try:
                    await _async_send_cmd(ws, state, domain_cmd, {}, session_id=sid, timeout=cmd_timeout)
                except _CdpProtocolError:
                    pass

            await _async_send_cmd(
                ws, state, "Page.navigate", {"url": state.target_url}, session_id=sid, timeout=timeout_sec
            )

            if not state.load_fired:
                await _async_pump_events(ws, state, timeout_sec=timeout_sec, stop_on_load=True)
            settle_sec = max(0.0, float(state.config.settle_ms) / 1000.0)
            if settle_sec > 0:
                await _async_pump_events(ws, state, timeout_sec=settle_sec, stop_on_load=False)

            for rid in state.recorder.body_eligible_request_ids():
                try:
                    body_res = await _async_send_cmd(
                        ws,
                        state,
                        "Network.getResponseBody",
                        {"requestId": rid},
                        session_id=sid,
                        timeout=cmd_timeout,
                    )
                    raw_body = body_res.get("body")
                    b64_flag = bool(body_res.get("base64Encoded", False))
                    if raw_body is not None:
                        body_str = str(raw_body)
                        if len(body_str) > state.config.max_response_bytes and not b64_flag:
                            body_str = body_str[: state.config.max_response_bytes]
                        state.recorder.attach_response_body(rid, body_str, base64_encoded=b64_flag)
                except (_CdpProtocolError, TimeoutError):
                    pass

            try:
                eval_res = await _async_send_cmd(
                    ws,
                    state,
                    "Runtime.evaluate",
                    {
                        "expression": _DOM_EXTRACT_JS,
                        "returnByValue": True,
                        "awaitPromise": True,
                    },
                    session_id=sid,
                    timeout=cmd_timeout,
                )
                state.apply_dom_eval_result(eval_res)
            except _CdpProtocolError:
                pass
        finally:
            if state.target_id:
                try:
                    await _async_send_cmd(ws, state, "Target.closeTarget", {"targetId": state.target_id}, timeout=cmd_timeout)
                except Exception:
                    pass
            if state.browser_context_id:
                try:
                    await _async_send_cmd(
                        ws,
                        state,
                        "Target.disposeBrowserContext",
                        {"browserContextId": state.browser_context_id},
                        timeout=cmd_timeout,
                    )
                except Exception:
                    pass


class KitesurfClient:
    """
    Stateless CDP client for Cloudflare Kitesurf / compatible DevTools endpoints.
    Never launches a local Chromium browser.
    """

    def __init__(self, config: Optional[KitesurfConfig] = None) -> None:
        self.config = config or KitesurfConfig()

    def _prepare_crawl(
        self,
        target_url: str,
        cfg: KitesurfConfig,
    ) -> Tuple[Optional[KitesurfCrawlResult], Optional[str], str, Dict[str, str]]:
        raw_cdp = resolve_cdp_url(cfg.cdp_url)
        if not raw_cdp:
            return (
                KitesurfCrawlResult(
                    status="disabled",
                    cdp_endpoint="",
                    target_url=str(target_url or ""),
                    local_browser_launched=False,
                    error="No Kitesurf CDP endpoint configured.",
                ),
                None,
                "",
                {},
            )

        _validate_url_and_policy(
            raw_cdp,
            allowed_schemes=("ws", "wss", "http", "https"),
            authorized=cfg.authorized,
            rationale="Connect to Kitesurf CDP endpoint",
            label="Kitesurf CDP endpoint",
        )
        _validate_url_and_policy(
            target_url,
            allowed_schemes=("http", "https"),
            authorized=cfg.authorized,
            rationale="Navigate Kitesurf CDP target URL",
            label="Kitesurf crawl target",
        )

        sanitized_cdp = sanitize_cdp_endpoint(raw_cdp)
        ws_headers = _build_upgrade_headers(cfg)
        ws_url = raw_cdp
        parsed_cdp = urlparse(raw_cdp)
        if parsed_cdp.scheme.lower() in ("http", "https"):
            resolved_ws, err_msg = _discover_ws_from_http(
                raw_cdp,
                headers=ws_headers,
                timeout_sec=cfg.timeout_sec,
                authorized=cfg.authorized,
            )
            if not resolved_ws:
                return (
                    KitesurfCrawlResult(
                        status="unavailable",
                        cdp_endpoint=sanitized_cdp,
                        target_url=target_url,
                        local_browser_launched=False,
                        error=err_msg or "Unable to resolve Kitesurf WebSocket endpoint.",
                    ),
                    None,
                    sanitized_cdp,
                    ws_headers,
                )
            ws_url = resolved_ws
            sanitized_cdp = sanitize_cdp_endpoint(ws_url)

        return None, ws_url, sanitized_cdp, ws_headers

    def crawl(self, target_url: str, *, config: Optional[KitesurfConfig] = None) -> KitesurfCrawlResult:
        t0 = time.perf_counter()
        cfg = config or self.config
        early, ws_url, sanitized_cdp, ws_headers = self._prepare_crawl(target_url, cfg)
        if early is not None:
            early.elapsed_sec = round(time.perf_counter() - t0, 3)
            return early

        assert ws_url is not None
        state = _CdpSessionState(target_url=target_url, config=cfg)
        try:
            _execute_sync_cdp(ws_url, ws_headers, state)
        except (PermissionError, ValueError):
            raise
        except (OSError, TimeoutError, websockets.exceptions.WebSocketException) as exc:
            return KitesurfCrawlResult(
                status="unavailable",
                cdp_endpoint=sanitized_cdp,
                target_url=target_url,
                local_browser_launched=False,
                error=f"Kitesurf CDP endpoint unavailable: {exc}",
                elapsed_sec=round(time.perf_counter() - t0, 3),
            )
        except Exception as exc:
            return KitesurfCrawlResult(
                status="error",
                cdp_endpoint=sanitized_cdp,
                target_url=target_url,
                local_browser_launched=False,
                error=str(exc),
                elapsed_sec=round(time.perf_counter() - t0, 3),
            )
        return state.finalize_result(sanitized_cdp, t0)

    async def acrawl(self, target_url: str, *, config: Optional[KitesurfConfig] = None) -> KitesurfCrawlResult:
        t0 = time.perf_counter()
        cfg = config or self.config
        early, ws_url, sanitized_cdp, ws_headers = self._prepare_crawl(target_url, cfg)
        if early is not None:
            early.elapsed_sec = round(time.perf_counter() - t0, 3)
            return early

        assert ws_url is not None
        state = _CdpSessionState(target_url=target_url, config=cfg)
        try:
            await _execute_async_cdp(ws_url, ws_headers, state)
        except (PermissionError, ValueError):
            raise
        except (OSError, TimeoutError, asyncio.TimeoutError, websockets.exceptions.WebSocketException) as exc:
            return KitesurfCrawlResult(
                status="unavailable",
                cdp_endpoint=sanitized_cdp,
                target_url=target_url,
                local_browser_launched=False,
                error=f"Kitesurf CDP endpoint unavailable: {exc}",
                elapsed_sec=round(time.perf_counter() - t0, 3),
            )
        except Exception as exc:
            return KitesurfCrawlResult(
                status="error",
                cdp_endpoint=sanitized_cdp,
                target_url=target_url,
                local_browser_launched=False,
                error=str(exc),
                elapsed_sec=round(time.perf_counter() - t0, 3),
            )
        return state.finalize_result(sanitized_cdp, t0)


def crawl_with_kitesurf(
    target_url: str,
    *,
    cdp_url: Optional[str] = None,
    auth_token: Optional[str] = None,
    authorized: bool = False,
    capture_har: bool = True,
    har_output_path: Optional[str] = None,
    timeout_sec: Optional[float] = None,
    settle_ms: int = 800,
) -> KitesurfCrawlResult:
    cfg = KitesurfConfig(
        cdp_url=cdp_url,
        auth_token=auth_token,
        authorized=authorized,
        capture_har=capture_har,
        har_output_path=har_output_path,
        timeout_sec=timeout_sec,
        settle_ms=settle_ms,
    )
    return KitesurfClient(cfg).crawl(target_url)
