"""
HAR 1.2 Capture, CDP Network Recorder & Traffic Exchange Exporter
================================================================

Original RFCHunt implementation for:
- Recording Chrome DevTools Protocol (CDP) Network domain events (including
  redirect chains keyed by `(requestId, hop_index)` and empty-body statuses)
  into standard HAR 1.2 archives.
- Converting `TrafficCaptureSession` / `CapturedExchange` records into HAR 1.2.
- Validating HAR 1.2 documents and writing them under `ExecutionPolicy` rules.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
import json
import os
from pathlib import Path
import tempfile
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qsl, urlparse

HAR_VERSION = "1.2"
HAR_CREATOR_NAME = "RFCHunt"
HAR_CREATOR_VERSION = "1.0"

_NO_BODY_STATUSES = frozenset({204, 205, 304})
_SYSTEM_OS_PREFIXES_POSIX = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
)
_SYSTEM_OS_PREFIXES_WIN = (
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
)


def _iso_utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _epoch_to_iso_utc(epoch_sec: Optional[float]) -> str:
    if epoch_sec is None:
        return _iso_utc_now()
    try:
        return datetime.fromtimestamp(float(epoch_sec), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (OSError, OverflowError, TypeError, ValueError):
        return _iso_utc_now()


def _normalize_iso_timestamp(raw_ts: Optional[str]) -> str:
    text = str(raw_ts or "").strip()
    if not text:
        return _iso_utc_now()
    if text.endswith("+00:00"):
        return text[:-6] + "Z"
    return text


def _default_status_text(status_code: int) -> str:
    if status_code <= 0:
        return ""
    try:
        return HTTPStatus(int(status_code)).phrase
    except ValueError:
        return ""


def _parse_query_string(url: str) -> List[Dict[str, str]]:
    if not url:
        return []
    try:
        parsed = urlparse(url)
    except ValueError:
        return []
    if not parsed.query:
        return []
    return [{"name": k, "value": v} for k, v in parse_qsl(parsed.query, keep_blank_values=True)]


def _normalize_headers_to_pairs(raw_headers: Any) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            name = str(k)
            val_str = "" if v is None else str(v)
            if name.lower() == "set-cookie" and "\n" in val_str:
                for line in val_str.splitlines():
                    cleaned = line.strip()
                    if cleaned:
                        pairs.append((name, cleaned))
            else:
                pairs.append((name, val_str))
    elif isinstance(raw_headers, list):
        for item in raw_headers:
            if isinstance(item, dict) and item.get("name") is not None:
                pairs.append((str(item["name"]), str(item.get("value") or "")))
            elif isinstance(item, (tuple, list)) and len(item) >= 2:
                pairs.append((str(item[0]), str(item[1] or "")))
    return pairs


def _headers_to_har_list(raw_headers: Any) -> List[Dict[str, str]]:
    return [{"name": k, "value": v} for k, v in _normalize_headers_to_pairs(raw_headers)]


def _find_header_ci(pairs: Sequence[Tuple[str, str]], target_name: str) -> str:
    tl = target_name.lower()
    for k, v in pairs:
        if k.lower() == tl:
            return v
    return ""


def _parse_request_cookies(pairs: Sequence[Tuple[str, str]]) -> List[Dict[str, str]]:
    cookies: List[Dict[str, str]] = []
    for k, v in pairs:
        if k.lower() != "cookie":
            continue
        for segment in v.split(";"):
            part = segment.strip()
            if not part or "=" not in part:
                continue
            c_name, c_val = part.split("=", 1)
            c_name = c_name.strip()
            if c_name:
                cookies.append({"name": c_name, "value": c_val.strip()})
    return cookies


def _parse_set_cookie_headers(pairs: Sequence[Tuple[str, str]]) -> List[Dict[str, Any]]:
    cookies: List[Dict[str, Any]] = []
    for k, v in pairs:
        if k.lower() != "set-cookie":
            continue
        segments = [seg.strip() for seg in v.split(";") if seg.strip()]
        if not segments or "=" not in segments[0]:
            continue
        c_name, c_val = segments[0].split("=", 1)
        c_name = c_name.strip()
        if not c_name:
            continue
        entry: Dict[str, Any] = {"name": c_name, "value": c_val.strip()}
        for attr in segments[1:]:
            if "=" in attr:
                ak, av = attr.split("=", 1)
                ak_l = ak.strip().lower()
                av_s = av.strip()
                if ak_l == "path":
                    entry["path"] = av_s
                elif ak_l == "domain":
                    entry["domain"] = av_s
                elif ak_l == "expires":
                    entry["expires"] = av_s
                elif ak_l == "samesite":
                    entry["sameSite"] = av_s
            else:
                al = attr.lower()
                if al == "httponly":
                    entry["httpOnly"] = True
                elif al == "secure":
                    entry["secure"] = True
        cookies.append(entry)
    return cookies


def _build_post_data(request_body: str, req_pairs: Sequence[Tuple[str, str]]) -> Optional[Dict[str, Any]]:
    if not request_body:
        return None
    content_type = _find_header_ci(req_pairs, "content-type") or "application/octet-stream"
    mime_base = content_type.split(";", 1)[0].strip() or "application/octet-stream"
    post_data: Dict[str, Any] = {
        "mimeType": content_type,
        "text": request_body,
    }
    if mime_base.lower() == "application/x-www-form-urlencoded":
        post_data["params"] = [
            {"name": k, "value": v}
            for k, v in parse_qsl(request_body, keep_blank_values=True)
        ]
    return post_data


def _build_har_content(
    *,
    body_bytes: Optional[bytes] = None,
    body_text: Optional[str] = None,
    body_b64: Optional[str] = None,
    mime_type: str = "",
) -> Dict[str, Any]:
    resolved_mime = (mime_type or "").strip() or "application/octet-stream"
    if body_b64 is not None:
        raw_len = len(body_bytes) if body_bytes is not None else 0
        if raw_len == 0 and body_b64:
            try:
                raw_len = len(base64.b64decode(body_b64, validate=False))
            except Exception:
                raw_len = len(body_b64)
        return {
            "size": raw_len,
            "mimeType": resolved_mime,
            "text": body_b64,
            "encoding": "base64",
        }

    if body_bytes is not None:
        if not body_bytes:
            return {"size": 0, "mimeType": resolved_mime, "text": ""}
        try:
            decoded = body_bytes.decode("utf-8", errors="strict")
            return {
                "size": len(body_bytes),
                "mimeType": resolved_mime,
                "text": decoded,
            }
        except UnicodeDecodeError:
            b64 = base64.b64encode(body_bytes).decode("ascii")
            return {
                "size": len(body_bytes),
                "mimeType": resolved_mime,
                "text": b64,
                "encoding": "base64",
            }

    text_val = body_text or ""
    return {
        "size": len(text_val.encode("utf-8", errors="replace")),
        "mimeType": resolved_mime,
        "text": text_val,
    }


def _build_har_entry(
    *,
    started_date_time: str,
    elapsed_ms: float,
    method: str,
    url: str,
    request_headers: Any,
    request_body: str = "",
    status_code: int = 0,
    status_text: str = "",
    response_headers: Any = None,
    response_body_bytes: Optional[bytes] = None,
    response_body_text: Optional[str] = None,
    response_body_b64: Optional[str] = None,
    mime_type: str = "",
    redirect_url: str = "",
    http_version: str = "HTTP/1.1",
    resp_http_version: str = "HTTP/1.1",
    pageref: Optional[str] = None,
    encoded_data_length: Optional[int] = None,
) -> Dict[str, Any]:
    req_pairs = _normalize_headers_to_pairs(request_headers)
    resp_pairs = _normalize_headers_to_pairs(response_headers or {})
    resolved_mime = (
        mime_type
        or _find_header_ci(resp_pairs, "content-type").split(";", 1)[0].strip()
        or "application/octet-stream"
    )
    content = _build_har_content(
        body_bytes=response_body_bytes,
        body_text=response_body_text,
        body_b64=response_body_b64,
        mime_type=resolved_mime,
    )
    wait_ms = round(max(0.0, float(elapsed_ms or 0.0)), 3)
    req_body_size = len(request_body.encode("utf-8", errors="replace")) if request_body else 0
    resp_body_size = (
        int(encoded_data_length)
        if encoded_data_length is not None and encoded_data_length >= 0
        else int(content.get("size") or 0)
    )

    request_obj: Dict[str, Any] = {
        "method": (method or "GET").upper(),
        "url": str(url or ""),
        "httpVersion": http_version or "HTTP/1.1",
        "cookies": _parse_request_cookies(req_pairs),
        "headers": [{"name": k, "value": v} for k, v in req_pairs],
        "queryString": _parse_query_string(url),
        "headersSize": -1,
        "bodySize": req_body_size,
    }
    post_data = _build_post_data(request_body, req_pairs)
    if post_data is not None:
        request_obj["postData"] = post_data

    response_obj: Dict[str, Any] = {
        "status": int(status_code or 0),
        "statusText": status_text or _default_status_text(int(status_code or 0)),
        "httpVersion": resp_http_version or http_version or "HTTP/1.1",
        "cookies": _parse_set_cookie_headers(resp_pairs),
        "headers": [{"name": k, "value": v} for k, v in resp_pairs],
        "content": content,
        "redirectURL": str(redirect_url or ""),
        "headersSize": -1,
        "bodySize": resp_body_size,
    }

    entry: Dict[str, Any] = {
        "startedDateTime": _normalize_iso_timestamp(started_date_time),
        "time": wait_ms,
        "request": request_obj,
        "response": response_obj,
        "cache": {},
        "timings": {
            "blocked": -1,
            "dns": -1,
            "connect": -1,
            "send": 0,
            "wait": wait_ms,
            "receive": 0,
            "ssl": -1,
        },
    }
    if pageref:
        entry["pageref"] = pageref
    return entry


@dataclass
class _CdpHopRecord:
    request_id: str
    hop_index: int
    method: str = "GET"
    url: str = ""
    request_headers: Dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    start_ts: Optional[float] = None
    started_date_time: str = field(default_factory=_iso_utc_now)
    resource_type: str = ""
    status: int = 0
    status_text: str = ""
    response_headers: Dict[str, str] = field(default_factory=dict)
    mime_type: str = ""
    protocol: str = "HTTP/1.1"
    redirect_url: str = ""
    encoded_data_length: int = -1
    elapsed_ms: float = 0.0
    body_bytes: Optional[bytes] = None
    body_text: Optional[str] = None
    body_b64: Optional[str] = None
    is_redirect: bool = False
    completed: bool = False
    failed: bool = False
    error_text: str = ""


class CdpHarRecorder:
    """
    Records Chrome DevTools Protocol (CDP) `Network.*` events into HAR 1.2 entries.

    Hops are keyed by `(requestId, hop_index)` so multi-hop redirect chains
    (`redirectResponse` on `Network.requestWillBeSent`) preserve every intermediate
    request/response without overwriting earlier hops.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._current_hop: Dict[str, int] = {}
        self._hops: Dict[Tuple[str, int], _CdpHopRecord] = {}
        self._hop_order: List[Tuple[str, int]] = []

    @staticmethod
    def _coerce_headers(raw: Any) -> Dict[str, str]:
        if isinstance(raw, dict):
            return {str(k): "" if v is None else str(v) for k, v in raw.items()}
        if isinstance(raw, list):
            out: Dict[str, str] = {}
            for item in raw:
                if isinstance(item, dict) and item.get("name") is not None:
                    out[str(item["name"])] = str(item.get("value") or "")
            return out
        return {}

    def on_request_will_be_sent(self, params: Dict[str, Any]) -> None:
        if not isinstance(params, dict):
            return
        rid = str(params.get("requestId") or "").strip()
        if not rid:
            return
        req_obj = params.get("request") or {}
        if not isinstance(req_obj, dict):
            req_obj = {}

        ts = params.get("timestamp")
        wall_time = params.get("wallTime")
        redirect_resp = params.get("redirectResponse")
        next_url = str(req_obj.get("url") or "")

        with self._lock:
            if isinstance(redirect_resp, dict) and redirect_resp:
                if rid in self._current_hop:
                    prev_hop = self._current_hop[rid]
                    prev_rec = self._hops.get((rid, prev_hop))
                    if prev_rec is not None:
                        prev_rec.status = int(redirect_resp.get("status") or prev_rec.status or 302)
                        prev_rec.status_text = str(redirect_resp.get("statusText") or _default_status_text(prev_rec.status))
                        prev_rec.response_headers = self._coerce_headers(redirect_resp.get("headers"))
                        prev_rec.mime_type = str(redirect_resp.get("mimeType") or prev_rec.mime_type or "")
                        prev_rec.protocol = str(redirect_resp.get("protocol") or prev_rec.protocol or "HTTP/1.1")
                        prev_rec.redirect_url = next_url
                        if redirect_resp.get("encodedDataLength") is not None:
                            prev_rec.encoded_data_length = int(redirect_resp.get("encodedDataLength") or 0)
                        if ts is not None and prev_rec.start_ts is not None:
                            prev_rec.elapsed_ms = max(0.0, (float(ts) - prev_rec.start_ts) * 1000.0)
                        prev_rec.is_redirect = True
                        prev_rec.completed = True
                    next_hop = prev_hop + 1
                else:
                    # Synthetic hop 0 if redirectResponse arrived without prior requestWillBeSent
                    synth_key = (rid, 0)
                    synth_status = int(redirect_resp.get("status") or 302)
                    self._hops[synth_key] = _CdpHopRecord(
                        request_id=rid,
                        hop_index=0,
                        method=str(req_obj.get("method") or "GET").upper(),
                        url=str(redirect_resp.get("url") or next_url),
                        started_date_time=_epoch_to_iso_utc(wall_time),
                        status=synth_status,
                        status_text=str(redirect_resp.get("statusText") or _default_status_text(synth_status)),
                        response_headers=self._coerce_headers(redirect_resp.get("headers")),
                        mime_type=str(redirect_resp.get("mimeType") or ""),
                        protocol=str(redirect_resp.get("protocol") or "HTTP/1.1"),
                        redirect_url=next_url,
                        encoded_data_length=int(redirect_resp.get("encodedDataLength") or 0),
                        is_redirect=True,
                        completed=True,
                    )
                    self._hop_order.append(synth_key)
                    next_hop = 1
            else:
                next_hop = (self._current_hop[rid] + 1) if rid in self._current_hop else 0

            key = (rid, next_hop)
            self._current_hop[rid] = next_hop
            rec = _CdpHopRecord(
                request_id=rid,
                hop_index=next_hop,
                method=str(req_obj.get("method") or "GET").upper(),
                url=next_url,
                request_headers=self._coerce_headers(req_obj.get("headers")),
                request_body=str(req_obj.get("postData") or ""),
                start_ts=float(ts) if ts is not None else None,
                started_date_time=_epoch_to_iso_utc(wall_time),
                resource_type=str(params.get("type") or ""),
            )
            self._hops[key] = rec
            self._hop_order.append(key)

    def on_response_received(self, params: Dict[str, Any]) -> None:
        if not isinstance(params, dict):
            return
        rid = str(params.get("requestId") or "").strip()
        if not rid:
            return
        resp = params.get("response") or {}
        if not isinstance(resp, dict):
            resp = {}
        ts = params.get("timestamp")

        with self._lock:
            hop = self._current_hop.get(rid)
            if hop is None:
                return
            rec = self._hops.get((rid, hop))
            if rec is None:
                return
            if resp.get("url") and not rec.url:
                rec.url = str(resp["url"])
            rec.status = int(resp.get("status") or rec.status or 0)
            rec.status_text = str(resp.get("statusText") or _default_status_text(rec.status))
            rec.response_headers = self._coerce_headers(resp.get("headers"))
            rec.mime_type = str(resp.get("mimeType") or rec.mime_type or "")
            rec.protocol = str(resp.get("protocol") or rec.protocol or "HTTP/1.1")
            if resp.get("encodedDataLength") is not None:
                rec.encoded_data_length = int(resp.get("encodedDataLength") or 0)
            if ts is not None and rec.start_ts is not None:
                rec.elapsed_ms = max(rec.elapsed_ms, (float(ts) - rec.start_ts) * 1000.0)

    def on_loading_finished(self, params: Dict[str, Any]) -> None:
        if not isinstance(params, dict):
            return
        rid = str(params.get("requestId") or "").strip()
        if not rid:
            return
        ts = params.get("timestamp")
        with self._lock:
            hop = self._current_hop.get(rid)
            if hop is None:
                return
            rec = self._hops.get((rid, hop))
            if rec is None:
                return
            rec.completed = True
            if params.get("encodedDataLength") is not None:
                rec.encoded_data_length = int(params.get("encodedDataLength") or 0)
            if ts is not None and rec.start_ts is not None:
                rec.elapsed_ms = max(rec.elapsed_ms, (float(ts) - rec.start_ts) * 1000.0)

    def on_loading_failed(self, params: Dict[str, Any]) -> None:
        if not isinstance(params, dict):
            return
        rid = str(params.get("requestId") or "").strip()
        if not rid:
            return
        ts = params.get("timestamp")
        with self._lock:
            hop = self._current_hop.get(rid)
            if hop is None:
                return
            rec = self._hops.get((rid, hop))
            if rec is None:
                return
            rec.failed = True
            rec.completed = True
            rec.error_text = str(params.get("errorText") or "")
            if ts is not None and rec.start_ts is not None:
                rec.elapsed_ms = max(rec.elapsed_ms, (float(ts) - rec.start_ts) * 1000.0)

    def attach_response_body(
        self,
        request_id: str,
        body: str,
        base64_encoded: bool = False,
        hop_index: Optional[int] = None,
    ) -> None:
        rid = str(request_id or "").strip()
        if not rid or body is None:
            return
        with self._lock:
            rec: Optional[_CdpHopRecord] = None
            if hop_index is not None:
                rec = self._hops.get((rid, int(hop_index)))
            else:
                # Prefer the latest non-redirect hop for this requestId
                for key in reversed(self._hop_order):
                    if key[0] == rid:
                        cand = self._hops.get(key)
                        if cand is not None and not cand.is_redirect:
                            rec = cand
                            break
                if rec is None and rid in self._current_hop:
                    rec = self._hops.get((rid, self._current_hop[rid]))
            if rec is None:
                return
            if base64_encoded:
                rec.body_b64 = str(body)
                try:
                    rec.body_bytes = base64.b64decode(rec.body_b64, validate=False)
                except Exception:
                    rec.body_bytes = None
            else:
                rec.body_text = str(body)
                rec.body_bytes = rec.body_text.encode("utf-8", errors="replace")

    def body_eligible_request_ids(self) -> List[str]:
        """Returns unique `requestId` values whose latest hop may have a body."""
        eligible: List[str] = []
        seen: set[str] = set()
        with self._lock:
            for rid, hop in self._hop_order:
                rec = self._hops.get((rid, hop))
                if rec is None or rec.is_redirect or rec.failed or not rec.completed:
                    continue
                if rec.status in _NO_BODY_STATUSES or (100 <= rec.status < 200) or (300 <= rec.status < 400):
                    continue
                if rid not in seen:
                    seen.add(rid)
                    eligible.append(rid)
        return eligible

    def to_har_dict(self, page_url: str = "", page_title: str = "") -> Dict[str, Any]:
        with self._lock:
            ordered_recs = [self._hops[k] for k in self._hop_order if k in self._hops]

        entries: List[Dict[str, Any]] = []
        page_id = "page_1" if (page_url or page_title or ordered_recs) else None
        for rec in ordered_recs:
            if not rec.url:
                continue
            has_body = (
                rec.body_b64 is not None
                or rec.body_text is not None
                or rec.body_bytes is not None
            )
            entries.append(
                _build_har_entry(
                    started_date_time=rec.started_date_time,
                    elapsed_ms=rec.elapsed_ms,
                    method=rec.method,
                    url=rec.url,
                    request_headers=rec.request_headers,
                    request_body=rec.request_body,
                    status_code=rec.status,
                    status_text=rec.status_text,
                    response_headers=rec.response_headers,
                    response_body_bytes=rec.body_bytes if has_body else b"",
                    response_body_text=rec.body_text,
                    response_body_b64=rec.body_b64,
                    mime_type=rec.mime_type,
                    redirect_url=rec.redirect_url,
                    http_version=rec.protocol or "HTTP/1.1",
                    resp_http_version=rec.protocol or "HTTP/1.1",
                    pageref=page_id,
                    encoded_data_length=rec.encoded_data_length if rec.encoded_data_length >= 0 else None,
                )
            )

        pages: List[Dict[str, Any]] = []
        if page_id is not None:
            started = entries[0]["startedDateTime"] if entries else _iso_utc_now()
            pages.append(
                {
                    "startedDateTime": started,
                    "id": page_id,
                    "title": page_title or page_url or "RFCHunt CDP Capture",
                    "pageTimings": {"onContentLoad": -1, "onLoad": -1},
                }
            )

        return {
            "log": {
                "version": HAR_VERSION,
                "creator": {"name": HAR_CREATOR_NAME, "version": HAR_CREATOR_VERSION},
                "pages": pages,
                "entries": entries,
            }
        }

    def write_har(
        self,
        output_path: Union[str, Path],
        page_url: str = "",
        page_title: str = "",
    ) -> Path:
        har_doc = self.to_har_dict(page_url=page_url, page_title=page_title)
        return write_har_file(har_doc, output_path)


def exchanges_to_har_dict(
    exchanges: Sequence[Any],
    *,
    page_url: str = "",
    page_title: str = "",
    creator_name: str = HAR_CREATOR_NAME,
    creator_version: str = HAR_CREATOR_VERSION,
) -> Dict[str, Any]:
    """Converts a sequence of `CapturedExchange` objects (or dicts) to a valid HAR 1.2 dict."""
    entries: List[Dict[str, Any]] = []
    page_id = "page_1" if (page_url or page_title or exchanges) else None

    for item in exchanges or []:
        if isinstance(item, dict):
            method = str(item.get("method") or "GET")
            url = str(item.get("url") or "")
            req_hdrs = item.get("request_headers") or {}
            req_body = str(item.get("request_body") or "")
            status_code = int(item.get("status_code") or 0)
            resp_hdrs = item.get("response_headers") or {}
            raw_b = item.get("response_body_bytes")
            if raw_b is None and item.get("response_body_b64"):
                try:
                    raw_b = base64.b64decode(item["response_body_b64"])
                except Exception:
                    raw_b = b""
            resp_bytes = bytes(raw_b or b"")
            captured_at = str(item.get("captured_at") or _iso_utc_now())
            elapsed_ms = float(item.get("elapsed_ms") or 0.0)
        else:
            method = str(getattr(item, "method", "GET") or "GET")
            url = str(getattr(item, "url", "") or "")
            req_hdrs = getattr(item, "request_headers", None) or {}
            req_body = str(getattr(item, "request_body", "") or "")
            status_code = int(getattr(item, "status_code", 0) or 0)
            resp_hdrs = getattr(item, "response_headers", None) or {}
            if hasattr(item, "decoded_response_bytes"):
                resp_bytes = item.decoded_response_bytes()
            else:
                resp_bytes = bytes(getattr(item, "response_body_bytes", b"") or b"")
            captured_at = str(getattr(item, "captured_at", "") or _iso_utc_now())
            elapsed_ms = float(getattr(item, "elapsed_ms", 0.0) or 0.0)

        if not url:
            continue

        resp_pairs = _normalize_headers_to_pairs(resp_hdrs)
        redirect_url = _find_header_ci(resp_pairs, "location") if 300 <= status_code < 400 else ""
        entries.append(
            _build_har_entry(
                started_date_time=captured_at,
                elapsed_ms=elapsed_ms,
                method=method,
                url=url,
                request_headers=req_hdrs,
                request_body=req_body,
                status_code=status_code,
                response_headers=resp_hdrs,
                response_body_bytes=resp_bytes,
                redirect_url=redirect_url,
                pageref=page_id,
            )
        )

    pages: List[Dict[str, Any]] = []
    if page_id is not None:
        started = entries[0]["startedDateTime"] if entries else _iso_utc_now()
        pages.append(
            {
                "startedDateTime": started,
                "id": page_id,
                "title": page_title or page_url or "RFCHunt Traffic Capture",
                "pageTimings": {"onContentLoad": -1, "onLoad": -1},
            }
        )

    return {
        "log": {
            "version": HAR_VERSION,
            "creator": {"name": str(creator_name or HAR_CREATOR_NAME), "version": str(creator_version or HAR_CREATOR_VERSION)},
            "pages": pages,
            "entries": entries,
        }
    }


def validate_har_structure(har_doc: Any) -> Tuple[bool, str]:
    """Validates that `har_doc` conforms to the core HAR 1.2 schema invariants."""
    if not isinstance(har_doc, dict):
        return False, "HAR root must be a JSON object."
    log = har_doc.get("log")
    if not isinstance(log, dict):
        return False, "HAR document must contain a 'log' object."
    if log.get("version") != HAR_VERSION:
        return False, f"HAR log.version must be '{HAR_VERSION}', got {log.get('version')!r}."
    creator = log.get("creator")
    if creator is not None:
        if not isinstance(creator, dict) or not isinstance(creator.get("name"), str) or not creator.get("name"):
            return False, "HAR log.creator must be an object with a non-empty 'name'."
    entries = log.get("entries")
    if not isinstance(entries, list):
        return False, "HAR log.entries must be a list."

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            return False, f"HAR entry[{idx}] must be an object."
        if not isinstance(entry.get("startedDateTime"), str) or not entry["startedDateTime"].strip():
            return False, f"HAR entry[{idx}].startedDateTime must be a non-empty string."
        if not isinstance(entry.get("time"), (int, float)):
            return False, f"HAR entry[{idx}].time must be numeric."
        req = entry.get("request")
        if not isinstance(req, dict):
            return False, f"HAR entry[{idx}].request must be an object."
        if not isinstance(req.get("method"), str) or not req["method"].strip():
            return False, f"HAR entry[{idx}].request.method must be a non-empty string."
        if not isinstance(req.get("url"), str) or not req["url"].strip():
            return False, f"HAR entry[{idx}].request.url must be a non-empty string."
        if not isinstance(req.get("headers"), list):
            return False, f"HAR entry[{idx}].request.headers must be a list."
        resp = entry.get("response")
        if not isinstance(resp, dict):
            return False, f"HAR entry[{idx}].response must be an object."
        if not isinstance(resp.get("status"), int):
            return False, f"HAR entry[{idx}].response.status must be an integer."
        if not isinstance(resp.get("headers"), list):
            return False, f"HAR entry[{idx}].response.headers must be a list."
        if not isinstance(resp.get("content"), dict):
            return False, f"HAR entry[{idx}].response.content must be an object."
        if not isinstance(entry.get("cache"), dict):
            return False, f"HAR entry[{idx}].cache must be an object."
        if not isinstance(entry.get("timings"), dict):
            return False, f"HAR entry[{idx}].timings must be an object."

    return True, "ok"


def write_har_file(har_doc: Dict[str, Any], output_path: Union[str, Path]) -> Path:
    """
    Validates `har_doc` and writes UTF-8 JSON to `output_path`.
    Enforces `ExecutionPolicy` `ActionType.FILE_WRITE` inside the repository root
    and temp directories, while permitting explicit user output paths safely.
    """
    ok, reason = validate_har_structure(har_doc)
    if not ok:
        raise ValueError(f"Invalid HAR 1.2 document: {reason}")

    raw_path = os.fspath(output_path)
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("HAR output_path must be a non-empty path string.")

    from engine.execution_policy import (
        ActionType,
        ExecutionPolicy,
        ScannerTask,
        StructuredIntentProposal,
        _validate_canonical_path_syntax,
    )
    from engine.replicator_shield import DEFAULT_MAX_SINGLE_WRITE_BYTES, is_model_weight_path

    syntax_err = _validate_canonical_path_syntax(raw_path, allow_trailing_slash=False)
    if syntax_err is not None:
        raise PermissionError(f"HAR file write blocked: {syntax_err} ('{raw_path}').")

    if is_model_weight_path(raw_path):
        raise PermissionError(f"HAR file write blocked: model weight path forbidden ('{raw_path}').")

    payload_text = json.dumps(har_doc, indent=2, ensure_ascii=False)
    payload_bytes = payload_text.encode("utf-8")
    if len(payload_bytes) > DEFAULT_MAX_SINGLE_WRITE_BYTES:
        raise PermissionError(
            f"HAR file write blocked: size {len(payload_bytes)} bytes exceeds {DEFAULT_MAX_SINGLE_WRITE_BYTES} bytes."
        )

    out_path = Path(raw_path)
    resolved_out = out_path.resolve()
    rfchunt_root = Path(__file__).resolve().parent.parent
    temp_root = Path(tempfile.gettempdir()).resolve()

    if resolved_out.is_relative_to(rfchunt_root) or resolved_out.is_relative_to(temp_root):
        ExecutionPolicy.get_instance().validate_intent(
            StructuredIntentProposal(
                task=ScannerTask.HAR_HUNTER,
                action_type=ActionType.FILE_WRITE,
                file_path=raw_path,
                rationale="Write HAR 1.2 capture archive",
                metadata={"write_bytes": len(payload_bytes)},
            )
        )
    else:
        resolved_norm = str(resolved_out).replace("\\", "/").lower().rstrip("/")
        for crit in _SYSTEM_OS_PREFIXES_POSIX + _SYSTEM_OS_PREFIXES_WIN:
            if resolved_norm == crit or resolved_norm.startswith(crit + "/"):
                raise PermissionError(f"HAR file write blocked into critical OS directory: '{raw_path}'.")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(payload_text, encoding="utf-8")
    return out_path
