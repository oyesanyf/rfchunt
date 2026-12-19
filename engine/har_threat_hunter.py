"""
HAR Threat Hunter (`engine/har_threat_hunter.py`)
===============================================

Threat-hunts captured or supplied HAR 1.2 archives through four coordinated stages:
  (a) Deterministic HAR security detectors (secrets, cookies, CORS, headers/cache,
      cleartext auth transport, SSRF parameters, exposed privileged/debug/source-map endpoints)
  (b) Module 21 (`morluto/rea`) static surface & bundle analysis on HAR JS/HTML/source-map
      response payloads via `ReaIntegrator.analyze_in_memory_artifacts`
  (c) Optional layered-redacted LLM-assisted correlation (strictly capped to
      `evidence_lane="LLM_HEURISTIC"`, `independent_oracles=[]`, `epistemic_status="UNRESOLVED"`)
  (d) Lossless `ScanAccuracyGate` evaluation (`dropped_count == 0`) & URL-safe JSON/SARIF 2.1.0 reports
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from engine.advisory_exporter import redact_sensitive_headers
from engine.ensemble_orchestrator import redact_secret_value
from engine.epistemic_state import (
    EpistemicStatus,
    attach_epistemic_metadata,
    enrich_sarif_result_epistemic,
)
from engine.execution_policy import (
    ActionType,
    ExecutionPolicy,
    ScannerTask,
    StructuredIntentProposal,
    _validate_canonical_path_syntax,
    sanitize_for_llm_prompt,
)
from engine.program_eligibility_db import is_host_in_scope
from engine.rea_integrator import MAX_STATIC_BUNDLE_BYTES, ReaIntegrator
from engine.replicator_shield import DEFAULT_MAX_SINGLE_WRITE_BYTES, is_model_weight_path
from engine.safe_network_validator import is_explicit_loopback_host
from engine.scan_accuracy_gate import ScanAccuracyGate

logger = logging.getLogger("rfchunt.har_threat_hunter")

HAR_HUNTER_SCANNER_NAME = "HarThreatHunter"

_PLACEHOLDER_MARKERS: Tuple[str, ...] = (
    "EXAMPLE",
    "DUMMY",
    "FAKE",
    "PLACEHOLDER",
    "YOUR_KEY",
    "YOUR_TOKEN",
    "TEST_KEY",
    "CHANGEME",
    "REPLACE_ME",
    "XXXX",
)

_BINARY_MIME_PREFIXES: Tuple[str, ...] = (
    "image/",
    "font/",
    "audio/",
    "video/",
)
_BINARY_MIME_EXACT: Set[str] = {
    "application/octet-stream",
    "application/wasm",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-protobuf",
}

_SENSITIVE_QUERY_PARAM_NAMES: Set[str] = {
    "access_token",
    "token",
    "jwt",
    "id_token",
    "refresh_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "sig",
    "signature",
    "auth",
    "auth_token",
}

_QUERY_SECRET_FINDING_PARAM_NAMES: Set[str] = {
    "access_token",
    "token",
    "jwt",
    "id_token",
    "api_key",
    "apikey",
    "secret",
    "auth_token",
}

_CLEARTEXT_AUTH_HEADERS: Set[str] = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "cookie",
}

_SSRF_PARAM_NAMES: Set[str] = {
    "url",
    "uri",
    "target",
    "dest",
    "destination",
    "redirect",
    "redirect_uri",
    "callback",
    "callback_url",
    "webhook",
    "webhook_url",
    "fetch",
    "proxy",
}

_STANDARD_BENIGN_RESPONSE_HEADERS: Set[str] = {
    "date",
    "server",
    "content-type",
    "content-length",
    "cache-control",
    "pragma",
    "expires",
    "etag",
    "last-modified",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "vary",
    "accept-ranges",
    "content-encoding",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "strict-transport-security",
    "referrer-policy",
    "permissions-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
}

_SYSTEM_OS_PREFIXES_POSIX: Tuple[str, ...] = (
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
_SYSTEM_OS_PREFIXES_WIN: Tuple[str, ...] = (
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
)

# Secret regexes
_JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_BEARER_RX = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{8,})")
_BASIC_RX = re.compile(r"(?i)\bBasic\s+([A-Za-z0-9+/=]{6,})")
_PEM_BLOCK_RX = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END [^-]+-----"
)
_PEM_HEADER_RX = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")

_SECRET_PATTERNS: Tuple[Tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "HAR-SECRET-ANTHROPIC",
        "Exposed Anthropic API Key in HTTP Traffic",
        "CRITICAL",
        re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{24,})\b"),
    ),
    (
        "HAR-SECRET-OPENAI",
        "Exposed OpenAI API Key in HTTP Traffic",
        "CRITICAL",
        re.compile(r"\b(sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{24,})\b"),
    ),
    (
        "HAR-SECRET-GITHUB",
        "Exposed GitHub Token in HTTP Traffic",
        "CRITICAL",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{30,})\b"),
    ),
    (
        "HAR-SECRET-AWS",
        "Exposed AWS Access Key ID in HTTP Traffic",
        "HIGH",
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    ),
    (
        "HAR-SECRET-GOOGLE",
        "Exposed Google API Key in HTTP Traffic",
        "HIGH",
        re.compile(r"\b(AIzaSy[A-Za-z0-9_-]{33})\b"),
    ),
    (
        "HAR-SECRET-SLACK",
        "Exposed Slack Token in HTTP Traffic",
        "HIGH",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,48})\b"),
    ),
    (
        "HAR-SECRET-PRIVATE-KEY",
        "Exposed Private Key Material in HTTP Traffic",
        "CRITICAL",
        _PEM_HEADER_RX,
    ),
)

_RESPONSE_SECRET_ASSIGN_RX = re.compile(
    r"""(?i)(?:["']?(?:client_secret|api_key|apikey|secret_key|private_key|service_token|internal_api_key|admin_token|jwt_secret|auth_secret|access_secret|signing_key|db_password|password)["']?\s*[:=]\s*["'])([A-Za-z0-9._~+/=-]{8,160})["']"""
)

_SCRUB_SECRET_KEY_ALTERNATION = (
    r"authorization|proxy-authorization|x-api-key|api_key|apikey|"
    r"client_secret|secret_key|private_key|refresh_token|access_token|"
    r"id_token|session_token|jwt_secret|auth_secret|access_secret|"
    r"signing_key|service_token|internal_api_key|admin_token|"
    r"db_password|password|passwd|token|secret|set-cookie|cookie|bearer"
)

_DOUBLE_QUOTED_SECRET_ASSIGN_SCRUB_RX = re.compile(
    rf"""(?i)(["']?(?:{_SCRUB_SECRET_KEY_ALTERNATION})["']?\s*[:=]\s*")([^"\r\n]{{4,}})(")"""
)

_SINGLE_QUOTED_SECRET_ASSIGN_SCRUB_RX = re.compile(
    rf"""(?i)(["']?(?:{_SCRUB_SECRET_KEY_ALTERNATION})["']?\s*[:=]\s*')([^'\r\n]{{4,}})(')"""
)

_INLINE_SECRET_ASSIGN_SCRUB_RX = re.compile(
    rf"""(?i)(["']?(?:{_SCRUB_SECRET_KEY_ALTERNATION})["']?\s*[:=]\s*)([^\s"'&,}};]{{4,}})"""
)

_SENSITIVE_JSON_KEYS: Set[str] = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api_key",
    "apikey",
    "client_secret",
    "secret_key",
    "private_key",
    "refresh_token",
    "access_token",
    "id_token",
    "session_token",
    "jwt_secret",
    "auth_secret",
    "access_secret",
    "signing_key",
    "service_token",
    "internal_api_key",
    "admin_token",
    "db_password",
    "password",
    "passwd",
    "token",
    "secret",
    "cookie",
    "set-cookie",
    "bearer",
}

_COOKIE_HEADER_LINE_RX = re.compile(r"(?im)^(cookie|set-cookie)\s*:\s*(.+)$")


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _make_finding_id(rule_id: str, target: str, entry_idx: int, extra: str = "") -> str:
    digest = hashlib.sha256(
        f"{rule_id}|{target}|{entry_idx}|{extra}".encode("utf-8", errors="replace")
    ).hexdigest()[:12]
    return f"{rule_id}-{digest}"


def _is_placeholder_secret(val: str) -> bool:
    s = str(val or "").strip()
    if not s or len(s) < 6:
        return True
    up = s.upper()
    if "<REDACTED" in up or up == "REDACTED":
        return True
    if any(marker in up for marker in _PLACEHOLDER_MARKERS):
        return True
    if len(set(s)) <= 2:
        return True
    return False


def _is_sensitive_json_key(key: str) -> bool:
    kl = str(key or "").strip().lower()
    if not kl:
        return False
    if kl in _SENSITIVE_JSON_KEYS:
        return True
    return any(
        tok in kl
        for tok in (
            "secret",
            "token",
            "password",
            "passwd",
            "api_key",
            "apikey",
            "private_key",
            "authorization",
            "x-api-key",
            "cookie",
            "bearer",
            "signing_key",
        )
    )


def _scrub_json_structure(obj: Any, *, depth: int = 0) -> Any:
    if depth > 12:
        return obj
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            k_str = str(k)
            if _is_sensitive_json_key(k_str):
                if isinstance(v, str):
                    cleaned[k_str] = v if ("(sha256:" in v or "<REDACTED" in v) else (redact_secret_value(v) or "<REDACTED>")
                elif isinstance(v, (dict, list)):
                    cleaned[k_str] = _scrub_json_structure(v, depth=depth + 1)
                elif v is None:
                    cleaned[k_str] = None
                else:
                    cleaned[k_str] = "<REDACTED>"
            else:
                cleaned[k_str] = _scrub_json_structure(v, depth=depth + 1)
        return cleaned
    if isinstance(obj, list):
        return [_scrub_json_structure(item, depth=depth + 1) for item in obj]
    if isinstance(obj, str):
        return _scrub_secrets(obj)
    return obj


def _scrub_secrets(text: str) -> str:
    """Applies layered inline credential/token scrubbing using `redact_secret_value`."""
    if not text:
        return ""
    out = str(text)
    stripped = out.strip()
    if stripped.startswith(("{", "[")) and len(stripped) <= 200_000:
        try:
            parsed_json = json.loads(stripped)
            if isinstance(parsed_json, (dict, list)):
                out = json.dumps(_scrub_json_structure(parsed_json), ensure_ascii=False)
        except Exception:
            pass

    out = _PEM_BLOCK_RX.sub("<REDACTED_PRIVATE_KEY>", out)
    out = _PEM_HEADER_RX.sub("<REDACTED_PRIVATE_KEY>", out)
    out = _JWT_RX.sub(lambda m: redact_secret_value(m.group(0)), out)
    out = _BEARER_RX.sub(
        lambda m: m.group(0)
        if ("(sha256:" in m.group(1) or "<REDACTED" in m.group(1))
        else f"Bearer {redact_secret_value(m.group(1))}",
        out,
    )
    out = _BASIC_RX.sub(
        lambda m: m.group(0)
        if ("(sha256:" in m.group(1) or "<REDACTED" in m.group(1))
        else f"Basic {redact_secret_value(m.group(1))}",
        out,
    )
    for _, _, _, rx in _SECRET_PATTERNS[:-1]:  # all non-PEM provider keys
        out = rx.sub(lambda m: redact_secret_value(m.group(1)), out)

    def _scrub_cookie_line(m: re.Match[str]) -> str:
        hdr_name = m.group(1)
        raw_val = m.group(2)
        parts: List[str] = []
        for seg in raw_val.split(";"):
            s = seg.strip()
            if "=" in s:
                ck, cv = s.split("=", 1)
                ck_l = ck.strip().lower()
                if ck_l in ("path", "domain", "expires", "max-age", "samesite"):
                    parts.append(s)
                else:
                    cv_s = cv.strip()
                    red_cv = cv_s if ("(sha256:" in cv_s or "<REDACTED" in cv_s) else (redact_secret_value(cv_s) or "<REDACTED>")
                    parts.append(f"{ck.strip()}={red_cv}")
            elif s:
                parts.append(s)
        return f"{hdr_name}: {'; '.join(parts)}"

    def _scrub_quoted(m: re.Match[str]) -> str:
        val = m.group(2)
        if "(sha256:" in val or "<REDACTED" in val:
            return m.group(0)
        return f"{m.group(1)}{redact_secret_value(val) or '<REDACTED>'}{m.group(3)}"

    def _scrub_unquoted(m: re.Match[str]) -> str:
        val = m.group(2)
        if "(sha256:" in val or "<REDACTED" in val:
            return m.group(0)
        return f"{m.group(1)}{redact_secret_value(val) or '<REDACTED>'}"

    out = _COOKIE_HEADER_LINE_RX.sub(_scrub_cookie_line, out)
    out = _DOUBLE_QUOTED_SECRET_ASSIGN_SCRUB_RX.sub(_scrub_quoted, out)
    out = _SINGLE_QUOTED_SECRET_ASSIGN_SCRUB_RX.sub(_scrub_quoted, out)
    out = _INLINE_SECRET_ASSIGN_SCRUB_RX.sub(_scrub_unquoted, out)
    return out


def _redact_url_query_secrets(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
    except ValueError:
        return _scrub_secrets(raw)

    netloc = parsed.netloc
    if "@" in netloc:
        netloc = "<REDACTED>@" + netloc.rsplit("@", 1)[1]

    if not parsed.query:
        clean_path = _scrub_secrets(parsed.path)
        return urlunparse((parsed.scheme, netloc, clean_path, parsed.params, "", ""))

    redacted_pairs: List[Tuple[str, str]] = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        kl = k.strip().lower()
        if (
            kl in _SENSITIVE_QUERY_PARAM_NAMES
            or "token" in kl
            or "secret" in kl
            or "password" in kl
            or _JWT_RX.search(v)
            or _BEARER_RX.search(v)
        ):
            redacted_pairs.append((k, redact_secret_value(v) or "<REDACTED>"))
        else:
            redacted_pairs.append((k, _scrub_secrets(v)))
    new_query = urlencode(redacted_pairs)
    return urlunparse((parsed.scheme, netloc, _scrub_secrets(parsed.path), parsed.params, new_query, ""))


def _normalize_header_pairs(raw_headers: Any) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    if isinstance(raw_headers, list):
        for h in raw_headers:
            if isinstance(h, dict) and h.get("name") is not None:
                pairs.append((str(h["name"]), "" if h.get("value") is None else str(h["value"])))
            elif isinstance(h, (tuple, list)) and len(h) >= 2:
                pairs.append((str(h[0]), "" if h[1] is None else str(h[1])))
    elif isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            pairs.append((str(k), "" if v is None else str(v)))
    return pairs


def _headers_ci_map(pairs: Sequence[Tuple[str, str]]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for k, v in pairs:
        kl = k.strip().lower()
        if kl:
            out.setdefault(kl, []).append(v)
    return out


def _first_header(ci_map: Dict[str, List[str]], name: str) -> str:
    vals = ci_map.get(name.lower())
    return vals[0] if vals else ""


def _redact_har_headers_list(pairs: Sequence[Tuple[str, str]]) -> List[Dict[str, str]]:
    """Applies `redact_sensitive_headers` across multi-valued HAR header lists."""
    out: List[Dict[str, str]] = []
    for k, v in pairs:
        red = redact_sensitive_headers({k: v})
        rv = red.get(k, v)
        if rv == v:
            rv = _scrub_secrets(v)
        out.append({"name": k, "value": rv})
    return out


def _redact_har_cookies_list(cookies: Any) -> List[Dict[str, Any]]:
    if not isinstance(cookies, list):
        return []
    out: List[Dict[str, Any]] = []
    for c in cookies:
        if not isinstance(c, dict):
            continue
        item = dict(c)
        if "value" in item:
            val_s = str(item.get("value") or "")
            item["value"] = redact_secret_value(val_s) or "<REDACTED>"
        out.append(item)
    return out


def redact_har_for_llm(
    har_doc: Dict[str, Any],
    findings: Sequence[Dict[str, Any]] = (),
    max_entries: int = 25,
) -> Dict[str, Any]:
    """
    Produces a strictly secret-scrubbed, prompt-injection-quarantined HAR summary
    before any data is sent to a local or remote LLM (or mocked LLM callable).
    """
    log = har_doc.get("log") if isinstance(har_doc, dict) else {}
    raw_entries = log.get("entries") if isinstance(log, dict) else []
    if not isinstance(raw_entries, list):
        raw_entries = []

    capped = max(1, _safe_int(max_entries, 25))
    redacted_entries: List[Dict[str, Any]] = []
    for entry in raw_entries[:capped]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        req_pairs = _normalize_header_pairs(req.get("headers"))
        resp_pairs = _normalize_header_pairs(resp.get("headers"))

        raw_url = str(req.get("url") or "")
        safe_url = _redact_url_query_secrets(raw_url)

        post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
        req_body_raw = str(post_data.get("text") or "")
        req_body_scrubbed = _scrub_secrets(req_body_raw)
        req_body_quarantined = (
            sanitize_for_llm_prompt(req_body_scrubbed, max_chars=800)
            if req_body_scrubbed
            else ""
        )

        content_obj = resp.get("content") if isinstance(resp.get("content"), dict) else {}
        resp_mime = str(content_obj.get("mimeType") or "").split(";", 1)[0].strip().lower()
        resp_text, is_bin = _decode_har_response_body(content_obj, resp_mime)
        resp_body_quarantined = ""
        if resp_text and not is_bin:
            resp_body_quarantined = sanitize_for_llm_prompt(
                _scrub_secrets(resp_text[:8000]),
                max_chars=800,
            )

        redacted_entries.append(
            {
                "startedDateTime": str(entry.get("startedDateTime") or ""),
                "request": {
                    "method": str(req.get("method") or "GET").upper(),
                    "url": safe_url,
                    "headers": _redact_har_headers_list(req_pairs),
                    "cookies": _redact_har_cookies_list(req.get("cookies")),
                    "postData_preview": req_body_quarantined,
                },
                "response": {
                    "status": _safe_int(resp.get("status"), 0),
                    "mimeType": resp_mime,
                    "headers": _redact_har_headers_list(resp_pairs),
                    "cookies": _redact_har_cookies_list(resp.get("cookies")),
                    "body_preview": resp_body_quarantined,
                },
            }
        )

    findings_summary: List[Dict[str, Any]] = []
    for f in (findings or [])[:50]:
        if not isinstance(f, dict):
            continue
        findings_summary.append(
            {
                "finding_id": str(f.get("finding_id") or ""),
                "rule_id": str(f.get("rule_id") or ""),
                "title": _scrub_secrets(str(f.get("title") or "")),
                "severity": str(f.get("severity") or "MEDIUM"),
                "cwe": str(f.get("cwe") or ""),
                "url": _redact_url_query_secrets(str(f.get("url") or f.get("file_path") or "")),
                "evidence": _scrub_secrets(str(f.get("evidence") or f.get("description") or ""))[:300],
            }
        )

    return {
        "redacted": True,
        "entry_count_total": len(raw_entries),
        "entry_count_included": len(redacted_entries),
        "entries": redacted_entries,
        "findings_summary": findings_summary,
    }


def _decode_har_response_body(
    content_obj: Dict[str, Any],
    mime_type: str,
) -> Tuple[Optional[str], bool]:
    """
    Decodes a HAR `response.content` block into text when inspectable.
    Returns `(text_or_none, is_binary)`.
    """
    mime_l = (mime_type or "").split(";", 1)[0].strip().lower()
    if any(mime_l.startswith(p) for p in _BINARY_MIME_PREFIXES) or mime_l in _BINARY_MIME_EXACT:
        return None, True

    raw_text = content_obj.get("text")
    if raw_text is None:
        return "", False

    encoding = str(content_obj.get("encoding") or "").strip().lower()
    if encoding == "base64":
        try:
            raw_bytes = base64.b64decode(str(raw_text), validate=False)
        except Exception:
            return None, True
        if len(raw_bytes) > MAX_STATIC_BUNDLE_BYTES:
            raw_bytes = raw_bytes[:MAX_STATIC_BUNDLE_BYTES]
        if b"\x00" in raw_bytes[:4096]:
            return None, True
        # Reject predominantly binary blobs that were served with ambiguous MIME
        sample = raw_bytes[:4096]
        if sample:
            non_printable = sum(1 for b in sample if b < 9 or (13 < b < 32) or b == 127)
            if non_printable / len(sample) > 0.10:
                return None, True
        try:
            return raw_bytes.decode("utf-8", errors="strict"), False
        except UnicodeDecodeError:
            return raw_bytes.decode("utf-8", errors="replace"), False

    text_str = str(raw_text)
    if "\x00" in text_str[:4096]:
        return None, True
    if len(text_str) > MAX_STATIC_BUNDLE_BYTES:
        text_str = text_str[:MAX_STATIC_BUNDLE_BYTES]
    return text_str, False


def _is_same_origin(origin_url: str, target_url: str) -> bool:
    try:
        po = urlparse(origin_url)
        pt = urlparse(target_url)
    except ValueError:
        return False
    so = (po.scheme or "").lower()
    st = (pt.scheme or "").lower()
    ho = (po.hostname or "").lower().rstrip(".")
    ht = (pt.hostname or "").lower().rstrip(".")
    if not so or not st or not ho or not ht:
        return False
    port_o = po.port or (443 if so == "https" else (80 if so == "http" else None))
    port_t = pt.port or (443 if st == "https" else (80 if st == "http" else None))
    return (so, ho, port_o) == (st, ht, port_t)


def _parse_set_cookie_items(set_cookie_values: Sequence[str], resp_cookies: Any) -> List[Dict[str, Any]]:
    """Combines `Set-Cookie` headers and HAR `response.cookies` without duplicating cookie names."""
    merged: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []

    for raw_hdr in set_cookie_values:
        # Handle potential newline-folded Set-Cookie headers
        for line in str(raw_hdr or "").splitlines():
            segs = [s.strip() for s in line.split(";") if s.strip()]
            if not segs or "=" not in segs[0]:
                continue
            c_name, c_val = segs[0].split("=", 1)
            c_name = c_name.strip()
            if not c_name:
                continue
            key = c_name.lower()
            http_only = False
            secure = False
            same_site = ""
            for attr in segs[1:]:
                if "=" in attr:
                    ak, av = attr.split("=", 1)
                    if ak.strip().lower() == "samesite":
                        same_site = av.strip()
                else:
                    al = attr.lower()
                    if al == "httponly":
                        http_only = True
                    elif al == "secure":
                        secure = True
            if key not in merged:
                order.append(key)
                merged[key] = {
                    "name": c_name,
                    "value": c_val.strip(),
                    "httpOnly": http_only,
                    "secure": secure,
                    "sameSite": same_site,
                }
            else:
                merged[key]["value"] = c_val.strip() or merged[key]["value"]
                merged[key]["httpOnly"] = merged[key]["httpOnly"] or http_only
                merged[key]["secure"] = merged[key]["secure"] or secure
                merged[key]["sameSite"] = same_site or merged[key]["sameSite"]

    if isinstance(resp_cookies, list):
        for rc in resp_cookies:
            if not isinstance(rc, dict):
                continue
            c_name = str(rc.get("name") or "").strip()
            if not c_name:
                continue
            key = c_name.lower()
            c_val = str(rc.get("value") or "").strip()
            http_only = bool(rc.get("httpOnly", False))
            secure = bool(rc.get("secure", False))
            same_site = str(rc.get("sameSite") or "").strip()
            if key not in merged:
                order.append(key)
                merged[key] = {
                    "name": c_name,
                    "value": c_val,
                    "httpOnly": http_only,
                    "secure": secure,
                    "sameSite": same_site,
                }
            else:
                if c_val and not merged[key]["value"]:
                    merged[key]["value"] = c_val
                merged[key]["httpOnly"] = merged[key]["httpOnly"] or http_only
                merged[key]["secure"] = merged[key]["secure"] or secure
                if same_site and not merged[key]["sameSite"]:
                    merged[key]["sameSite"] = same_site

    return [merged[k] for k in order]


def _is_ssrf_target_literal(raw_val: str) -> bool:
    val_s = str(raw_val or "").strip()
    if not val_s:
        return False
    val_l = val_s.lower()
    if val_l.startswith(("file://", "gopher://", "dict://")):
        return True

    candidate = val_s
    if "://" not in val_l:
        if val_l in ("169.254.169.254", "metadata.google.internal", "metadata.goog"):
            return True
        return False

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host in ("169.254.169.254", "metadata.google.internal", "metadata.goog", "0.0.0.0"):
        return True
    if is_explicit_loopback_host(host):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _extract_ssrf_params(req: Dict[str, Any], parsed_url: Any) -> List[Tuple[str, str]]:
    params: List[Tuple[str, str]] = []
    if parsed_url.query:
        params.extend(parse_qsl(parsed_url.query, keep_blank_values=True))
    elif isinstance(req.get("queryString"), list):
        for q in req["queryString"]:
            if isinstance(q, dict) and q.get("name") is not None:
                params.append((str(q["name"]), str(q.get("value") or "")))

    post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
    if isinstance(post_data.get("params"), list):
        for p in post_data["params"]:
            if isinstance(p, dict) and p.get("name") is not None:
                params.append((str(p["name"]), str(p.get("value") or "")))

    pd_mime = str(post_data.get("mimeType") or "").lower()
    pd_text = str(post_data.get("text") or "")
    if pd_text:
        if "x-www-form-urlencoded" in pd_mime and not post_data.get("params"):
            params.extend(parse_qsl(pd_text, keep_blank_values=True))
        elif "json" in pd_mime:
            try:
                obj = json.loads(pd_text)
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if isinstance(v, str):
                            params.append((str(k), v))
                        elif isinstance(v, dict):
                            for k2, v2 in v.items():
                                if isinstance(v2, str):
                                    params.append((str(k2), v2))
            except Exception:
                pass
    return params


def _has_sensitive_auth_response_context(url_path: str, mime_type: str, resp_text: str) -> bool:
    if any(tok in url_path for tok in ("/auth", "/login", "/token", "/session", "/oauth")):
        return True
    if "json" in mime_type and resp_text:
        low = resp_text[:4000].lower()
        if any(
            k in low
            for k in (
                '"access_token"',
                '"refresh_token"',
                '"id_token"',
                '"session_id"',
                '"api_key"',
                '"jwt"',
            )
        ):
            return True
    return False


_OBSERVED_HAR_PROMOTABLE_EXACT_RULES: Set[str] = {
    "HAR-CORS-CREDS-REFLECT",
    "HAR-CORS-REFLECTED-ORIGIN",
    "HAR-CACHE-SENSITIVE",
    "HAR-AUTH-CLEARTEXT",
}


def classify_observed_har_runtime_evidence(
    finding: Mapping[str, Any],
    *,
    program: str = "",
    in_scope_verified: bool = False,
) -> Dict[str, Any]:
    """
    Strictly promotes deterministic HAR findings that represent directly observed
    live HTTP response/transport violations on a verified in-scope non-generic target
    into `PROVEN_RUNTIME` (`poe_level=3`) with a sanitized HTTP transcript.
    """
    out: Dict[str, Any] = dict(finding)
    prog_clean = str(program or "").strip()
    if not prog_clean or prog_clean.lower() == "generic" or not in_scope_verified:
        return out

    lane = str(out.get("evidence_lane") or "").strip().upper()
    if lane in ("LLM_HEURISTIC", "SPECULATIVE_HYPOTHESIS") or out.get("llm_only") is True:
        return out

    scanner_low = str(out.get("scanner") or "").strip().lower()
    if any(tok in scanner_low for tok in ("fusion", "arbiter", "promptsmuggler", "llm")):
        return out

    rule_id = str(out.get("rule_id") or "").strip().upper()
    if not rule_id:
        return out
    if (
        rule_id == "HAR-SSRF-PARAM"
        or rule_id.startswith("HAR-HEADER-")
        or rule_id.startswith("HAR-COOKIE-")
        or rule_id.startswith("HAR-ENDPOINT-")
    ):
        return out

    is_secret_rule = rule_id.startswith("HAR-SECRET-") and rule_id != "HAR-SECRET-QUERY"
    if not (is_secret_rule or rule_id in _OBSERVED_HAR_PROMOTABLE_EXACT_RULES):
        return out

    if rule_id in ("HAR-CORS-CREDS-REFLECT", "HAR-CORS-REFLECTED-ORIGIN"):
        if out.get("authenticated_endpoint") is False:
            return out

    if is_secret_rule:
        resp_surf = str(out.get("response_surface") or "").strip().lower()
        if resp_surf and resp_surf != "response_body":
            return out
        ev_low = str(out.get("evidence") or "").strip().lower()
        if not resp_surf and (
            ev_low.startswith("request_url:")
            or ev_low.startswith("request_body:")
            or ev_low.startswith("query param ")
        ):
            return out

    req_method = str(out.get("request_method") or out.get("method") or "").strip().upper()
    raw_url = str(out.get("url") or "").strip()
    safe_url = _redact_url_query_secrets(raw_url)
    status_code = _safe_int(
        out.get("status_code") if out.get("status_code") is not None else out.get("http_status"),
        0,
    )
    proof_src = str(
        out.get("poc_transcript")
        or out.get("observed_http_transcript")
        or out.get("http_transcript")
        or out.get("transcript")
        or out.get("evidence")
        or ""
    ).strip()

    if not req_method or not safe_url.lower().startswith(("http://", "https://")) or status_code < 100 or not proof_src:
        return out

    sanitized_proof = _scrub_secrets(proof_src)
    if not sanitized_proof:
        return out

    if (
        sanitized_proof.upper().startswith(f"{req_method} ")
        and f"HTTP {status_code}" in sanitized_proof
    ):
        transcript = sanitized_proof
    else:
        transcript = _scrub_secrets(f"{req_method} {safe_url}\nHTTP {status_code}\n{sanitized_proof}")

    out["url"] = safe_url
    out["request_method"] = req_method
    out["status_code"] = status_code
    if out.get("evidence") is not None:
        out["evidence"] = _scrub_secrets(str(out.get("evidence") or ""))
    if out.get("description") is not None:
        out["description"] = _scrub_secrets(str(out.get("description") or ""))
    out["poe_level"] = 3
    out["epistemic_status"] = EpistemicStatus.PROVEN_RUNTIME.value
    out["evidence_lane"] = "VERIFIED_EXPLOIT"
    out["poc_verified"] = True
    out["poc_verified_runtime"] = True
    out["runtime_poe_verified"] = True
    out["has_independent_runtime_oracle"] = True
    out["verification_backend"] = "observed_har_live_transcript"
    out["independent_oracles"] = [
        "observed_har_live_transcript",
        "deterministic_har_detector",
        "runtime_http_traffic_bound",
    ]
    out["poc_transcript"] = transcript
    out["program"] = prog_clean
    out["in_scope_verified"] = True

    if rule_id in ("HAR-CORS-CREDS-REFLECT", "HAR-CORS-REFLECTED-ORIGIN"):
        t_src = "HTTP request header Origin"
        t_mech = "CORS origin reflection with credentials (CWE-942)"
        t_sink = "HTTP response Access-Control-Allow-Origin + Access-Control-Allow-Credentials: true"
    elif is_secret_rule:
        t_src = "HTTP request to exposed endpoint"
        t_mech = "Sensitive credential exposed in live HTTP response body (CWE-798)"
        t_sink = "HTTP response body secret exposure"
    elif rule_id == "HAR-CACHE-SENSITIVE":
        t_src = "HTTP request with authentication credentials"
        t_mech = "Sensitive authenticated response cached publicly via Cache-Control: public (CWE-524)"
        t_sink = "HTTP response header Cache-Control: public"
    else:  # HAR-AUTH-CLEARTEXT
        t_src = "HTTP request header carrying credentials"
        t_mech = "Authentication credentials transmitted over cleartext HTTP (CWE-319)"
        t_sink = "Cleartext http:// request transport"

    out.setdefault(
        "taint_slice",
        {
            "source": t_src,
            "mechanism": t_mech,
            "sink": t_sink,
            "reachable": True,
            "hardcoded_constant_only": False,
        },
    )
    out.setdefault("attacker_entry_point", t_src)
    out.setdefault("trust_boundary", "HTTP client-server trust boundary")
    out.setdefault("vulnerable_mechanism", t_mech)
    out.setdefault("sink_expression", t_sink)
    return out


class HarThreatHunter:
    """
    Orchestrates deterministic HAR security checks, Module 21 REA payload analysis,
    optional secret-redacted LLM correlation, lossless `ScanAccuracyGate` evaluation,
    and URL-safe JSON + SARIF 2.1.0 report generation.
    """

    def __init__(
        self,
        *,
        db: Optional[Any] = None,
        reports_dir: Union[str, Path] = "reports",
        scan_profile: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
        enable_rea: bool = True,
        enable_llm: bool = False,
        force_ollama: bool = False,
        llm_analyzer_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> None:
        self.db = db
        self.reports_dir = Path(reports_dir) if reports_dir else Path("reports")
        self.scan_profile = scan_profile
        self.program_meta = program_meta
        self.policy_text = policy_text or ""
        self.enable_rea = bool(enable_rea)
        self.enable_llm = bool(enable_llm)
        self.force_ollama = bool(force_ollama)
        self.llm_analyzer_fn = llm_analyzer_fn

    def analyze_har(
        self,
        har_path: Union[str, Path],
        *,
        write_reports: bool = True,
        program: str = "",
        in_scope_hosts: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        raw_p = os.fspath(har_path)
        syntax_err = _validate_canonical_path_syntax(raw_p, allow_trailing_slash=False)
        if syntax_err is not None:
            raise PermissionError(f"Unsafe HAR path rejected: {syntax_err} ('{raw_p}')")
        p = Path(raw_p)
        if not p.is_file():
            raise FileNotFoundError(f"HAR file not found: '{p}'")
        try:
            har_doc = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid HAR JSON in '{p}': {exc}") from exc
        return self.analyze_har_dict(
            har_doc,
            source_label=str(p),
            write_reports=write_reports,
            program=program,
            in_scope_hosts=in_scope_hosts,
        )

    def analyze_har_dict(
        self,
        har_doc: Dict[str, Any],
        *,
        source_label: str = "memory.har",
        write_reports: bool = True,
        program: str = "",
        in_scope_hosts: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        if not isinstance(har_doc, dict) or not isinstance(har_doc.get("log"), dict):
            raise ValueError("HAR document must be a JSON object containing a 'log' object.")
        log = har_doc["log"]
        entries = log.get("entries")
        if not isinstance(entries, list):
            raise ValueError("HAR document 'log.entries' must be a list.")

        # Stage (a): Deterministic HAR Security Detectors + Passive Information-Theory Analyzer
        det_findings = self._run_deterministic_har_detectors(entries, source_label=source_label)
        info_theory_findings: List[Dict[str, Any]] = []
        try:
            from engine.quant_bounty_economics import analyze_har_information_theory

            info_theory_findings = analyze_har_information_theory(entries, source_label=source_label)
        except Exception as exc:
            logger.debug("HAR information-theory analyzer skipped: %s", exc)
        if info_theory_findings:
            det_findings = list(det_findings) + list(info_theory_findings)

        # Stage (b): Module 21 REA on HAR Payloads
        rea_findings: List[Dict[str, Any]] = []
        discovered_endpoints: List[Dict[str, Any]] = []
        ai_sinks: List[Dict[str, Any]] = []
        ipc_channels: List[Dict[str, Any]] = []
        rea_summary: Dict[str, Any] = {"status": "disabled"}

        if self.enable_rea:
            rea_artifacts = self._extract_rea_artifacts(entries)
            if rea_artifacts:
                rea = ReaIntegrator(db=self.db, reports_dir=self.reports_dir)
                rea_res = rea.analyze_in_memory_artifacts(
                    rea_artifacts,
                    target_label=source_label,
                    write_reports=False,
                )
                discovered_endpoints = list(rea_res.discovered_endpoints)
                ai_sinks = list(rea_res.ai_sinks)
                ipc_channels = list(rea_res.ipc_channels)
                rea_summary = {
                    "status": rea_res.status,
                    "artifacts_inspected": len(rea_artifacts),
                    "total_endpoints": len(discovered_endpoints),
                    "total_ai_sinks": len(ai_sinks),
                    "total_ipc_channels": len(ipc_channels),
                    "total_findings": len(rea_res.findings),
                    "limitations": list(rea_res.limitations),
                }
                for rf in rea_res.findings:
                    f_dict = rf.to_dict()
                    f_dict["scanner"] = "Module-21-REA"
                    f_dict["url"] = (
                        rf.file_path
                        if str(rf.file_path).lower().startswith(("http://", "https://"))
                        else ""
                    )
                    f_dict["method"] = rf.http_method or "GET"
                    f_dict["description"] = rf.evidence
                    f_dict["remediation"] = (
                        "Remove sensitive client-side secrets/routes/source maps from public bundles "
                        "and enforce server-side authorization."
                    )
                    f_dict["evidence_lane"] = "DETERMINISTIC_STATIC"
                    f_dict["independent_oracles"] = ["deterministic_static"]
                    f_dict["poe_level"] = 2
                    rea_findings.append(f_dict)
            else:
                rea_summary = {"status": "skipped_no_js_artifacts", "artifacts_inspected": 0}

        # Stage (c): Optional Redacted LLM-Assisted Correlation
        pre_llm_findings = det_findings + rea_findings
        llm_findings, llm_analysis = self._run_optional_llm_correlation(
            har_doc,
            pre_llm_findings,
            source_label=source_label,
        )

        # Stage (c2): Defensive PHI/PII Impact Amplification & Zero-Leakage Scrubbing
        combined_pre_gate: List[Dict[str, Any]] = list(det_findings + rea_findings + llm_findings)
        phi_amplification: Dict[str, Any] = {
            "amplified_count": 0,
            "zero_leakage_verified": True,
            "backend": "none",
        }
        try:
            from engine.phi_scanner import PhiScanner

            amp_fn = getattr(PhiScanner, "amplify_authz_or_har_impact", None)
            if callable(amp_fn) and combined_pre_gate:
                try:
                    amp_res = amp_fn(combined_pre_gate, scan_profile=self.scan_profile or "general")
                except TypeError:
                    amp_res = PhiScanner(enable_ml=False, enable_presidio=False).amplify_authz_or_har_impact(
                        combined_pre_gate,
                        scan_profile=self.scan_profile or "general",
                    )
                if isinstance(amp_res, dict) and isinstance(amp_res.get("findings"), list):
                    combined_pre_gate = list(amp_res["findings"])
                    phi_amplification = {
                        "amplified_count": _safe_int(amp_res.get("amplified_count"), 0),
                        "zero_leakage_verified": bool(amp_res.get("zero_leakage_verified", True)),
                        "quarantine_proofs": list(amp_res.get("quarantine_proofs") or []),
                        "backend": "PhiScanner.amplify_authz_or_har_impact",
                    }
        except Exception as exc:
            logger.debug("Defensive PhiScanner amplification skipped: %s", exc)

        # Stage (d): Observed HAR Live Transcript Promotion + Epistemic Metadata + Lossless ScanAccuracyGate
        prog_clean = str(program or "").strip()
        scope_hosts_list = [str(h).strip() for h in (in_scope_hosts or ()) if str(h or "").strip()]
        if prog_clean and prog_clean.lower() != "generic" and scope_hosts_list:
            promoted_pre_gate: List[Dict[str, Any]] = []
            for item in combined_pre_gate:
                f_url = str(item.get("url") or "").strip()
                try:
                    f_host = (urlparse(f_url).hostname or "").strip().lower().rstrip(".")
                except ValueError:
                    f_host = ""
                in_scope_ok, _ = (
                    is_host_in_scope(f_host, scope_hosts_list)
                    if f_host
                    else (False, "missing_host")
                )
                if in_scope_ok:
                    promoted_pre_gate.append(
                        classify_observed_har_runtime_evidence(
                            item,
                            program=prog_clean,
                            in_scope_verified=True,
                        )
                    )
                else:
                    promoted_pre_gate.append(item)
            combined_pre_gate = promoted_pre_gate

        raw_findings: List[Dict[str, Any]] = [
            attach_epistemic_metadata(dict(item))
            for item in combined_pre_gate
        ]

        gate_out = ScanAccuracyGate.apply_to_findings(
            raw_findings,
            program_meta=self.program_meta,
            policy_text=self.policy_text,
            scan_profile=self.scan_profile,
        )
        gated_findings: List[Dict[str, Any]] = gate_out["findings"]
        gate_summary: Dict[str, Any] = gate_out["summary"]

        accounting_proof = {
            "input_count": len(raw_findings),
            "output_count": len(gated_findings),
            "dropped_count": _safe_int(gate_summary.get("dropped_count"), 0),
            "scan_profile": gate_summary.get("scan_profile"),
            "hackerone_gates_applied": bool(gate_summary.get("hackerone_gates_applied")),
            "tier_counts": dict(gate_summary.get("tier_counts") or {}),
        }

        result_payload: Dict[str, Any] = {
            "status": "completed",
            "source": source_label,
            "har_version": str(log.get("version") or "1.2"),
            "entries_analyzed": len(entries),
            "total_findings": len(gated_findings),
            "deterministic_findings_count": len(det_findings),
            "info_theory_findings_count": len(info_theory_findings),
            "rea_findings_count": len(rea_findings),
            "llm_findings_count": len(llm_findings),
            "findings": gated_findings,
            "discovered_endpoints": discovered_endpoints,
            "ai_sinks": ai_sinks,
            "ipc_channels": ipc_channels,
            "rea_summary": rea_summary,
            "llm_analysis": llm_analysis,
            "phi_amplification": phi_amplification,
            "scan_profile": gate_summary.get("scan_profile"),
            "dropped_count": accounting_proof["dropped_count"],
            "accounting_proof": accounting_proof,
            "gate_summary": gate_summary,
            "formal_papers_audit": gate_summary.get("formal_papers_audit") or {},
            "axiom_dependencies": list(gate_summary.get("axiom_dependencies") or []),
            "report_files": {},
        }

        if write_reports:
            result_payload["report_files"] = self._write_reports(
                result_payload,
                gated_findings,
                source_label=source_label,
            )

        return result_payload

    def _make_har_finding(
        self,
        *,
        rule_id: str,
        title: str,
        severity: str,
        cwe: str,
        entry_url: str,
        method: str,
        entry_idx: int,
        description: str,
        evidence: str,
        remediation: str,
        capability_class: str,
        source_label: str,
        extra_key: str = "",
        status_code: int = 0,
        observed_http_transcript: str = "",
        extra_fields: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        safe_url = _redact_url_query_secrets(entry_url)
        target_loc = safe_url or source_label
        finding: Dict[str, Any] = {
            "finding_id": _make_finding_id(rule_id, target_loc, entry_idx, extra_key or title),
            "rule_id": rule_id,
            "title": title,
            "severity": severity,
            "cwe": cwe,
            "file_path": target_loc,
            "line_number": 1,
            "url": safe_url,
            "method": method,
            "request_method": method,
            "description": description,
            "evidence": evidence,
            "remediation": remediation,
            "scanner": HAR_HUNTER_SCANNER_NAME,
            "evidence_lane": "DETERMINISTIC_STATIC",
            "independent_oracles": ["deterministic_static"],
            "poe_level": 2,
            "capability_class": capability_class,
            "entry_index": entry_idx,
        }
        if status_code > 0:
            finding["status_code"] = int(status_code)
        if observed_http_transcript:
            finding["observed_http_transcript"] = _scrub_secrets(observed_http_transcript)
        if extra_fields:
            finding.update(extra_fields)
        return finding

    def _run_deterministic_har_detectors(
        self,
        entries: Sequence[Any],
        *,
        source_label: str,
    ) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        seen_keys: Set[Tuple[str, int, str]] = set()

        def _add(f: Dict[str, Any], dedupe_tag: str = "") -> None:
            k = (str(f["rule_id"]), _safe_int(f["entry_index"], 0), dedupe_tag or str(f["evidence"]))
            if k not in seen_keys:
                seen_keys.add(k)
                findings.append(f)

        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
            resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}

            entry_url = str(req.get("url") or "").strip()
            safe_entry_url = _redact_url_query_secrets(entry_url)
            method = str(req.get("method") or "GET").strip().upper()
            try:
                parsed = urlparse(entry_url)
            except ValueError:
                parsed = urlparse("")
            scheme = (parsed.scheme or "").lower()
            hostname = (parsed.hostname or "").strip().lower().rstrip(".")
            url_path = (parsed.path or "/").lower()

            req_pairs = _normalize_header_pairs(req.get("headers"))
            resp_pairs = _normalize_header_pairs(resp.get("headers"))
            req_ci = _headers_ci_map(req_pairs)
            resp_ci = _headers_ci_map(resp_pairs)

            status = _safe_int(resp.get("status"), 0)
            content_obj = resp.get("content") if isinstance(resp.get("content"), dict) else {}
            mime_type = (
                str(content_obj.get("mimeType") or _first_header(resp_ci, "content-type") or "")
                .split(";", 1)[0]
                .strip()
                .lower()
            )
            resp_text, is_binary = _decode_har_response_body(content_obj, mime_type)

            post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
            req_body = str(post_data.get("text") or "")

            # ------------------------------------------------------------------
            # 1. HAR-SECRET-* (CWE-798)
            # ------------------------------------------------------------------
            # 1a. Query string Bearer / JWT / secret params
            q_pairs: List[Tuple[str, str]] = []
            if parsed.query:
                q_pairs.extend(parse_qsl(parsed.query, keep_blank_values=True))
            elif isinstance(req.get("queryString"), list):
                for q in req["queryString"]:
                    if isinstance(q, dict) and q.get("name") is not None:
                        q_pairs.append((str(q["name"]), str(q.get("value") or "")))

            for qk, qv in q_pairs:
                qk_l = qk.strip().lower()
                qv_s = qv.strip()
                if not qv_s or _is_placeholder_secret(qv_s):
                    continue
                is_jwt = bool(_JWT_RX.fullmatch(qv_s))
                is_bearer = bool(_BEARER_RX.match(qv_s))
                if (qk_l in _QUERY_SECRET_FINDING_PARAM_NAMES and len(qv_s) >= 8) or is_jwt or is_bearer:
                    masked = redact_secret_value(qv_s)
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-SECRET-QUERY",
                            title=f"Secret or Token Exposed in URL Query Parameter ('{qk}')",
                            severity="HIGH",
                            cwe="CWE-798",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description=f"Query parameter '{qk}' carries credential/token material ({masked}) in URL.",
                            evidence=f"query param {qk}={masked}",
                            remediation="Move tokens out of URL query strings into Authorization headers or secure HttpOnly cookies.",
                            capability_class="AUTH_SECRET",
                            source_label=source_label,
                            extra_key=f"query:{qk}:{masked}",
                        ),
                        dedupe_tag=f"query:{qk}:{masked}",
                    )

            # 1b. Provider secret & private-key patterns across URL, request body, non-standard headers, and response text
            inspect_surfaces: List[Tuple[str, str]] = []
            if entry_url:
                inspect_surfaces.append(("request_url", entry_url))
            if req_body:
                inspect_surfaces.append(("request_body", req_body))
            for hk, hv in resp_pairs:
                if hk.strip().lower() not in _STANDARD_BENIGN_RESPONSE_HEADERS and hv:
                    inspect_surfaces.append((f"response_header:{hk}", hv))
            if resp_text and not is_binary:
                inspect_surfaces.append(("response_body", resp_text))

            matched_secret_masks: Set[str] = set()
            for surf_name, surf_text in inspect_surfaces:
                for rule_id, title, sev, rx in _SECRET_PATTERNS:
                    for m in rx.finditer(surf_text):
                        raw_secret = m.group(1) if m.lastindex else m.group(0)
                        if _is_placeholder_secret(raw_secret):
                            continue
                        masked = redact_secret_value(raw_secret)
                        matched_secret_masks.add(masked)
                        _add(
                            self._make_har_finding(
                                rule_id=rule_id,
                                title=title,
                                severity=sev,
                                cwe="CWE-798",
                                entry_url=entry_url,
                                method=method,
                                entry_idx=idx,
                                description=f"Detected exposed credential ({masked}) in {surf_name}.",
                                evidence=f"{surf_name}: {masked}",
                                remediation="Revoke the exposed credential immediately and remove it from HTTP payloads/bundles.",
                                capability_class="AUTH_SECRET",
                                source_label=source_label,
                                extra_key=f"{surf_name}:{masked}",
                                status_code=status,
                                observed_http_transcript=(
                                    f"{method} {safe_entry_url}\nHTTP {status}\n{surf_name}: {masked}"
                                    if surf_name == "response_body"
                                    else ""
                                ),
                                extra_fields={"response_surface": surf_name},
                            ),
                            dedupe_tag=masked,
                        )

            # 1c. JS/JSON secret assignments in response bodies
            if resp_text and not is_binary and (
                "json" in mime_type
                or "javascript" in mime_type
                or "ecmascript" in mime_type
                or "html" in mime_type
                or url_path.endswith((".js", ".mjs", ".cjs", ".ts", ".json", ".map"))
            ):
                for m in _RESPONSE_SECRET_ASSIGN_RX.finditer(resp_text):
                    raw_secret = m.group(1)
                    if _is_placeholder_secret(raw_secret):
                        continue
                    masked = redact_secret_value(raw_secret)
                    if masked in matched_secret_masks:
                        continue
                    matched_secret_masks.add(masked)
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-SECRET-ASSIGN",
                            title="Hardcoded Secret Assignment in HTTP Response Body",
                            severity="HIGH",
                            cwe="CWE-798",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description=f"Response body assigns hardcoded secret material ({masked}).",
                            evidence=f"response_body secret assignment: {masked}",
                            remediation="Remove hardcoded secrets from client-facing JSON/JS responses.",
                            capability_class="AUTH_SECRET",
                            source_label=source_label,
                            extra_key=f"assign:{masked}",
                            status_code=status,
                            observed_http_transcript=(
                                f"{method} {safe_entry_url}\nHTTP {status}\nresponse_body secret assignment: {masked}"
                            ),
                            extra_fields={"response_surface": "response_body"},
                        ),
                        dedupe_tag=masked,
                    )

            # ------------------------------------------------------------------
            # 2. HAR-COOKIE-* (CWE-1004, CWE-614, CWE-1275)
            # ------------------------------------------------------------------
            cookies_parsed = _parse_set_cookie_items(
                resp_ci.get("set-cookie", []),
                resp.get("cookies"),
            )
            for ck in cookies_parsed:
                c_val = str(ck.get("value") or "").strip()
                if not c_val or c_val.lower() in ("deleted", "expired", '""', "''"):
                    continue
                c_name = ck["name"]
                if not ck.get("httpOnly"):
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-COOKIE-HTTPONLY",
                            title=f"Cookie '{c_name}' Missing HttpOnly Flag",
                            severity="MEDIUM",
                            cwe="CWE-1004",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description=f"Response sets non-empty cookie '{c_name}' without the HttpOnly attribute.",
                            evidence=f"Set-Cookie '{c_name}' missing HttpOnly",
                            remediation=f"Add the `HttpOnly` attribute to cookie '{c_name}'.",
                            capability_class="AUTH_BOUNDARY",
                            source_label=source_label,
                            extra_key=f"cookie:{c_name}:httponly",
                        ),
                        dedupe_tag=f"cookie:{c_name}:httponly",
                    )
                if not ck.get("secure"):
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-COOKIE-SECURE",
                            title=f"Cookie '{c_name}' Missing Secure Flag",
                            severity="MEDIUM",
                            cwe="CWE-614",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description=f"Response sets non-empty cookie '{c_name}' without the Secure attribute.",
                            evidence=f"Set-Cookie '{c_name}' missing Secure",
                            remediation=f"Add the `Secure` attribute to cookie '{c_name}' and serve over HTTPS.",
                            capability_class="TRANSPORT_SECURITY",
                            source_label=source_label,
                            extra_key=f"cookie:{c_name}:secure",
                        ),
                        dedupe_tag=f"cookie:{c_name}:secure",
                    )
                if str(ck.get("sameSite") or "").strip().lower() == "none" and not ck.get("secure"):
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-COOKIE-SAMESITE",
                            title=f"Cookie '{c_name}' Sets SameSite=None Without Secure",
                            severity="MEDIUM",
                            cwe="CWE-1275",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description=f"Cookie '{c_name}' specifies `SameSite=None` without `Secure`.",
                            evidence=f"Set-Cookie '{c_name}' has SameSite=None without Secure",
                            remediation=f"Pair `SameSite=None` with `Secure`, or use `SameSite=Lax`/`Strict`.",
                            capability_class="AUTH_BOUNDARY",
                            source_label=source_label,
                            extra_key=f"cookie:{c_name}:samesite",
                        ),
                        dedupe_tag=f"cookie:{c_name}:samesite",
                    )

            # ------------------------------------------------------------------
            # 3. HAR-CORS-* (CWE-942)
            # ------------------------------------------------------------------
            acao = _first_header(resp_ci, "access-control-allow-origin").strip()
            acac = _first_header(resp_ci, "access-control-allow-credentials").strip().lower()
            req_origin = _first_header(req_ci, "origin").strip()
            if acac == "true" and acao == "*":
                _add(
                    self._make_har_finding(
                        rule_id="HAR-CORS-WILDCARD-CREDS",
                        title="CORS Wildcard Origin Paired with Allow-Credentials: true",
                        severity="HIGH",
                        cwe="CWE-942",
                        entry_url=entry_url,
                        method=method,
                        entry_idx=idx,
                        description="Response returns `Access-Control-Allow-Origin: *` alongside `Access-Control-Allow-Credentials: true`.",
                        evidence="Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true",
                        remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                        capability_class="AUTH_BOUNDARY",
                        source_label=source_label,
                        extra_key="cors:wildcard",
                    ),
                    dedupe_tag="cors:wildcard",
                )
            elif acac == "true" and acao and req_origin:
                if acao.lower() == req_origin.lower() and not _is_same_origin(req_origin, entry_url):
                    has_cors_auth = any(
                        bool(_first_header(req_ci, h).strip())
                        for h in ("cookie", "authorization", "proxy-authorization", "x-api-key")
                    )
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-CORS-REFLECTED-ORIGIN",
                            title="CORS Reflects Cross-Origin Request Origin with Credentials",
                            severity="HIGH",
                            cwe="CWE-942",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description=(
                                f"Response reflects cross-origin `Origin: {req_origin}` in "
                                f"`Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true`."
                            ),
                            evidence=f"Reflected Origin '{req_origin}' with Access-Control-Allow-Credentials: true",
                            remediation="Validate Origin against a strict server-side origin allowlist before setting ACAO/ACAC.",
                            capability_class="AUTH_BOUNDARY",
                            source_label=source_label,
                            extra_key=f"cors:reflected:{req_origin}",
                            status_code=status,
                            observed_http_transcript=(
                                f"{method} {safe_entry_url}\nOrigin: {req_origin}\nHTTP {status}\n"
                                f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}"
                            ),
                            extra_fields={"authenticated_endpoint": has_cors_auth},
                        ),
                        dedupe_tag=f"cors:reflected:{req_origin}",
                    )

            # ------------------------------------------------------------------
            # 4. HAR-HEADER-* (CWE-693) & HAR-CACHE-* (CWE-524)
            # ------------------------------------------------------------------
            if status == 200 and "text/html" in mime_type:
                if not _first_header(resp_ci, "content-security-policy").strip():
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-HEADER-CSP",
                            title="HTML Response Missing Content-Security-Policy Header",
                            severity="LOW",
                            cwe="CWE-693",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description="200 OK text/html response omits `Content-Security-Policy`.",
                            evidence=f"HTTP 200 text/html on {safe_entry_url} missing Content-Security-Policy",
                            remediation="Set a strict `Content-Security-Policy` header on all HTML responses.",
                            capability_class="HEADER_HARDENING",
                            source_label=source_label,
                            extra_key="header:csp",
                        ),
                        dedupe_tag="header:csp",
                    )
                xcto = _first_header(resp_ci, "x-content-type-options").strip().lower()
                if "nosniff" not in xcto:
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-HEADER-NOSNIFF",
                            title="HTML Response Missing X-Content-Type-Options: nosniff",
                            severity="LOW",
                            cwe="CWE-693",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description="200 OK text/html response omits `X-Content-Type-Options: nosniff`.",
                            evidence=f"HTTP 200 text/html on {safe_entry_url} missing X-Content-Type-Options: nosniff",
                            remediation="Send `X-Content-Type-Options: nosniff` on all HTTP responses.",
                            capability_class="HEADER_HARDENING",
                            source_label=source_label,
                            extra_key="header:nosniff",
                        ),
                        dedupe_tag="header:nosniff",
                    )

            if status == 200:
                cc_raw = _first_header(resp_ci, "cache-control")
                cc_tokens = {t.strip().lower() for t in cc_raw.split(",") if t.strip()}
                if "public" in cc_tokens and "no-store" not in cc_tokens:
                    has_auth_req = any(
                        bool(_first_header(req_ci, h).strip())
                        for h in ("authorization", "proxy-authorization", "x-api-key")
                    )
                    if has_auth_req or _has_sensitive_auth_response_context(
                        url_path, mime_type, resp_text or ""
                    ):
                        _add(
                            self._make_har_finding(
                                rule_id="HAR-CACHE-SENSITIVE",
                                title="Sensitive Authenticated/Token Response Marked Cache-Control: public",
                                severity="MEDIUM",
                                cwe="CWE-524",
                                entry_url=entry_url,
                                method=method,
                                entry_idx=idx,
                                description="Sensitive 200 OK response allows shared caching via `Cache-Control: public`.",
                                evidence=f"Cache-Control: {cc_raw} on sensitive response ({safe_entry_url})",
                                remediation="Set `Cache-Control: no-store, private` on authenticated and token-bearing responses.",
                                capability_class="CACHE_EXPOSURE",
                                source_label=source_label,
                                extra_key="cache:public",
                                status_code=status,
                                observed_http_transcript=(
                                    f"{method} {safe_entry_url}\nHTTP {status}\nCache-Control: {cc_raw}"
                                ),
                            ),
                            dedupe_tag="cache:public",
                        )

            # ------------------------------------------------------------------
            # 5. HAR-AUTH-CLEARTEXT (CWE-319)
            # ------------------------------------------------------------------
            if scheme == "http" and hostname and not is_explicit_loopback_host(hostname):
                present_auth_hdrs = [
                    k
                    for k, _ in req_pairs
                    if k.strip().lower() in _CLEARTEXT_AUTH_HEADERS
                ]
                if present_auth_hdrs:
                    uniq_hdrs = sorted({h for h in present_auth_hdrs}, key=str.lower)
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-AUTH-CLEARTEXT",
                            title="Authentication Credentials Transmitted Over Cleartext HTTP",
                            severity="HIGH",
                            cwe="CWE-319",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description=(
                                f"Cleartext `http://` request to non-loopback host '{hostname}' "
                                f"carries sensitive header(s): {', '.join(uniq_hdrs)}."
                            ),
                            evidence=f"Cleartext http://{hostname} request with header(s): {', '.join(uniq_hdrs)}",
                            remediation="Enforce HTTPS (TLS) and HSTS for all authenticated requests.",
                            capability_class="TRANSPORT_SECURITY",
                            source_label=source_label,
                            extra_key=f"cleartext:{hostname}",
                            status_code=status,
                            observed_http_transcript=(
                                f"{method} {safe_entry_url}\nHeaders: {', '.join(uniq_hdrs)}\nHTTP {status}"
                            ),
                        ),
                        dedupe_tag=f"cleartext:{hostname}",
                    )

            # ------------------------------------------------------------------
            # 6. HAR-SSRF-PARAM (CWE-918)
            # ------------------------------------------------------------------
            for p_name, p_val in _extract_ssrf_params(req, parsed):
                if p_name.strip().lower() in _SSRF_PARAM_NAMES and _is_ssrf_target_literal(p_val):
                    safe_p_val = _scrub_secrets(p_val)[:160]
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-SSRF-PARAM",
                            title=f"SSRF Target Indicator in Parameter '{p_name}'",
                            severity="HIGH",
                            cwe="CWE-918",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description=(
                                f"URL-valued parameter '{p_name}' targets internal/metadata/local scheme '{safe_p_val}'."
                            ),
                            evidence=f"param {p_name}={safe_p_val}",
                            remediation="Validate outbound URL parameters against an explicit domain/IP allowlist and block metadata/RFC1918/non-HTTP(S) schemes.",
                            capability_class="SSRF",
                            source_label=source_label,
                            extra_key=f"ssrf:{p_name}:{safe_p_val}",
                        ),
                        dedupe_tag=f"ssrf:{p_name}:{safe_p_val}",
                    )

            # ------------------------------------------------------------------
            # 7. HAR-ENDPOINT-EXPOSED (CWE-200)
            # ------------------------------------------------------------------
            if status == 200:
                if url_path.endswith(".map"):
                    _add(
                        self._make_har_finding(
                            rule_id="HAR-ENDPOINT-EXPOSED",
                            title="Production JavaScript Source Map Exposed (200 OK)",
                            severity="LOW",
                            cwe="CWE-200",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description=f"HTTP 200 OK returned source map asset at '{parsed.path}'.",
                            evidence=f"HTTP 200 {safe_entry_url}",
                            remediation="Restrict or omit `.map` source maps from public production endpoints.",
                            capability_class="INFO_DISCLOSURE",
                            source_label=source_label,
                            extra_key=f"endpoint:map:{url_path}",
                        ),
                        dedupe_tag=f"endpoint:map:{url_path}",
                    )
                else:
                    is_priv = (
                        any(seg in url_path for seg in ("/internal/", "/admin/", "/debug/", "/.env", "/.git/"))
                        or url_path in ("/internal", "/admin", "/debug", "/actuator", "/.env", "/.git")
                        or url_path.startswith(("/internal/", "/admin/", "/debug/", "/actuator/"))
                        or (
                            "/graphql" in url_path
                            and (
                                "__schema" in req_body
                                or "__type" in req_body
                                or "__schema" in parsed.query
                                or '"__schema"' in (resp_text or "")[:4000]
                            )
                        )
                    )
                    if is_priv:
                        _add(
                            self._make_har_finding(
                                rule_id="HAR-ENDPOINT-EXPOSED",
                                title=f"Sensitive or Privileged Endpoint Returned 200 OK ({parsed.path})",
                                severity="MEDIUM",
                                cwe="CWE-200",
                                entry_url=entry_url,
                                method=method,
                                entry_idx=idx,
                                description=f"Observed HTTP 200 OK response on sensitive path '{parsed.path}'.",
                                evidence=f"HTTP 200 {method} {safe_entry_url}",
                                remediation="Disable debug/introspection/dotfile endpoints in production and enforce authentication on admin/internal paths.",
                                capability_class="AUTH_BOUNDARY",
                                source_label=source_label,
                                extra_key=f"endpoint:priv:{url_path}",
                            ),
                            dedupe_tag=f"endpoint:priv:{url_path}",
                        )

            # ------------------------------------------------------------------
            # 8. HAR-PHI-EXPOSURE (CWE-359) — Zero-Leakage HIPAA PHI/PII Check
            # ------------------------------------------------------------------
            if 200 <= status < 300 and resp_text and not is_binary and len(resp_text) <= 250_000:
                try:
                    from engine.phi_scanner import PresidioGlinerPiiZeroGuard

                    phi_guard = PresidioGlinerPiiZeroGuard(enable_ml=False, enable_presidio=False)
                    phi_entities = phi_guard.detect_entities(resp_text)
                    high_signal_phi = [
                        e for e in phi_entities
                        if e.entity_type in ("SSN", "MRN", "NPI", "MBI", "PAN", "DEA", "PATIENT_NAME", "DOB", "ICD10")
                    ]
                    if high_signal_phi:
                        scrubbed_phi, phi_proof = phi_guard.scrub_and_prove(resp_text[:1200], entities=high_signal_phi)
                        etypes = sorted({e.entity_type for e in high_signal_phi})
                        has_crit = any(e.entity_type in ("SSN", "MRN", "PAN", "MBI") for e in high_signal_phi) or len(high_signal_phi) >= 2
                        phi_f = self._make_har_finding(
                            rule_id="HAR-PHI-EXPOSURE",
                            title=f"Unredacted HIPAA PHI/PII ({', '.join(etypes[:4])}) Exposed in HTTP Response",
                            severity="CRITICAL" if has_crit else "HIGH",
                            cwe="CWE-359",
                            entry_url=entry_url,
                            method=method,
                            entry_idx=idx,
                            description=(
                                f"HTTP {status} response on `{safe_entry_url}` contained validated HIPAA PHI/PII "
                                f"({', '.join(etypes)}), zero-knowledge redacted to commitments."
                            ),
                            evidence=_scrub_secrets(scrubbed_phi)[:240],
                            remediation="Enforce server-side authorization and field-level PHI redaction before returning API payloads.",
                            capability_class="PHI_EXPOSURE",
                            source_label=source_label,
                            extra_key=f"phi:{','.join(etypes)}",
                        )
                        phi_f["phi_entity_types"] = etypes
                        phi_f["zk_commitments"] = [e.zk_commitment for e in high_signal_phi[:10]]
                        phi_f["zero_leakage_verified"] = phi_proof.zero_leakage_verified
                        _add(phi_f, dedupe_tag=f"phi:{','.join(etypes)}")
                except Exception:
                    pass

        return findings

    def _extract_rea_artifacts(self, entries: Sequence[Any]) -> List[Dict[str, Any]]:
        artifacts: List[Dict[str, Any]] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
            resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
            entry_url = str(req.get("url") or "").strip()
            if not entry_url:
                continue
            try:
                parsed = urlparse(entry_url)
            except ValueError:
                continue
            url_path = (parsed.path or "").lower()
            host_hint = (parsed.hostname or "").strip().lower().rstrip(".")
            scheme = (parsed.scheme or "").lower()
            port_hint = parsed.port or (443 if scheme == "https" else (80 if scheme == "http" else None))

            resp_pairs = _normalize_header_pairs(resp.get("headers"))
            resp_ci = _headers_ci_map(resp_pairs)
            content_obj = resp.get("content") if isinstance(resp.get("content"), dict) else {}
            mime_type = (
                str(content_obj.get("mimeType") or _first_header(resp_ci, "content-type") or "")
                .split(";", 1)[0]
                .strip()
                .lower()
            )

            text_payload, is_binary = _decode_har_response_body(content_obj, mime_type)
            if is_binary or not text_payload or not text_payload.strip():
                continue

            is_js_ext = url_path.endswith((".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"))
            is_map_ext = url_path.endswith(".map")
            is_html_ext = url_path.endswith((".html", ".htm"))
            is_js_mime = any(tok in mime_type for tok in ("javascript", "ecmascript", "typescript"))
            is_html_mime = "text/html" in mime_type
            is_json_smap = (
                "json" in mime_type
                and '"sources"' in text_payload
                and ('"mappings"' in text_payload or '"sourcescontent"' in text_payload.lower())
            )

            if not (is_js_ext or is_map_ext or is_html_ext or is_js_mime or is_html_mime or is_json_smap):
                continue

            if is_map_ext or is_json_smap:
                kind = "sourcemap"
            elif is_html_ext or is_html_mime:
                kind = "html"
            else:
                kind = "js"

            artifacts.append(
                {
                    "display_path": _redact_url_query_secrets(entry_url),
                    "content": text_payload,
                    "content_type": mime_type,
                    "artifact_kind": kind,
                    "host_hint": host_hint,
                    "port_hint": port_hint,
                    "source_mode": "har_payload",
                }
            )
        return artifacts

    def _run_optional_llm_correlation(
        self,
        har_doc: Dict[str, Any],
        pre_llm_findings: Sequence[Dict[str, Any]],
        *,
        source_label: str,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        if not self.enable_llm and self.llm_analyzer_fn is None:
            return [], {"status": "disabled", "redacted": True}

        redacted_bundle = redact_har_for_llm(har_doc, pre_llm_findings, max_entries=25)
        raw_llm: Optional[Dict[str, Any]] = None
        status_label = "completed"
        model_label = "har_correlator"

        if self.llm_analyzer_fn is not None:
            try:
                resp = self.llm_analyzer_fn(redacted_bundle)
                raw_llm = resp if isinstance(resp, dict) else {"summary": str(resp)}
                model_label = str(raw_llm.get("model") or "custom_llm_analyzer").strip() or "custom_llm_analyzer"
            except Exception as exc:
                logger.debug("Custom LLM HAR analyzer failed: %s", exc)
                return [], {"status": "error", "error": str(exc), "redacted": True}
        else:
            if os.environ.get("RFCHUNT_OFFLINE") == "1":
                return [], {"status": "offline_skipped", "redacted": True}
            try:
                from fusion_engine import FusionArbiter

                with FusionArbiter(force_ollama=self.force_ollama) as arbiter:
                    sys_prompt = (
                        "You are a defensive HTTP security analyst reviewing secret-redacted HAR telemetry. "
                        "Return JSON with keys: 'summary' (string) and 'correlations' (list of objects with "
                        "'rule_id', 'title', 'severity', 'cwe', 'url', 'evidence', 'remediation')."
                    )
                    usr_prompt = json.dumps(redacted_bundle, ensure_ascii=False)[:12000]
                    arb_res = arbiter.arbitrate_structured_json(
                        task_name="har_threat_correlation",
                        system_prompt=sys_prompt,
                        user_prompt=usr_prompt,
                        default_payload={"correlations": [], "summary": ""},
                    )
                arb_status = str(arb_res.get("status") or "")
                if arb_status == "offline_fallback":
                    return [], {"status": "offline_skipped", "redacted": True}
                raw_llm = arb_res.get("data") if isinstance(arb_res.get("data"), dict) else {}
                models = arb_res.get("participating_models") or []
                if models:
                    model_label = str(models[0])
            except Exception as exc:
                logger.debug("FusionArbiter HAR correlation skipped/failed: %s", exc)
                return [], {"status": "offline_skipped", "redacted": True, "reason": str(exc)}

        cand_items: List[Any] = []
        if isinstance(raw_llm, dict):
            for key in ("findings", "correlations"):
                val = raw_llm.get(key)
                if isinstance(val, list):
                    cand_items = val
                    break
            if not cand_items and isinstance(raw_llm.get("data"), dict):
                for key in ("findings", "correlations"):
                    val = raw_llm["data"].get(key)
                    if isinstance(val, list):
                        cand_items = val
                        break

        corr_tag = model_label if model_label.lower().startswith("llm_") else f"llm_{model_label}"
        llm_findings: List[Dict[str, Any]] = []
        for idx, item in enumerate(cand_items):
            if not isinstance(item, dict):
                continue
            title = _scrub_secrets(str(item.get("title") or "LLM-Correlated HAR Security Lead").strip())
            if not title:
                continue
            rule_id = str(item.get("rule_id") or "HAR-LLM-CORR").strip()
            sev = str(item.get("severity") or "MEDIUM").strip().upper()
            if sev not in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
                sev = "MEDIUM"
            cwe = str(item.get("cwe") or "CWE-200").strip()
            url_val = _redact_url_query_secrets(str(item.get("url") or item.get("file_path") or source_label))
            evidence = _scrub_secrets(str(item.get("evidence") or item.get("description") or title))
            remediation = _scrub_secrets(
                str(item.get("remediation") or "Manually verify this LLM-correlated lead with deterministic runtime testing.")
            )
            item_model = str(item.get("model") or "").strip()
            corr_list = [corr_tag]
            if item_model:
                extra_tag = item_model if item_model.lower().startswith("llm_") else f"llm_{item_model}"
                if extra_tag not in corr_list:
                    corr_list.append(extra_tag)

            finding = {
                "finding_id": _make_finding_id(rule_id, url_val, idx, title),
                "rule_id": rule_id,
                "title": title,
                "severity": sev,
                "cwe": cwe,
                "file_path": url_val,
                "line_number": 1,
                "url": url_val if url_val.lower().startswith(("http://", "https://")) else "",
                "method": str(item.get("method") or "GET").upper(),
                "description": evidence,
                "evidence": evidence,
                "remediation": remediation,
                "scanner": "FusionArbiter",
                "evidence_lane": "LLM_HEURISTIC",
                "llm_only": True,
                "independent_oracles": [],
                "correlated_oracles": corr_list,
                "poe_level": 1,
                "capability_class": str(item.get("capability_class") or "LLM_CORRELATION"),
            }
            finding = attach_epistemic_metadata(finding)
            llm_findings.append(finding)

        return llm_findings, {
            "status": status_label,
            "redacted": True,
            "model": model_label,
            "summary": _scrub_secrets(str((raw_llm or {}).get("summary") or "")),
            "findings_count": len(llm_findings),
        }

    def _validate_report_write_paths(self, paths: Sequence[Path], payload_sizes: Sequence[int]) -> None:
        rfchunt_root = Path(__file__).resolve().parent.parent
        resolved_reports_dir = self.reports_dir.resolve()
        temp_root = Path(tempfile.gettempdir()).resolve()
        policy = ExecutionPolicy.get_instance()

        for out_p, size_bytes in zip(paths, payload_sizes):
            raw_str = str(out_p)
            syntax_err = _validate_canonical_path_syntax(raw_str, allow_trailing_slash=False)
            if syntax_err is not None:
                raise PermissionError(f"Unsafe HAR report path rejected: {syntax_err} ('{raw_str}')")
            if is_model_weight_path(raw_str):
                raise PermissionError(f"HAR report path blocked: model weight path forbidden ('{raw_str}').")
            if size_bytes > DEFAULT_MAX_SINGLE_WRITE_BYTES:
                raise PermissionError(
                    f"HAR report write blocked: size {size_bytes} bytes exceeds {DEFAULT_MAX_SINGLE_WRITE_BYTES} bytes."
                )
            resolved_out = out_p.resolve()
            if not resolved_out.is_relative_to(resolved_reports_dir):
                raise PermissionError(f"HAR report path escaped reports_dir: '{raw_str}'")

            if resolved_out.is_relative_to(rfchunt_root) or resolved_out.is_relative_to(temp_root):
                policy.validate_intent(
                    StructuredIntentProposal(
                        task=ScannerTask.HAR_HUNTER,
                        action_type=ActionType.FILE_WRITE,
                        file_path=raw_str,
                        rationale="Write HAR Threat Hunter JSON/SARIF report",
                        metadata={"write_bytes": size_bytes},
                    )
                )
            else:
                resolved_norm = str(resolved_out).replace("\\", "/").lower().rstrip("/")
                for crit in _SYSTEM_OS_PREFIXES_POSIX + _SYSTEM_OS_PREFIXES_WIN:
                    if resolved_norm == crit or resolved_norm.startswith(crit + "/"):
                        raise PermissionError(f"HAR report write blocked into critical OS directory: '{raw_str}'.")

    @staticmethod
    def to_sarif_findings(
        findings: Sequence[Dict[str, Any]],
        *,
        source_label: str = "memory.har",
    ) -> Dict[str, Any]:
        """Formats HAR Threat Hunter findings into a SARIF 2.1.0 document preserving HTTP(S) URIs verbatim."""
        rules: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for raw_f in findings:
            f = dict(raw_f)
            rule_id = str(f.get("rule_id") or "HAR-FINDING")
            title = str(f.get("title") or rule_id)
            sev = str(f.get("severity") or "MEDIUM").upper()
            level = "error" if sev in ("CRITICAL", "HIGH") else ("warning" if sev == "MEDIUM" else "note")

            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": title[:120],
                    "shortDescription": {"text": title},
                    "defaultConfiguration": {"level": level},
                }

            raw_loc = str(f.get("file_path") or f.get("url") or source_label or "memory.har").strip()
            if raw_loc.lower().startswith(("http://", "https://")):
                uri = raw_loc
            else:
                uri = raw_loc.replace("\\", "/")

            evidence = str(f.get("evidence") or f.get("description") or "")
            sarif_res: Dict[str, Any] = {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title} — {evidence}" if evidence else title},
                "properties": {
                    "cwe": str(f.get("cwe") or ""),
                    "severity": sev,
                    "scanner": str(f.get("scanner") or HAR_HUNTER_SCANNER_NAME),
                    "accuracy_tier": f.get("accuracy_tier"),
                    "scan_profile": f.get("scan_profile"),
                    "evidence_lane": f.get("evidence_lane"),
                    "poe_level": f.get("poe_level"),
                    "epistemic_status": f.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value,
                    "status_justification": f.get("status_justification") or {},
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, _safe_int(f.get("line_number"), 1))},
                        }
                    }
                ],
            }
            sarif_res = enrich_sarif_result_epistemic(sarif_res, f)
            results.append(sarif_res)

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": HAR_HUNTER_SCANNER_NAME,
                            "rules": list(rules.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }

    def _write_reports(
        self,
        result_payload: Dict[str, Any],
        findings: Sequence[Dict[str, Any]],
        *,
        source_label: str,
    ) -> Dict[str, str]:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        json_path = self.reports_dir / f"har_threat_report_{ts}.json"
        sarif_path = self.reports_dir / f"har_threat_report_{ts}.sarif"

        json_text = json.dumps(result_payload, indent=2, ensure_ascii=False)
        sarif_doc = self.to_sarif_findings(findings, source_label=source_label)
        sarif_text = json.dumps(sarif_doc, indent=2, ensure_ascii=False)

        self._validate_report_write_paths(
            (json_path, sarif_path),
            (len(json_text.encode("utf-8")), len(sarif_text.encode("utf-8"))),
        )

        self.reports_dir.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json_text, encoding="utf-8")
        sarif_path.write_text(sarif_text, encoding="utf-8")
        return {
            "json": str(json_path),
            "sarif": str(sarif_path),
        }


__all__ = [
    "HAR_HUNTER_SCANNER_NAME",
    "HarThreatHunter",
    "classify_observed_har_runtime_evidence",
    "redact_har_for_llm",
]
