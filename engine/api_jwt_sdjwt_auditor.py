"""
Authorized API Surface (`subfinder`/`httpx`/`katana`/`schemathesis`) & JWT/SD-JWT Auditor (M1 / Component 3).
=============================================================================================================
Provides:
  1. Pure-Python offline cryptographic & OpenAPI static auditing (always runs):
     - `JWT-ALG-NONE-001` (`alg: none`, `verify_signature=False`, unverified `SignedJWT.parse`)
     - `JWT-ALG-CONFUSION-002` (mixed symmetric/asymmetric algorithms, unpinned public key verify)
     - `JWT-CLAIMS-MISSING-003` (`verify_exp=False`, `verify_aud=False`, `verify_iss=False`, missing nonce/c_nonce)
     - `JWT-HEADER-SSRF-004` (unpinned `jku`/`x5u` fetch, `kid` path traversal)
     - `SDJWT-BINDING-005` (SD-JWT `~` split without `_sd_alg`/`_sd`/`kb_jwt`/`cnf`/`sd_hash` checks)
     - `OPENAPI-AUTH-MISSING-006` (OpenAPI/Swagger unauthenticated state-changing or sensitive routes)
  2. Fail-closed authorized live pipeline (`subfinder` -> `httpx` -> `katana` -> `schemathesis`):
     - Disabled unless `allow_live=True and not embedded and not no_external_scanners` AND
       `ProgramEligibilityDB.is_eligible(program) == True` AND `validate_target_host` passes.
     - Enforces `TokenBucketRateLimiter` (`<= min(max_rps, 2.0)`) and required HackerOne attribution
       headers derived from `ProgramComplianceContext` / `HACKERONE_RESEARCHER_HANDLE`. Zero weaponized payloads.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from engine.external_scanners import (
    _find_non_python_httpx_on_path,
    _is_python_httpx_cli_binary,
)
from engine.host_containment import silent_subprocess_run
from engine.linux_poc_runner import validate_command_tokens, validate_mount_path
from engine.parity_invariant_auditor import is_non_production_noise
from engine.safe_network_validator import (
    _clean_host,
    is_cloud_metadata,
    is_explicit_loopback_host,
    is_safe_target_ip,
    validate_target_host,
)

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "target",
        "dist",
        "build",
        ".pytest_cache",
        "reports",
    }
)

_CODE_EXTS: frozenset[str] = frozenset(
    {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".go", ".java", ".kt", ".rb", ".rs"}
)
_SPEC_EXTS: frozenset[str] = frozenset({".yaml", ".yml", ".json", ".graphql", ".gql"})
_MAX_FILE_BYTES = 1_048_576

_SENSITIVE_OPENAPI_PATHS: tuple[str, ...] = (
    "/admin",
    "/internal",
    "/status-lists",
    "/v1/mdvm",
    "/v1/pns",
    "/v1/rwsca",
    "/v1/wpb",
    "/token",
    "/credential",
)


_FINDING_KEY_ALIASES: dict[str, str] = {
    "line_number": "line",
    "description": "summary",
}


class _ApiAuditFindingDict(dict[str, Any]):
    """
    `dict` subclass whose actual stored keys match `EngineFinding.__init__` kwargs
    (`line`, `summary`, etc.) so `EngineFinding(**f)` unpacks cleanly without
    unexpected-keyword errors, while transparently aliasing `line_number` -> `line`
    and `description` -> `summary` on key lookup / `in` / `.get()`.
    """

    def __contains__(self, key: object) -> bool:
        if super().__contains__(key):
            return True
        alias = _FINDING_KEY_ALIASES.get(key) if isinstance(key, str) else None
        return super().__contains__(alias) if alias is not None else False

    def __getitem__(self, key: str) -> Any:
        if super().__contains__(key):
            return super().__getitem__(key)
        alias = _FINDING_KEY_ALIASES.get(key)
        if alias is not None and super().__contains__(alias):
            return super().__getitem__(alias)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        if super().__contains__(key):
            return super().__getitem__(key)
        alias = _FINDING_KEY_ALIASES.get(key)
        if alias is not None and super().__contains__(alias):
            return super().__getitem__(alias)
        return default

    def copy(self) -> _ApiAuditFindingDict:
        return _ApiAuditFindingDict(self)


def _make_finding(
    *,
    rule_id: str,
    title: str,
    cwe: str,
    severity: str,
    confidence: float,
    file_path: str,
    line: int,
    summary: str,
    metadata: dict[str, Any] | None = None,
    is_live: bool = False,
) -> dict[str, Any]:
    noise = False if is_live else is_non_production_noise(file_path)
    meta = dict(metadata or {})
    meta["non_production_noise"] = noise
    line_no = max(1, int(line))
    return _ApiAuditFindingDict(
        {
            "engine": "api_jwt_sdjwt",
            "rule_id": rule_id,
            "title": title,
            "cwe": cwe,
            "severity": severity,
            "confidence": confidence,
            "file_path": file_path,
            "line": line_no,
            "summary": summary,
            "deterministic": True,
            "confirmed": True,
            "non_production_noise": noise,
            "metadata": meta,
        }
    )


def _audit_code_file(rel_path: str, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()

    def _emit(rule_id: str, title: str, cwe: str, severity: str, conf: float, pos: int, summary: str) -> None:
        line_no = text[:pos].count("\n") + 1
        key = (rule_id, line_no)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            _make_finding(
                rule_id=rule_id,
                title=title,
                cwe=cwe,
                severity=severity,
                confidence=conf,
                file_path=rel_path,
                line=line_no,
                summary=summary,
            )
        )

    def _extract_balanced_call(src: str, start_idx: int, open_paren_idx: int, max_chars: int = 600) -> str:
        depth = 0
        in_quote: str | None = None
        escaped = False
        limit = min(len(src), start_idx + max_chars)
        for idx in range(open_paren_idx, limit):
            ch = src[idx]
            if escaped:
                escaped = False
                continue
            if in_quote is not None:
                if ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = None
                continue
            if ch in ("'", '"', "`"):
                in_quote = ch
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return src[start_idx : idx + 1]
        return src[start_idx:limit]

    # 1. JWT-ALG-NONE-001
    for pat in (
        re.compile(r"""["']?\balgorithms\b["']?\s*[:=]\s*[\[\(][^\]\)]*["']none["']""", re.IGNORECASE),
        re.compile(r"""["']?\balg\b["']?\s*[:=]\s*["']none["']""", re.IGNORECASE),
        re.compile(r"""["']?\bverify_signature\b["']?\s*[:=]\s*(?:False|false)"""),
        re.compile(r"""\bjwt\.decode\s*\([^;\n]*\bverify\s*=\s*False"""),
        re.compile(r"""["']\bverify\b["']\s*:\s*(?:False|false)"""),
        re.compile(r"""\bjwt\.decodeUnverified\b"""),
    ):
        for m in pat.finditer(text):
            _emit(
                "JWT-ALG-NONE-001",
                "JWT signature verification disabled or `alg: none` accepted",
                "CWE-347",
                "CRITICAL",
                0.94,
                m.start(),
                f"JWT verification bypass pattern `{m.group(0)[:60]}` in {rel_path}.",
            )

    if "SignedJWT.parse" in text and ".verify(" not in text:
        pos = text.index("SignedJWT.parse")
        _emit(
            "JWT-ALG-NONE-001",
            "Nimbus SignedJWT.parse() called without .verify()",
            "CWE-347",
            "CRITICAL",
            0.90,
            pos,
            f"`SignedJWT.parse` used without `.verify(` in {rel_path}.",
        )

    # 2. JWT-ALG-CONFUSION-002
    asym_hmac_re = re.compile(
        r"""["']?\balgorithms\b["']?\s*[:=]\s*[\[\(]([^\]\)]+)[\]\)]""", re.IGNORECASE
    )
    for m in asym_hmac_re.finditer(text):
        inner = m.group(1).upper()
        if any(a in inner for a in ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256")) and any(
            h in inner for h in ("HS256", "HS384", "HS512")
        ):
            _emit(
                "JWT-ALG-CONFUSION-002",
                "Mixed asymmetric and HMAC algorithms in JWT verification allowlist",
                "CWE-327",
                "HIGH",
                0.90,
                m.start(),
                f"Allowing both asymmetric and HS* algorithms enables RS256->HS256 key confusion in {rel_path}.",
            )

    for m in re.finditer(r"""\bjwt\.(?:verify|decode)\s*\(""", text, re.IGNORECASE):
        snippet = _extract_balanced_call(text, m.start(), m.end() - 1)
        if re.search(r"""(?:public_?key|pub_key|pem)""", snippet, re.IGNORECASE) and not re.search(
            r"""\balgorithms\b""", snippet, re.IGNORECASE
        ):
            _emit(
                "JWT-ALG-CONFUSION-002",
                "JWT verification with public key lacks explicit `algorithms` pinning",
                "CWE-327",
                "HIGH",
                0.85,
                m.start(),
                f"`jwt.verify/decode` with public key omits `algorithms` pin in {rel_path}.",
            )

    # 3. JWT-CLAIMS-MISSING-003
    for pat in (
        re.compile(r"""["']?\bverify_(?:exp|aud|iss)\b["']?\s*[:=]\s*(?:False|false)"""),
        re.compile(r"""["']?\bignoreExpiration\b["']?\s*:\s*true""", re.IGNORECASE),
    ):
        for m in pat.finditer(text):
            _emit(
                "JWT-CLAIMS-MISSING-003",
                "JWT critical claim validation disabled (`exp`/`aud`/`iss`)",
                "CWE-287",
                "HIGH",
                0.88,
                m.start(),
                f"Disabled claim validation (`{m.group(0)}`) in {rel_path}.",
            )

    if (
        re.search(r"""(?:openid4vci|openid4vp|oid4vci|c_nonce)""", text, re.IGNORECASE)
        and "jwt" in text.lower()
        and not re.search(r"""\b(?:nonce|c_nonce)\b""", text)
    ):
        pos = text.lower().find("oid4vci") if "oid4vci" in text.lower() else text.lower().find("openid4vci")
        _emit(
            "JWT-CLAIMS-MISSING-003",
            "OID4VCI/OID4VP verification handler missing `nonce`/`c_nonce` check",
            "CWE-287",
            "HIGH",
            0.80,
            max(0, pos),
            f"OID4VCI/VP flow in {rel_path} lacks explicit `nonce`/`c_nonce` verification.",
        )

    # 4. JWT-HEADER-SSRF-004
    for pat, msg in (
        (
            re.compile(r"""(?:header|hdr|unverified_header)\s*(?:\[|\.)\s*["']?(?:jku|x5u)["']?"""),
            "Unpinned `jku`/`x5u` JWT header referenced (check SSRF allowlist)",
        ),
        (
            re.compile(r"""(?:open|readFile|readFileSync|Path)\s*\([^)]*\bkid\b"""),
            "JWT `kid` header concatenated into filesystem path (path traversal risk)",
        ),
    ):
        for m in pat.finditer(text):
            snippet_ctx = text[max(0, m.start() - 120) : min(len(text), m.end() + 200)]
            if "validate_target_host" in snippet_ctx or "allowed_jku" in snippet_ctx or "allowlist" in snippet_ctx:
                continue
            _emit(
                "JWT-HEADER-SSRF-004",
                "Unpinned JWT header (`jku`/`x5u`/`kid`) SSRF or path traversal",
                "CWE-918",
                "HIGH",
                0.83,
                m.start(),
                f"{msg} in {rel_path}.",
            )

    # 5. SDJWT-BINDING-005
    for m in re.finditer(r"""\.split\s*\(\s*["']~["']\s*\)""", text):
        has_sd_alg = bool(re.search(r"""_sd_alg|sha-256|sha-384|sha-512""", text, re.IGNORECASE))
        has_sd_digest = bool(re.search(r"""_sd\b""", text))
        has_kb = bool(re.search(r"""(?:kb_jwt|sd_hash|\bcnf\b|key_binding)""", text, re.IGNORECASE))
        if not (has_sd_alg and has_sd_digest and has_kb):
            missing_parts = [
                name
                for name, ok in (("_sd_alg", has_sd_alg), ("_sd", has_sd_digest), ("kb_jwt/cnf/sd_hash", has_kb))
                if not ok
            ]
            _emit(
                "SDJWT-BINDING-005",
                "Incomplete SD-JWT selective-disclosure or holder key-binding verification",
                "CWE-345",
                "HIGH",
                0.86,
                m.start(),
                f"SD-JWT `~` split in {rel_path} misses verification for: {', '.join(missing_parts)}.",
            )

    # 6. Embedded GraphQL schemas & server configuration checks
    findings.extend(GraphQLSchemaAuthAuditor().audit_embedded_code(rel_path, text))

    return findings


_OPENAPI_PRIVILEGED_FIELDS: frozenset[str] = frozenset(
    {
        "role",
        "roles",
        "is_admin",
        "isadmin",
        "admin",
        "tenant_id",
        "tenantid",
        "org_id",
        "orgid",
        "organization_id",
        "permissions",
        "scopes",
        "plan",
        "tier",
        "verified",
        "is_verified",
        "balance",
        "credits",
        "subscription_tier",
    }
)

_OPENAPI_TENANT_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "tenant_id",
        "tenantid",
        "org_id",
        "orgid",
        "organization_id",
        "workspace_id",
        "workspaceid",
        "account_id",
        "accountid",
        "x-tenant-id",
        "x-org-id",
    }
)

_OPENAPI_PUBLIC_SKIP_MARKERS: tuple[str, ...] = (
    "/health",
    "/healthz",
    "/ready",
    "/metrics",
    "/login",
    "/logout",
    "/auth",
    "/oauth",
    "/token",
    "/register",
    "/signup",
    "/public",
    "/.well-known",
    "/openapi",
    "/swagger",
)


def _resolve_openapi_schema(
    schema_obj: Any,
    doc: dict[str, Any],
    *,
    seen: set[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(schema_obj, dict):
        return {}
    ref = schema_obj.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        visited = set(seen or set())
        if ref in visited:
            return {}
        visited.add(ref)
        cur: Any = doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return {}
        if isinstance(cur, dict):
            merged = dict(cur)
            for k, v in schema_obj.items():
                if k != "$ref" and k not in merged:
                    merged[k] = v
            return _resolve_openapi_schema(merged, doc, seen=visited)
        return {}
    return schema_obj


def _collect_openapi_schema_props(
    schema_obj: Any,
    doc: dict[str, Any],
    *,
    depth: int = 0,
) -> tuple[dict[str, dict[str, Any]], bool | None]:
    if depth > 4:
        return {}, None
    resolved = _resolve_openapi_schema(schema_obj, doc)
    if not resolved:
        return {}, None
    props: dict[str, dict[str, Any]] = {}
    add_props: bool | None = (
        resolved.get("additionalProperties")
        if isinstance(resolved.get("additionalProperties"), bool)
        else None
    )
    raw_props = resolved.get("properties")
    if isinstance(raw_props, dict):
        for pk, pv in raw_props.items():
            pv_res = _resolve_openapi_schema(pv, doc) if isinstance(pv, dict) else {}
            props[str(pk)] = pv_res
    for sub_list_key in ("allOf", "oneOf", "anyOf"):
        sub_list = resolved.get(sub_list_key)
        if isinstance(sub_list, list):
            for sub in sub_list:
                sub_p, sub_ap = _collect_openapi_schema_props(sub, doc, depth=depth + 1)
                props.update(sub_p)
                if sub_ap is True:
                    add_props = True
                elif sub_ap is False and add_props is None:
                    add_props = False
    return props, add_props


def _extract_openapi_param_names(path_str: str, path_item: dict[str, Any], op: dict[str, Any], doc: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for m in re.finditer(r"\{([A-Za-z0-9_.-]+)\}", path_str):
        names.add(m.group(1).strip().lower())
    for raw_p in list(path_item.get("parameters") or []) + list(op.get("parameters") or []):
        p_obj = _resolve_openapi_schema(raw_p, doc) if isinstance(raw_p, dict) else {}
        pname = str(p_obj.get("name") or "").strip().lower()
        if pname:
            names.add(pname)
    return names


def _openapi_prefix_group(route_str: str) -> str:
    segs = [s for s in str(route_str or "/").split("/") if s and not (s.startswith("{") and s.endswith("}"))]
    if len(segs) >= 2 and segs[0].lower() in ("api", "v1", "v2", "v3"):
        return "/" + "/".join(segs[:2]).lower()
    if segs:
        return "/" + segs[0].lower()
    return "/"


def _audit_openapi_spec(rel_path: str, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        if rel_path.lower().endswith(".json"):
            doc = json.loads(text)
        else:
            doc = yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError, TypeError, ValueError):
        return findings

    if not isinstance(doc, dict):
        return findings
    if "__schema" in doc or (isinstance(doc.get("data"), dict) and "__schema" in doc["data"]):
        findings.extend(GraphQLSchemaAuthAuditor().audit_introspection(doc, file_path=rel_path))
    if "openapi" not in doc and "swagger" not in doc:
        return findings

    lines = text.splitlines()

    def _find_line(needle: str, fallback_key: str = "servers") -> int:
        for idx, ln in enumerate(lines, start=1):
            if needle and needle in ln:
                return idx
        for idx, ln in enumerate(lines, start=1):
            if fallback_key in ln:
                return idx
        return 1

    def _is_ssrf_server_target(raw_target: str) -> tuple[bool, str, str]:
        s = str(raw_target or "").strip()
        if not s or (s.startswith("/") and not s.startswith("//")):
            return False, "", ""
        if "://" in s or s.startswith("//"):
            try:
                p = urlparse(s)
            except ValueError:
                return False, "", ""
            sch = (p.scheme or "").lower()
            if sch and sch not in ("http", "https"):
                return True, f"non-HTTP(S) server scheme `{sch}:`", "HIGH"
            host_cand = (p.hostname or "").strip("[] ").lower()
        else:
            host_cand = _clean_host(s)
        if not host_cand:
            return False, "", ""
        if "{" in host_cand or "}" in host_cand:
            return False, "", ""
        try:
            ip_obj = ipaddress.ip_address(host_cand)
            if is_cloud_metadata(ip_obj):
                return True, f"cloud metadata / link-local address `{host_cand}`", "CRITICAL"
            if not is_safe_target_ip(host_cand, allow_private=False):
                return True, f"private/loopback/reserved IP `{host_cand}`", "HIGH"
            return False, "", ""
        except ValueError:
            pass
        if (
            host_cand in ("localhost", "localhost.localdomain", "metadata.google.internal", "metadata")
            or host_cand.endswith((".localhost", ".internal", ".local"))
        ):
            sev = "CRITICAL" if "metadata" in host_cand else "HIGH"
            return True, f"internal/metadata hostname `{host_cand}`", sev
        return False, "", ""

    servers = doc.get("servers")
    if isinstance(servers, list):
        for srv in servers:
            if not isinstance(srv, dict):
                continue
            srv_url = str(srv.get("url") or "").strip()
            is_ssrf, reason, sev = _is_ssrf_server_target(srv_url)
            if is_ssrf:
                findings.append(
                    _make_finding(
                        rule_id="OPENAPI-SERVER-SSRF-007",
                        title=f"OpenAPI server URL targets restricted/metadata address `{srv_url}`",
                        cwe="CWE-918",
                        severity=sev,
                        confidence=0.92,
                        file_path=rel_path,
                        line=_find_line(srv_url, "servers"),
                        summary=f"OpenAPI `servers[].url` (`{srv_url}`) in {rel_path} references {reason}.",
                        metadata={"server_url": srv_url, "reason": reason},
                    )
                )

    swagger_host = doc.get("host")
    if isinstance(swagger_host, str) and swagger_host.strip():
        sh = swagger_host.strip()
        is_ssrf, reason, sev = _is_ssrf_server_target(sh)
        if is_ssrf:
            findings.append(
                _make_finding(
                    rule_id="OPENAPI-SERVER-SSRF-007",
                    title=f"Swagger host targets restricted/metadata address `{sh}`",
                    cwe="CWE-918",
                    severity=sev,
                    confidence=0.92,
                    file_path=rel_path,
                    line=_find_line(sh, "host"),
                    summary=f"Swagger `host` (`{sh}`) in {rel_path} references {reason}.",
                    metadata={"server_url": sh, "reason": reason},
                )
            )

    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return findings

    top_security = doc.get("security")
    has_top_sec = isinstance(top_security, list) and len(top_security) > 0
    tenant_group_ops: dict[str, list[dict[str, Any]]] = {}

    for route_path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        route_str = str(route_path)
        route_low = route_str.lower()
        is_sensitive_route = any(route_low.startswith(p) or p in route_low for p in _SENSITIVE_OPENAPI_PATHS)
        is_admin_route = "/admin" in route_low or "/internal" in route_low
        is_public_skip = any(mk in route_low for mk in _OPENAPI_PUBLIC_SKIP_MARKERS)

        for verb in ("post", "put", "patch", "delete", "get"):
            op = path_item.get(verb)
            if not isinstance(op, dict):
                continue

            line_no = _find_line(route_str, "paths")

            # 1. Missing Auth Check
            if not (verb == "get" and not is_sensitive_route):
                op_sec = op.get("security")
                explicitly_open = isinstance(op_sec, list) and len(op_sec) == 0
                inherits_none = op_sec is None and not has_top_sec
                if explicitly_open or inherits_none:
                    findings.append(
                        _make_finding(
                            rule_id="OPENAPI-AUTH-MISSING-006",
                            title=f"Unauthenticated OpenAPI operation `{verb.upper()} {route_str}`",
                            cwe="CWE-306",
                            severity="HIGH" if is_sensitive_route else "MEDIUM",
                            confidence=0.84,
                            file_path=rel_path,
                            line=line_no,
                            summary=(
                                f"OpenAPI operation `{verb.upper()} {route_str}` in {rel_path} "
                                f"{'sets `security: []`' if explicitly_open else 'omits security schemes'}."
                            ),
                            metadata={"route": route_str, "method": verb.upper()},
                        )
                    )

            # 2. BOPLA / Mass-Assignment Check on POST/PUT/PATCH requestBody schemas
            if verb in ("post", "put", "patch") and not is_admin_route and not is_public_skip:
                req_schemas: list[Any] = []
                rb = op.get("requestBody")
                if isinstance(rb, dict):
                    content = rb.get("content")
                    if isinstance(content, dict):
                        for media_spec in content.values():
                            if isinstance(media_spec, dict) and isinstance(media_spec.get("schema"), dict):
                                req_schemas.append(media_spec["schema"])
                for raw_param in list(path_item.get("parameters") or []) + list(op.get("parameters") or []):
                    if isinstance(raw_param, dict) and str(raw_param.get("in") or "").lower() == "body" and isinstance(raw_param.get("schema"), dict):
                        req_schemas.append(raw_param["schema"])

                for raw_sch in req_schemas:
                    props, add_props = _collect_openapi_schema_props(raw_sch, doc)
                    writable_priv = sorted(
                        pk
                        for pk, pv in props.items()
                        if pk.strip().lower() in _OPENAPI_PRIVILEGED_FIELDS
                        and not bool(pv.get("readOnly", False))
                    )
                    is_update_sensitive = verb in ("put", "patch") and any(
                        tok in route_low for tok in ("user", "account", "profile", "member", "org", "tenant", "billing")
                    )
                    if writable_priv:
                        findings.append(
                            _make_finding(
                                rule_id="OPENAPI-BOPLA-MASS-ASSIGN-008",
                                title=f"OpenAPI BOPLA: Privileged writable field(s) `{', '.join(writable_priv)}` in `{verb.upper()} {route_str}`",
                                cwe="CWE-915",
                                severity="HIGH",
                                confidence=0.86,
                                file_path=rel_path,
                                line=line_no,
                                summary=(
                                    f"OpenAPI `{verb.upper()} {route_str}` requestBody schema exposes privileged writable "
                                    f"field(s) ({', '.join(writable_priv)}) without `readOnly: true`."
                                ),
                                metadata={"route": route_str, "method": verb.upper(), "writable_fields": writable_priv},
                            )
                        )
                        break
                    if (verb in ("put", "patch")) and (add_props is True or (add_props is None and is_update_sensitive and props)):
                        findings.append(
                            _make_finding(
                                rule_id="OPENAPI-BOPLA-MASS-ASSIGN-008",
                                title=f"OpenAPI BOPLA: Unrestricted `additionalProperties` on `{verb.upper()} {route_str}`",
                                cwe="CWE-915",
                                severity="MEDIUM",
                                confidence=0.80,
                                file_path=rel_path,
                                line=line_no,
                                summary=(
                                    f"OpenAPI `{verb.upper()} {route_str}` update schema allows arbitrary/unrestricted "
                                    f"`additionalProperties` (missing `additionalProperties: false`)."
                                ),
                                metadata={"route": route_str, "method": verb.upper(), "additionalProperties": add_props},
                            )
                        )
                        break

            # 3. Collect sibling operations for tenant-scope parameter parity
            if not is_admin_route and not is_public_skip:
                param_names = _extract_openapi_param_names(route_str, path_item, op, doc)
                has_tenant = any(pn in _OPENAPI_TENANT_PARAM_NAMES for pn in param_names)
                prefix = _openapi_prefix_group(route_str)
                tenant_group_ops.setdefault(prefix, []).append(
                    {
                        "route": route_str,
                        "method": verb.upper(),
                        "line": line_no,
                        "has_tenant": has_tenant,
                    }
                )

    for prefix, ops in tenant_group_ops.items():
        scoped = [o for o in ops if o["has_tenant"]]
        unscoped = [o for o in ops if not o["has_tenant"]]
        if len(scoped) >= 2 and unscoped:
            for missing_op in unscoped:
                findings.append(
                    _make_finding(
                        rule_id="OPENAPI-TENANT-SCOPE-MISSING-009",
                        title=f"Missing tenant-scope parameter on sibling OpenAPI route `{missing_op['method']} {missing_op['route']}`",
                        cwe="CWE-639",
                        severity="HIGH",
                        confidence=0.83,
                        file_path=rel_path,
                        line=missing_op["line"],
                        summary=(
                            f"OpenAPI `{missing_op['method']} {missing_op['route']}` under `{prefix}` omits tenant/org "
                            f"scoping parameter enforced by {len(scoped)} sibling operations."
                        ),
                        metadata={
                            "route": missing_op["route"],
                            "method": missing_op["method"],
                            "prefix_group": prefix,
                            "scoped_siblings": len(scoped),
                        },
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# GraphQL Schema & Introspection Authorization Auditor (`InQL`-style)
# ---------------------------------------------------------------------------

_GQL_AUTH_DIRECTIVES: tuple[str, ...] = (
    "@auth",
    "@requireauth",
    "@authenticated",
    "@isauthenticated",
    "@hasrole",
    "@hasscope",
    "@authorize",
    "@permission",
    "@shield",
    "@private",
    "@admin",
    "@redact",
    "@internal",
)

_GQL_SCOPE_DIRECTIVES: tuple[str, ...] = (
    "@owner",
    "@self",
    "@tenant",
    "@tenantscope",
    "@orgscope",
    "@hasrole",
    "@hasscope",
    "@authorize",
    "@permission",
    "@shield",
)

_GQL_IDOR_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "id",
        "userid",
        "user_id",
        "accountid",
        "account_id",
        "tenantid",
        "tenant_id",
        "orgid",
        "org_id",
        "organizationid",
        "organization_id",
        "customerid",
        "customer_id",
        "patientid",
        "patient_id",
        "orderid",
        "order_id",
    }
)

_GQL_SENSITIVE_FIELDS: frozenset[str] = frozenset(
    {
        "passwordhash",
        "password_hash",
        "password",
        "secret",
        "apisecret",
        "api_secret",
        "clientsecret",
        "client_secret",
        "token",
        "accesstoken",
        "access_token",
        "refreshtoken",
        "refresh_token",
        "apikey",
        "api_key",
        "privatekey",
        "private_key",
        "ssn",
        "mrn",
        "dob",
        "creditcard",
        "credit_card",
    }
)

_GQL_SENSITIVE_QUERY_HINTS: tuple[str, ...] = (
    "admin",
    "user",
    "account",
    "tenant",
    "org",
    "billing",
    "invoice",
    "payment",
    "secret",
    "token",
    "key",
    "audit",
    "patient",
    "medical",
    "order",
    "export",
)

_GQL_PUBLIC_FIELD_EXEMPTIONS: frozenset[str] = frozenset(
    {
        "health",
        "healthcheck",
        "ping",
        "version",
        "status",
        "login",
        "signin",
        "logout",
        "register",
        "signup",
        "publicconfig",
        "refreshsession",
        "requestpasswordreset",
    }
)

_GQL_TYPE_BLOCK_RX = re.compile(
    r"""(?:extend\s+)?type\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:implements\s+[^{@]+)?([^\{]*)\{""",
    re.MULTILINE,
)

_GQL_EMBEDDED_BLOCK_RX = re.compile(
    r"""(?:gql|graphql)\s*`\s*([\s\S]*?)`|"""
    r"""buildSchema\s*\(\s*["'`]([\s\S]*?)["'`]\s*\)|"""
    r"""typeDefs\s*[:=]\s*(?:""" + r'''"""''' + r"""([\s\S]*?)""" + r'''"""''' + r"""|'''([\s\S]*?)'''|`([\s\S]*?)`)""",
    re.IGNORECASE,
)


def _strip_gql_type_name(raw_type: str) -> tuple[str, bool]:
    t = str(raw_type or "").strip()
    is_list = "[" in t
    base = t.replace("[", "").replace("]", "").replace("!", "").strip()
    return base, is_list


def _unwrap_introspection_type(type_ref: Any) -> tuple[str, str, bool]:
    cur = type_ref
    is_list = False
    depth = 0
    while isinstance(cur, dict) and depth < 8:
        kind = str(cur.get("kind") or "").upper()
        if kind == "LIST":
            is_list = True
        if cur.get("name"):
            return str(cur["name"]), kind, is_list
        cur = cur.get("ofType")
        depth += 1
    return "", "", is_list


class GraphQLSchemaAuthAuditor:
    """
    `InQL`-style GraphQL SDL, embedded JS/TS/Python schema string, and introspection JSON
    (`__schema.types`, `queryType`, `mutationType`) authorization & DoS auditor.
    """

    def _has_directive(self, text_or_list: str | Sequence[str], markers: tuple[str, ...]) -> bool:
        blob = " ".join(str(x) for x in text_or_list).lower() if not isinstance(text_or_list, str) else text_or_list.lower()
        return any(mk in blob for mk in markers)

    def audit_sdl(self, sdl_text: str, *, file_path: str = "schema.graphql", line_offset: int = 0) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        src = str(sdl_text or "")
        if "type " not in src and "schema " not in src:
            return findings

        parsed_types: dict[str, dict[str, Any]] = {}

        # Extract type blocks with brace matching
        for m in _GQL_TYPE_BLOCK_RX.finditer(src):
            type_name = m.group(1)
            type_hdr_attrs = m.group(2) or ""
            open_brace_idx = m.end() - 1
            depth = 0
            end_idx = len(src)
            for idx in range(open_brace_idx, len(src)):
                ch = src[idx]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end_idx = idx
                        break
            body = src[open_brace_idx + 1 : end_idx]
            type_start_line = src[: m.start()].count("\n") + 1 + line_offset
            type_has_auth = self._has_directive(type_hdr_attrs, _GQL_AUTH_DIRECTIVES)

            # Parse fields inside body
            fields_list: list[dict[str, Any]] = []
            body_lines = body.splitlines()
            body_start_line = src[: open_brace_idx + 1].count("\n") + 1 + line_offset

            i = 0
            while i < len(body_lines):
                raw_ln = body_lines[i]
                stripped = raw_ln.strip()
                if not stripped or stripped.startswith("#"):
                    i += 1
                    continue

                prev_comment = ""
                if i > 0 and body_lines[i - 1].strip().startswith("#"):
                    prev_comment = body_lines[i - 1].strip()

                # Accumulate multi-line field signature if parentheses remain open
                stmt = stripped
                stmt_line = body_start_line + i
                while stmt.count("(") > stmt.count(")") and (i + 1) < len(body_lines):
                    i += 1
                    stmt += " " + body_lines[i].strip()

                fm = re.match(
                    r"""^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([A-Za-z0-9_\[\]!]+)(.*)$""",
                    stmt,
                )
                if fm:
                    fname = fm.group(1)
                    args_str = fm.group(2) or ""
                    ret_type_raw = fm.group(3)
                    trailing = fm.group(4) or ""
                    ret_base, ret_is_list = _strip_gql_type_name(ret_type_raw)

                    arg_names: list[str] = []
                    for arg_part in args_str.split(","):
                        am = re.match(r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:""", arg_part)
                        if am:
                            arg_names.append(am.group(1))

                    dir_blob = f"{type_hdr_attrs} {trailing} {prev_comment}"
                    fields_list.append(
                        {
                            "name": fname,
                            "args": arg_names,
                            "return_type": ret_base,
                            "is_list": ret_is_list,
                            "line": stmt_line,
                            "has_auth": type_has_auth or self._has_directive(dir_blob, _GQL_AUTH_DIRECTIVES),
                            "has_scope": self._has_directive(dir_blob, _GQL_SCOPE_DIRECTIVES)
                            or any(kw in dir_blob.lower() for kw in ("owner", "tenant", "currentuser", "self")),
                        }
                    )
                i += 1

            entry = parsed_types.setdefault(type_name, {"line": type_start_line, "fields": []})
            entry["fields"].extend(fields_list)

        # Evaluate Rules (a), (b), (c), (d)
        for type_name, tinfo in parsed_types.items():
            is_query = type_name == "Query"
            is_mutation = type_name == "Mutation"

            for fld in tinfo["fields"]:
                fname = fld["name"]
                fname_low = fname.lower()
                line_no = fld["line"]

                # (a) Unauthenticated Mutations / Sensitive Queries
                if is_mutation and fname_low not in _GQL_PUBLIC_FIELD_EXEMPTIONS and not fld["has_auth"]:
                    findings.append(
                        _make_finding(
                            rule_id="GRAPHQL-AUTH-MISSING-001",
                            title=f"Unauthenticated GraphQL mutation `Mutation.{fname}`",
                            cwe="CWE-306",
                            severity="HIGH",
                            confidence=0.88,
                            file_path=file_path,
                            line=line_no,
                            summary=f"GraphQL mutation `Mutation.{fname}` in {file_path} lacks an auth directive/guard (`@auth`, `@requireAuth`, `@hasRole`).",
                            metadata={"type": type_name, "field": fname, "kind": "mutation"},
                        )
                    )
                elif (
                    is_query
                    and fname_low not in _GQL_PUBLIC_FIELD_EXEMPTIONS
                    and not fld["has_auth"]
                    and any(h in fname_low for h in _GQL_SENSITIVE_QUERY_HINTS)
                ):
                    findings.append(
                        _make_finding(
                            rule_id="GRAPHQL-AUTH-MISSING-001",
                            title=f"Unauthenticated sensitive GraphQL query `Query.{fname}`",
                            cwe="CWE-306",
                            severity="MEDIUM",
                            confidence=0.82,
                            file_path=file_path,
                            line=line_no,
                            summary=f"Sensitive GraphQL query `Query.{fname}` in {file_path} lacks an auth directive/guard.",
                            metadata={"type": type_name, "field": fname, "kind": "query"},
                        )
                    )

                # (b) Horizontal IDOR / Tenant-Param Patterns
                if is_query or is_mutation:
                    idor_args = [a for a in fld["args"] if a.lower() in _GQL_IDOR_PARAM_NAMES]
                    if idor_args and fname_low not in _GQL_PUBLIC_FIELD_EXEMPTIONS and not fld["has_scope"]:
                        findings.append(
                            _make_finding(
                                rule_id="GRAPHQL-IDOR-PARAM-002",
                                title=f"GraphQL horizontal IDOR / missing ownership scope on `{type_name}.{fname}({', '.join(idor_args)})`",
                                cwe="CWE-639",
                                severity="HIGH",
                                confidence=0.84,
                                file_path=file_path,
                                line=line_no,
                                summary=(
                                    f"GraphQL operation `{type_name}.{fname}` accepts identifier parameter(s) "
                                    f"`{', '.join(idor_args)}` without explicit ownership/tenant scope directive (`@owner`, `@tenantScope`, `@hasRole`)."
                                ),
                                metadata={"type": type_name, "field": fname, "idor_params": idor_args},
                            )
                        )

                # (c) Field-Level Sensitive Leaks on Object Types
                if (
                    not is_query
                    and not is_mutation
                    and type_name != "Subscription"
                    and fname_low in _GQL_SENSITIVE_FIELDS
                    and not fld["has_auth"]
                ):
                    findings.append(
                        _make_finding(
                            rule_id="GRAPHQL-FIELD-LEAK-003",
                            title=f"Sensitive field `{type_name}.{fname}` exposed without auth/redaction directive",
                            cwe="CWE-200",
                            severity="HIGH",
                            confidence=0.89,
                            file_path=file_path,
                            line=line_no,
                            summary=(
                                f"GraphQL object field `{type_name}.{fname}` exposes sensitive credential/PII/PHI data "
                                f"without `@auth`, `@admin`, or `@redact` protection."
                            ),
                            metadata={"type": type_name, "field": fname},
                        )
                    )

        # (d) Unbounded Nested List Depth / Cyclic Amplification DoS
        obj_types = {k for k in parsed_types if k not in ("Query", "Mutation", "Subscription")}
        adj: dict[str, list[tuple[str, bool, int]]] = {}
        for tname, tinfo in parsed_types.items():
            edges: list[tuple[str, bool, int]] = []
            for fld in tinfo["fields"]:
                rt = fld["return_type"]
                if rt in obj_types:
                    edges.append((rt, bool(fld["is_list"]), int(fld["line"])))
            adj[tname] = edges

        reported_dos = False
        for start in parsed_types:
            if reported_dos:
                break
            stack: list[tuple[str, list[str], int, int]] = [(start, [start], 0, parsed_types[start]["line"])]
            while stack:
                cur, path, list_edges, first_line = stack.pop()
                for nxt, is_lst, eline in adj.get(cur, []):
                    new_list_edges = list_edges + (1 if is_lst else 0)
                    if nxt in path and new_list_edges >= 1:
                        findings.append(
                            _make_finding(
                                rule_id="GRAPHQL-DOS-BATCH-DEPTH-004",
                                title=f"GraphQL cyclic nested list amplification path (`{' -> '.join(path + [nxt])}`)",
                                cwe="CWE-400",
                                severity="MEDIUM",
                                confidence=0.85,
                                file_path=file_path,
                                line=eline or first_line,
                                summary=(
                                    f"GraphQL schema contains cyclic list nesting (`{' -> '.join(path + [nxt])}`), "
                                    f"enabling exponential alias/depth DoS unless query depth & cost limiters are enforced."
                                ),
                                metadata={"cycle": path + [nxt]},
                            )
                        )
                        reported_dos = True
                        break
                    if len(path) < 4 and nxt not in path:
                        if new_list_edges >= 2 and len(path) >= 2:
                            findings.append(
                                _make_finding(
                                    rule_id="GRAPHQL-DOS-BATCH-DEPTH-004",
                                    title=f"GraphQL unbounded nested list chain (`{' -> '.join(path + [nxt])}`)",
                                    cwe="CWE-400",
                                    severity="MEDIUM",
                                    confidence=0.80,
                                    file_path=file_path,
                                    line=eline or first_line,
                                    summary=(
                                        f"GraphQL schema exposes multi-level nested list traversal (`{' -> '.join(path + [nxt])}`) "
                                        f"vulnerable to nested query/alias amplification without depth/cost caps."
                                    ),
                                    metadata={"chain": path + [nxt]},
                                )
                            )
                            reported_dos = True
                            break
                        stack.append((nxt, path + [nxt], new_list_edges, eline or first_line))
                if reported_dos:
                    break

        return findings

    def audit_introspection(self, doc_or_str: dict[str, Any] | str, *, file_path: str = "introspection.json") -> list[dict[str, Any]]:
        if isinstance(doc_or_str, str):
            try:
                doc = json.loads(doc_or_str)
            except (json.JSONDecodeError, TypeError, ValueError):
                return []
        else:
            doc = doc_or_str
        if not isinstance(doc, dict):
            return []
        schema = doc.get("__schema")
        if not isinstance(schema, dict) and isinstance(doc.get("data"), dict):
            schema = doc["data"].get("__schema")
        if not isinstance(schema, dict):
            return []

        raw_types = schema.get("types")
        if not isinstance(raw_types, list):
            return []

        query_type = str(((schema.get("queryType") or {}).get("name")) or "Query")
        mutation_type = str(((schema.get("mutationType") or {}).get("name")) or "Mutation")
        types_by_name: dict[str, dict[str, Any]] = {}
        for t in raw_types:
            if isinstance(t, dict) and t.get("name") and not str(t["name"]).startswith("__"):
                types_by_name[str(t["name"])] = t

        findings: list[dict[str, Any]] = []
        adj: dict[str, list[tuple[str, bool]]] = {}

        for tname, tobj in types_by_name.items():
            if str(tobj.get("kind") or "OBJECT").upper() != "OBJECT":
                continue
            is_query = tname == query_type
            is_mutation = tname == mutation_type
            edges: list[tuple[str, bool]] = []

            for fld in tobj.get("fields") or []:
                if not isinstance(fld, dict):
                    continue
                fname = str(fld.get("name") or "")
                fname_low = fname.lower()
                desc = str(fld.get("description") or "")
                dirs = [str(d.get("name") or "") for d in (fld.get("directives") or []) if isinstance(d, dict)]
                dir_blob = " ".join(["@" + d for d in dirs] + [desc])
                has_auth = self._has_directive(dir_blob, _GQL_AUTH_DIRECTIVES) or ("requires auth" in desc.lower() or "authenticated" in desc.lower())
                has_scope = self._has_directive(dir_blob, _GQL_SCOPE_DIRECTIVES) or any(
                    kw in desc.lower() for kw in ("owner", "tenant", "scoped to current")
                )

                if is_mutation and fname_low not in _GQL_PUBLIC_FIELD_EXEMPTIONS and not has_auth:
                    findings.append(
                        _make_finding(
                            rule_id="GRAPHQL-AUTH-MISSING-001",
                            title=f"Unauthenticated GraphQL mutation `{tname}.{fname}` (introspection)",
                            cwe="CWE-306",
                            severity="HIGH",
                            confidence=0.87,
                            file_path=file_path,
                            line=1,
                            summary=f"Introspected GraphQL mutation `{tname}.{fname}` in {file_path} lacks documented/directive authorization.",
                            metadata={"type": tname, "field": fname, "kind": "mutation"},
                        )
                    )
                elif (
                    is_query
                    and fname_low not in _GQL_PUBLIC_FIELD_EXEMPTIONS
                    and not has_auth
                    and any(h in fname_low for h in _GQL_SENSITIVE_QUERY_HINTS)
                ):
                    findings.append(
                        _make_finding(
                            rule_id="GRAPHQL-AUTH-MISSING-001",
                            title=f"Unauthenticated sensitive GraphQL query `{tname}.{fname}` (introspection)",
                            cwe="CWE-306",
                            severity="MEDIUM",
                            confidence=0.82,
                            file_path=file_path,
                            line=1,
                            summary=f"Introspected sensitive GraphQL query `{tname}.{fname}` lacks authorization guards.",
                            metadata={"type": tname, "field": fname, "kind": "query"},
                        )
                    )

                if is_query or is_mutation:
                    arg_names = [str(a.get("name") or "") for a in (fld.get("args") or []) if isinstance(a, dict)]
                    idor_args = [a for a in arg_names if a.lower() in _GQL_IDOR_PARAM_NAMES]
                    if idor_args and fname_low not in _GQL_PUBLIC_FIELD_EXEMPTIONS and not has_scope:
                        findings.append(
                            _make_finding(
                                rule_id="GRAPHQL-IDOR-PARAM-002",
                                title=f"GraphQL horizontal IDOR / missing ownership scope on `{tname}.{fname}({', '.join(idor_args)})`",
                                cwe="CWE-639",
                                severity="HIGH",
                                confidence=0.84,
                                file_path=file_path,
                                line=1,
                                summary=f"Introspected operation `{tname}.{fname}` takes `{', '.join(idor_args)}` without ownership/tenant scope.",
                                metadata={"type": tname, "field": fname, "idor_params": idor_args},
                            )
                        )

                if (
                    not is_query
                    and not is_mutation
                    and tname != "Subscription"
                    and fname_low in _GQL_SENSITIVE_FIELDS
                    and not has_auth
                ):
                    findings.append(
                        _make_finding(
                            rule_id="GRAPHQL-FIELD-LEAK-003",
                            title=f"Sensitive field `{tname}.{fname}` exposed in GraphQL schema",
                            cwe="CWE-200",
                            severity="HIGH",
                            confidence=0.88,
                            file_path=file_path,
                            line=1,
                            summary=f"Introspected GraphQL object field `{tname}.{fname}` exposes sensitive data without auth/redaction.",
                            metadata={"type": tname, "field": fname},
                        )
                    )

                rt_name, _, rt_is_list = _unwrap_introspection_type(fld.get("type"))
                if rt_name in types_by_name and rt_name not in (query_type, mutation_type):
                    edges.append((rt_name, rt_is_list))
            adj[tname] = edges

        reported = False
        for start in adj:
            if reported:
                break
            stack: list[tuple[str, list[str], int]] = [(start, [start], 0)]
            while stack:
                cur, path, list_cnt = stack.pop()
                for nxt, is_lst in adj.get(cur, []):
                    nl = list_cnt + (1 if is_lst else 0)
                    if (nxt in path and nl >= 1) or (nl >= 2 and len(path) >= 2):
                        findings.append(
                            _make_finding(
                                rule_id="GRAPHQL-DOS-BATCH-DEPTH-004",
                                title=f"GraphQL nested/cyclic list amplification path (`{' -> '.join(path + [nxt])}`)",
                                cwe="CWE-400",
                                severity="MEDIUM",
                                confidence=0.83,
                                file_path=file_path,
                                line=1,
                                summary=f"Introspected schema permits nested/cyclic list expansion (`{' -> '.join(path + [nxt])}`) risking alias/depth DoS.",
                                metadata={"path": path + [nxt]},
                            )
                        )
                        reported = True
                        break
                    if len(path) < 4 and nxt not in path:
                        stack.append((nxt, path + [nxt], nl))
                if reported:
                    break

        return findings

    def audit_embedded_code(self, file_path: str, code_text: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        src = str(code_text or "")
        for m in _GQL_EMBEDDED_BLOCK_RX.finditer(src):
            block = next((g for g in m.groups() if g is not None), "")
            if not block.strip() or ("type " not in block and "schema " not in block):
                continue
            line_off = src[: m.start()].count("\n")
            findings.extend(self.audit_sdl(block, file_path=file_path, line_offset=line_off))

        has_gql_server = bool(
            re.search(
                r"\b(?:ApolloServer|createYoga|graphqlHTTP|GraphQLSchema|strawberry\.Schema|graphene\.Schema)\b",
                src,
            )
        )
        if has_gql_server:
            allows_batch = bool(re.search(r"allowBatchedHttpRequests\s*:\s*true", src, re.IGNORECASE))
            has_depth_or_cost = bool(
                re.search(
                    r"(?:depthLimit|maxDepth|costLimit|queryComplexity|QueryDepthLimiter|validationRules)",
                    src,
                    re.IGNORECASE,
                )
            )
            if allows_batch or not has_depth_or_cost:
                pos = 0
                m_srv = re.search(
                    r"\b(?:ApolloServer|createYoga|graphqlHTTP|GraphQLSchema|strawberry\.Schema|graphene\.Schema)\b",
                    src,
                )
                if m_srv:
                    pos = m_srv.start()
                findings.append(
                    _make_finding(
                        rule_id="GRAPHQL-DOS-BATCH-DEPTH-004",
                        title="GraphQL server enables batching or omits query depth/cost limiters",
                        cwe="CWE-400",
                        severity="MEDIUM",
                        confidence=0.81,
                        file_path=file_path,
                        line=src[:pos].count("\n") + 1,
                        summary=(
                            f"GraphQL server configuration in {file_path} "
                            f"{'enables `allowBatchedHttpRequests: true`' if allows_batch else 'lacks depth/complexity validation rules'}."
                        ),
                        metadata={"allowBatchedHttpRequests": allows_batch, "has_depth_or_cost_limit": has_depth_or_cost},
                    )
                )
        return findings

    def audit(
        self,
        schema_or_path: str | Path | dict[str, Any],
        *,
        file_path: str = "schema.graphql",
    ) -> list[dict[str, Any]]:
        if isinstance(schema_or_path, dict):
            return self.audit_introspection(schema_or_path, file_path=file_path)
        if isinstance(schema_or_path, Path) or (
            isinstance(schema_or_path, str)
            and "\n" not in schema_or_path
            and len(schema_or_path) < 400
            and Path(schema_or_path).exists()
        ):
            p = Path(schema_or_path)
            if p.is_dir():
                out: list[dict[str, Any]] = []
                for walk_root, dirs, fnames in os.walk(p):
                    dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
                    for fn in sorted(fnames):
                        fp = Path(walk_root) / fn
                        ext = fp.suffix.lower()
                        if ext in (".graphql", ".gql", ".json") or ext in _CODE_EXTS:
                            try:
                                txt = fp.read_text(encoding="utf-8", errors="replace")
                            except OSError:
                                continue
                            rel = fp.relative_to(p).as_posix()
                            if ext in (".graphql", ".gql"):
                                out.extend(self.audit_sdl(txt, file_path=rel))
                            elif ext == ".json" and '"__schema"' in txt:
                                out.extend(self.audit_introspection(txt, file_path=rel))
                            elif ext in _CODE_EXTS:
                                out.extend(self.audit_embedded_code(rel, txt))
                return out
            if p.is_file():
                txt = p.read_text(encoding="utf-8", errors="replace")
                rel_fp = file_path if file_path != "schema.graphql" else p.name
                if p.suffix.lower() == ".json":
                    return self.audit_introspection(txt, file_path=rel_fp)
                if p.suffix.lower() in _CODE_EXTS:
                    return self.audit_embedded_code(rel_fp, txt)
                return self.audit_sdl(txt, file_path=rel_fp)

        raw = str(schema_or_path or "")
        if raw.lstrip().startswith("{") and '"__schema"' in raw:
            return self.audit_introspection(raw, file_path=file_path)
        if any(tok in raw for tok in ("gql`", "graphql`", "buildSchema(", "ApolloServer", "createYoga")):
            return self.audit_embedded_code(file_path, raw)
        return self.audit_sdl(raw, file_path=file_path)


def audit_graphql_schema(
    schema_or_path: str | Path | dict[str, Any],
    *,
    file_path: str = "schema.graphql",
) -> list[dict[str, Any]]:
    """Public entrypoint auditing GraphQL SDL, embedded schema code, or introspection JSON."""
    return GraphQLSchemaAuthAuditor().audit(schema_or_path, file_path=file_path)


def _which_is_unmocked() -> bool:
    return (
        getattr(shutil.which, "__module__", None) == "shutil"
        and getattr(shutil.which, "__qualname__", None) == "which"
    )


def _resolve_go_tool(name: str) -> str | None:
    cand = shutil.which(name)
    if cand:
        return cand
    if not _which_is_unmocked():
        return None
    suffixes = (".exe", "") if os.name == "nt" else ("",)
    extra_dirs = (
        Path.home() / "go" / "bin",
        Path(r"C:\Program Files\Go\bin"),
        Path(__file__).resolve().parent.parent / "bin",
    )
    for base in extra_dirs:
        if not base.is_dir():
            continue
        for suf in suffixes:
            cand_p = base / f"{name}{suf}"
            if cand_p.is_file():
                if os.name != "nt" and not os.access(str(cand_p), os.X_OK):
                    continue
                return str(cand_p)
    return None


def _resolve_pd_httpx() -> str | None:
    cand = shutil.which("httpx")
    if cand:
        if not _is_python_httpx_cli_binary(cand):
            return cand
        if _which_is_unmocked():
            alt = _find_non_python_httpx_on_path(cand)
            if alt:
                return alt
    if not _which_is_unmocked():
        return None
    suffixes = (".exe", "") if os.name == "nt" else ("",)
    extra_dirs = (
        Path.home() / "go" / "bin",
        Path(r"C:\Program Files\Go\bin"),
        Path(__file__).resolve().parent.parent / "bin",
    )
    for base in extra_dirs:
        if not base.is_dir():
            continue
        for suf in suffixes:
            cand_p = base / f"httpx{suf}"
            if cand_p.is_file():
                if os.name != "nt" and not os.access(str(cand_p), os.X_OK):
                    continue
                cand_s = str(cand_p)
                if not _is_python_httpx_cli_binary(cand_s):
                    return cand_s
    return None


def _resolve_schemathesis_argv() -> list[str] | None:
    cand = shutil.which("schemathesis")
    if cand:
        return [cand]
    if not _which_is_unmocked():
        return None
    try:
        spec = importlib.util.find_spec("schemathesis")
    except (ImportError, ValueError, AttributeError, OSError):
        spec = None
    if spec is not None:
        return [sys.executable, "-m", "schemathesis"]
    return None


def _extract_url_host(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    if "://" in s:
        try:
            return (urlparse(s).hostname or "").strip("[] ").lower()
        except ValueError:
            return ""
    return _clean_host(s)


def _is_in_target_scope(cand_host: str, base_host: str) -> bool:
    c = (cand_host or "").strip("[] ").lower().rstrip(".")
    b = (base_host or "").strip("[] ").lower().rstrip(".")
    if not c or not b:
        return False
    if c == b:
        return True
    try:
        ipaddress.ip_address(b)
        return False
    except ValueError:
        pass
    return c.endswith("." + b)


def _is_valid_live_target(
    raw_url_or_host: str,
    *,
    base_host: str,
    allow_private: bool,
    rust_authorize: Any = None,
) -> bool:
    s = str(raw_url_or_host or "").strip()
    if not s or "@" in s:
        return False
    if "://" in s:
        try:
            p = urlparse(s)
        except ValueError:
            return False
        if (p.scheme or "").lower() not in ("http", "https"):
            return False
        if p.username is not None or p.password is not None:
            return False
    cand_host = _extract_url_host(s)
    if not cand_host:
        return False
    if not _is_in_target_scope(cand_host, base_host):
        return False
    ok_host, _ = validate_target_host(cand_host, allow_private=allow_private)
    if not ok_host:
        return False
    if rust_authorize is not None:
        try:
            if not rust_authorize(cand_host):
                return False
        except Exception:  # noqa: BLE001
            return False
    return True


def _parse_subfinder_jsonl(
    stdout: str,
    *,
    base_host: str,
    allow_private: bool,
    rust_authorize: Any = None,
) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        cand = ""
        if line.startswith("{"):
            try:
                rec = json.loads(line)
                if isinstance(rec, dict):
                    cand = str(rec.get("host") or rec.get("domain") or rec.get("url") or "").strip()
            except json.JSONDecodeError:
                continue
        else:
            cand = line
        if not cand:
            continue
        if not _is_valid_live_target(
            cand,
            base_host=base_host,
            allow_private=allow_private,
            rust_authorize=rust_authorize,
        ):
            continue
        key = cand.lower()
        if key not in seen:
            seen.add(key)
            out.append(cand)
    return out


_OPENAPI_SPEC_SUFFIXES: tuple[str, ...] = (
    "openapi.json",
    "openapi.yaml",
    "openapi.yml",
    "swagger.json",
    "swagger.yaml",
    "v2/api-docs",
    "v3/api-docs",
)


def _parse_httpx_jsonl(
    stdout: str,
    *,
    base_host: str,
    allow_private: bool,
    rust_authorize: Any = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    live_spec_urls: list[str] = []
    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        rec_url = str(rec.get("url") or rec.get("final_url") or rec.get("input") or "").strip()
        if not rec_url or not _is_valid_live_target(
            rec_url,
            base_host=base_host,
            allow_private=allow_private,
            rust_authorize=rust_authorize,
        ):
            continue
        raw_sc = rec.get("status_code") if rec.get("status_code") is not None else rec.get("status-code")
        try:
            status_code: int | None = int(raw_sc) if raw_sc is not None else None
        except (TypeError, ValueError):
            status_code = None
        title = str(rec.get("title") or "").strip()
        raw_hdrs = rec.get("header") if isinstance(rec.get("header"), dict) else rec.get("headers")
        tech = rec.get("tech") if rec.get("tech") is not None else rec.get("technologies")

        try:
            url_path = (urlparse(rec_url).path or "/").lower()
        except ValueError:
            url_path = "/"

        high_paths = ("/admin", "/internal", "/actuator", "/metrics", "/debug")
        med_paths = (
            "/swagger",
            "/openapi",
            "/api-docs",
            "/v2/api-docs",
            "/v3/api-docs",
            "/graphql",
            "/graphiql",
            "/redoc",
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
            "/.well-known/jwks.json",
        )
        is_high_exp = any(p in url_path for p in high_paths)
        is_med_exp = any(p in url_path for p in med_paths) or any(
            kw in title.lower() for kw in ("swagger", "openapi", "graphiql")
        )
        if (status_code is None or status_code < 400) and (is_high_exp or is_med_exp):
            findings.append(
                _make_finding(
                    rule_id="API-HTTPX-EXPOSURE-007",
                    title=f"Live API/admin/spec endpoint exposed at `{rec_url}`",
                    cwe="CWE-284" if is_high_exp else "CWE-200",
                    severity="HIGH" if is_high_exp else "MEDIUM",
                    confidence=0.84,
                    file_path=rec_url,
                    line=1,
                    summary=f"Live `httpx` probe discovered `{rec_url}` (status={status_code}, title={title!r}).",
                    metadata={"url": rec_url, "status_code": status_code, "title": title, "tech": tech},
                    is_live=True,
                )
            )
            if (
                any(tok in url_path or tok in title.lower() for tok in ("openapi", "swagger", "api-docs"))
                and rec_url not in live_spec_urls
            ):
                live_spec_urls.append(rec_url)

        if isinstance(raw_hdrs, dict) and len(raw_hdrs) > 0 and (status_code is None or 200 <= status_code < 400):
            hdr_map = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
            missing: list[str] = []
            if "content-security-policy" not in hdr_map:
                missing.append("Content-Security-Policy")
            if "x-content-type-options" not in hdr_map:
                missing.append("X-Content-Type-Options")
            if "x-frame-options" not in hdr_map and "frame-ancestors" not in hdr_map.get(
                "content-security-policy", ""
            ).lower():
                missing.append("X-Frame-Options")
            if rec_url.lower().startswith("https://") and "strict-transport-security" not in hdr_map:
                missing.append("Strict-Transport-Security")
            if missing:
                findings.append(
                    _make_finding(
                        rule_id="API-HTTPX-HEADERS-008",
                        title=f"Live endpoint `{rec_url}` missing {len(missing)} security header(s)",
                        cwe="CWE-693",
                        severity="MEDIUM" if len(missing) >= 3 else "LOW",
                        confidence=0.80,
                        file_path=rec_url,
                        line=1,
                        summary=f"Live `httpx` response for `{rec_url}` omits: {', '.join(missing)}.",
                        metadata={
                            "url": rec_url,
                            "missing_headers": missing,
                            "status_code": status_code,
                            "tech": tech,
                        },
                        is_live=True,
                    )
                )
    return findings, live_spec_urls


def _parse_katana_jsonl(
    stdout: str,
    *,
    base_host: str,
    allow_private: bool,
    rust_authorize: Any = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    live_spec_urls: list[str] = []
    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        req = rec.get("request") if isinstance(rec.get("request"), dict) else {}
        resp = rec.get("response") if isinstance(rec.get("response"), dict) else {}
        ep_url = str(
            req.get("endpoint") or req.get("url") or rec.get("endpoint") or rec.get("url") or ""
        ).strip()
        if not ep_url or not _is_valid_live_target(
            ep_url,
            base_host=base_host,
            allow_private=allow_private,
            rust_authorize=rust_authorize,
        ):
            continue
        method = str(req.get("method") or rec.get("method") or "GET").upper()
        raw_sc = (
            resp.get("status_code")
            if resp.get("status_code") is not None
            else (resp.get("status-code") if resp.get("status-code") is not None else rec.get("status_code"))
        )
        try:
            status_code: int | None = int(raw_sc) if raw_sc is not None else None
        except (TypeError, ValueError):
            status_code = None

        if status_code is not None and status_code >= 400:
            continue

        try:
            ep_path = (urlparse(ep_url).path or "/").lower()
        except ValueError:
            ep_path = "/"

        is_spec_ep = any(s in ep_path for s in _OPENAPI_SPEC_SUFFIXES) or ep_path.endswith(
            ("/openapi", "/swagger", "/api-docs")
        )
        if is_spec_ep:
            findings.append(
                _make_finding(
                    rule_id="API-KATANA-SPEC-009",
                    title=f"Exposed OpenAPI/Swagger specification discovered at `{ep_url}`",
                    cwe="CWE-200",
                    severity="MEDIUM",
                    confidence=0.86,
                    file_path=ep_url,
                    line=1,
                    summary=f"`katana` crawler discovered live OpenAPI/Swagger spec `{method} {ep_url}`.",
                    metadata={"url": ep_url, "method": method, "status_code": status_code},
                    is_live=True,
                )
            )
            if ep_url not in live_spec_urls:
                live_spec_urls.append(ep_url)
            continue

        is_high_ep = "/admin" in ep_path or "/internal" in ep_path
        is_med_ep = any(
            tok in ep_path
            for tok in (
                "/.well-known/openid-configuration",
                "/.well-known/oauth-authorization-server",
                "/.well-known/jwks.json",
                "/graphql",
                "/graphiql",
                "/oauth",
                "/jwt",
            )
        ) or any(s in ep_path for s in _SENSITIVE_OPENAPI_PATHS)
        if is_high_ep or is_med_ep:
            findings.append(
                _make_finding(
                    rule_id="API-KATANA-ENDPOINT-010",
                    title=f"Sensitive live API/auth endpoint discovered at `{ep_url}`",
                    cwe="CWE-284" if is_high_ep else "CWE-200",
                    severity="HIGH" if is_high_ep else "MEDIUM",
                    confidence=0.82,
                    file_path=ep_url,
                    line=1,
                    summary=f"`katana` crawler discovered sensitive route `{method} {ep_url}`.",
                    metadata={"url": ep_url, "method": method, "status_code": status_code},
                    is_live=True,
                )
            )
    return findings, live_spec_urls


def _parse_schemathesis_output(
    stdout: str,
    stderr: str,
    returncode: int,
    *,
    spec_label: str,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_routes: set[str] = set()

    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        status_str = str(rec.get("status") or "").upper()
        sc = rec.get("status_code")
        is_fail = status_str == "FAILURE" or "failure" in rec or (isinstance(sc, int) and sc >= 500)
        if is_fail:
            method = str(rec.get("method") or "UNKNOWN").upper()
            path = str(rec.get("path") or rec.get("endpoint") or "/")
            route_key = f"{method} {path}"
            if route_key in seen_routes:
                continue
            seen_routes.add(route_key)
            findings.append(
                _make_finding(
                    rule_id="API-SCHEMATHESIS-5XX-011",
                    title=f"Schemathesis detected server error on `{route_key}`",
                    cwe="CWE-755",
                    severity="HIGH",
                    confidence=0.89,
                    file_path=spec_label,
                    line=1,
                    summary=f"Non-destructive `schemathesis` probe triggered `not_a_server_error` failure on `{route_key}` ({spec_label}).",
                    metadata={"spec": spec_label, "route": route_key, "status_code": sc},
                    is_live=True,
                )
            )

    if findings:
        return findings

    if returncode != 0:
        combined = ((stdout or "") + "\n" + (stderr or "")).strip()
        low = combined.lower()
        markers = ("not_a_server_error", "500", "502", "503", "504", "server error", "failed", "status code")
        if any(mk in low for mk in markers):
            m_route = re.search(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s\)\],;]*)", combined)
            route_str = f"{m_route.group(1)} {m_route.group(2)}" if m_route else spec_label
            findings.append(
                _make_finding(
                    rule_id="API-SCHEMATHESIS-5XX-011",
                    title=f"Schemathesis check failure on `{route_str}`",
                    cwe="CWE-755",
                    severity="HIGH",
                    confidence=0.87,
                    file_path=spec_label,
                    line=1,
                    summary=f"Non-destructive `schemathesis` run exited {returncode} on `{route_str}`: {combined[:220]}",
                    metadata={"spec": spec_label, "route": route_str, "returncode": returncode},
                    is_live=True,
                )
            )
    return findings


def _is_openapi_spec_file(path: Path) -> bool:
    try:
        if not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
            return False
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix.lower() == ".json":
            doc = json.loads(text)
        else:
            doc = yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError, TypeError, ValueError):
        return False
    if not isinstance(doc, dict):
        return False
    if "openapi" not in doc and "swagger" not in doc:
        return False
    paths = doc.get("paths")
    return isinstance(paths, dict) and len(paths) > 0


def _run_authorized_live_pipeline(
    *,
    program: str,
    target_hosts: Sequence[str],
    eligibility_db: Any,
    max_rps: float,
    spec_targets: Sequence[Path | str] = (),
    repo_root: Path | None = None,
    researcher_handle: str | None = None,
    outbound_proxy: str | None = None,
) -> list[dict[str, Any]]:
    """
    Strictly fail-closed live API surface pipeline (`subfinder` -> `httpx` -> `katana` -> `schemathesis`).
    Hydrates `ProgramComplianceContext` to enforce Tier 1 prohibitions, exact DNS label-boundary
    scope allowlists, fractional sub-1 RPS pacing, per-program attribution headers, and no
    out-of-scope redirects.
    """
    from engine.proxy_routing import (
        build_proxy_env,
        get_active_outbound_proxy,
        projectdiscovery_proxy_args,
    )
    from engine.request_hygiene import build_program_compliance_context

    eff_outbound_proxy = get_active_outbound_proxy(outbound_proxy)
    proxy_subproc_env = build_proxy_env(None, eff_outbound_proxy) if eff_outbound_proxy else None

    ctx = build_program_compliance_context(
        program,
        eligibility_db=eligibility_db,
        researcher_handle=researcher_handle,
        max_rps_cap=min(max(0.05, float(max_rps)), 2.0),
    )
    if not ctx.eligible or not ctx.live_allowed or ctx.rate_limiter is None:
        return []

    limiter = ctx.rate_limiter
    eff_rps = ctx.effective_max_rps
    pd_rate_args: list[str] = (
        ["-rlm", str(max(1, round(eff_rps * 60.0)))]
        if eff_rps < 1.0
        else ["-rl", str(max(1, int(eff_rps)))]
    )
    cli_header_args: list[str] = []
    for hk, hv in ctx.to_cli_header_pairs():
        cli_header_args.extend(["-H", f"{hk}: {hv}"])

    safe_hosts: list[str] = []
    for raw_host in target_hosts:
        h = str(raw_host or "").strip()
        if not h or "@" in h:
            continue
        if "://" in h:
            try:
                p = urlparse(h)
            except ValueError:
                continue
            if (p.scheme or "").lower() not in ("http", "https"):
                continue
            if p.username is not None or p.password is not None or not p.hostname:
                continue
        ok_auth, _ = ctx.authorize_live_host(h, allow_loopback=True)
        if not ok_auth:
            continue
        safe_hosts.append(h)

    if not safe_hosts:
        return []

    # Optional Rust/Kani scope gatekeeper check if available
    try:
        from engine.rust_scope_bridge import authorize_intent as _rust_authorize  # type: ignore
    except ImportError:
        _rust_authorize = None

    findings: list[dict[str, Any]] = []
    seen_finding_keys: set[tuple[str, str, int]] = set()

    def _add_live_findings(items: Sequence[dict[str, Any]]) -> None:
        for item in items:
            key = (str(item.get("rule_id", "")), str(item.get("file_path", "")), int(item.get("line", 1)))
            if key not in seen_finding_keys:
                seen_finding_keys.add(key)
                findings.append(item)

    subfinder_bin = _resolve_go_tool("subfinder")
    httpx_bin = _resolve_pd_httpx()
    katana_bin = _resolve_go_tool("katana")
    schemathesis_argv = _resolve_schemathesis_argv()

    for host in safe_hosts:
        base_host = _extract_url_host(host)
        parent_is_loopback = is_explicit_loopback_host(base_host)
        scheme = urlparse(host).scheme.lower() if "://" in host else "https"

        if _rust_authorize is not None:
            try:
                if not _rust_authorize(base_host):
                    continue
            except Exception:  # noqa: BLE001, S112
                continue

        initial_url = host if host.startswith(("http://", "https://")) else f"https://{host}"
        discovered_urls: list[str] = [initial_url]
        live_spec_urls: list[str] = []

        is_ip_literal = False
        try:
            ipaddress.ip_address(base_host)
            is_ip_literal = True
        except ValueError:
            is_ip_literal = False

        if subfinder_bin and not parent_is_loopback and not is_ip_literal:
            cmd = [subfinder_bin, "-d", base_host, "-silent", "-json"]
            ok_cmd, _ = validate_command_tokens(cmd)
            if ok_cmd:
                limiter.acquire()
                try:
                    proc = silent_subprocess_run(
                        cmd,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=None,
                        **(dict(env=proxy_subproc_env) if proxy_subproc_env else {}),
                    )
                    sub_hits = _parse_subfinder_jsonl(
                        proc.stdout or "",
                        base_host=base_host,
                        allow_private=parent_is_loopback,
                        rust_authorize=_rust_authorize,
                    )
                    for sub in sub_hits:
                        ok_sub, _ = ctx.authorize_live_host(sub, allow_loopback=parent_is_loopback)
                        if not ok_sub:
                            continue
                        sub_url = sub if sub.startswith(("http://", "https://")) else f"{scheme}://{sub}"
                        if sub_url not in discovered_urls:
                            discovered_urls.append(sub_url)
                        sub_host = _extract_url_host(sub)
                        if sub_host.startswith(("admin.", "internal.", "staging.", "dev.", "swagger.", "oauth.", "oidc.")):
                            _add_live_findings(
                                [
                                    _make_finding(
                                        rule_id="API-SURFACE-SUBDOMAIN-007",
                                        title=f"Interesting API/admin subdomain discovered: `{sub_host}`",
                                        cwe="CWE-200",
                                        severity="LOW",
                                        confidence=0.75,
                                        file_path=sub_url,
                                        line=1,
                                        summary=f"`subfinder` discovered sensitive subdomain `{sub_host}` for `{base_host}`.",
                                        metadata={"subdomain": sub_host, "parent_host": base_host},
                                        is_live=True,
                                    )
                                ]
                            )
                except (OSError, subprocess.TimeoutExpired):
                    pass

        for url in discovered_urls[:5]:
            if httpx_bin:
                cmd = [
                    httpx_bin,
                    "-u",
                    url,
                    "-silent",
                    "-jsonl",
                    "-status-code",
                    "-title",
                    "-tech-detect",
                    *pd_rate_args,
                    *cli_header_args,
                    *projectdiscovery_proxy_args("httpx", eff_outbound_proxy),
                ]
                ok_cmd, _ = validate_command_tokens(cmd)
                if ok_cmd:
                    limiter.acquire()
                    try:
                        proc = silent_subprocess_run(
                            cmd,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=None,
                            **(dict(env=proxy_subproc_env) if proxy_subproc_env else {}),
                        )
                        hx_findings, hx_specs = _parse_httpx_jsonl(
                            proc.stdout or "",
                            base_host=base_host,
                            allow_private=parent_is_loopback,
                            rust_authorize=_rust_authorize,
                        )
                        _add_live_findings(hx_findings)
                        for sp in hx_specs:
                            if sp not in live_spec_urls:
                                live_spec_urls.append(sp)
                    except (OSError, subprocess.TimeoutExpired):
                        pass

            if katana_bin:
                cmd = [
                    katana_bin,
                    "-u",
                    url,
                    "-silent",
                    "-jsonl",
                    "-d",
                    "2",
                    *pd_rate_args,
                    *cli_header_args,
                    *projectdiscovery_proxy_args("katana", eff_outbound_proxy),
                ]
                ok_cmd, _ = validate_command_tokens(cmd)
                if ok_cmd:
                    limiter.acquire()
                    try:
                        proc = silent_subprocess_run(
                            cmd,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=None,
                            **(dict(env=proxy_subproc_env) if proxy_subproc_env else {}),
                        )
                        kt_findings, kt_specs = _parse_katana_jsonl(
                            proc.stdout or "",
                            base_host=base_host,
                            allow_private=parent_is_loopback,
                            rust_authorize=_rust_authorize,
                        )
                        _add_live_findings(kt_findings)
                        for sp in kt_specs:
                            if sp not in live_spec_urls:
                                live_spec_urls.append(sp)
                    except (OSError, subprocess.TimeoutExpired):
                        pass

        if schemathesis_argv:
            schemathesis_targets: list[tuple[str, str | None]] = []
            seen_specs: set[str] = set()
            for sp_url in live_spec_urls[:3]:
                if sp_url not in seen_specs:
                    seen_specs.add(sp_url)
                    schemathesis_targets.append((sp_url, None))
            if discovered_urls:
                primary_base = discovered_urls[0]
                local_added = 0
                for sp_path in spec_targets:
                    if local_added >= 2:
                        break
                    p_obj = Path(sp_path)
                    if not _is_openapi_spec_file(p_obj):
                        continue
                    p_str = str(p_obj)
                    if p_str not in seen_specs:
                        seen_specs.add(p_str)
                        schemathesis_targets.append((p_str, primary_base))
                        local_added += 1

            sch_rate = f"{max(1, round(eff_rps * 60.0))}/m" if eff_rps < 1.0 else f"{int(eff_rps)}/s"
            for spec_target, base_url_opt in schemathesis_targets[:3]:
                target_check = base_url_opt if base_url_opt is not None else spec_target
                if not _is_valid_live_target(
                    target_check,
                    base_host=base_host,
                    allow_private=parent_is_loopback,
                    rust_authorize=_rust_authorize,
                ):
                    continue
                cmd = [
                    *schemathesis_argv,
                    "run",
                    "--checks=not_a_server_error",
                    "--max-examples=5",
                    f"--rate-limit={sch_rate}",
                    *cli_header_args,
                ]
                if base_url_opt is not None:
                    cmd.extend(["--url", base_url_opt, str(spec_target)])
                else:
                    cmd.append(str(spec_target))
                ok_cmd, _ = validate_command_tokens(cmd)
                if not ok_cmd:
                    continue
                limiter.acquire()
                spec_label = str(spec_target)
                if base_url_opt is not None and repo_root is not None:
                    try:
                        spec_label = Path(spec_target).relative_to(repo_root).as_posix()
                    except ValueError:
                        spec_label = str(spec_target)
                try:
                    proc = silent_subprocess_run(
                        cmd,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=None,
                        **(dict(env=proxy_subproc_env) if proxy_subproc_env else {}),
                    )
                    sch_findings = _parse_schemathesis_output(
                        proc.stdout or "",
                        proc.stderr or "",
                        proc.returncode,
                        spec_label=spec_label,
                    )
                    _add_live_findings(sch_findings)
                except (OSError, subprocess.TimeoutExpired):
                    pass

    return findings


def audit_api_and_jwt(
    repo_path: Path | str,
    *,
    program: str = "",
    embedded: bool = False,
    no_external_scanners: bool = False,
    allow_live: bool = False,
    eligibility_db: Any = None,
    max_rps: float = 2.0,
    target_hosts: Sequence[str] | None = None,
    target_files: Sequence[Path | str] | None = None,
    cached_files: Sequence[Path | str] | None = None,
    researcher_handle: str | None = None,
    outbound_proxy: str | None = None,
) -> list[dict[str, Any]]:
    """
    Runs offline JWT/JWS/SD-JWT/OID4VCI and OpenAPI authentication auditing across `repo_path`
    (or strictly scoped to `target_files` when provided for fast `<72h` diff scanning).
    Live API pipeline (`subfinder`/`httpx`/`katana`/`schemathesis`) remains disabled unless
    `allow_live=True and not embedded and not no_external_scanners` AND `ProgramComplianceContext.live_allowed`.
    """
    ok_mount, resolved_repo = validate_mount_path(repo_path)
    if not ok_mount:
        return []
    root = Path(resolved_repo)

    code_targets: list[Path] = []
    spec_targets: list[Path] = []
    eff_file_list = target_files if target_files is not None else cached_files
    if eff_file_list is not None:
        seen_paths: set[Path] = set()
        for raw_f in eff_file_list:
            cand = Path(raw_f)
            cand = (root / cand).resolve() if not cand.is_absolute() else cand.resolve()
            try:
                cand.relative_to(root)
            except ValueError:
                continue
            if cand in seen_paths or not cand.is_file():
                continue
            seen_paths.add(cand)
            ext = cand.suffix.lower()
            if ext in _CODE_EXTS:
                code_targets.append(cand)
            elif ext in _SPEC_EXTS:
                spec_targets.append(cand)
    else:
        for walk_root, dirs, filenames in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(walk_root) / fname
                ext = fpath.suffix.lower()
                if ext in _CODE_EXTS:
                    code_targets.append(fpath)
                elif ext in _SPEC_EXTS:
                    spec_targets.append(fpath)

    def _scan_path(fpath: Path, is_spec: bool) -> list[dict[str, Any]]:
        try:
            rel = fpath.relative_to(root).as_posix()
            if fpath.stat().st_size > _MAX_FILE_BYTES:
                return []
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        if is_spec:
            if fpath.suffix.lower() in (".graphql", ".gql"):
                return GraphQLSchemaAuthAuditor().audit_sdl(text, file_path=rel)
            return _audit_openapi_spec(rel, text)
        return _audit_code_file(rel, text)

    from engine.concurrency_budget import resolve_inner_workers

    max_workers = max(1, resolve_inner_workers(default=4, workload="io"))
    findings: list[dict[str, Any]] = []
    if code_targets or spec_targets:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(_scan_path, p, False) for p in code_targets] + [
                pool.submit(_scan_path, p, True) for p in spec_targets
            ]
            for fut in futures:
                findings.extend(fut.result())

    if allow_live and not embedded and not no_external_scanners and target_hosts:
        findings.extend(
            _run_authorized_live_pipeline(
                program=program,
                target_hosts=target_hosts,
                eligibility_db=eligibility_db,
                max_rps=max_rps,
                spec_targets=spec_targets,
                repo_root=root,
                researcher_handle=researcher_handle,
                outbound_proxy=outbound_proxy,
            )
        )

    findings.sort(key=lambda f: (f["file_path"], f["line"], f["rule_id"]))
    return findings
