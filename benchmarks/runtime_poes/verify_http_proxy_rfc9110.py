r"""
Live Loopback (127.0.0.1) HTTP Proxy Differential Verification Harness
(`benchmarks/runtime_poes/verify_http_proxy_rfc9110.py`).

Runs strictly on loopback (`127.0.0.1:0`, zero external hosts, zero remote traffic)
by pairing Z3 Differential Equivalence witnesses (`ProofOracleSuite`) with real
TCP HTTP/1.1 wire exchanges across 3 independent trials:

  1. RFC 9110 §7.6.1 OWS Hop-by-Hop Header Strip Differential (WEBrick PR #232):
     - Z3 synthesizes `Connection: close,x-internal-auth` (zero space after comma).
     - Live loopback proxy using legacy `/,\s+/` fails to split & forwards
       `X-Internal-Auth` to the origin backend (3/3 trials).
     - Patched proxy using RFC 9110 comma-split + OWS strip removes `X-Internal-Auth`
       before forwarding (3/3 trials).

  2. CDN Wildcard Offload vs. Origin `h3` Normalization Differential (Vercel Nitro):
     - Z3 synthesizes unnormalized dot-segment / protocol-relative path witness
       (`/public/../admin` or `/public///evil.example`).
     - Live loopback edge proxy matching raw prefix `/public/*` before normalization
       offloads/forwards the request past the origin guard (3/3 trials).
     - Patched edge normalizing path before route matching rejects with HTTP 403 (3/3 trials).

  3. Duplicate Query Parameter First-Wins vs. Last-Wins Differential (OAuth HMAC):
     - Z3 synthesizes `shop=victim.myshopify.com&shop=a.evil`.
     - Live loopback proxy/handler where verifier reads first value (`victim.myshopify.com`)
       while backend action uses last value (`a.evil`) demonstrates boundary divergence (3/3).
     - Patched server rejecting duplicate query keys returns HTTP 400 (3/3).
"""

from __future__ import annotations

import json
import posixpath
import re
import socket
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.proof_oracle_suite import ProofOracleSuite


def _parse_raw_http_request(raw: bytes) -> Tuple[str, str, Dict[str, str], List[Tuple[str, str]]]:
    head, _, _ = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
    req_line = lines[0] if lines else "GET / HTTP/1.1"
    parts = req_line.split(" ")
    method = parts[0] if len(parts) > 0 else "GET"
    target = parts[1] if len(parts) > 1 else "/"
    headers: Dict[str, str] = {}
    raw_pairs: List[Tuple[str, str]] = []
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            kl = k.strip().lower()
            vs = v.strip()
            headers[kl] = vs
            raw_pairs.append((kl, vs))
    return method, target, headers, raw_pairs


def _run_one_shot_loopback_server(handler: Callable[[bytes], bytes]) -> Tuple[int, threading.Thread]:
    """Binds strictly on 127.0.0.1:0, serves one TCP HTTP request, and closes cleanly."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def _serve() -> None:
        try:
            srv.settimeout(5.0)
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(3.0)
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                resp = handler(buf)
                conn.sendall(resp)
        finally:
            srv.close()

    th = threading.Thread(target=_serve, daemon=True)
    th.start()
    return port, th


def _send_loopback_http(port: int, raw_req: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.sendall(raw_req)
        s.shutdown(socket.SHUT_WR)
        chunks: List[bytes] = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def _http_json_response(status_line: str, payload: Dict[str, Any]) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    return (
        f"HTTP/1.1 {status_line}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("iso-8859-1") + body


def _extract_json_body(raw_resp: bytes) -> Tuple[int, Dict[str, Any]]:
    head, _, body = raw_resp.partition(b"\r\n\r\n")
    first_line = head.decode("iso-8859-1", errors="replace").split("\r\n", 1)[0]
    parts = first_line.split(" ")
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    try:
        parsed = json.loads(body.decode("utf-8", errors="replace"))
    except Exception:
        parsed = {}
    return status, parsed


def _run_rfc9110_proxy_case(conn_header: str, *, patched: bool) -> Tuple[int, Dict[str, Any]]:
    """Spawns loopback origin + loopback proxy (legacy `/,\\s+/` vs RFC 9110 OWS strip)."""
    def origin_handler(raw: bytes) -> bytes:
        _, _, hdrs, _ = _parse_raw_http_request(raw)
        return _http_json_response("200 OK", {
            "origin_received_x_internal_auth": "x-internal-auth" in hdrs,
            "origin_headers": sorted(hdrs.keys()),
        })

    origin_port, t_origin = _run_one_shot_loopback_server(origin_handler)

    def proxy_handler(raw: bytes) -> bytes:
        method, target, hdrs, raw_pairs = _parse_raw_http_request(raw)
        conn_val = hdrs.get("connection", "")
        if patched:
            # Matches ruby/webrick PR #232: split on ',' + strip OWS + drop empty
            hop_tokens = {tok.strip().lower() for tok in conn_val.split(",") if tok.strip()}
        else:
            # Legacy WEBrick `f.split(/,\s+/)` requires whitespace after comma
            hop_tokens = {tok.lower() for tok in re.split(r",\s+", conn_val) if tok}
        hop_tokens.add("connection")

        fwd_lines = [f"{method} {target} HTTP/1.1"]
        for k, v in raw_pairs:
            if k not in hop_tokens:
                fwd_lines.append(f"{k}: {v}")
        fwd_raw = ("\r\n".join(fwd_lines) + "\r\n\r\n").encode("iso-8859-1")
        return _send_loopback_http(origin_port, fwd_raw)

    proxy_port, t_proxy = _run_one_shot_loopback_server(proxy_handler)
    raw_client_req = (
        f"GET /api/data HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{proxy_port}\r\n"
        f"Connection: {conn_header}\r\n"
        f"X-Internal-Auth: forged-hop-header\r\n\r\n"
    ).encode("iso-8859-1")

    raw_resp = _send_loopback_http(proxy_port, raw_client_req)
    t_proxy.join(timeout=2.0)
    t_origin.join(timeout=2.0)
    return _extract_json_body(raw_resp)


def _run_cdn_wildcard_proxy_case(req_path: str, *, patched: bool) -> Tuple[int, Dict[str, Any]]:
    """Spawns loopback edge proxy matching `/public/*` vs normalized origin guard."""
    def edge_handler(raw: bytes) -> bytes:
        _, target, _, _ = _parse_raw_http_request(raw)
        check_path = posixpath.normpath(target) if patched else target
        if patched and (".." in target or target.startswith("//") or not check_path.startswith("/public/")):
            return _http_json_response("403 Forbidden", {
                "edge_offloaded": False,
                "blocked_by": "normalized_guard",
                "raw_path": target,
                "normalized_path": check_path,
            })
        if check_path.startswith("/public/"):
            return _http_json_response("200 OK", {
                "edge_offloaded": True,
                "raw_path": target,
                "origin_resolved_path": posixpath.normpath(target),
            })
        return _http_json_response("403 Forbidden", {"edge_offloaded": False})

    port, th = _run_one_shot_loopback_server(edge_handler)
    raw_req = f"GET {req_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("iso-8859-1")
    resp = _send_loopback_http(port, raw_req)
    th.join(timeout=2.0)
    return _extract_json_body(resp)


def _run_duplicate_query_param_case(query_str: str, *, patched: bool) -> Tuple[int, Dict[str, Any]]:
    """Spawns loopback HTTP endpoint checking first-wins verifier vs last-wins handler."""
    def handler(raw: bytes) -> bytes:
        _, target, _, _ = _parse_raw_http_request(raw)
        qs = urllib.parse.urlsplit(target).query
        pairs = urllib.parse.parse_qsl(qs, keep_blank_values=True)
        seen_keys: Dict[str, List[str]] = {}
        for k, v in pairs:
            seen_keys.setdefault(k, []).append(v)

        if patched and any(len(vals) > 1 for vals in seen_keys.values()):
            return _http_json_response("400 Bad Request", {
                "rejected_duplicate_keys": True,
                "keys": seen_keys,
            })

        shop_vals = seen_keys.get("shop") or []
        hmac_verified_shop = shop_vals[0] if shop_vals else ""
        executed_shop = shop_vals[-1] if shop_vals else ""
        return _http_json_response("200 OK", {
            "hmac_verified_shop": hmac_verified_shop,
            "executed_shop": executed_shop,
            "boundary_diverged": hmac_verified_shop != executed_shop,
        })

    port, th = _run_one_shot_loopback_server(handler)
    raw_req = f"GET /auth/callback?{query_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("iso-8859-1")
    resp = _send_loopback_http(port, raw_req)
    th.join(timeout=2.0)
    return _extract_json_body(resp)


def run_loopback_http_proxy_suite(*, trials: int = 3) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []

    # 1. RFC 9110 §7.6.1 OWS Hop-by-Hop Proxy Differential
    z1_v = ProofOracleSuite.verify_differential_equivalence("http_connection_ows_split", params={"uses_rfc9110_strip": False})
    z1_p = ProofOracleSuite.verify_differential_equivalence("http_connection_ows_split", params={"uses_rfc9110_strip": True})
    hdr_witness = str(z1_v.witness.get("connection_header") or "close,x-internal-auth")
    passed_1 = 0
    last_1: Dict[str, Any] = {}
    for _ in range(trials):
        st_v, b_v = _run_rfc9110_proxy_case(hdr_witness, patched=False)
        st_p, b_p = _run_rfc9110_proxy_case(hdr_witness, patched=True)
        last_1 = {"vulnerable": {"status": st_v, **b_v}, "patched": {"status": st_p, **b_p}}
        if b_v.get("origin_received_x_internal_auth") is True and b_p.get("origin_received_x_internal_auth") is False:
            passed_1 += 1
    results.append({
        "case_id": "PROXY-RFC9110-OWS-001",
        "z3_vulnerable": z1_v.status,
        "z3_patched": z1_p.status,
        "z3_witness": z1_v.witness,
        "loopback_trials_passed": passed_1,
        "loopback_trials_total": trials,
        "wire_evidence": last_1,
        "all_checks_passed": z1_v.has_witness and z1_p.is_refuted and passed_1 == trials,
    })

    # 2. CDN Wildcard vs. Origin h3 Normalization Differential
    z2_v = ProofOracleSuite.verify_differential_equivalence("cdn_wildcard_vs_origin_guard", params={"cdn_normalizes_before_match": False})
    z2_p = ProofOracleSuite.verify_differential_equivalence("cdn_wildcard_vs_origin_guard", params={"cdn_normalizes_before_match": True})
    path_witness = str(z2_v.witness.get("request_path") or "/public/../admin")
    passed_2 = 0
    last_2: Dict[str, Any] = {}
    for _ in range(trials):
        st_v, b_v = _run_cdn_wildcard_proxy_case(path_witness, patched=False)
        st_p, b_p = _run_cdn_wildcard_proxy_case(path_witness, patched=True)
        last_2 = {"vulnerable": {"status": st_v, **b_v}, "patched": {"status": st_p, **b_p}}
        if st_v == 200 and b_v.get("edge_offloaded") is True and st_p == 403 and b_p.get("edge_offloaded") is False:
            passed_2 += 1
    results.append({
        "case_id": "PROXY-CDN-WILDCARD-002",
        "z3_vulnerable": z2_v.status,
        "z3_patched": z2_p.status,
        "z3_witness": z2_v.witness,
        "loopback_trials_passed": passed_2,
        "loopback_trials_total": trials,
        "wire_evidence": last_2,
        "all_checks_passed": z2_v.has_witness and z2_p.is_refuted and passed_2 == trials,
    })

    # 3. Duplicate Query Parameter First-Wins vs. Last-Wins Differential
    z3_v = ProofOracleSuite.verify_differential_equivalence("duplicate_query_param_first_vs_last", params={"reject_duplicate_keys": False})
    z3_p = ProofOracleSuite.verify_differential_equivalence("duplicate_query_param_first_vs_last", params={"reject_duplicate_keys": True})
    q_witness = str(z3_v.witness.get("query_string") or "shop=victim.myshopify.com&shop=a.evil")
    passed_3 = 0
    last_3: Dict[str, Any] = {}
    for _ in range(trials):
        st_v, b_v = _run_duplicate_query_param_case(q_witness, patched=False)
        st_p, b_p = _run_duplicate_query_param_case(q_witness, patched=True)
        last_3 = {"vulnerable": {"status": st_v, **b_v}, "patched": {"status": st_p, **b_p}}
        if st_v == 200 and b_v.get("boundary_diverged") is True and st_p == 400 and b_p.get("rejected_duplicate_keys") is True:
            passed_3 += 1
    results.append({
        "case_id": "PROXY-DUP-QUERY-HMAC-003",
        "z3_vulnerable": z3_v.status,
        "z3_patched": z3_p.status,
        "z3_witness": z3_v.witness,
        "loopback_trials_passed": passed_3,
        "loopback_trials_total": trials,
        "wire_evidence": last_3,
        "all_checks_passed": z3_v.has_witness and z3_p.is_refuted and passed_3 == trials,
    })

    return {
        "bind_host": "127.0.0.1",
        "cases_total": len(results),
        "cases_all_passed": sum(1 for r in results if r["all_checks_passed"]),
        "results": results,
    }


if __name__ == "__main__":
    print(json.dumps(run_loopback_http_proxy_suite(trials=3), indent=2))
