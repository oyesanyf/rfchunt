"""
Comprehensive test suite for Module 24: Dedicated Quantum-Ready CBOM & Hybrid PQC Scanner
(`tests/test_pqc_cbom_scanner.py`).

Covers:
  1. Deep Python AST static key generation, constant propagation, weak ciphers/hashes,
     Grover AES-128, legacy TLS, draft PQC vs finalized NIST FIPS 203/204, and CycloneDX 1.6 CBOM.
  2. Multi-language structural scanner (JS/TS, Go, Java, C, Nginx) + native Semgrep custom
     cryptographic AST rules (`rules/semgrep/pqc_cbom_crypto.yaml`).
  3. Static X.509 certificate NIST IR 8547 horizon inspection & zero private-key leakage.
  4. External IBM Quantum Safe / CBOMkit CycloneDX ingestion & PQShield graceful fallback.
  5. Live RFC 8446 / FIPS 203 TLS 1.3 wire prober against:
     - real loopback TLS 1.3 server (classical ECDHE + RSA-2048 cert expiring >2030),
     - loopback simulated `X25519MLKEM768` (0x11EC) ServerHello,
     - loopback simulated draft `X25519Kyber768Draft00` (0x6399) ServerHello,
     - RFC 8446 HelloRetryRequest detection,
     - SSRF / cloud metadata (`169.254.169.254`) and unauthorized public host blocking.
  6. Hybrid static-vs.-live PQC drift & end-to-end HNDL correlation.
  7. End-to-end `--all`, `--ensemble`, CLI flags, MCP `run_pqc_cbom_scan`, and general-profile
     severity preservation (`dropped_count == 0`, `hackerone_gates_applied == False`).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import socket
import ssl
import struct
import threading
from typing import Tuple

import pytest

from engine.cli_parser import build_swarm_parser
from engine.ensemble_orchestrator import EnsembleOrchestrator, ScannerRegistry
from engine.pqc_cbom_scanner import (
    DEFAULT_SEMGREP_CRYPTO_RULES_PATH,
    IBMQuantumSafeCBOMKitWrapper,
    LiveTLSPQCProber,
    MultiLangCryptoStructuralScanner,
    PQShieldCLIWrapper,
    QuantumReadyCBOMScanner,
    SemgrepCryptoASTScanner,
    run_pqc_cbom_scan,
)


def _generate_self_signed_cert_pem(
    tmp_path: Path,
    *,
    key_bits: int = 2048,
    valid_until_year: int = 2033,
    prefix: str = "test_cert",
) -> Tuple[Path, Path]:
    """Generates a real self-signed RSA X.509 certificate and private key in tmp_path."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    not_after = datetime(valid_until_year, 6, 15, tzinfo=timezone.utc)
    if not_after <= now:
        not_after = now + timedelta(days=30)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{prefix}.pem"
    key_path = tmp_path / f"{prefix}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _build_synthetic_server_hello_record(
    *,
    group_id: int,
    cipher_id: int = 0x1302,
    tls_version: int = 0x0304,
    is_hrr: bool = False,
) -> bytes:
    """Builds a minimal valid RFC 8446 ServerHello / HelloRetryRequest record."""
    if is_hrr:
        srv_random = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
    else:
        srv_random = b"\x42" * 32

    exts = bytearray()
    # supported_versions (0x002B)
    exts += struct.pack("!HHH", 0x002B, 2, tls_version)
    # key_share (0x0033)
    if is_hrr:
        exts += struct.pack("!HHH", 0x0033, 2, group_id)
    else:
        ks_data = b"\xAA" * 32
        ks_entry = struct.pack("!HH", group_id, len(ks_data)) + ks_data
        exts += struct.pack("!HH", 0x0033, len(ks_entry)) + ks_entry

    body = (
        b"\x03\x03"  # legacy_version
        + srv_random
        + b"\x00"  # session_id_len = 0
        + struct.pack("!H", cipher_id)
        + b"\x00"  # compression_method = 0
        + struct.pack("!H", len(exts))
        + bytes(exts)
    )
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def _start_synthetic_tls_responder(record_bytes: bytes, *, max_accepts: int = 4) -> Tuple[int, threading.Event, threading.Thread]:
    """Starts a loopback TCP server replying with a raw TLS ServerHello/HRR record."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.5)
    port = srv.getsockname()[1]
    stop_ev = threading.Event()

    def _serve() -> None:
        served = 0
        try:
            while not stop_ev.is_set() and served < max_accepts:
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                served += 1
                try:
                    conn.settimeout(1.0)
                    _ = conn.recv(8192)
                    conn.sendall(record_bytes)
                except OSError:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass
        finally:
            try:
                srv.close()
            except OSError:
                pass

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return port, stop_ev, t


def _start_real_loopback_tls_server(cert_path: Path, key_path: Path, *, max_accepts: int = 6) -> Tuple[int, threading.Event, threading.Thread]:
    """Starts a real OpenSSL TLS 1.3 loopback server with the provided PEM cert/key."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    raw_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw_srv.bind(("127.0.0.1", 0))
    raw_srv.listen(8)
    raw_srv.settimeout(0.5)
    port = raw_srv.getsockname()[1]
    stop_ev = threading.Event()

    def _serve() -> None:
        served = 0
        try:
            while not stop_ev.is_set() and served < max_accepts:
                try:
                    conn, _ = raw_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                served += 1
                try:
                    conn.settimeout(2.0)
                    with ctx.wrap_socket(conn, server_side=True) as tls_conn:
                        try:
                            tls_conn.recv(1024)
                        except OSError:
                            pass
                except (ssl.SSLError, OSError):
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass
        finally:
            try:
                raw_srv.close()
            except OSError:
                pass

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return port, stop_ev, t


def test_python_crypto_ast_and_cyclonedx16_cbom(tmp_path: Path) -> None:
    repo = tmp_path / "py_crypto_app"
    repo.mkdir()
    (repo / "crypto_service.py").write_text(
        """
import hashlib
import os
import ssl
import jwt
import oqs
from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

WEAK_BITS = 1024
allow_classical_fallback = True

def generate_keys():
    k_weak = rsa.generate_private_key(public_exponent=65537, key_size=WEAK_BITS)
    k_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    k_ec = ec.generate_private_key(ec.SECP256R1())
    k_x = x25519.X25519PrivateKey.generate()
    c_ecb = Cipher(algorithms.TripleDES(os.urandom(24)), modes.ECB())
    aes128 = AESGCM(os.urandom(16))
    aes256 = AESGCM(os.urandom(32))
    h_md5 = hashlib.md5(b"data")
    tok = jwt.encode({"sub": "u1"}, "k", algorithm="RS256")
    legacy_proto = ssl.TLSVersion.TLSv1
    draft_kem = oqs.KeyEncapsulation("Kyber768")
    final_kem = oqs.KeyEncapsulation("ML-KEM-1024")
    return k_weak, k_rsa, k_ec, k_x, c_ecb, aes128, aes256, h_md5, tok, legacy_proto, draft_kem, final_kem
""",
        encoding="utf-8",
    )

    out_dir = tmp_path / "reports"
    res = run_pqc_cbom_scan(
        str(repo),
        reports_dir=str(out_dir),
        enable_semgrep_crypto=False,
        enable_live_tls=False,
        enable_external_cbom=False,
    )

    assert res["status"] == "executed_native"
    assert res["zero_findings_dropped"] is True
    assert res["dropped_count"] == 0

    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "PQC-CBOM-WEAK-RSA-KEYSIZE" in rule_ids
    assert "PQC-CBOM-SHOR-RSA-KEYGEN" in rule_ids
    assert "PQC-CBOM-SHOR-ECC-KEYGEN" in rule_ids
    assert "PQC-CBOM-WEAK-SYMMETRIC" in rule_ids
    assert "PQC-CBOM-GROVER-AES128" in rule_ids
    assert "PQC-CBOM-WEAK-HASH-MD5" in rule_ids
    assert "PQC-CBOM-JWT-CLASSICAL-SIG" in rule_ids
    assert "PQC-CBOM-LEGACY-TLS" in rule_ids
    assert "PQC-CBOM-HYBRID-DOWNGRADE" in rule_ids
    assert "PQC-CBOM-DRAFT-PQC-UPGRADE" in rule_ids

    # Verify weak RSA-1024 resolved via constant propagation as CRITICAL
    weak_rsa = next(f for f in res["findings"] if f["rule_id"] == "PQC-CBOM-WEAK-RSA-KEYSIZE")
    assert weak_rsa["severity"] == "CRITICAL"
    assert weak_rsa["algorithm"] == "RSA-1024"

    # Verify CycloneDX 1.6 CBOM file structure
    cbom_path = Path(res["report_files"]["cbom_cdx_json"])
    assert cbom_path.is_file()
    cbom = json.loads(cbom_path.read_text(encoding="utf-8"))
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["components"]
    comp_names = {c["name"] for c in cbom["components"]}
    assert "RSA-1024" in comp_names
    assert "RSA-2048" in comp_names
    assert "ML-KEM-1024" in comp_names
    assert "AES-256-GCM" in comp_names
    assert all(c["type"] == "cryptographic-asset" and "cryptoProperties" in c for c in cbom["components"])
    assert cbom["dependencies"][0]["dependsOn"]

    # Verify Markdown, JSON, and SARIF reports written
    assert Path(res["report_files"]["pqc_cbom_json"]).is_file()
    assert Path(res["report_files"]["pqc_cbom_md"]).is_file()
    assert Path(res["report_files"]["pqc_cbom_sarif"]).is_file()
    sarif = json.loads(Path(res["report_files"]["pqc_cbom_sarif"]).read_text(encoding="utf-8"))
    assert len(sarif["runs"][0]["results"]) == len(res["findings"])


def test_multilang_structural_and_native_semgrep_crypto_ast(tmp_path: Path) -> None:
    repo = tmp_path / "polyglot_repo"
    repo.mkdir()
    (repo / "keygen.js").write_text(
        """
const crypto = require('crypto');
crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
crypto.createCipheriv('aes-128-gcm', key, iv);
crypto.createHash('sha1');
""",
        encoding="utf-8",
    )
    (repo / "tls.go").write_text(
        """
package main
import ("crypto/rsa"; "crypto/tls")
func f() {
    _, _ = rsa.GenerateKey(nil, 2048)
    _ = tls.VersionTLS10
}
""",
        encoding="utf-8",
    )
    (repo / "nginx.conf").write_text("ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\nssl_ecdh_curve X25519MLKEM768:X25519;\n", encoding="utf-8")

    assets, findings, fcnt = MultiLangCryptoStructuralScanner.scan(repo)
    assert fcnt == 3
    algs = {a.name for a in assets}
    assert "RSA" in algs
    assert "AES-128" in algs
    assert "SHA-1" in algs
    assert "TLS-Legacy" in algs
    assert "X25519MLKEM768" in algs
    assert len(findings) >= 4

    # Real native Semgrep custom cryptographic AST ruleset test (when semgrep.exe is installed)
    assert DEFAULT_SEMGREP_CRYPTO_RULES_PATH.is_file()
    if SemgrepCryptoASTScanner.find_semgrep_cmd():
        sg_res = SemgrepCryptoASTScanner.run(repo, use_native_binary=True, timeout=120)
        assert sg_res["status"] == "executed_native", f"Semgrep error: {sg_res}"
        sg_rules = {f["rule_id"] for f in sg_res["findings"]}
        assert any("CLASSICAL-KEYGEN" in r or "RSA" in r for r in sg_rules)
        assert any("WEAK-HASH" in r or "GROVER-AES128" in r or "DEPRECATED-TLS" in r for r in sg_rules)


def test_x509_static_certificate_horizon_and_no_private_key_leak(tmp_path: Path) -> None:
    repo = tmp_path / "pki_repo"
    repo.mkdir()
    _generate_self_signed_cert_pem(repo, key_bits=2048, valid_until_year=2033, prefix="horizon_2033")
    _generate_self_signed_cert_pem(repo, key_bits=1024, valid_until_year=2028, prefix="weak_1024")
    secret_marker = "PRIVATE_KEY_SECRET_NEVER_LEAK_9911"
    (repo / "service.key").write_text(
        f"-----BEGIN PRIVATE KEY-----\n{secret_marker}\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "reports"
    res = run_pqc_cbom_scan(
        str(repo),
        reports_dir=str(out_dir),
        enable_semgrep_crypto=False,
        enable_live_tls=False,
        enable_external_cbom=False,
    )
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "PQC-CBOM-CERT-SHOR-HORIZON-2030" in rule_ids
    assert "PQC-CBOM-CERT-WEAK-RSA" in rule_ids

    # Private key secret marker must NEVER appear in any generated report or CBOM
    for rpath in res["report_files"].values():
        content = Path(rpath).read_text(encoding="utf-8")
        assert secret_marker not in content


def test_external_ibm_cbomkit_and_pqshield_wrappers(tmp_path: Path) -> None:
    sample_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {
                        "primitive": "pke",
                        "parameterSetIdentifier": "2048",
                        "nistQuantumSecurityLevel": 0,
                        "classicalSecurityLevel": 112,
                    },
                },
                "evidence": {"occurrences": [{"location": "src/auth.java", "line": 42}]},
            },
            {
                "type": "cryptographic-asset",
                "name": "ML-KEM-768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.4.2",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "nistQuantumSecurityLevel": 3,
                        "classicalSecurityLevel": 192,
                    },
                },
                "evidence": {"occurrences": [{"location": "src/kem.java", "line": 12}]},
            },
        ],
    }
    assets, findings = IBMQuantumSafeCBOMKitWrapper.parse_cyclonedx_cbom(sample_cbom)
    assert len(assets) == 2
    assert len(findings) == 1
    assert findings[0]["algorithm"] == "RSA-2048"
    assert any(a.is_pqc and a.name == "ML-KEM-768" for a in assets)

    # Graceful offline status when external CLIs are absent
    ibm_status = IBMQuantumSafeCBOMKitWrapper.run(tmp_path, offline=True, allow_docker=False)
    pqs_status = PQShieldCLIWrapper.run(tmp_path)
    assert ibm_status["status"] in ("unavailable_fallback_to_builtin", "executed_native")
    assert pqs_status["status"] in ("unavailable_fallback_to_builtin", "executed_native")


def test_live_tls13_wire_prober_loopback_and_ssrf_guardrails(tmp_path: Path) -> None:
    # 1. SSRF / Cloud metadata strictly blocked even with authorized=True
    imds = LiveTLSPQCProber.probe_endpoint("169.254.169.254", 443, authorized=True, offline=False)
    assert imds["status"] == "blocked_authorization"

    # 2. Unauthorized public host strictly blocked
    unauth = LiveTLSPQCProber.probe_endpoint("example.com", 443, authorized=False, offline=False)
    assert unauth["status"] == "blocked_authorization"

    # 3. Real OpenSSL loopback TLS 1.3 server with RSA-2048 cert expiring 2033
    cert_path, key_path = _generate_self_signed_cert_pem(tmp_path, key_bits=2048, valid_until_year=2033, prefix="live_srv")
    tls_port, stop_ev, thread = _start_real_loopback_tls_server(cert_path, key_path)
    try:
        live_res = LiveTLSPQCProber.probe_endpoint("127.0.0.1", tls_port, authorized=True, offline=True, timeout=4.0)
    finally:
        stop_ev.set()
        thread.join(timeout=3.0)

    assert live_res["status"] == "probed"
    assert live_res["negotiated_version"] in ("TLS 1.3", "TLS 1.2")
    assert live_res["server_hello_sha256"]
    assert live_res["certificate"] is not None
    assert live_res["certificate"]["publicKeyAlgorithm"] == "RSA-2048"
    assert live_res["certificate"]["expiresPastNist2030"] is True
    live_rule_ids = {f["rule_id"] for f in live_res["findings"]}
    assert "PQC-CBOM-CERT-SHOR-HORIZON-2030" in live_rule_ids
    # OpenSSL 3.0.18 negotiates classical x25519/secp256r1 -> verified runtime finding
    if not live_res["pqc_hybrid_supported"]:
        assert any(r in live_rule_ids for r in ("PQC-TLS-CLASSICAL-ONLY-KEX", "PQC-TLS-NO-TLS13-NO-PQC"))
        kex_f = next(f for f in live_res["findings"] if f["rule_id"] in ("PQC-TLS-CLASSICAL-ONLY-KEX", "PQC-TLS-NO-TLS13-NO-PQC"))
        assert kex_f["poe_level"] == 3
        assert kex_f["epistemic_status"] == "PROVEN_RUNTIME"

    # 4. Simulated FIPS 203 X25519MLKEM768 (0x11EC) ServerHello -> PQC hybrid supported!
    mlkem_rec = _build_synthetic_server_hello_record(group_id=0x11EC, cipher_id=0x1302)
    p_mlkem, ev1, t1 = _start_synthetic_tls_responder(mlkem_rec)
    try:
        res_mlkem = LiveTLSPQCProber.probe_endpoint("127.0.0.1", p_mlkem, authorized=True, offline=True, timeout=3.0)
    finally:
        ev1.set()
        t1.join(timeout=2.0)
    assert res_mlkem["status"] == "probed"
    assert res_mlkem["pqc_hybrid_supported"] is True
    assert res_mlkem["negotiated_key_exchange_group"] == "X25519MLKEM768"
    assert not any(f["rule_id"] == "PQC-TLS-CLASSICAL-ONLY-KEX" for f in res_mlkem["findings"])

    # 5. Simulated legacy draft X25519Kyber768Draft00 (0x6399) -> flags upgrade to FIPS 203!
    draft_rec = _build_synthetic_server_hello_record(group_id=0x6399, cipher_id=0x1301)
    p_draft, ev2, t2 = _start_synthetic_tls_responder(draft_rec)
    try:
        res_draft = LiveTLSPQCProber.probe_endpoint("127.0.0.1", p_draft, authorized=True, offline=True, timeout=3.0)
    finally:
        ev2.set()
        t2.join(timeout=2.0)
    assert res_draft["pqc_draft_only"] is True
    assert any(f["rule_id"] == "PQC-TLS-LEGACY-DRAFT-KYBER" for f in res_draft["findings"])

    # 6. HelloRetryRequest parser verification
    hrr_rec = _build_synthetic_server_hello_record(group_id=0x11EC, is_hrr=True)
    parsed_hrr = LiveTLSPQCProber.parse_server_hello_record(hrr_rec)
    assert parsed_hrr["status"] == "hello_retry_request"
    assert parsed_hrr["is_hello_retry_request"] is True
    assert parsed_hrr["key_share_group_name"] == "X25519MLKEM768"


def test_hybrid_static_vs_live_pqc_drift_and_end_to_end_hndl(tmp_path: Path) -> None:
    classical_rec = _build_synthetic_server_hello_record(group_id=0x001D, cipher_id=0x1301)

    # Case A: Static repo adopts FIPS 203 ML-KEM-768, but live TLS negotiates classical x25519 -> DRIFT!
    repo_pqc = tmp_path / "pqc_repo"
    repo_pqc.mkdir()
    (repo_pqc / "kem.py").write_text('import oqs\nk = oqs.KeyEncapsulation("ML-KEM-768")\n', encoding="utf-8")

    p1, ev1, t1 = _start_synthetic_tls_responder(classical_rec)
    try:
        res_drift = run_pqc_cbom_scan(
            str(repo_pqc),
            host="127.0.0.1",
            port=p1,
            authorized=True,
            reports_dir=str(tmp_path / "rep_drift"),
            enable_semgrep_crypto=False,
            enable_external_cbom=False,
            offline=True,
        )
    finally:
        ev1.set()
        t1.join(timeout=2.0)
    drift_rules = {f["rule_id"] for f in res_drift["findings"]}
    assert "PQC-HYBRID-DRIFT-STATIC-PQC-LIVE-CLASSICAL" in drift_rules

    # Case B: Static repo uses classical RSA-2048 only + live TLS negotiates classical x25519 -> End-to-End HNDL!
    repo_rsa = tmp_path / "rsa_repo"
    repo_rsa.mkdir()
    (repo_rsa / "keys.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
    )
    p2, ev2, t2 = _start_synthetic_tls_responder(classical_rec)
    try:
        res_hndl = run_pqc_cbom_scan(
            str(repo_rsa),
            host="127.0.0.1",
            port=p2,
            authorized=True,
            reports_dir=str(tmp_path / "rep_hndl"),
            enable_semgrep_crypto=False,
            enable_external_cbom=False,
            offline=True,
        )
    finally:
        ev2.set()
        t2.join(timeout=2.0)
    hndl_rules = {f["rule_id"] for f in res_hndl["findings"]}
    assert "PQC-HYBRID-HNDL-END-TO-END" in hndl_rules
    assert res_hndl["scorecard"]["hndl_risk_level"] in ("HIGH", "CRITICAL")


def test_ensemble_all_cli_mcp_integration_and_general_profile_preservation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    repo = tmp_path / "integrated_repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        """
import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
a = AESGCM(os.urandom(16))
""",
        encoding="utf-8",
    )

    # 1. ScannerRegistry includes pqc_cbom
    reg = ScannerRegistry()
    assert reg.get("pqc_cbom") is not None

    # 2. Standalone EnsembleOrchestrator runs pqc_cbom & preserves ALL severities in general profile
    orch = EnsembleOrchestrator(reports_dir=str(tmp_path / "ens_reports"))
    ens_res = orch.run_standalone(
        str(repo),
        requested_tools=["pqc_cbom"],
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        auto_install=False,
        offline=True,
        use_native_binaries=False,
    )
    assert ens_res["scan_profile"] == "general"
    assert ens_res["hackerone_gates_applied"] is False
    assert ens_res["accounting_proof"]["dropped_count"] == 0
    assert Path(ens_res["report_files"]["cbom_cdx_json"]).is_file()
    sevs = {f["severity"] for f in ens_res["all_findings"]}
    assert "MEDIUM" in sevs and "LOW" in sevs  # Regular general scan keeps non-HIGH severities!

    # 3. Unified --all (`run_unified_all_scans`) executes Module 24 pqc_cbom by default
    from engine.mantis_integrator import run_unified_all_scans

    all_res = run_unified_all_scans(
        repo=str(repo),
        depth=5,
        reports_dir=str(tmp_path / "all_reports"),
        enable_external_scanners=False,
        enable_preflight=False,
        enable_arxiv_detect=False,
        enable_last30days_skills=False,
        enable_rea=False,
        enable_ensemble=False,
        enable_pqc_cbom=True,
        pqc_cbom_semgrep=False,
        pqc_cbom_external=False,
        auto_install_tools=False,
        include_models=False,
        quiet=True,
    )
    assert all_res["cbom"]["status"] == "executed_native"
    assert all_res["cbom"]["cbom_summary"]["spec_version"] == "1.6"
    assert all_res["cbom"]["total_findings"] >= 2
    assert Path(all_res["report_files"]["cbom_cdx_json"]).is_file()
    assert "pqc_cbom" in all_res["engines"]

    # 4. CLI flags parse cleanly
    parser = build_swarm_parser()
    parsed = parser.parse_args(["--pqc-cbom", "--folder", str(repo), "--no-semgrep-crypto"])
    assert parsed.enable_pqc_cbom_flag is True
    assert parsed.no_semgrep_crypto is True
    parsed_all = parser.parse_args(["--all", "--folder", str(repo), "--no-pqc-cbom"])
    assert parsed_all.no_pqc_cbom is True

    # 5. MCP tool schema & JSON-RPC call_tool dispatch
    from mcp_server import TerminatorMCPServer

    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_pqc.db")) as srv:
        list_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tools = {t["name"]: t for t in list_resp["result"]["tools"]}
        assert "run_pqc_cbom_scan" in tools
        assert "enable_pqc_cbom" in tools["run_all_scans"]["inputSchema"]["properties"]
        assert "enable_pqc_cbom" in tools["mantis_scan_all"]["inputSchema"]["properties"]

        call_resp = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "run_pqc_cbom_scan",
                    "arguments": {
                        "folder": str(repo),
                        "output_dir": str(tmp_path / "mcp_reports"),
                        "enable_semgrep_crypto": False,
                        "enable_external_cbom": False,
                    },
                },
            }
        )
        assert "error" not in call_resp
        mcp_res = json.loads(call_resp["result"]["content"][0]["text"])
        assert mcp_res["status"] == "executed_native"
        assert mcp_res["cbom_summary"]["spec_version"] == "1.6"
        assert Path(mcp_res["report_files"]["cbom_cdx_json"]).is_file()
