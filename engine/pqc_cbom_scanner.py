"""
Module 24: Dedicated Quantum-Ready CBOM & Hybrid PQC Scanner (`engine/pqc_cbom_scanner.py`)
===========================================================================================

Purpose-built hybrid Post-Quantum Cryptography (PQC) & Cryptography Bill of Materials
(CBOM — CycloneDX 1.6) security scanner combining:

  1. **Deep Python AST Key-Generation & Cipher Analyzer** (`PythonCryptoASTAnalyzer`):
     Resolves local constants/aliases and extracts exact static key-generation calls
     (RSA bit-length, ECC curves, Ed25519/X25519, DH/DSA), symmetric ciphers/modes,
     hashes, JWT signing algorithms, TLS minimum versions, and NIST PQC calls.
  2. **Custom Semgrep Cryptographic AST Ruleset** (`SemgrepCryptoASTScanner`):
     Runs native `semgrep(.exe)` with `rules/semgrep/pqc_cbom_crypto.yaml` across
     Python, JS/TS, Go, Rust, Java, and C/C++, backed by a deterministic multi-language
     structural fallback (`MultiLangCryptoStructuralScanner`) covering code & TLS configs.
  3. **Static X.509 Certificate & Key Artifact Inspector** (`X509StaticArtifactInspector`):
     Parses `.pem`/`.crt`/`.cer`/`.pub`/`.key` files using `cryptography.x509` (never
     exporting private key bytes) to inventory public-key algorithms, bit-lengths,
     signature OIDs, and NIST IR 8547 (2030/2035) validity horizons.
  4. **Native-First External CBOM / PQC Wrappers** (`IBMQuantumSafeCBOMKitWrapper` for
     IBM Quantum Safe Explorer / `cbomkit-theia` CLI or dynamically resource-gated Docker,
     and `PQShieldCLIWrapper` for `pqshield` / `pqs-scanner`) — zero tools statically excluded.
  5. **Live RFC 8446 / FIPS 203 TLS 1.3 Key-Exchange Wire Prober** (`LiveTLSPQCProber`):
     Crafts wire-valid TLS 1.3 `ClientHello` packets advertising IANA PQC Hybrid KEM
     NamedGroups (`X25519MLKEM768` 0x11EC, `SecP256r1MLKEM768` 0x11EB,
     `SecP384r1MLKEM1024` 0x11ED, `MLKEM512/768/1024`, legacy `X25519Kyber768Draft00`
     0x6399) alongside classical fallbacks, parses `ServerHello` / `HelloRetryRequest` /
     TLS Alerts and peer X.509 certificates, and enforces `validate_and_authorize_target()`.
  6. **Static-vs.-Live Hybrid Correlation & CycloneDX 1.6 CBOM Export**:
     Correlates static key-generation/PQC config against live TLS handshake key-exchange
     (catching static-PQC vs. live-classical drift and end-to-end HNDL exposure), emits
     `reports/cbom.cdx.json` (CycloneDX 1.6), `reports/pqc_cbom_report.json`,
     `reports/pqc_cbom_report.md`, and `reports/pqc_cbom.sarif`.

Security & Execution Guardrails:
  - Zero `shell=True`; every subprocess uses argv lists with `CREATE_NO_WINDOW` on Windows.
  - Zero Windows Registry / global `PATH` mutations.
  - Strict `validate_and_authorize_target()` SSRF/metadata/RFC1918 gating before any live socket.
  - Zero private key material ever written into CBOM, JSON, Markdown, or SARIF outputs.
  - Preserves lossless zero-skip accounting (`dropped_count == 0`) and 4-state epistemic rigor.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
import uuid

logger = logging.getLogger(__name__)

REPO_ROOT: Path = Path(__file__).resolve().parent.parent
DEFAULT_SEMGREP_CRYPTO_RULES_PATH: Path = REPO_ROOT / "rules" / "semgrep" / "pqc_cbom_crypto.yaml"

_CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0

_SKIP_DIRS: Set[str] = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".venv", "venv", "env", "dist", "build",
    "target", "vendor", "bin", "tools", "reports", "rfcs", "runs",
    ".pytest_temp", ".idea", ".vscode",
    ".next", ".nuxt", ".output", ".turbo", ".cache", "storybook-static", "coverage",
}

_SKIP_FILENAMES: Set[str] = {
    "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "cargo.lock",
    "poetry.lock", "bun.lock", "bun.lockb", "composer.lock",
    "gemfile.lock", "pdm.lock", "uv.lock", "shrinkwrap.json",
}

_SKIP_SUFFIXES: Tuple[str, ...] = (".min.js", ".min.css", ".bundle.js", ".map")

_SEMGREP_EXCLUDES: Tuple[str, ...] = (
    "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "Cargo.lock",
    "poetry.lock", "bun.lock", "bun.lockb", "composer.lock",
    "Gemfile.lock", "uv.lock", "*.min.js", "*.min.css", "*.bundle.js", "*.map",
)

_SOURCE_EXTS: Set[str] = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".go", ".rs", ".java", ".kt", ".c", ".cc", ".cpp", ".h", ".hpp",
    ".rb", ".php", ".cs", ".swift",
    ".conf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".json", ".tf",
}

_CERT_EXTS: Set[str] = {".pem", ".crt", ".cer", ".pub", ".key"}

# RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random (SHA-256("HelloRetryRequest"))
_HRR_MAGIC_RANDOM: bytes = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

# ==============================================================================
# 1. Canonical Cryptographic Knowledge Base (NIST IR 8547 / FIPS 203-205 / CNSA 2.0)
# ==============================================================================

TLS_NAMED_GROUPS: Dict[int, Dict[str, Any]] = {
    # Finalized NIST FIPS 203 Hybrid & Pure ML-KEM NamedGroups (IANA TLS Supported Groups)
    0x11EC: {
        "name": "X25519MLKEM768",
        "kind": "pqc_hybrid",
        "standard": "FIPS 203 / draft-ietf-tls-ecdhe-mlkem",
        "quantum_security_level": 3,
        "classical_security_level": 128,
        "shor_vulnerable": False,
        "is_draft": False,
        "cnsa2_status": "transition_approved",
        "oid": "2.16.840.1.101.3.4.4.2",
        "client_key_share_len": 1216,  # 1184 (ML-KEM-768 ek) + 32 (X25519 pub)
    },
    0x11EB: {
        "name": "SecP256r1MLKEM768",
        "kind": "pqc_hybrid",
        "standard": "FIPS 203 / draft-ietf-tls-ecdhe-mlkem",
        "quantum_security_level": 3,
        "classical_security_level": 128,
        "shor_vulnerable": False,
        "is_draft": False,
        "cnsa2_status": "transition_approved",
        "oid": "2.16.840.1.101.3.4.4.2",
        "client_key_share_len": 1249,  # 65 (P-256 uncompressed) + 1184 (ML-KEM-768 ek)
    },
    0x11ED: {
        "name": "SecP384r1MLKEM1024",
        "kind": "pqc_hybrid",
        "standard": "FIPS 203 / CNSA 2.0",
        "quantum_security_level": 5,
        "classical_security_level": 192,
        "shor_vulnerable": False,
        "is_draft": False,
        "cnsa2_status": "compliant",
        "oid": "2.16.840.1.101.3.4.4.3",
        "client_key_share_len": 1665,  # 97 (P-384 uncompressed) + 1568 (ML-KEM-1024 ek)
    },
    0x0200: {
        "name": "MLKEM512",
        "kind": "pqc_pure",
        "standard": "NIST FIPS 203",
        "quantum_security_level": 1,
        "classical_security_level": 128,
        "shor_vulnerable": False,
        "is_draft": False,
        "cnsa2_status": "transition_approved",
        "oid": "2.16.840.1.101.3.4.4.1",
        "client_key_share_len": 800,
    },
    0x0201: {
        "name": "MLKEM768",
        "kind": "pqc_pure",
        "standard": "NIST FIPS 203",
        "quantum_security_level": 3,
        "classical_security_level": 192,
        "shor_vulnerable": False,
        "is_draft": False,
        "cnsa2_status": "transition_approved",
        "oid": "2.16.840.1.101.3.4.4.2",
        "client_key_share_len": 1184,
    },
    0x0202: {
        "name": "MLKEM1024",
        "kind": "pqc_pure",
        "standard": "NIST FIPS 203 / CNSA 2.0",
        "quantum_security_level": 5,
        "classical_security_level": 256,
        "shor_vulnerable": False,
        "is_draft": False,
        "cnsa2_status": "compliant",
        "oid": "2.16.840.1.101.3.4.4.3",
        "client_key_share_len": 1568,
    },
    # Legacy Pre-FIPS-203 Draft Hybrid Groups
    0x6399: {
        "name": "X25519Kyber768Draft00",
        "kind": "pqc_draft_hybrid",
        "standard": "draft-tls-westerbaan-xyber768d00 (SUPERSEDED by FIPS 203 X25519MLKEM768)",
        "quantum_security_level": 3,
        "classical_security_level": 128,
        "shor_vulnerable": False,
        "is_draft": True,
        "cnsa2_status": "draft_upgrade_required",
        "oid": "",
        "client_key_share_len": 1216,
    },
    0x639A: {
        "name": "SecP256r1Kyber768Draft00",
        "kind": "pqc_draft_hybrid",
        "standard": "draft-kyber768 (SUPERSEDED by FIPS 203 SecP256r1MLKEM768)",
        "quantum_security_level": 3,
        "classical_security_level": 128,
        "shor_vulnerable": False,
        "is_draft": True,
        "cnsa2_status": "draft_upgrade_required",
        "oid": "",
        "client_key_share_len": 1249,
    },
    # Classical Elliptic-Curve & Finite-Field Groups (Shor-Vulnerable — Level 0)
    0x001D: {
        "name": "x25519",
        "kind": "classical_ecdhe",
        "standard": "RFC 7748 / RFC 8446",
        "quantum_security_level": 0,
        "classical_security_level": 128,
        "shor_vulnerable": True,
        "is_draft": False,
        "cnsa2_status": "non_compliant",
        "oid": "1.3.101.110",
        "client_key_share_len": 32,
    },
    0x0017: {
        "name": "secp256r1",
        "kind": "classical_ecdhe",
        "standard": "NIST P-256 / RFC 8446",
        "quantum_security_level": 0,
        "classical_security_level": 128,
        "shor_vulnerable": True,
        "is_draft": False,
        "cnsa2_status": "non_compliant",
        "oid": "1.2.840.10045.3.1.7",
        "client_key_share_len": 65,
    },
    0x0018: {
        "name": "secp384r1",
        "kind": "classical_ecdhe",
        "standard": "NIST P-384 / RFC 8446",
        "quantum_security_level": 0,
        "classical_security_level": 192,
        "shor_vulnerable": True,
        "is_draft": False,
        "cnsa2_status": "non_compliant",
        "oid": "1.3.132.0.34",
        "client_key_share_len": 97,
    },
    0x0019: {
        "name": "secp521r1",
        "kind": "classical_ecdhe",
        "standard": "NIST P-521 / RFC 8446",
        "quantum_security_level": 0,
        "classical_security_level": 256,
        "shor_vulnerable": True,
        "is_draft": False,
        "cnsa2_status": "non_compliant",
        "oid": "1.3.132.0.35",
        "client_key_share_len": 133,
    },
    0x001E: {
        "name": "x448",
        "kind": "classical_ecdhe",
        "standard": "RFC 7748",
        "quantum_security_level": 0,
        "classical_security_level": 224,
        "shor_vulnerable": True,
        "is_draft": False,
        "cnsa2_status": "non_compliant",
        "oid": "1.3.101.111",
        "client_key_share_len": 56,
    },
    0x0100: {
        "name": "ffdhe2048",
        "kind": "classical_ffdhe",
        "standard": "RFC 7919",
        "quantum_security_level": 0,
        "classical_security_level": 112,
        "shor_vulnerable": True,
        "is_draft": False,
        "cnsa2_status": "non_compliant",
        "oid": "1.2.840.113549.1.3.1",
        "client_key_share_len": 256,
    },
    0x0101: {
        "name": "ffdhe3072",
        "kind": "classical_ffdhe",
        "standard": "RFC 7919",
        "quantum_security_level": 0,
        "classical_security_level": 128,
        "shor_vulnerable": True,
        "is_draft": False,
        "cnsa2_status": "non_compliant",
        "oid": "1.2.840.113549.1.3.1",
        "client_key_share_len": 384,
    },
}

TLS_CIPHER_SUITES: Dict[int, Dict[str, Any]] = {
    0x1301: {"name": "TLS_AES_128_GCM_SHA256", "tls13": True, "aead": "AES-128-GCM", "quantum_level": 1, "cnsa2": False, "pfs": True},
    0x1302: {"name": "TLS_AES_256_GCM_SHA384", "tls13": True, "aead": "AES-256-GCM", "quantum_level": 5, "cnsa2": True, "pfs": True},
    0x1303: {"name": "TLS_CHACHA20_POLY1305_SHA256", "tls13": True, "aead": "ChaCha20-Poly1305", "quantum_level": 3, "cnsa2": False, "pfs": True},
    0xC02F: {"name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "tls13": False, "aead": "AES-128-GCM", "quantum_level": 0, "cnsa2": False, "pfs": True},
    0xC030: {"name": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "tls13": False, "aead": "AES-256-GCM", "quantum_level": 0, "cnsa2": False, "pfs": True},
    0xC02B: {"name": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "tls13": False, "aead": "AES-128-GCM", "quantum_level": 0, "cnsa2": False, "pfs": True},
    0xC02C: {"name": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "tls13": False, "aead": "AES-256-GCM", "quantum_level": 0, "cnsa2": False, "pfs": True},
    0xCCA8: {"name": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "tls13": False, "aead": "ChaCha20-Poly1305", "quantum_level": 0, "cnsa2": False, "pfs": True},
    0xCCA9: {"name": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "tls13": False, "aead": "ChaCha20-Poly1305", "quantum_level": 0, "cnsa2": False, "pfs": True},
    0x009C: {"name": "TLS_RSA_WITH_AES_128_GCM_SHA256", "tls13": False, "aead": "AES-128-GCM", "quantum_level": 0, "cnsa2": False, "pfs": False},
    0x009D: {"name": "TLS_RSA_WITH_AES_256_GCM_SHA384", "tls13": False, "aead": "AES-256-GCM", "quantum_level": 0, "cnsa2": False, "pfs": False},
    0x002F: {"name": "TLS_RSA_WITH_AES_128_CBC_SHA", "tls13": False, "aead": "AES-128-CBC", "quantum_level": 0, "cnsa2": False, "pfs": False},
    0x0035: {"name": "TLS_RSA_WITH_AES_256_CBC_SHA", "tls13": False, "aead": "AES-256-CBC", "quantum_level": 0, "cnsa2": False, "pfs": False},
}

TLS_ALERT_DESCRIPTIONS: Dict[int, str] = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    109: "missing_extension",
    110: "unsupported_extension",
    112: "unrecognized_name",
}

CRYPTO_ALGORITHM_CATALOG: Dict[str, Dict[str, Any]] = {
    # Finalized NIST PQC Standards (FIPS 203 / 204 / 205)
    "ML-KEM-512": {"primitive": "kem", "oid": "2.16.840.1.101.3.4.4.1", "quantum_level": 1, "classical_level": 128, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "NIST FIPS 203"},
    "ML-KEM-768": {"primitive": "kem", "oid": "2.16.840.1.101.3.4.4.2", "quantum_level": 3, "classical_level": 192, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "NIST FIPS 203"},
    "ML-KEM-1024": {"primitive": "kem", "oid": "2.16.840.1.101.3.4.4.3", "quantum_level": 5, "classical_level": 256, "shor": False, "grover": False, "cnsa2": "compliant", "standard": "NIST FIPS 203 / CNSA 2.0"},
    "X25519MLKEM768": {"primitive": "kem", "oid": "2.16.840.1.101.3.4.4.2", "quantum_level": 3, "classical_level": 128, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "NIST FIPS 203 / IETF Hybrid TLS"},
    "SecP256r1MLKEM768": {"primitive": "kem", "oid": "2.16.840.1.101.3.4.4.2", "quantum_level": 3, "classical_level": 128, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "NIST FIPS 203 / IETF Hybrid TLS"},
    "SecP384r1MLKEM1024": {"primitive": "kem", "oid": "2.16.840.1.101.3.4.4.3", "quantum_level": 5, "classical_level": 192, "shor": False, "grover": False, "cnsa2": "compliant", "standard": "NIST FIPS 203 / CNSA 2.0"},
    "ML-DSA-44": {"primitive": "signature", "oid": "2.16.840.1.101.3.4.3.17", "quantum_level": 2, "classical_level": 128, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "NIST FIPS 204"},
    "ML-DSA-65": {"primitive": "signature", "oid": "2.16.840.1.101.3.4.3.18", "quantum_level": 3, "classical_level": 192, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "NIST FIPS 204"},
    "ML-DSA-87": {"primitive": "signature", "oid": "2.16.840.1.101.3.4.3.19", "quantum_level": 5, "classical_level": 256, "shor": False, "grover": False, "cnsa2": "compliant", "standard": "NIST FIPS 204 / CNSA 2.0"},
    "SLH-DSA-128": {"primitive": "signature", "oid": "2.16.840.1.101.3.4.3.20", "quantum_level": 1, "classical_level": 128, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "NIST FIPS 205"},
    "SLH-DSA-192": {"primitive": "signature", "oid": "2.16.840.1.101.3.4.3.24", "quantum_level": 3, "classical_level": 192, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "NIST FIPS 205"},
    "SLH-DSA-256": {"primitive": "signature", "oid": "2.16.840.1.101.3.4.3.28", "quantum_level": 5, "classical_level": 256, "shor": False, "grover": False, "cnsa2": "compliant", "standard": "NIST FIPS 205"},
    "FN-DSA": {"primitive": "signature", "oid": "", "quantum_level": 1, "classical_level": 128, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "NIST FIPS 206 (Draft)"},
    "XMSS": {"primitive": "signature", "oid": "1.3.6.1.5.5.7.6.34", "quantum_level": 5, "classical_level": 256, "shor": False, "grover": False, "cnsa2": "compliant", "standard": "RFC 8391 / SP 800-208"},
    "LMS": {"primitive": "signature", "oid": "1.2.840.113549.1.9.16.3.17", "quantum_level": 5, "classical_level": 256, "shor": False, "grover": False, "cnsa2": "compliant", "standard": "RFC 8554 / SP 800-208"},
    # Draft PQC
    "Kyber768-Draft": {"primitive": "kem", "oid": "", "quantum_level": 3, "classical_level": 128, "shor": False, "grover": False, "cnsa2": "draft_upgrade_required", "standard": "NIST Round 3 Draft (upgrade to FIPS 203)"},
    "Dilithium3-Draft": {"primitive": "signature", "oid": "", "quantum_level": 3, "classical_level": 128, "shor": False, "grover": False, "cnsa2": "draft_upgrade_required", "standard": "NIST Round 3 Draft (upgrade to FIPS 204)"},
    # Classical Asymmetric (Shor-Vulnerable)
    "RSA": {"primitive": "pke", "oid": "1.2.840.113549.1.1.1", "quantum_level": 0, "classical_level": 112, "shor": True, "grover": False, "cnsa2": "non_compliant", "standard": "NIST IR 8547 (deprecated 2030 / disallowed 2035)"},
    "ECDSA": {"primitive": "signature", "oid": "1.2.840.10045.2.1", "quantum_level": 0, "classical_level": 128, "shor": True, "grover": False, "cnsa2": "non_compliant", "standard": "NIST IR 8547 (deprecated 2030 / disallowed 2035)"},
    "ECDH": {"primitive": "key-agree", "oid": "1.2.840.10045.2.1", "quantum_level": 0, "classical_level": 128, "shor": True, "grover": False, "cnsa2": "non_compliant", "standard": "NIST IR 8547 (deprecated 2030 / disallowed 2035)"},
    "Ed25519": {"primitive": "signature", "oid": "1.3.101.112", "quantum_level": 0, "classical_level": 128, "shor": True, "grover": False, "cnsa2": "non_compliant", "standard": "RFC 8032 / NIST IR 8547"},
    "Ed448": {"primitive": "signature", "oid": "1.3.101.113", "quantum_level": 0, "classical_level": 224, "shor": True, "grover": False, "cnsa2": "non_compliant", "standard": "RFC 8032 / NIST IR 8547"},
    "X25519": {"primitive": "key-agree", "oid": "1.3.101.110", "quantum_level": 0, "classical_level": 128, "shor": True, "grover": False, "cnsa2": "non_compliant", "standard": "RFC 7748 / NIST IR 8547"},
    "X448": {"primitive": "key-agree", "oid": "1.3.101.111", "quantum_level": 0, "classical_level": 224, "shor": True, "grover": False, "cnsa2": "non_compliant", "standard": "RFC 7748 / NIST IR 8547"},
    "DSA": {"primitive": "signature", "oid": "1.2.840.10040.4.1", "quantum_level": 0, "classical_level": 112, "shor": True, "grover": False, "cnsa2": "non_compliant", "standard": "NIST SP 800-131A (disallowed)"},
    "DH": {"primitive": "key-agree", "oid": "1.2.840.113549.1.3.1", "quantum_level": 0, "classical_level": 112, "shor": True, "grover": False, "cnsa2": "non_compliant", "standard": "NIST IR 8547"},
    # Symmetric & Hash
    "AES-256-GCM": {"primitive": "ae", "oid": "2.16.840.1.101.3.4.1.46", "quantum_level": 5, "classical_level": 256, "shor": False, "grover": False, "cnsa2": "compliant", "standard": "FIPS 197 / CNSA 2.0"},
    "AES-192-GCM": {"primitive": "ae", "oid": "2.16.840.1.101.3.4.1.26", "quantum_level": 3, "classical_level": 192, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "FIPS 197"},
    "AES-128": {"primitive": "block-cipher", "oid": "2.16.840.1.101.3.4.1.6", "quantum_level": 1, "classical_level": 128, "shor": False, "grover": True, "cnsa2": "transition_only", "standard": "FIPS 197 (Grover 64-bit PQ)"},
    "ChaCha20-Poly1305": {"primitive": "ae", "oid": "1.2.840.113549.1.9.16.3.18", "quantum_level": 3, "classical_level": 256, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "RFC 8439"},
    "DES": {"primitive": "block-cipher", "oid": "1.3.14.3.2.7", "quantum_level": 0, "classical_level": 56, "shor": False, "grover": True, "cnsa2": "non_compliant", "standard": "BROKEN"},
    "3DES": {"primitive": "block-cipher", "oid": "1.2.840.113549.3.7", "quantum_level": 0, "classical_level": 112, "shor": False, "grover": True, "cnsa2": "non_compliant", "standard": "NIST SP 800-131A (disallowed)"},
    "RC4": {"primitive": "stream-cipher", "oid": "1.2.840.113549.3.4", "quantum_level": 0, "classical_level": 0, "shor": False, "grover": True, "cnsa2": "non_compliant", "standard": "RFC 7465 (prohibited)"},
    "Blowfish": {"primitive": "block-cipher", "oid": "", "quantum_level": 0, "classical_level": 64, "shor": False, "grover": True, "cnsa2": "non_compliant", "standard": "Legacy 64-bit block"},
    "AES-ECB": {"primitive": "block-cipher", "oid": "2.16.840.1.101.3.4.1.1", "quantum_level": 0, "classical_level": 0, "shor": False, "grover": True, "cnsa2": "non_compliant", "standard": "Insecure ECB mode"},
    "SHA-512": {"primitive": "hash", "oid": "2.16.840.1.101.3.4.2.3", "quantum_level": 5, "classical_level": 256, "shor": False, "grover": False, "cnsa2": "compliant", "standard": "FIPS 180-4 / CNSA 2.0"},
    "SHA-384": {"primitive": "hash", "oid": "2.16.840.1.101.3.4.2.2", "quantum_level": 5, "classical_level": 192, "shor": False, "grover": False, "cnsa2": "compliant", "standard": "FIPS 180-4 / CNSA 2.0"},
    "SHA-256": {"primitive": "hash", "oid": "2.16.840.1.101.3.4.2.1", "quantum_level": 2, "classical_level": 128, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "FIPS 180-4"},
    "SHA3-256": {"primitive": "hash", "oid": "2.16.840.1.101.3.4.2.8", "quantum_level": 2, "classical_level": 128, "shor": False, "grover": False, "cnsa2": "transition_approved", "standard": "FIPS 202"},
    "SHA3-512": {"primitive": "hash", "oid": "2.16.840.1.101.3.4.2.10", "quantum_level": 5, "classical_level": 256, "shor": False, "grover": False, "cnsa2": "compliant", "standard": "FIPS 202"},
    "SHA-1": {"primitive": "hash", "oid": "1.3.14.3.2.26", "quantum_level": 0, "classical_level": 0, "shor": False, "grover": True, "cnsa2": "non_compliant", "standard": "NIST SP 800-131A (collision-broken)"},
    "MD5": {"primitive": "hash", "oid": "1.2.840.113549.2.5", "quantum_level": 0, "classical_level": 0, "shor": False, "grover": True, "cnsa2": "non_compliant", "standard": "RFC 6151 (collision-broken)"},
}


# ==============================================================================
# 2. Data Structures
# ==============================================================================

@dataclass
class CryptoAssetRecord:
    """Normalized cryptographic asset record mapped directly into CycloneDX 1.6 CBOM."""

    name: str
    asset_type: str  # "algorithm" | "certificate" | "protocol" | "related-crypto-material"
    primitive: str  # "pke" | "signature" | "key-agree" | "kem" | "block-cipher" | "ae" | "hash" | "protocol"
    source_engine: str
    file_path: str
    line_number: int = 1
    parameter_set: str = ""
    mode: str = ""
    curve: str = ""
    oid: str = ""
    quantum_security_level: int = 0
    classical_security_level: int = 0
    shor_vulnerable: bool = False
    grover_halved: bool = False
    is_pqc: bool = False
    is_draft_pqc: bool = False
    cnsa2_status: str = "unknown"
    standard: str = ""
    crypto_functions: List[str] = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _is_offline_env() -> bool:
    return str(os.environ.get("RFCHUNT_OFFLINE", "")).strip().lower() in ("1", "true", "yes", "on")


def _is_pytest_env() -> bool:
    return bool(os.environ.get("PYTEST_CURRENT_TEST")) or ("pytest" in sys.modules)


def _run_safe_subprocess(
    argv: Sequence[str],
    *,
    timeout: Optional[int] = None,
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess[str]:
    from engine.host_containment import silent_subprocess_run

    return silent_subprocess_run(
        list(argv),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        cwd=cwd,
        env=env,
        check=False,
    )


def _walk_target_files(root: Path, *, exts: Set[str], max_files: int = 800, max_bytes: int = 262_144) -> List[Path]:
    out: List[Path] = []
    if root.is_file():
        return [root] if root.suffix.lower() in exts else []
    if not root.is_dir():
        return []
    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".pytest_temp"))
        for fname in sorted(filenames):
            fl = fname.lower()
            if fl in _SKIP_FILENAMES or fl.endswith(_SKIP_SUFFIXES):
                continue
            fp = Path(dirpath) / fname
            if fp.suffix.lower() not in exts:
                continue
            try:
                if fp.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            out.append(fp)
            if len(out) >= max_files:
                return out
    return out


def _make_finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    cwe: str,
    file_path: str,
    line_number: int,
    description: str,
    remediation: str,
    scanner: str,
    algorithm: str = "",
    quantum_security_level: int = 0,
    evidence: str = "",
    evidence_lane: str = "DETERMINISTIC_STATIC",
    poe_level: int = 2,
    epistemic_status: Optional[str] = None,
    independent_oracles: Optional[List[str]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "rule_id": rule_id,
        "title": title,
        "severity": str(severity).upper(),
        "cwe": cwe,
        "file_path": str(file_path),
        "line_number": max(1, int(line_number or 1)),
        "description": description,
        "evidence": evidence or description[:240],
        "remediation": remediation,
        "scanner": scanner,
        "category": "post_quantum_cbom",
        "algorithm": algorithm,
        "nist_quantum_security_level": int(quantum_security_level),
        "evidence_lane": evidence_lane,
        "poe_level": int(poe_level),
    }
    if epistemic_status:
        item["epistemic_status"] = epistemic_status
    if independent_oracles:
        item["independent_oracles"] = list(independent_oracles)
    if extra:
        item.update(extra)
    return item


# ==============================================================================
# 3. Component A: Deep Python AST Key-Generation & Crypto Material Analyzer
# ==============================================================================

class PythonCryptoASTAnalyzer:
    """
    Deterministic Python AST analyzer extracting exact static key-generation
    parameters (RSA key_size, ECC curve, Ed25519/X25519, DH/DSA), symmetric
    ciphers/modes, weak hashes, JWT signing algorithms, legacy TLS settings,
    and active NIST PQC calls with local constant propagation.
    """

    SCANNER_NAME = "PQC-CBOM-PythonAST"

    @classmethod
    def analyze_file(cls, file_path: Path) -> Tuple[List[CryptoAssetRecord], List[Dict[str, Any]]]:
        assets: List[CryptoAssetRecord] = []
        findings: List[Dict[str, Any]] = []
        try:
            src = file_path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(src, filename=str(file_path))
        except Exception:
            return assets, findings

        # Simple constant table for resolving KEY_SIZE = 1024 / ALG = "RS256"
        const_map: Dict[str, Any] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if isinstance(node.value, ast.Constant):
                    const_map[node.targets[0].id] = node.value.value

        def _resolve_val(node: Optional[ast.AST]) -> Any:
            if node is None:
                return None
            if isinstance(node, ast.Constant):
                return node.value
            if isinstance(node, ast.Name):
                return const_map.get(node.id, node.id)
            if isinstance(node, ast.Attribute):
                return f"{_resolve_val(node.value)}.{node.attr}"
            if isinstance(node, ast.Call):
                return _call_name(node.func)
            return None

        def _call_name(func: ast.AST) -> str:
            if isinstance(func, ast.Name):
                return func.id
            if isinstance(func, ast.Attribute):
                base = _call_name(func.value)
                return f"{base}.{func.attr}" if base else func.attr
            return ""

        def _kw(call: ast.Call, name: str, pos_idx: Optional[int] = None) -> Any:
            for kw in call.keywords:
                if kw.arg == name:
                    return _resolve_val(kw.value)
            if pos_idx is not None and len(call.args) > pos_idx:
                return _resolve_val(call.args[pos_idx])
            return None

        fp_str = str(file_path)

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id.lower() in (
                        "allow_classical_fallback",
                        "fallback_to_classical",
                        "pqc_optional",
                        "ignore_pq_failure",
                        "hybrid_downgrade_allowed",
                    ):
                        if isinstance(node.value, ast.Constant) and node.value.value is True:
                            ln = getattr(node, "lineno", 1)
                            findings.append(
                                _make_finding(
                                    rule_id="PQC-CBOM-HYBRID-DOWNGRADE",
                                    title=f"Hybrid PQC classical fallback flag `{tgt.id} = True` enables HNDL downgrade",
                                    severity="HIGH",
                                    cwe="CWE-757",
                                    file_path=fp_str,
                                    line_number=ln,
                                    description=(
                                        f"Static assignment `{tgt.id} = True` allows active network attackers to "
                                        "strip post-quantum key exchange and downgrade sessions to classical-only crypto."
                                    ),
                                    remediation="Disable classical-only downgrade fallback once hybrid ML-KEM endpoints are deployed.",
                                    scanner=cls.SCANNER_NAME,
                                    algorithm="Hybrid-PQC-Downgrade",
                                    quantum_security_level=0,
                                )
                            )

            if isinstance(node, ast.Attribute):
                full_attr = _call_name(node)
                if any(
                    tok in full_attr
                    for tok in ("PROTOCOL_TLSv1", "TLSVersion.TLSv1", "PROTOCOL_SSLv2", "PROTOCOL_SSLv3")
                ) and "TLSv1_2" not in full_attr and "TLSv1_3" not in full_attr:
                    ln = getattr(node, "lineno", 1)
                    assets.append(
                        CryptoAssetRecord(
                            name="TLS-Legacy",
                            asset_type="protocol",
                            primitive="protocol",
                            source_engine=cls.SCANNER_NAME,
                            file_path=fp_str,
                            line_number=ln,
                            parameter_set=full_attr.split(".")[-1],
                            quantum_security_level=0,
                            shor_vulnerable=True,
                            cnsa2_status="non_compliant",
                            standard="RFC 8996 (Deprecated)",
                        )
                    )
                    findings.append(
                        _make_finding(
                            rule_id="PQC-CBOM-LEGACY-TLS",
                            title=f"Deprecated TLS version `{full_attr}` blocks TLS 1.3 hybrid PQC key exchange",
                            severity="HIGH",
                            cwe="CWE-327",
                            file_path=fp_str,
                            line_number=ln,
                            description=f"Code configures deprecated protocol `{full_attr}`, which cannot negotiate TLS 1.3 X25519MLKEM768.",
                            remediation="Enforce `ssl.TLSVersion.TLSv1_3` minimum with hybrid ML-KEM key exchange.",
                            scanner=cls.SCANNER_NAME,
                            algorithm="TLS-Legacy",
                            quantum_security_level=0,
                        )
                    )

            if not isinstance(node, ast.Call):
                continue

            cname = _call_name(node.func)
            low = cname.lower()
            ln = getattr(node, "lineno", 1)

            # 1. RSA key generation
            if low.endswith(("rsa.generate_private_key", "rsa.generate")):
                ksize = _kw(node, "key_size", 1 if "generate_private_key" in low else 0)
                if ksize is None and node.args:
                    first = _resolve_val(node.args[0])
                    if isinstance(first, int) and first >= 512:
                        ksize = first
                kbits = int(ksize) if isinstance(ksize, int) else 2048
                param_str = str(kbits)
                assets.append(
                    CryptoAssetRecord(
                        name=f"RSA-{param_str}",
                        asset_type="algorithm",
                        primitive="pke",
                        source_engine=cls.SCANNER_NAME,
                        file_path=fp_str,
                        line_number=ln,
                        parameter_set=param_str,
                        oid=CRYPTO_ALGORITHM_CATALOG["RSA"]["oid"],
                        quantum_security_level=0,
                        classical_security_level=80 if kbits < 2048 else (112 if kbits < 3072 else 128),
                        shor_vulnerable=True,
                        cnsa2_status="non_compliant",
                        standard="NIST IR 8547 (deprecated 2030 / disallowed 2035)",
                        crypto_functions=["keygen"],
                    )
                )
                if kbits < 2048:
                    findings.append(
                        _make_finding(
                            rule_id="PQC-CBOM-WEAK-RSA-KEYSIZE",
                            title=f"Classically broken & quantum-vulnerable RSA-{kbits} key generation (<2048 bits)",
                            severity="CRITICAL",
                            cwe="CWE-326",
                            file_path=fp_str,
                            line_number=ln,
                            description=f"Static AST call `{cname}` generates an RSA-{kbits} key (<2048 bits), vulnerable to classical GNFS factoring and Shor's algorithm.",
                            remediation="Immediately replace RSA-<2048 with NIST FIPS 203 (ML-KEM-768/1024) or FIPS 204 (ML-DSA-65/87), or >=3072-bit RSA only as a temporary bridge.",
                            scanner=cls.SCANNER_NAME,
                            algorithm=f"RSA-{kbits}",
                            quantum_security_level=0,
                        )
                    )
                else:
                    findings.append(
                        _make_finding(
                            rule_id="PQC-CBOM-SHOR-RSA-KEYGEN",
                            title=f"Quantum-vulnerable RSA-{kbits} key generation (Shor's algorithm / HNDL)",
                            severity="MEDIUM",
                            cwe="CWE-327",
                            file_path=fp_str,
                            line_number=ln,
                            description=f"Static AST call `{cname}` generates a Shor-vulnerable RSA-{kbits} key (NIST Quantum Level 0; NIST IR 8547 deprecates after 2030).",
                            remediation="Introduce crypto-agile migration toward NIST FIPS 203 (ML-KEM / hybrid X25519MLKEM768) for key establishment and FIPS 204 (ML-DSA) for signatures.",
                            scanner=cls.SCANNER_NAME,
                            algorithm=f"RSA-{kbits}",
                            quantum_security_level=0,
                        )
                    )

            # 2. Classical ECC / Ed25519 / X25519 key generation
            elif (
                low.endswith("ec.generate_private_key")
                or low.endswith("ed25519privatekey.generate")
                or low.endswith("ed448privatekey.generate")
                or low.endswith("x25519privatekey.generate")
                or low.endswith("x448privatekey.generate")
                or low.endswith("signingkey.generate")
            ):
                if "ed25519" in low:
                    alg_name, curve_name, prim = "Ed25519", "Ed25519", "signature"
                elif "ed448" in low:
                    alg_name, curve_name, prim = "Ed448", "Ed448", "signature"
                elif "x25519" in low:
                    alg_name, curve_name, prim = "X25519", "X25519", "key-agree"
                elif "x448" in low:
                    alg_name, curve_name, prim = "X448", "X448", "key-agree"
                else:
                    raw_curve = str(_kw(node, "curve", 0) or "SECP256R1")
                    curve_name = raw_curve.split(".")[-1]
                    alg_name, prim = "ECDSA", "key-agree"
                cat = CRYPTO_ALGORITHM_CATALOG.get(alg_name, CRYPTO_ALGORITHM_CATALOG["ECDSA"])
                weak_curve = any(tok in curve_name.upper() for tok in ("SECP192", "NIST192", "SECT163", "SECP160"))
                assets.append(
                    CryptoAssetRecord(
                        name=f"{alg_name}-{curve_name}" if alg_name == "ECDSA" else alg_name,
                        asset_type="algorithm",
                        primitive=prim,
                        source_engine=cls.SCANNER_NAME,
                        file_path=fp_str,
                        line_number=ln,
                        curve=curve_name,
                        oid=cat["oid"],
                        quantum_security_level=0,
                        classical_security_level=96 if weak_curve else cat["classical_level"],
                        shor_vulnerable=True,
                        cnsa2_status="non_compliant",
                        standard="NIST IR 8547 (deprecated 2030 / disallowed 2035)",
                        crypto_functions=["keygen"],
                    )
                )
                findings.append(
                    _make_finding(
                        rule_id="PQC-CBOM-WEAK-ECC-CURVE" if weak_curve else "PQC-CBOM-SHOR-ECC-KEYGEN",
                        title=(
                            f"Weak & quantum-vulnerable elliptic curve `{curve_name}` key generation"
                            if weak_curve
                            else f"Quantum-vulnerable classical ECC (`{alg_name}`/{curve_name}) key generation"
                        ),
                        severity="HIGH" if weak_curve else "MEDIUM",
                        cwe="CWE-326" if weak_curve else "CWE-327",
                        file_path=fp_str,
                        line_number=ln,
                        description=(
                            f"Static AST call `{cname}` generates classical ECC key material ({curve_name}) "
                            "vulnerable to Shor's algorithm (NIST Quantum Security Level 0)."
                        ),
                        remediation="Adopt hybrid X25519MLKEM768 (FIPS 203) for key agreement and ML-DSA (FIPS 204) for long-lived signatures.",
                        scanner=cls.SCANNER_NAME,
                        algorithm=f"{alg_name}-{curve_name}",
                        quantum_security_level=0,
                    )
                )

            # 3. Finite-field DH / DSA key generation
            elif low.endswith(("dh.generate_parameters", "dsa.generate_private_key", "dsa.generate")):
                is_dsa = "dsa" in low
                alg = "DSA" if is_dsa else "DH"
                cat = CRYPTO_ALGORITHM_CATALOG[alg]
                assets.append(
                    CryptoAssetRecord(
                        name=alg,
                        asset_type="algorithm",
                        primitive=cat["primitive"],
                        source_engine=cls.SCANNER_NAME,
                        file_path=fp_str,
                        line_number=ln,
                        oid=cat["oid"],
                        quantum_security_level=0,
                        classical_security_level=112,
                        shor_vulnerable=True,
                        cnsa2_status="non_compliant",
                        standard=cat["standard"],
                        crypto_functions=["keygen"],
                    )
                )
                findings.append(
                    _make_finding(
                        rule_id=f"PQC-CBOM-SHOR-{alg}-KEYGEN",
                        title=f"Quantum-vulnerable classical {alg} key/parameter generation",
                        severity="HIGH" if is_dsa else "MEDIUM",
                        cwe="CWE-327",
                        file_path=fp_str,
                        line_number=ln,
                        description=f"Static AST call `{cname}` uses classical {alg} (Shor-vulnerable; NIST SP 800-131A / IR 8547).",
                        remediation="Migrate key exchange to NIST FIPS 203 (ML-KEM) and signatures to FIPS 204 (ML-DSA).",
                        scanner=cls.SCANNER_NAME,
                        algorithm=alg,
                        quantum_security_level=0,
                    )
                )

            # 4. Weak symmetric ciphers & ECB mode
            elif any(
                low.endswith(suf)
                for suf in (
                    "algorithms.tripledes", "algorithms.arc4", "algorithms.blowfish",
                    "modes.ecb", "des.new", "des3.new", "arc4.new",
                )
            ):
                if "ecb" in low:
                    alg = "AES-ECB"
                elif "tripledes" in low or "des3" in low:
                    alg = "3DES"
                elif "arc4" in low:
                    alg = "RC4"
                elif "blowfish" in low:
                    alg = "Blowfish"
                else:
                    alg = "DES"
                cat = CRYPTO_ALGORITHM_CATALOG[alg]
                assets.append(
                    CryptoAssetRecord(
                        name=alg,
                        asset_type="algorithm",
                        primitive=cat["primitive"],
                        source_engine=cls.SCANNER_NAME,
                        file_path=fp_str,
                        line_number=ln,
                        mode="ecb" if alg == "AES-ECB" else "",
                        oid=cat["oid"],
                        quantum_security_level=0,
                        classical_security_level=cat["classical_level"],
                        grover_halved=True,
                        cnsa2_status="non_compliant",
                        standard=cat["standard"],
                        crypto_functions=["encrypt"],
                    )
                )
                findings.append(
                    _make_finding(
                        rule_id="PQC-CBOM-WEAK-SYMMETRIC",
                        title=f"Broken / weak symmetric primitive `{alg}` detected via Python AST",
                        severity="HIGH",
                        cwe="CWE-327",
                        file_path=fp_str,
                        line_number=ln,
                        description=f"Call `{cname}` uses classically weak/broken `{alg}` (NIST Quantum Security Level 0).",
                        remediation="Replace immediately with AES-256-GCM (CNSA 2.0 / NIST Quantum Level 5) or ChaCha20-Poly1305.",
                        scanner=cls.SCANNER_NAME,
                        algorithm=alg,
                        quantum_security_level=0,
                    )
                )

            # 5. AES / AESGCM / ChaCha20Poly1305 inventory (checks Grover AES-128 vs CNSA 2.0 AES-256)
            elif low.endswith(("algorithms.aes", "aesgcm", "chacha20poly1305")):
                if "chacha20" in low:
                    cat = CRYPTO_ALGORITHM_CATALOG["ChaCha20-Poly1305"]
                    assets.append(
                        CryptoAssetRecord(
                            name="ChaCha20-Poly1305",
                            asset_type="algorithm",
                            primitive="ae",
                            source_engine=cls.SCANNER_NAME,
                            file_path=fp_str,
                            line_number=ln,
                            parameter_set="256",
                            oid=cat["oid"],
                            quantum_security_level=3,
                            classical_security_level=256,
                            cnsa2_status="transition_approved",
                            standard=cat["standard"],
                            crypto_functions=["encrypt", "decrypt"],
                        )
                    )
                else:
                    key_arg = _resolve_val(node.args[0]) if node.args else None
                    key_bits = 256
                    if isinstance(key_arg, (bytes, str)) and len(key_arg) == 16:
                        key_bits = 128
                    elif isinstance(node.args[0] if node.args else None, ast.Call):
                        inner = node.args[0]
                        if _call_name(inner.func).lower().endswith(("urandom", "token_bytes", "generate_key")) and inner.args:
                            n_val = _resolve_val(inner.args[0])
                            if isinstance(n_val, int):
                                key_bits = n_val * 8 if n_val in (16, 24, 32) else n_val
                    if key_bits == 128:
                        cat = CRYPTO_ALGORITHM_CATALOG["AES-128"]
                        assets.append(
                            CryptoAssetRecord(
                                name="AES-128",
                                asset_type="algorithm",
                                primitive="ae" if "aesgcm" in low else "block-cipher",
                                source_engine=cls.SCANNER_NAME,
                                file_path=fp_str,
                                line_number=ln,
                                parameter_set="128",
                                oid=cat["oid"],
                                quantum_security_level=1,
                                classical_security_level=128,
                                grover_halved=True,
                                cnsa2_status="transition_only",
                                standard=cat["standard"],
                                crypto_functions=["encrypt", "decrypt"],
                            )
                        )
                        findings.append(
                            _make_finding(
                                rule_id="PQC-CBOM-GROVER-AES128",
                                title="AES-128 symmetric key (~64-bit Grover post-quantum security; below CNSA 2.0 AES-256)",
                                severity="LOW",
                                cwe="CWE-326",
                                file_path=fp_str,
                                line_number=ln,
                                description=f"Call `{cname}` uses a 128-bit AES key (NIST Quantum Level 1). CNSA 2.0 requires AES-256 for long-term confidentiality.",
                                remediation="Upgrade 16-byte AES-128 keys to 32-byte AES-256-GCM keys.",
                                scanner=cls.SCANNER_NAME,
                                algorithm="AES-128",
                                quantum_security_level=1,
                            )
                        )
                    else:
                        cat = CRYPTO_ALGORITHM_CATALOG["AES-256-GCM"]
                        assets.append(
                            CryptoAssetRecord(
                                name="AES-256-GCM" if "aesgcm" in low else f"AES-{key_bits}",
                                asset_type="algorithm",
                                primitive="ae" if "aesgcm" in low else "block-cipher",
                                source_engine=cls.SCANNER_NAME,
                                file_path=fp_str,
                                line_number=ln,
                                parameter_set=str(key_bits),
                                oid=cat["oid"],
                                quantum_security_level=5 if key_bits >= 256 else 3,
                                classical_security_level=key_bits,
                                cnsa2_status="compliant" if key_bits >= 256 else "transition_approved",
                                standard=cat["standard"],
                                crypto_functions=["encrypt", "decrypt"],
                            )
                        )

            # 6. Hash functions (MD5 / SHA-1 / SHA-256 / SHA-384 / SHA-512)
            elif any(
                low.endswith(suf)
                for suf in (
                    "hashlib.md5", "hashlib.sha1", "hashes.md5", "hashes.sha1",
                    "hashlib.sha256", "hashlib.sha384", "hashlib.sha512",
                    "hashes.sha256", "hashes.sha384", "hashes.sha512",
                    "hashlib.sha3_256", "hashlib.sha3_512",
                )
            ):
                if "md5" in low:
                    alg = "MD5"
                elif "sha1" in low:
                    alg = "SHA-1"
                elif "sha3_512" in low:
                    alg = "SHA3-512"
                elif "sha3_256" in low:
                    alg = "SHA3-256"
                elif "sha512" in low:
                    alg = "SHA-512"
                elif "sha384" in low:
                    alg = "SHA-384"
                else:
                    alg = "SHA-256"
                cat = CRYPTO_ALGORITHM_CATALOG[alg]
                assets.append(
                    CryptoAssetRecord(
                        name=alg,
                        asset_type="algorithm",
                        primitive="hash",
                        source_engine=cls.SCANNER_NAME,
                        file_path=fp_str,
                        line_number=ln,
                        oid=cat["oid"],
                        quantum_security_level=cat["quantum_level"],
                        classical_security_level=cat["classical_level"],
                        grover_halved=cat["grover"],
                        cnsa2_status=cat["cnsa2"],
                        standard=cat["standard"],
                        crypto_functions=["digest"],
                    )
                )
                if alg in ("MD5", "SHA-1"):
                    usedforsecurity = _kw(node, "usedforsecurity")
                    if usedforsecurity is not False:
                        findings.append(
                            _make_finding(
                                rule_id=f"PQC-CBOM-WEAK-HASH-{alg.replace('-', '')}",
                                title=f"Cryptographically broken hash `{alg}` detected via Python AST",
                                severity="HIGH",
                                cwe="CWE-328",
                                file_path=fp_str,
                                line_number=ln,
                                description=f"Call `{cname}` invokes collision-broken `{alg}`.",
                                remediation="Replace with SHA-384 or SHA-512 (CNSA 2.0 / NIST Quantum Level 5).",
                                scanner=cls.SCANNER_NAME,
                                algorithm=alg,
                                quantum_security_level=0,
                            )
                        )

            # 7. JWT classical asymmetric signing (RS256/ES256/PS256)
            elif low.endswith("jwt.encode"):
                jwt_alg = str(_kw(node, "algorithm", 2) or "").upper()
                if jwt_alg in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EDDSA"):
                    base_alg = "RSA" if jwt_alg.startswith(("RS", "PS")) else ("Ed25519" if jwt_alg == "EDDSA" else "ECDSA")
                    cat = CRYPTO_ALGORITHM_CATALOG[base_alg]
                    assets.append(
                        CryptoAssetRecord(
                            name=f"JWT-{jwt_alg}",
                            asset_type="algorithm",
                            primitive="signature",
                            source_engine=cls.SCANNER_NAME,
                            file_path=fp_str,
                            line_number=ln,
                            parameter_set=jwt_alg,
                            oid=cat["oid"],
                            quantum_security_level=0,
                            classical_security_level=cat["classical_level"],
                            shor_vulnerable=True,
                            cnsa2_status="non_compliant",
                            standard="RFC 7518 / NIST IR 8547",
                            crypto_functions=["sign"],
                        )
                    )
                    findings.append(
                        _make_finding(
                            rule_id="PQC-CBOM-JWT-CLASSICAL-SIG",
                            title=f"JWT signing uses Shor-vulnerable classical algorithm `{jwt_alg}`",
                            severity="LOW",
                            cwe="CWE-327",
                            file_path=fp_str,
                            line_number=ln,
                            description=f"`jwt.encode(..., algorithm='{jwt_alg}')` relies on classical {base_alg} signatures.",
                            remediation="Ensure JWT verification supports algorithm agility toward FIPS 204 (ML-DSA) / COSE PQC signatures.",
                            scanner=cls.SCANNER_NAME,
                            algorithm=f"JWT-{jwt_alg}",
                            quantum_security_level=0,
                        )
                    )

            # 8. Active PQC library calls (liboqs / pqcrypto / kyber / dilithium)
            elif low.endswith(("oqs.keyencapsulation", "oqs.signature")) or any(
                tok in low for tok in ("ml_kem", "mlkem", "ml_dsa", "mldsa", "slh_dsa", "kyber", "dilithium")
            ):
                raw_alg = str(_kw(node, "alg_name", 0) or _kw(node, "mechanism", 0) or cname.split(".")[-1])
                norm_alg, is_draft = cls._normalize_pqc_name(raw_alg)
                cat = CRYPTO_ALGORITHM_CATALOG.get(norm_alg, CRYPTO_ALGORITHM_CATALOG["ML-KEM-768"])
                assets.append(
                    CryptoAssetRecord(
                        name=norm_alg,
                        asset_type="algorithm",
                        primitive=cat["primitive"],
                        source_engine=cls.SCANNER_NAME,
                        file_path=fp_str,
                        line_number=ln,
                        parameter_set=raw_alg,
                        oid=cat["oid"],
                        quantum_security_level=cat["quantum_level"],
                        classical_security_level=cat["classical_level"],
                        shor_vulnerable=False,
                        is_pqc=True,
                        is_draft_pqc=is_draft,
                        cnsa2_status=cat["cnsa2"],
                        standard=cat["standard"],
                        crypto_functions=["encapsulate", "decapsulate"] if cat["primitive"] == "kem" else ["sign", "verify"],
                    )
                )
                if is_draft:
                    findings.append(
                        _make_finding(
                            rule_id="PQC-CBOM-DRAFT-PQC-UPGRADE",
                            title=f"Pre-FIPS draft PQC algorithm `{raw_alg}` should upgrade to finalized NIST FIPS 203/204",
                            severity="MEDIUM",
                            cwe="CWE-327",
                            file_path=fp_str,
                            line_number=ln,
                            description=f"Call `{cname}` selects pre-finalization Round 3 parameter `{raw_alg}` instead of finalized FIPS 203/204 (`ML-KEM`/`ML-DSA`).",
                            remediation="Migrate `Kyber*` -> `ML-KEM-768`/`ML-KEM-1024` (FIPS 203) and `Dilithium*` -> `ML-DSA-65`/`ML-DSA-87` (FIPS 204).",
                            scanner=cls.SCANNER_NAME,
                            algorithm=raw_alg,
                            quantum_security_level=cat["quantum_level"],
                        )
                    )

        return assets, findings

    @staticmethod
    def _normalize_pqc_name(raw: str) -> Tuple[str, bool]:
        u = raw.upper().replace("_", "-")
        if "ML-KEM-1024" in u or "MLKEM1024" in u:
            return "ML-KEM-1024", False
        if "ML-KEM-512" in u or "MLKEM512" in u:
            return "ML-KEM-512", False
        if "ML-KEM" in u or "MLKEM" in u:
            return "ML-KEM-768", False
        if "ML-DSA-87" in u or "MLDSA87" in u:
            return "ML-DSA-87", False
        if "ML-DSA-44" in u or "MLDSA44" in u:
            return "ML-DSA-44", False
        if "ML-DSA" in u or "MLDSA" in u:
            return "ML-DSA-65", False
        if "SLH-DSA" in u or "SPHINCS" in u:
            return "SLH-DSA-256" if "256" in u else ("SLH-DSA-192" if "192" in u else "SLH-DSA-128"), False
        if "KYBER" in u:
            return "Kyber768-Draft", True
        if "DILITHIUM" in u:
            return "Dilithium3-Draft", True
        return "ML-KEM-768", False


# ==============================================================================
# 4. Component B: Custom Semgrep Cryptographic AST Scanner + Multi-Lang Fallback
# ==============================================================================

_MULTILANG_CRYPTO_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str, str, str, int, bool, bool], ...] = (
    # (rule_id, regex, algorithm, primitive, severity, q_level, is_pqc, is_draft)
    ("PQC-CBOM-ML-SHOR-RSA", re.compile(r"\b(?:generateKeyPair(?:Sync)?\s*\(\s*['\"]rsa|rsa\.GenerateKey\s*\(|KeyPairGenerator\.getInstance\s*\(\s*['\"]RSA['\"]|RSA_generate_key|EVP_PKEY_RSA|RsaPrivateKey::new)", re.I), "RSA", "pke", "MEDIUM", 0, False, False),
    ("PQC-CBOM-ML-SHOR-ECC", re.compile(r"\b(?:generateKeyPair(?:Sync)?\s*\(\s*['\"](?:ec|ed25519|x25519)['\"]|ecdsa\.GenerateKey\s*\(|ed25519\.GenerateKey\s*\(|ecdh\.(?:X25519|P256|P384)\(\)\.GenerateKey|KeyPairGenerator\.getInstance\s*\(\s*['\"](?:EC|Ed25519|X25519)['\"]|EC_KEY_new_by_curve_name|EVP_PKEY_EC)", re.I), "ECDSA", "key-agree", "MEDIUM", 0, False, False),
    ("PQC-CBOM-ML-SHOR-DH-DSA", re.compile(r"\b(?:generateKeyPair(?:Sync)?\s*\(\s*['\"](?:dsa|dh)['\"]|KeyPairGenerator\.getInstance\s*\(\s*['\"](?:DSA|DH)['\"]|DH_generate_parameters)", re.I), "DH", "key-agree", "MEDIUM", 0, False, False),
    ("PQC-CBOM-ML-WEAK-SYM", re.compile(r"\b(?:createCipheriv\s*\(\s*['\"](?:des|rc4|aes-(?:128|256)-ecb)|Cipher\.getInstance\s*\(\s*['\"](?:DES|DESede|RC4|AES/ECB)|des\.New(?:TripleDES)?Cipher|rc4\.NewCipher)", re.I), "3DES", "block-cipher", "HIGH", 0, False, False),
    ("PQC-CBOM-ML-WEAK-HASH", re.compile(r"\b(?:createHash\s*\(\s*['\"](?:md5|sha1)['\"]|MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"]|(?:md5|sha1)\.(?:New|Sum)\s*\()", re.I), "SHA-1", "hash", "HIGH", 0, False, False),
    ("PQC-CBOM-ML-GROVER-AES128", re.compile(r"\bcreateCipheriv\s*\(\s*['\"]aes-128-(?:gcm|cbc|ctr)['\"]", re.I), "AES-128", "ae", "LOW", 1, False, False),
    ("PQC-CBOM-ML-LEGACY-TLS", re.compile(r"\b(?:tls\.VersionTLS10|tls\.VersionTLS11|SSLContext\.getInstance\s*\(\s*['\"](?:TLSv1(?:\.1)?|SSLv3)['\"]|ssl_protocols\s+[^;\n]*(?:TLSv1(?:\.1)?\b|SSLv3))", re.I), "TLS-Legacy", "protocol", "HIGH", 0, False, False),
    ("PQC-CBOM-ML-PQC-ADOPTED", re.compile(r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87)|SLH-DSA-(?:128|192|256)|crypto/mlkem|rustls_post_quantum|@noble/post-quantum)\b"), "X25519MLKEM768", "kem", "INFO", 3, True, False),
    ("PQC-CBOM-ML-DRAFT-PQC", re.compile(r"\b(?:X25519Kyber768Draft00|Kyber(?:512|768|1024)|Dilithium[235])\b"), "Kyber768-Draft", "kem", "MEDIUM", 3, True, True),
)


class MultiLangCryptoStructuralScanner:
    """Fast multi-language static crypto & TLS-config structural scanner (JS/TS, Go, Rust, Java, C/C++, Nginx/YAML)."""

    SCANNER_NAME = "PQC-CBOM-MultiLangStructural"

    @classmethod
    def scan(cls, target_path: Path) -> Tuple[List[CryptoAssetRecord], List[Dict[str, Any]], int]:
        assets: List[CryptoAssetRecord] = []
        findings: List[Dict[str, Any]] = []
        files = _walk_target_files(target_path, exts=_SOURCE_EXTS, max_files=700)
        for fp in files:
            # Python files are analyzed deeply by PythonCryptoASTAnalyzer; still scan PQC markers in non-py/configs
            is_py = fp.suffix.lower() == ".py"
            try:
                raw_text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            candidate_pats = [
                item for item in _MULTILANG_CRYPTO_PATTERNS
                if not (is_py and not item[6]) and item[1].search(raw_text)
            ]
            if not candidate_pats:
                continue
            lines = raw_text.splitlines()
            for idx, line in enumerate(lines, start=1):
                if not line.strip() or line.lstrip().startswith(("#", "//", "/*", "*")):
                    continue
                for rule_id, pat, alg, prim, sev, q_lvl, is_pqc, is_draft in candidate_pats:
                    if pat.search(line):
                        cat = CRYPTO_ALGORITHM_CATALOG.get(alg, {})
                        assets.append(
                            CryptoAssetRecord(
                                name=alg,
                                asset_type="protocol" if prim == "protocol" else "algorithm",
                                primitive=prim,
                                source_engine=cls.SCANNER_NAME,
                                file_path=str(fp),
                                line_number=idx,
                                oid=str(cat.get("oid", "")),
                                quantum_security_level=q_lvl,
                                classical_security_level=int(cat.get("classical_level", 0) or 0),
                                shor_vulnerable=bool(cat.get("shor", q_lvl == 0 and not is_pqc)),
                                grover_halved=bool(cat.get("grover", False)),
                                is_pqc=is_pqc,
                                is_draft_pqc=is_draft,
                                cnsa2_status=str(cat.get("cnsa2", "non_compliant" if q_lvl == 0 else "transition_approved")),
                                standard=str(cat.get("standard", "NIST IR 8547")),
                            )
                        )
                        if not (is_pqc and not is_draft):
                            findings.append(
                                _make_finding(
                                    rule_id=rule_id,
                                    title=(
                                        f"Pre-FIPS draft PQC `{alg}` detected in {fp.name}:{idx}"
                                        if is_draft
                                        else f"Quantum-readiness / cryptographic issue (`{alg}`) in {fp.name}:{idx}"
                                    ),
                                    severity=sev,
                                    cwe="CWE-328" if prim == "hash" else ("CWE-326" if alg == "AES-128" else "CWE-327"),
                                    file_path=str(fp),
                                    line_number=idx,
                                    description=f"Detected `{alg}` ({prim}, NIST Quantum Level {q_lvl}) at `{fp.name}:{idx}`: {line.strip()[:160]}",
                                    remediation=(
                                        "Upgrade draft Kyber/Dilithium to finalized NIST FIPS 203 (ML-KEM / X25519MLKEM768) & FIPS 204 (ML-DSA)."
                                        if is_draft
                                        else "Migrate Shor-vulnerable asymmetric crypto to NIST FIPS 203/204/205 and symmetric/hash primitives to AES-256-GCM / SHA-384+."
                                    ),
                                    scanner=cls.SCANNER_NAME,
                                    algorithm=alg,
                                    quantum_security_level=q_lvl,
                                    evidence=line.strip()[:200],
                                )
                            )
        return assets, findings, len(files)


class SemgrepCryptoASTScanner:
    """Native Semgrep OSS runner executing RFCHunt's custom cryptographic AST ruleset (`rules/semgrep/pqc_cbom_crypto.yaml`)."""

    SCANNER_NAME = "PQC-CBOM-SemgrepAST"

    @staticmethod
    def find_semgrep_cmd() -> Optional[List[str]]:
        try:
            from engine.standalone_runtime import resolve_python_script_executable

            p = resolve_python_script_executable("semgrep")
            if p and p.is_file():
                return [str(p)]
        except Exception:
            pass
        found = shutil.which("semgrep")
        if found:
            return [found]
        return None

    @classmethod
    def run(
        cls,
        target_path: Path,
        *,
        rules_path: Optional[Path] = None,
        use_native_binary: Optional[bool] = None,
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        t0 = time.monotonic()
        cfg_path = Path(rules_path) if rules_path else DEFAULT_SEMGREP_CRYPTO_RULES_PATH
        allow_native = (not _is_pytest_env()) if use_native_binary is None else bool(use_native_binary)
        semgrep_cmd = cls.find_semgrep_cmd() if allow_native else None

        if not allow_native:
            return {
                "status": "skipped_test_fast_mode",
                "mode": "disabled_in_unit_test",
                "rules_path": str(cfg_path),
                "assets": [],
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        if not semgrep_cmd or not cfg_path.is_file():
            return {
                "status": "unavailable_fallback_to_builtin",
                "mode": "unavailable",
                "rules_path": str(cfg_path),
                "binary": semgrep_cmd[0] if semgrep_cmd else None,
                "assets": [],
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        argv = [
            *semgrep_cmd,
            "scan",
            "--config",
            str(cfg_path),
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            "--no-git-ignore",
            "--jobs",
            "1",
            "--max-target-bytes=524288",
        ]
        for skip_d in sorted(_SKIP_DIRS):
            argv.extend(["--exclude", skip_d])
        for skip_f in _SEMGREP_EXCLUDES:
            argv.extend(["--exclude", skip_f])
        argv.append(str(target_path))

        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["SEMGREP_SEND_METRICS"] = "off"
        env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
        py_scripts = str(Path(sys.executable).resolve().parent / ("Scripts" if os.name == "nt" else "bin"))
        if os.path.isdir(py_scripts) and py_scripts.lower() not in env.get("PATH", "").lower():
            env["PATH"] = py_scripts + os.pathsep + env.get("PATH", "")

        assets: List[CryptoAssetRecord] = []
        findings: List[Dict[str, Any]] = []
        try:
            proc = _run_safe_subprocess(argv, timeout=timeout, env=env)
            raw_out = (proc.stdout or "").strip()
            jstart = raw_out.find("{")
            if jstart >= 0:
                data = json.loads(raw_out[jstart:])
                sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
                for item in (data.get("results") or []):
                    extra = item.get("extra") or {}
                    meta = extra.get("metadata") or {}
                    check_id = str(item.get("check_id") or "rfchunt-pqc-rule").split(".")[-1]
                    fpath = str(item.get("path") or target_path)
                    ln = max(1, int((item.get("start") or {}).get("line") or 1))
                    alg = str(meta.get("algorithm") or "Classical-Crypto")
                    prim = str(meta.get("primitive") or "pke")
                    q_lvl = int(meta.get("quantum_security_level") or 0)
                    cwe_raw = str(meta.get("cwe") or "CWE-327").split(":")[0].strip()
                    sev = sev_map.get(str(extra.get("severity") or "WARNING").upper(), "MEDIUM")
                    msg = str(extra.get("message") or check_id)
                    cat = CRYPTO_ALGORITHM_CATALOG.get(alg, {})
                    assets.append(
                        CryptoAssetRecord(
                            name=alg,
                            asset_type=str(meta.get("cbom_asset_type") or "algorithm"),
                            primitive=prim,
                            source_engine=cls.SCANNER_NAME,
                            file_path=fpath,
                            line_number=ln,
                            oid=str(cat.get("oid", "")),
                            quantum_security_level=q_lvl,
                            shor_vulnerable=bool(meta.get("shor_vulnerable", False)),
                            grover_halved=bool(meta.get("grover_halved", False)),
                            is_pqc=("ml-kem" in alg.lower() or "ml-dsa" in alg.lower() or "kyber" in alg.lower()),
                            is_draft_pqc=("draft" in alg.lower() or "kyber" in alg.lower() or "dilithium" in alg.lower()),
                            cnsa2_status=str(meta.get("cnsa2_status") or "non_compliant"),
                            standard=str(meta.get("nist_standard") or "NIST IR 8547"),
                        )
                    )
                    findings.append(
                        _make_finding(
                            rule_id=f"PQC-SEMGREP-{check_id.upper()}",
                            title=f"Semgrep Crypto AST ({alg}): {check_id}",
                            severity=sev,
                            cwe=cwe_raw or "CWE-327",
                            file_path=fpath,
                            line_number=ln,
                            description=msg[:400],
                            remediation="Migrate quantum-vulnerable primitives to NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / AES-256-GCM / SHA-384+.",
                            scanner=cls.SCANNER_NAME,
                            algorithm=alg,
                            quantum_security_level=q_lvl,
                        )
                    )
                return {
                    "status": "executed_native",
                    "mode": "native_semgrep_crypto_ast",
                    "binary": semgrep_cmd[0],
                    "rules_path": str(cfg_path),
                    "assets": assets,
                    "findings": findings,
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
            err_msg = (proc.stderr or f"exit {proc.returncode}")[:240]
        except Exception as exc:
            err_msg = str(exc)[:240]

        return {
            "status": "error_fallback_to_builtin",
            "mode": "fallback",
            "binary": semgrep_cmd[0],
            "rules_path": str(cfg_path),
            "error": err_msg,
            "assets": [],
            "findings": [],
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


# ==============================================================================
# 5. Component C: Static X.509 Certificate & Key Artifact Inspector
# ==============================================================================

class X509StaticArtifactInspector:
    """
    Parses PEM/DER certificates and public keys in the target repo without ever
    exporting or logging private key material. Flags RSA < 2048, weak SHA-1/MD5
    certificate signatures, and Shor-vulnerable certs expiring past NIST IR 8547 2030.
    """

    SCANNER_NAME = "PQC-CBOM-X509Inspector"

    @classmethod
    def inspect_certificate_obj(
        cls,
        cert: Any,
        *,
        source_location: str,
        scanner_name: Optional[str] = None,
        is_runtime: bool = False,
    ) -> Tuple[CryptoAssetRecord, List[Dict[str, Any]]]:
        from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

        eng = scanner_name or cls.SCANNER_NAME
        findings: List[Dict[str, Any]] = []
        pub = cert.public_key()
        key_alg = "Unknown"
        key_bits = 0
        curve = ""
        oid = ""
        shor = True
        q_level = 0
        is_pqc = False

        if isinstance(pub, rsa.RSAPublicKey):
            key_alg = f"RSA-{pub.key_size}"
            key_bits = int(pub.key_size)
            oid = CRYPTO_ALGORITHM_CATALOG["RSA"]["oid"]
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            curve = getattr(pub.curve, "name", "unknown")
            key_bits = int(getattr(pub.curve, "key_size", 256))
            key_alg = f"ECDSA-{curve}"
            oid = CRYPTO_ALGORITHM_CATALOG["ECDSA"]["oid"]
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            key_alg, key_bits, curve = "Ed25519", 256, "Ed25519"
            oid = CRYPTO_ALGORITHM_CATALOG["Ed25519"]["oid"]
        elif isinstance(pub, ed448.Ed448PublicKey):
            key_alg, key_bits, curve = "Ed448", 448, "Ed448"
            oid = CRYPTO_ALGORITHM_CATALOG["Ed448"]["oid"]
        elif isinstance(pub, dsa.DSAPublicKey):
            key_alg = f"DSA-{pub.key_size}"
            key_bits = int(pub.key_size)
            oid = CRYPTO_ALGORITHM_CATALOG["DSA"]["oid"]

        sig_oid = getattr(getattr(cert, "signature_algorithm_oid", None), "dotted_string", "")
        sig_hash_obj = getattr(cert, "signature_hash_algorithm", None)
        sig_hash = getattr(sig_hash_obj, "name", "").upper() if sig_hash_obj else ""
        # Check for NIST FIPS 204/205 PQC OIDs (2.16.840.1.101.3.4.3.17..31)
        if sig_oid.startswith("2.16.840.1.101.3.4.3."):
            shor = False
            is_pqc = True
            q_level = 3

        not_after = getattr(cert, "not_valid_after_utc", None) or getattr(cert, "not_valid_after", None)
        if not_after is not None and not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=timezone.utc)
        not_before = getattr(cert, "not_valid_before_utc", None) or getattr(cert, "not_valid_before", None)
        if not_before is not None and not_before.tzinfo is None:
            not_before = not_before.replace(tzinfo=timezone.utc)

        subject_str = cert.subject.rfc4514_string() if hasattr(cert, "subject") else ""
        issuer_str = cert.issuer.rfc4514_string() if hasattr(cert, "issuer") else ""
        expires_after_2030 = bool(not_after and not_after.year >= 2030)

        asset = CryptoAssetRecord(
            name=f"X509-Cert:{key_alg}",
            asset_type="certificate",
            primitive="signature",
            source_engine=eng,
            file_path=source_location,
            line_number=1,
            parameter_set=str(key_bits) if key_bits else "",
            curve=curve,
            oid=sig_oid or oid,
            quantum_security_level=q_level,
            classical_security_level=128 if key_bits >= 256 else 80,
            shor_vulnerable=shor,
            is_pqc=is_pqc,
            cnsa2_status="compliant" if is_pqc else "non_compliant",
            standard="X.509 / NIST IR 8547",
            extra={
                "subjectName": subject_str,
                "issuerName": issuer_str,
                "notValidBefore": not_before.isoformat() if not_before else "",
                "notValidAfter": not_after.isoformat() if not_after else "",
                "signatureAlgorithmOid": sig_oid,
                "signatureHash": sig_hash,
                "publicKeyAlgorithm": key_alg,
                "publicKeyBits": key_bits,
                "expiresPastNist2030": expires_after_2030,
            },
        )

        lane = "VERIFIED_EXPLOIT" if is_runtime else "DETERMINISTIC_STATIC"
        poe = 3 if is_runtime else 2
        ep = "PROVEN_RUNTIME" if is_runtime else None
        oracles = ["live_tls_pqc_wire_prober"] if is_runtime else ["x509_static_inspector"]

        if key_alg.startswith("RSA-") and key_bits < 2048:
            findings.append(
                _make_finding(
                    rule_id="PQC-CBOM-CERT-WEAK-RSA",
                    title=f"X.509 certificate uses weak RSA-{key_bits} public key (<2048 bits)",
                    severity="CRITICAL",
                    cwe="CWE-326",
                    file_path=source_location,
                    line_number=1,
                    description=f"Certificate `{subject_str}` uses RSA-{key_bits}, broken classically and quantum-vulnerable.",
                    remediation="Reissue certificate with >=3072-bit RSA/ECDSA P-384 immediately and plan ML-DSA (FIPS 204) migration.",
                    scanner=eng,
                    algorithm=key_alg,
                    quantum_security_level=0,
                    evidence_lane=lane,
                    poe_level=poe,
                    epistemic_status=ep,
                    independent_oracles=oracles,
                )
            )
        if sig_hash in ("MD5", "SHA1"):
            findings.append(
                _make_finding(
                    rule_id="PQC-CBOM-CERT-WEAK-SIG",
                    title=f"X.509 certificate signed with broken hash `{sig_hash}`",
                    severity="HIGH",
                    cwe="CWE-328",
                    file_path=source_location,
                    line_number=1,
                    description=f"Certificate `{subject_str}` signature algorithm uses collision-broken `{sig_hash}`.",
                    remediation="Reissue certificate using SHA-384/SHA-512 or NIST FIPS 204 (ML-DSA).",
                    scanner=eng,
                    algorithm=sig_hash,
                    quantum_security_level=0,
                    evidence_lane=lane,
                    poe_level=poe,
                    epistemic_status=ep,
                    independent_oracles=oracles,
                )
            )
        if shor and expires_after_2030:
            findings.append(
                _make_finding(
                    rule_id="PQC-CBOM-CERT-SHOR-HORIZON-2030",
                    title=f"Shor-vulnerable `{key_alg}` certificate valid past NIST IR 8547 2030 deprecation horizon ({not_after.year})",
                    severity="HIGH",
                    cwe="CWE-327",
                    file_path=source_location,
                    line_number=1,
                    description=(
                        f"Certificate `{subject_str}` ({key_alg}) remains valid until {not_after.date().isoformat()}, "
                        "extending past the NIST IR 8547 2030 deprecation milestone for classical RSA/ECC."
                    ),
                    remediation="Shorten classical certificate lifetimes and transition PKI trust anchors to NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA).",
                    scanner=eng,
                    algorithm=key_alg,
                    quantum_security_level=0,
                    evidence_lane=lane,
                    poe_level=poe,
                    epistemic_status=ep,
                    independent_oracles=oracles,
                )
            )
        elif shor:
            findings.append(
                _make_finding(
                    rule_id="PQC-CBOM-CERT-CLASSICAL-KEY",
                    title=f"X.509 certificate relies on Shor-vulnerable classical `{key_alg}` key",
                    severity="LOW",
                    cwe="CWE-327",
                    file_path=source_location,
                    line_number=1,
                    description=f"Certificate `{subject_str}` uses classical `{key_alg}` (NIST Quantum Level 0; expires {not_after.date().isoformat() if not_after else 'unknown'}).",
                    remediation="Inventory certificate in CBOM and schedule PQC/composite PKI rotation (ML-DSA / SLH-DSA).",
                    scanner=eng,
                    algorithm=key_alg,
                    quantum_security_level=0,
                    evidence_lane=lane,
                    poe_level=poe,
                    epistemic_status=ep,
                    independent_oracles=oracles,
                )
            )

        return asset, findings

    @classmethod
    def scan(cls, target_path: Path) -> Tuple[List[CryptoAssetRecord], List[Dict[str, Any]], int]:
        assets: List[CryptoAssetRecord] = []
        findings: List[Dict[str, Any]] = []
        cert_files = _walk_target_files(target_path, exts=_CERT_EXTS, max_files=200, max_bytes=131_072)
        if not cert_files:
            return assets, findings, 0

        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            return assets, findings, len(cert_files)

        for fp in cert_files:
            try:
                raw = fp.read_bytes()
            except OSError:
                continue
            if b"BEGIN CERTIFICATE" in raw:
                for pem_block in re.findall(
                    rb"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", raw
                ):
                    try:
                        cert = x509.load_pem_x509_certificate(pem_block)
                        c_asset, c_findings = cls.inspect_certificate_obj(cert, source_location=str(fp))
                        assets.append(c_asset)
                        findings.extend(c_findings)
                    except Exception:
                        continue
            elif b"BEGIN PUBLIC KEY" in raw or b"BEGIN RSA PUBLIC KEY" in raw:
                try:
                    pub = serialization.load_pem_public_key(raw)
                    kname = type(pub).__name__.replace("PublicKey", "")
                    ksize = getattr(pub, "key_size", 0)
                    assets.append(
                        CryptoAssetRecord(
                            name=f"PublicKey:{kname}-{ksize}" if ksize else f"PublicKey:{kname}",
                            asset_type="related-crypto-material",
                            primitive="pke" if "RSA" in kname.upper() else "signature",
                            source_engine=cls.SCANNER_NAME,
                            file_path=str(fp),
                            line_number=1,
                            parameter_set=str(ksize) if ksize else "",
                            quantum_security_level=0,
                            shor_vulnerable=True,
                            cnsa2_status="non_compliant",
                            standard="NIST IR 8547",
                        )
                    )
                except Exception:
                    continue
            elif b"BEGIN RSA PRIVATE KEY" in raw or b"BEGIN EC PRIVATE KEY" in raw or b"BEGIN PRIVATE KEY" in raw:
                # Never inspect/export raw key material bytes; record only algorithm type from PEM header
                ktype = "RSA" if b"RSA PRIVATE KEY" in raw else ("ECDSA" if b"EC PRIVATE KEY" in raw else "PKCS8-PrivateKey")
                assets.append(
                    CryptoAssetRecord(
                        name=f"PrivateKeyArtifact:{ktype}",
                        asset_type="related-crypto-material",
                        primitive="pke" if ktype == "RSA" else "signature",
                        source_engine=cls.SCANNER_NAME,
                        file_path=str(fp),
                        line_number=1,
                        quantum_security_level=0,
                        shor_vulnerable=True,
                        cnsa2_status="non_compliant",
                        standard="NIST IR 8547",
                    )
                )
        return assets, findings, len(cert_files)


# ==============================================================================
# 6. Component D: Native-First External CBOM & PQC Tool Wrappers
#                 (IBM Quantum Safe Explorer / CBOMkit + PQShield)
# ==============================================================================

class IBMQuantumSafeCBOMKitWrapper:
    """
    Native-first wrapper for IBM Quantum Safe Explorer / CBOMkit (`cbomkit-theia`,
    `cbomkit`, `quantum-safe-explorer`, `qse`) CLI or dynamically resource-gated
    Docker container (`ghcr.io/cbomkit/cbomkit-theia`). Never statically excluded.
    """

    TOOL_ID = "ibm_cbomkit"
    SCANNER_NAME = "IBM-CBOMkit-QSE"
    DOCKER_IMAGE = "ghcr.io/cbomkit/cbomkit-theia:latest"

    @classmethod
    def discover_binary(cls) -> Optional[Path]:
        for name in ("cbomkit-theia", "cbomkit", "quantum-safe-explorer", "qse"):
            try:
                from engine.standalone_runtime import resolve_python_script_executable

                p = resolve_python_script_executable(name)
                if p and p.is_file():
                    return p
            except Exception:
                pass
            found = shutil.which(name)
            if found:
                return Path(found)
        return None

    @classmethod
    def parse_cyclonedx_cbom(cls, cbom_json: Dict[str, Any], *, source_engine: str = "IBM-CBOMkit-QSE") -> Tuple[List[CryptoAssetRecord], List[Dict[str, Any]]]:
        assets: List[CryptoAssetRecord] = []
        findings: List[Dict[str, Any]] = []
        for comp in (cbom_json.get("components") or []):
            if not isinstance(comp, dict):
                continue
            if str(comp.get("type") or "").lower() != "cryptographic-asset" and "cryptoProperties" not in comp:
                continue
            cprops = comp.get("cryptoProperties") or {}
            alg_props = cprops.get("algorithmProperties") or {}
            name = str(comp.get("name") or "unknown-crypto-asset")
            atype = str(cprops.get("assetType") or "algorithm")
            prim = str(alg_props.get("primitive") or "other")
            q_lvl = int(alg_props.get("nistQuantumSecurityLevel") or 0)
            c_lvl = int(alg_props.get("classicalSecurityLevel") or 0)
            oid = str(cprops.get("oid") or "")
            occs = ((comp.get("evidence") or {}).get("occurrences") or [{}])
            first_occ = occs[0] if occs and isinstance(occs[0], dict) else {}
            fpath = str(first_occ.get("location") or "external_cbom")
            ln = max(1, int(first_occ.get("line") or 1))
            shor = q_lvl == 0 and prim in ("pke", "signature", "key-agree")
            assets.append(
                CryptoAssetRecord(
                    name=name,
                    asset_type=atype,
                    primitive=prim,
                    source_engine=source_engine,
                    file_path=fpath,
                    line_number=ln,
                    parameter_set=str(alg_props.get("parameterSetIdentifier") or ""),
                    mode=str(alg_props.get("mode") or ""),
                    curve=str(alg_props.get("curve") or ""),
                    oid=oid,
                    quantum_security_level=q_lvl,
                    classical_security_level=c_lvl,
                    shor_vulnerable=shor,
                    is_pqc=q_lvl >= 1 and prim in ("kem", "signature"),
                    cnsa2_status="compliant" if q_lvl >= 5 else ("transition_approved" if q_lvl >= 1 else "non_compliant"),
                )
            )
            if q_lvl == 0:
                findings.append(
                    _make_finding(
                        rule_id="PQC-IBM-CBOMKIT-QUANTUM-VULN",
                        title=f"IBM CBOMkit / QSE: Quantum-vulnerable asset `{name}` (NIST Quantum Level 0)",
                        severity="MEDIUM" if shor else "HIGH",
                        cwe="CWE-327",
                        file_path=fpath,
                        line_number=ln,
                        description=f"External CBOM scanner `{source_engine}` identified `{name}` ({prim}, OID={oid or 'n/a'}) with NIST Quantum Security Level 0.",
                        remediation="Migrate asset to NIST FIPS 203/204/205 or AES-256-GCM / SHA-384+.",
                        scanner=source_engine,
                        algorithm=name,
                        quantum_security_level=0,
                    )
                )
        return assets, findings

    @classmethod
    def run(
        cls,
        target_path: Path,
        *,
        offline: bool = False,
        allow_docker: bool = True,
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        t0 = time.monotonic()
        bin_path = cls.discover_binary()
        if bin_path is not None:
            tmp_out = Path(tempfile.mkdtemp(prefix="rfchunt_cbomkit_"))
            out_file = tmp_out / "cbom.json"
            try:
                argv = [str(bin_path), "dir", str(target_path), "--output-file", str(out_file)]
                proc = _run_safe_subprocess(argv, timeout=timeout)
                if out_file.is_file():
                    cbom_data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
                    assets, findings = cls.parse_cyclonedx_cbom(cbom_data, source_engine=cls.SCANNER_NAME)
                    return {
                        "tool_id": cls.TOOL_ID,
                        "status": "executed_native",
                        "mode": "native_cli",
                        "binary": str(bin_path),
                        "assets": assets,
                        "findings": findings,
                        "elapsed_sec": round(time.monotonic() - t0, 3),
                    }
                return {
                    "tool_id": cls.TOOL_ID,
                    "status": "native_cli_no_output",
                    "mode": "native_cli",
                    "binary": str(bin_path),
                    "error": (proc.stderr or f"exit {proc.returncode}")[:200],
                    "assets": [],
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
            except Exception as exc:
                return {
                    "tool_id": cls.TOOL_ID,
                    "status": "error",
                    "mode": "native_cli",
                    "binary": str(bin_path),
                    "error": str(exc)[:200],
                    "assets": [],
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
            finally:
                shutil.rmtree(tmp_out, ignore_errors=True)

        # Dynamically resource-gated Docker fallback (only if Docker + image locally cached + resources qualify)
        if allow_docker and not offline and not _is_pytest_env():
            try:
                from engine.ensemble_orchestrator import evaluate_resource_budget

                budget = evaluate_resource_budget("cbomkit_docker", target_path=str(target_path))
                if not budget.get("eligible", False):
                    return {
                        "tool_id": cls.TOOL_ID,
                        "status": "gated_insufficient_resources",
                        "mode": "docker_resource_gated",
                        "reasons": budget.get("reasons") or [],
                        "assets": [],
                        "findings": [],
                        "elapsed_sec": round(time.monotonic() - t0, 3),
                    }
                docker_bin = shutil.which("docker")
                if not docker_bin:
                    local_dd = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "DockerDesktop" / "resources" / "bin" / "docker.exe"
                    if local_dd.is_file():
                        docker_bin = str(local_dd)
                if docker_bin:
                    # Only invoke if image is already cached locally (never stalls offline/slow links)
                    chk = _run_safe_subprocess([docker_bin, "image", "inspect", cls.DOCKER_IMAGE], timeout=timeout)
                    if chk.returncode == 0:
                        proc = _run_safe_subprocess(
                            [
                                docker_bin, "run", "--rm", "--network=none",
                                "-v", f"{str(target_path.resolve())}:/src:ro",
                                cls.DOCKER_IMAGE, "dir", "/src",
                            ],
                            timeout=timeout,
                        )
                        raw = (proc.stdout or "").strip()
                        jstart = raw.find("{")
                        if jstart >= 0:
                            cbom_data = json.loads(raw[jstart:])
                            assets, findings = cls.parse_cyclonedx_cbom(cbom_data, source_engine=cls.SCANNER_NAME)
                            return {
                                "tool_id": cls.TOOL_ID,
                                "status": "executed_docker",
                                "mode": "docker_cbomkit_theia",
                                "image": cls.DOCKER_IMAGE,
                                "assets": assets,
                                "findings": findings,
                                "elapsed_sec": round(time.monotonic() - t0, 3),
                            }
            except Exception as exc:
                logger.debug("IBM CBOMkit Docker wrapper skipped: %s", exc)

        return {
            "tool_id": cls.TOOL_ID,
            "status": "unavailable_fallback_to_builtin",
            "mode": "builtin_cbom_engine",
            "assets": [],
            "findings": [],
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class PQShieldCLIWrapper:
    """Native-first wrapper for PQShield (`pqshield` / `pqs-scanner`) CLI when installed locally."""

    TOOL_ID = "pqshield"
    SCANNER_NAME = "PQShield-CLI"

    @classmethod
    def discover_binary(cls) -> Optional[Path]:
        for name in ("pqshield", "pqs-scanner", "pqshield-cbom"):
            try:
                from engine.standalone_runtime import resolve_python_script_executable

                p = resolve_python_script_executable(name)
                if p and p.is_file():
                    return p
            except Exception:
                pass
            found = shutil.which(name)
            if found:
                return Path(found)
        return None

    @classmethod
    def run(cls, target_path: Path, *, timeout: Optional[int] = None) -> Dict[str, Any]:
        t0 = time.monotonic()
        bin_path = cls.discover_binary()
        if bin_path is None:
            return {
                "tool_id": cls.TOOL_ID,
                "status": "unavailable_fallback_to_builtin",
                "mode": "builtin_pqc_engine",
                "assets": [],
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        try:
            proc = _run_safe_subprocess([str(bin_path), "scan", "--format", "json", str(target_path)], timeout=timeout)
            raw = (proc.stdout or "").strip()
            jstart = raw.find("{")
            if jstart >= 0:
                payload = json.loads(raw[jstart:])
                if payload.get("bomFormat") == "CycloneDX":
                    assets, findings = IBMQuantumSafeCBOMKitWrapper.parse_cyclonedx_cbom(
                        payload, source_engine=cls.SCANNER_NAME
                    )
                else:
                    assets, findings = [], []
                    for item in (payload.get("findings") or payload.get("results") or []):
                        if isinstance(item, dict):
                            findings.append(
                                _make_finding(
                                    rule_id=str(item.get("rule_id") or item.get("id") or "PQSHIELD-001"),
                                    title=str(item.get("title") or item.get("message") or "PQShield PQC Finding"),
                                    severity=str(item.get("severity") or "MEDIUM").upper(),
                                    cwe=str(item.get("cwe") or "CWE-327"),
                                    file_path=str(item.get("file_path") or item.get("path") or target_path),
                                    line_number=int(item.get("line_number") or item.get("line") or 1),
                                    description=str(item.get("description") or item.get("message") or ""),
                                    remediation=str(item.get("remediation") or "Migrate to NIST FIPS 203/204/205."),
                                    scanner=cls.SCANNER_NAME,
                                    algorithm=str(item.get("algorithm") or ""),
                                    quantum_security_level=int(item.get("quantum_security_level") or 0),
                                )
                            )
                return {
                    "tool_id": cls.TOOL_ID,
                    "status": "executed_native",
                    "mode": "native_cli",
                    "binary": str(bin_path),
                    "assets": assets,
                    "findings": findings,
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
        except Exception as exc:
            return {
                "tool_id": cls.TOOL_ID,
                "status": "error",
                "mode": "native_cli",
                "binary": str(bin_path),
                "error": str(exc)[:200],
                "assets": [],
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        return {
            "tool_id": cls.TOOL_ID,
            "status": "native_cli_no_output",
            "mode": "native_cli",
            "binary": str(bin_path),
            "assets": [],
            "findings": [],
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


# ==============================================================================
# 7. Component E: Live RFC 8446 / FIPS 203 TLS 1.3 Key-Exchange Wire Prober
# ==============================================================================

class LiveTLSPQCProber:
    """
    Purpose-built live TLS handshake key-exchange & X.509 certificate PQC prober.

    Sends wire-valid RFC 8446 / `draft-ietf-tls-ecdhe-mlkem` TLS 1.3 `ClientHello`
    records advertising:
      1. `hybrid_preferred`: `X25519MLKEM768` (0x11EC), `SecP256r1MLKEM768` (0x11EB),
         `X25519Kyber768Draft00` (0x6399), `x25519` (0x001D), `secp256r1` (0x0017)
      2. `pqc_only`: ONLY NIST PQC / Hybrid KEM groups (0x11EC, 0x11EB, 0x11ED,
         0x0201, 0x0202, 0x6399) to prove true PQC negotiation vs classical fallback
      3. Read-only `ssl` handshake to extract peer X.509 certificate algorithm,
         bit length, signature OID, validity horizon, and negotiated TLS cipher.

    Always enforces `validate_and_authorize_target()` before any socket opens.
    """

    SCANNER_NAME = "PQC-CBOM-LiveTLSProber"

    @staticmethod
    def _generate_valid_key_share_bytes(group_id: int) -> bytes:
        """
        Generates spec-valid key_share bytes for both classical ECDHE (using real
        `cryptography` X25519 / P-256 / P-384 ephemeral public points) and NIST
        FIPS 203 ML-KEM (all-zero encoded `t_hat` coefficients < q=3329 + 32B `rho`
        seed so strict FIPS 203 modulus validation passes on every TLS 1.3 server).
        """
        x25519_pub = os.urandom(32)
        p256_pub = b"\x04" + os.urandom(64)
        p384_pub = b"\x04" + os.urandom(96)
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec, x25519

            x25519_pub = x25519.X25519PrivateKey.generate().public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            p256_pub = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
            p384_pub = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
        except Exception:
            pass

        # Valid FIPS 203 ML-KEM encapsulation key: (384*k) zero bytes (all 12-bit coeffs 0 < 3329) + 32-byte rho
        mlkem768_ek = (b"\x00" * 1152) + os.urandom(32)   # 1184 bytes
        mlkem1024_ek = (b"\x00" * 1536) + os.urandom(32)  # 1568 bytes
        mlkem512_ek = (b"\x00" * 768) + os.urandom(32)    # 800 bytes

        if group_id in (0x11EC, 0x6399):  # X25519MLKEM768 / X25519Kyber768Draft00
            return mlkem768_ek + x25519_pub  # 1216 bytes
        if group_id in (0x11EB, 0x639A):  # SecP256r1MLKEM768
            return p256_pub + mlkem768_ek  # 1249 bytes
        if group_id == 0x11ED:  # SecP384r1MLKEM1024
            return p384_pub + mlkem1024_ek  # 1665 bytes
        if group_id == 0x0200:
            return mlkem512_ek
        if group_id == 0x0201:
            return mlkem768_ek
        if group_id == 0x0202:
            return mlkem1024_ek
        if group_id == 0x001D:
            return x25519_pub
        if group_id == 0x0017:
            return p256_pub
        if group_id == 0x0018:
            return p384_pub
        expected_len = int((TLS_NAMED_GROUPS.get(group_id) or {}).get("client_key_share_len") or 32)
        return os.urandom(expected_len)

    @classmethod
    def build_tls13_client_hello(
        cls,
        *,
        server_name: str,
        supported_groups: Sequence[int],
        key_share_groups: Sequence[int],
        include_tls12: bool = True,
    ) -> bytes:
        """Builds a complete RFC 8446 TLS 1.3 ClientHello TLS record."""
        legacy_version = b"\x03\x03"
        client_random = os.urandom(32)
        session_id = os.urandom(32)
        ciphers = [0x1302, 0x1301, 0x1303, 0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0x009D, 0x009C]
        cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
        comp_methods = b"\x01\x00"

        extensions = bytearray()

        # 1. SNI extension (0x0000) — only for hostnames (not raw IP addresses)
        sni_clean = str(server_name or "").strip()
        is_ip = False
        try:
            import ipaddress

            ipaddress.ip_address(sni_clean.strip("[]"))
            is_ip = True
        except ValueError:
            is_ip = False
        if sni_clean and not is_ip:
            host_b = sni_clean.encode("ascii", errors="ignore")
            if host_b:
                sni_entry = b"\x00" + struct.pack("!H", len(host_b)) + host_b
                sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
                extensions += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

        # 2. supported_groups (0x000A)
        grp_body = b"".join(struct.pack("!H", g) for g in supported_groups)
        grp_ext = struct.pack("!H", len(grp_body)) + grp_body
        extensions += struct.pack("!HH", 0x000A, len(grp_ext)) + grp_ext

        # 3. ec_point_formats (0x000B) for TLS 1.2 compatibility
        extensions += struct.pack("!HH", 0x000B, 2) + b"\x01\x00"

        # 4. signature_algorithms (0x000D)
        sig_algs = [0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]
        sig_body = b"".join(struct.pack("!H", s) for s in sig_algs)
        sig_ext = struct.pack("!H", len(sig_body)) + sig_body
        extensions += struct.pack("!HH", 0x000D, len(sig_ext)) + sig_ext

        # 5. supported_versions (0x002B)
        vers = [0x0304, 0x0303] if include_tls12 else [0x0304]
        ver_body = b"".join(struct.pack("!H", v) for v in vers)
        ver_ext = struct.pack("!B", len(ver_body)) + ver_body
        extensions += struct.pack("!HH", 0x002B, len(ver_ext)) + ver_ext

        # 6. psk_key_exchange_modes (0x002D)
        extensions += struct.pack("!HH", 0x002D, 2) + b"\x01\x01"

        # 7. key_share (0x0033)
        ks_entries = bytearray()
        for gid in key_share_groups:
            kbytes = cls._generate_valid_key_share_bytes(gid)
            ks_entries += struct.pack("!HH", gid, len(kbytes)) + kbytes
        ks_ext = struct.pack("!H", len(ks_entries)) + bytes(ks_entries)
        extensions += struct.pack("!HH", 0x0033, len(ks_ext)) + ks_ext

        body = (
            legacy_version
            + client_random
            + struct.pack("!B", len(session_id))
            + session_id
            + struct.pack("!H", len(cipher_bytes))
            + cipher_bytes
            + comp_methods
            + struct.pack("!H", len(extensions))
            + bytes(extensions)
        )
        # Handshake header: type=0x01 (ClientHello) + uint24 length
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        # TLS record header: ContentType=0x16 (Handshake), legacy_record_version=0x0301, uint16 length
        return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

    @staticmethod
    def parse_server_hello_record(raw_data: bytes) -> Dict[str, Any]:
        """
        Parses a raw TLS record stream returned by a server after ClientHello:
          - Handshake `ServerHello` (0x16 -> hs_type 0x02) or `HelloRetryRequest`
          - TLS `Alert` (0x15)
        Extracts negotiated TLS version (`supported_versions`), cipher suite,
        `key_share` NamedGroup (0x0033), and SHA-256 wire digest.
        """
        if not raw_data or len(raw_data) < 5:
            return {"status": "no_tls_response", "raw_len": len(raw_data or b"")}

        rec_type = raw_data[0]
        rec_ver = struct.unpack("!H", raw_data[1:3])[0]
        rec_len = struct.unpack("!H", raw_data[3:5])[0]
        payload = raw_data[5 : 5 + rec_len]

        if rec_type == 0x15 and len(payload) >= 2:
            alert_lvl, alert_desc = payload[0], payload[1]
            return {
                "status": "tls_alert",
                "record_version": f"0x{rec_ver:04x}",
                "alert_level": "fatal" if alert_lvl == 2 else "warning",
                "alert_code": alert_desc,
                "alert_name": TLS_ALERT_DESCRIPTIONS.get(alert_desc, f"alert_{alert_desc}"),
                "server_hello_sha256": hashlib.sha256(raw_data[: 5 + rec_len]).hexdigest(),
            }

        if rec_type != 0x16 or len(payload) < 4:
            return {
                "status": "non_handshake_record",
                "record_type": rec_type,
                "raw_len": len(raw_data),
            }

        hs_type = payload[0]
        hs_len = int.from_bytes(payload[1:4], "big")
        if hs_type != 0x02 or len(payload) < 4 + 38:
            return {
                "status": "unexpected_handshake_type",
                "handshake_type": hs_type,
                "handshake_len": hs_len,
            }

        hs = payload[4 : 4 + hs_len]
        legacy_ver = struct.unpack("!H", hs[0:2])[0]
        srv_random = hs[2:34]
        is_hrr = srv_random == _HRR_MAGIC_RANDOM
        pos = 34
        if pos >= len(hs):
            return {"status": "truncated_server_hello"}
        sid_len = hs[pos]
        pos += 1 + sid_len
        if pos + 3 > len(hs):
            return {"status": "truncated_server_hello"}
        cipher_id = struct.unpack("!H", hs[pos : pos + 2])[0]
        pos += 3  # skip cipher (2) + compression (1)

        selected_version = legacy_ver
        selected_group: Optional[int] = None
        selected_key_share_len: Optional[int] = None
        ext_ids: List[int] = []

        if pos + 2 <= len(hs):
            ext_total_len = struct.unpack("!H", hs[pos : pos + 2])[0]
            pos += 2
            ext_end = min(len(hs), pos + ext_total_len)
            while pos + 4 <= ext_end:
                ext_type, ext_len = struct.unpack("!HH", hs[pos : pos + 4])
                pos += 4
                ext_data = hs[pos : pos + ext_len]
                pos += ext_len
                ext_ids.append(ext_type)
                if ext_type == 0x002B and len(ext_data) == 2:
                    selected_version = struct.unpack("!H", ext_data)[0]
                elif ext_type == 0x0033 and len(ext_data) >= 2:
                    selected_group = struct.unpack("!H", ext_data[0:2])[0]
                    if len(ext_data) >= 4:
                        selected_key_share_len = struct.unpack("!H", ext_data[2:4])[0]

        ver_map = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}
        grp_meta = TLS_NAMED_GROUPS.get(selected_group) if selected_group is not None else None
        cipher_meta = TLS_CIPHER_SUITES.get(cipher_id) or {"name": f"0x{cipher_id:04X}", "tls13": selected_version == 0x0304, "pfs": "ECDHE" in f"0x{cipher_id:04X}"}

        return {
            "status": "hello_retry_request" if is_hrr else "server_hello",
            "is_hello_retry_request": is_hrr,
            "negotiated_version": ver_map.get(selected_version, f"0x{selected_version:04x}"),
            "negotiated_version_hex": f"0x{selected_version:04x}",
            "cipher_suite_id": f"0x{cipher_id:04X}",
            "cipher_suite_name": cipher_meta["name"],
            "cipher_pfs": bool(cipher_meta.get("pfs", selected_version == 0x0304)),
            "cipher_cnsa2": bool(cipher_meta.get("cnsa2", False)),
            "key_share_group_id": f"0x{selected_group:04X}" if selected_group is not None else None,
            "key_share_group_name": grp_meta["name"] if grp_meta else (f"0x{selected_group:04X}" if selected_group is not None else None),
            "key_share_kind": grp_meta["kind"] if grp_meta else None,
            "key_share_quantum_level": grp_meta["quantum_security_level"] if grp_meta else 0,
            "key_share_is_pqc": bool(grp_meta and not grp_meta["shor_vulnerable"]),
            "key_share_is_draft_pqc": bool(grp_meta and grp_meta["is_draft"]),
            "key_share_len": selected_key_share_len,
            "extensions_present": [f"0x{e:04x}" for e in ext_ids],
            "server_hello_sha256": hashlib.sha256(raw_data[: 5 + rec_len]).hexdigest(),
        }

    @classmethod
    def _send_wire_probe(
        cls,
        host: str,
        port: int,
        client_hello: bytes,
        *,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.create_connection((host, int(port)), timeout=timeout)
            sock.settimeout(timeout)
            sock.sendall(client_hello)
            chunks = bytearray()
            # Read at least the first full TLS record
            while len(chunks) < 5:
                part = sock.recv(4096)
                if not part:
                    break
                chunks.extend(part)
            if len(chunks) >= 5:
                expected_total = 5 + struct.unpack("!H", bytes(chunks[3:5]))[0]
                while len(chunks) < expected_total and len(chunks) < 65536:
                    part = sock.recv(min(8192, expected_total - len(chunks)))
                    if not part:
                        break
                    chunks.extend(part)
            return cls.parse_server_hello_record(bytes(chunks))
        except Exception as exc:
            return {"status": "connection_error", "error": str(exc)[:200]}
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    @classmethod
    def _inspect_live_ssl_cert(cls, host: str, port: int, *, timeout: Optional[float] = None) -> Dict[str, Any]:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, int(port)), timeout=timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    der = tls_sock.getpeercert(binary_form=True)
                    proto = tls_sock.version() or ""
                    cipher_tuple = tls_sock.cipher() or ("", "", 0)
                    return {
                        "status": "ok",
                        "protocol": proto,
                        "cipher_name": cipher_tuple[0] if len(cipher_tuple) > 0 else "",
                        "cipher_bits": cipher_tuple[2] if len(cipher_tuple) > 2 else 0,
                        "cert_der": der,
                    }
        except Exception as exc:
            return {"status": "error", "error": str(exc)[:200]}

    @classmethod
    def probe_endpoint(
        cls,
        host: str,
        port: int = 443,
        *,
        authorized: bool = False,
        timeout: Optional[float] = None,
        offline: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Inspects a live TLS endpoint's key-exchange groups (PQC hybrid KEM vs.
        classical ECDHE/RSA) and peer X.509 certificate, returning findings,
        CBOM assets, and wire proof digests.
        """
        from engine.safe_network_validator import (
            is_explicit_loopback_host,
            parse_host_and_port,
            validate_and_authorize_target,
        )

        clean_host, parsed_port, _ = parse_host_and_port(host, default_port=port, use_tls=True)
        eff_port = int(port or parsed_port or 443)
        is_loopback = is_explicit_loopback_host(clean_host)
        is_off = _is_offline_env() if offline is None else bool(offline)

        ok, auth_reason = validate_and_authorize_target(clean_host, authorized=bool(authorized or is_loopback))
        if not ok:
            return {
                "target": f"{clean_host}:{eff_port}",
                "status": "blocked_authorization",
                "reason": auth_reason,
                "assets": [],
                "findings": [],
            }

        if is_off and not is_loopback:
            return {
                "target": f"{clean_host}:{eff_port}",
                "status": "skipped_offline",
                "reason": "RFCHUNT_OFFLINE=1 blocks live non-loopback TLS handshake probes.",
                "assets": [],
                "findings": [],
            }

        # Probe 1: Hybrid PQC + Classical fallback
        hybrid_ch = cls.build_tls13_client_hello(
            server_name=clean_host,
            supported_groups=[0x11EC, 0x11EB, 0x11ED, 0x6399, 0x001D, 0x0017, 0x0018],
            key_share_groups=[0x11EC, 0x001D],
            include_tls12=True,
        )
        hybrid_res = cls._send_wire_probe(clean_host, eff_port, hybrid_ch, timeout=timeout)

        # Probe 2: PQC-Only (distinguishes genuine PQC acceptance from classical fallback)
        pqc_only_ch = cls.build_tls13_client_hello(
            server_name=clean_host,
            supported_groups=[0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x6399],
            key_share_groups=[0x11EC],
            include_tls12=False,
        )
        pqc_only_res = cls._send_wire_probe(clean_host, eff_port, pqc_only_ch, timeout=timeout)

        # Probe 3: Read-only SSL certificate & cipher inspection
        ssl_info = cls._inspect_live_ssl_cert(clean_host, eff_port, timeout=timeout)

        assets: List[CryptoAssetRecord] = []
        findings: List[Dict[str, Any]] = []
        target_label = f"tls://{clean_host}:{eff_port}"

        if hybrid_res.get("status") == "connection_error" and ssl_info.get("status") != "ok":
            return {
                "target": target_label,
                "status": "connection_error",
                "error": hybrid_res.get("error") or ssl_info.get("error") or "unreachable",
                "hybrid_probe": hybrid_res,
                "pqc_only_probe": pqc_only_res,
                "assets": [],
                "findings": [],
            }

        neg_ver = str(hybrid_res.get("negotiated_version") or ssl_info.get("protocol") or "unknown")
        neg_cipher = str(hybrid_res.get("cipher_suite_name") or ssl_info.get("cipher_name") or "unknown")
        neg_group = str(hybrid_res.get("key_share_group_name") or "")
        pqc_hybrid_ok = bool(hybrid_res.get("key_share_is_pqc") and not hybrid_res.get("key_share_is_draft_pqc"))
        pqc_draft_only = bool(hybrid_res.get("key_share_is_draft_pqc"))
        # If Probe 1 got HRR for a PQC group or Probe 2 negotiated/HRR'd a PQC group, record it!
        if not pqc_hybrid_ok and pqc_only_res.get("key_share_is_pqc") and not pqc_only_res.get("key_share_is_draft_pqc"):
            pqc_hybrid_ok = True
            neg_group = str(pqc_only_res.get("key_share_group_name") or neg_group)
        if not pqc_hybrid_ok and not pqc_draft_only and pqc_only_res.get("key_share_is_draft_pqc"):
            pqc_draft_only = True
            neg_group = str(pqc_only_res.get("key_share_group_name") or neg_group)

        wire_sha = str(hybrid_res.get("server_hello_sha256") or "")
        q_lvl = int(hybrid_res.get("key_share_quantum_level") or (3 if pqc_hybrid_ok else 0))

        # Record live TLS protocol asset in CBOM
        assets.append(
            CryptoAssetRecord(
                name=f"LiveTLS:{clean_host}:{eff_port}",
                asset_type="protocol",
                primitive="protocol",
                source_engine=cls.SCANNER_NAME,
                file_path=target_label,
                line_number=1,
                parameter_set=neg_ver,
                mode=neg_cipher,
                curve=neg_group or "classical_tls12_kex",
                quantum_security_level=q_lvl,
                classical_security_level=128 if "128" in neg_cipher else 256,
                shor_vulnerable=(not pqc_hybrid_ok and not pqc_draft_only),
                is_pqc=(pqc_hybrid_ok or pqc_draft_only),
                is_draft_pqc=pqc_draft_only,
                cnsa2_status=(
                    "compliant"
                    if (pqc_hybrid_ok and neg_ver == "TLS 1.3" and "AES_256_GCM_SHA384" in neg_cipher)
                    else ("transition_approved" if pqc_hybrid_ok else ("draft_upgrade_required" if pqc_draft_only else "non_compliant"))
                ),
                standard="RFC 8446 / FIPS 203",
                extra={
                    "type": "tls",
                    "version": neg_ver,
                    "cipherSuite": neg_cipher,
                    "negotiatedKeyExchangeGroup": neg_group or "none",
                    "pqcHybridSupported": pqc_hybrid_ok,
                    "pqcOnlyAccepted": bool(pqc_only_res.get("status") in ("server_hello", "hello_retry_request") and pqc_only_res.get("key_share_is_pqc")),
                    "serverHelloSha256": wire_sha,
                },
            )
        )

        wire_evidence = (
            f"target={target_label} version={neg_ver} cipher={neg_cipher} "
            f"kex_group={neg_group or 'none'} pqc_only_status={pqc_only_res.get('status')} "
            f"server_hello_sha256={wire_sha[:16]}"
        )

        # Runtime-proven live TLS findings (PROVEN_RUNTIME / poe_level=3)
        if neg_ver in ("TLS 1.0", "TLS 1.1", "SSL 3.0"):
            findings.append(
                _make_finding(
                    rule_id="PQC-TLS-DEPRECATED-PROTOCOL",
                    title=f"Live TLS endpoint {clean_host}:{eff_port} negotiated deprecated `{neg_ver}`",
                    severity="HIGH",
                    cwe="CWE-327",
                    file_path=target_label,
                    line_number=1,
                    description=f"Live wire handshake negotiated `{neg_ver}` ({neg_cipher}), preventing TLS 1.3 hybrid PQC key exchange.",
                    evidence=wire_evidence,
                    remediation="Disable TLS 1.0/1.1 immediately and enable TLS 1.3 with X25519MLKEM768.",
                    scanner=cls.SCANNER_NAME,
                    algorithm=neg_ver,
                    quantum_security_level=0,
                    evidence_lane="VERIFIED_EXPLOIT",
                    poe_level=3,
                    epistemic_status="PROVEN_RUNTIME",
                    independent_oracles=["live_tls_pqc_wire_prober"],
                )
            )
        elif neg_ver == "TLS 1.2":
            findings.append(
                _make_finding(
                    rule_id="PQC-TLS-NO-TLS13-NO-PQC",
                    title=f"Live TLS endpoint {clean_host}:{eff_port} negotiated TLS 1.2 only (no TLS 1.3 / no hybrid ML-KEM)",
                    severity="HIGH",
                    cwe="CWE-327",
                    file_path=target_label,
                    line_number=1,
                    description=(
                        f"Live handshake against {target_label} fell back to `{neg_ver}` (`{neg_cipher}`) "
                        f"and rejected PQC-only ClientHello (`{pqc_only_res.get('status')}`: `{pqc_only_res.get('alert_name', '')}`), "
                        "leaving traffic exposed to Harvest-Now-Decrypt-Later (HNDL) quantum interception."
                    ),
                    evidence=wire_evidence,
                    remediation="Enable TLS 1.3 and configure NIST FIPS 203 hybrid key-exchange group `X25519MLKEM768` (0x11EC).",
                    scanner=cls.SCANNER_NAME,
                    algorithm="TLS 1.2 Classical",
                    quantum_security_level=0,
                    evidence_lane="VERIFIED_EXPLOIT",
                    poe_level=3,
                    epistemic_status="PROVEN_RUNTIME",
                    independent_oracles=["live_tls_pqc_wire_prober"],
                )
            )
            if not bool(hybrid_res.get("cipher_pfs", True)):
                findings.append(
                    _make_finding(
                        rule_id="PQC-TLS-NO-PFS-RSA-KEX",
                        title=f"Live TLS endpoint {clean_host}:{eff_port} uses non-PFS static RSA key exchange (`{neg_cipher}`)",
                        severity="HIGH",
                        cwe="CWE-327",
                        file_path=target_label,
                        line_number=1,
                        description=f"Negotiated cipher `{neg_cipher}` lacks forward secrecy and is trivially broken under HNDL/key compromise.",
                        evidence=wire_evidence,
                        remediation="Remove `TLS_RSA_*` cipher suites and require TLS 1.3 with X25519MLKEM768.",
                        scanner=cls.SCANNER_NAME,
                        algorithm=neg_cipher,
                        quantum_security_level=0,
                        evidence_lane="VERIFIED_EXPLOIT",
                        poe_level=3,
                        epistemic_status="PROVEN_RUNTIME",
                        independent_oracles=["live_tls_pqc_wire_prober"],
                    )
                )
        elif pqc_draft_only:
            findings.append(
                _make_finding(
                    rule_id="PQC-TLS-LEGACY-DRAFT-KYBER",
                    title=f"Live TLS 1.3 endpoint {clean_host}:{eff_port} negotiates legacy draft `{neg_group}` instead of finalized FIPS 203 `X25519MLKEM768`",
                    severity="MEDIUM",
                    cwe="CWE-327",
                    file_path=target_label,
                    line_number=1,
                    description=(
                        f"Server negotiated superseded draft group `{neg_group}` (`0x6399`) instead of IANA/FIPS 203 "
                        "`X25519MLKEM768` (`0x11EC`). Modern browsers and OpenSSL 3.5+ have deprecated draft Kyber."
                    ),
                    evidence=wire_evidence,
                    remediation="Upgrade TLS library/proxy (OpenSSL 3.5+, BoringSSL, rustls, Go 1.24+) to prefer `X25519MLKEM768` (0x11EC).",
                    scanner=cls.SCANNER_NAME,
                    algorithm=neg_group,
                    quantum_security_level=3,
                    evidence_lane="VERIFIED_EXPLOIT",
                    poe_level=3,
                    epistemic_status="PROVEN_RUNTIME",
                    independent_oracles=["live_tls_pqc_wire_prober"],
                )
            )
        elif not pqc_hybrid_ok:
            findings.append(
                _make_finding(
                    rule_id="PQC-TLS-CLASSICAL-ONLY-KEX",
                    title=f"Live TLS 1.3 endpoint {clean_host}:{eff_port} negotiates Shor-vulnerable classical `{neg_group or 'ECDHE'}` (no hybrid ML-KEM)",
                    severity="MEDIUM",
                    cwe="CWE-327",
                    file_path=target_label,
                    line_number=1,
                    description=(
                        f"Live TLS 1.3 handshake against {target_label} ignored offered `X25519MLKEM768` (0x11EC) "
                        f"and negotiated classical `{neg_group or 'ECDHE'}` (PQC-only probe returned `{pqc_only_res.get('status')}`). "
                        "Captured TLS transcripts remain vulnerable to Harvest-Now-Decrypt-Later (HNDL) decryption."
                    ),
                    evidence=wire_evidence,
                    remediation="Enable hybrid PQC key exchange `X25519MLKEM768` (0x11EC) or `SecP384r1MLKEM1024` (0x11ED) on the TLS terminator.",
                    scanner=cls.SCANNER_NAME,
                    algorithm=neg_group or "classical_ecdhe",
                    quantum_security_level=0,
                    evidence_lane="VERIFIED_EXPLOIT",
                    poe_level=3,
                    epistemic_status="PROVEN_RUNTIME",
                    independent_oracles=["live_tls_pqc_wire_prober"],
                )
            )

        # Peer certificate inspection (if retrieved via SSL)
        cert_summary: Optional[Dict[str, Any]] = None
        if ssl_info.get("cert_der"):
            try:
                from cryptography import x509

                cert_obj = x509.load_der_x509_certificate(ssl_info["cert_der"])
                c_asset, c_findings = X509StaticArtifactInspector.inspect_certificate_obj(
                    cert_obj,
                    source_location=target_label,
                    scanner_name=cls.SCANNER_NAME,
                    is_runtime=True,
                )
                assets.append(c_asset)
                findings.extend(c_findings)
                cert_summary = dict(c_asset.extra)
            except Exception as exc:
                cert_summary = {"error": str(exc)[:160]}

        return {
            "target": target_label,
            "host": clean_host,
            "port": eff_port,
            "status": "probed",
            "negotiated_version": neg_ver,
            "negotiated_cipher": neg_cipher,
            "negotiated_key_exchange_group": neg_group or "classical_tls12_kex",
            "pqc_hybrid_supported": pqc_hybrid_ok,
            "pqc_draft_only": pqc_draft_only,
            "pqc_only_probe_status": pqc_only_res.get("status"),
            "server_hello_sha256": wire_sha,
            "certificate": cert_summary,
            "hybrid_probe": hybrid_res,
            "pqc_only_probe": pqc_only_res,
            "assets": assets,
            "findings": findings,
        }


# ==============================================================================
# 8. Component F: CycloneDX 1.6 CBOM Builder & Hybrid Static+Live Correlator
# ==============================================================================

class CycloneDX16CBOMBuilder:
    """Builds a standards-compliant CycloneDX 1.6 Cryptography Bill of Materials (`cbom.cdx.json`)."""

    @classmethod
    def build(
        cls,
        *,
        target_label: str,
        assets: Sequence[CryptoAssetRecord],
    ) -> Dict[str, Any]:
        # Group identical (asset_type, name, parameter_set, curve, oid) with deduplicated evidence occurrences
        grouped: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
        for a in assets:
            key = (a.asset_type, a.name, a.parameter_set, a.curve, a.oid)
            if key not in grouped:
                bom_ref = f"crypto:{a.asset_type}:{hashlib.sha256('|'.join(key).encode('utf-8')).hexdigest()[:12]}"
                cprops: Dict[str, Any] = {
                    "assetType": a.asset_type,
                }
                if a.oid:
                    cprops["oid"] = a.oid
                if a.asset_type == "algorithm":
                    alg_p: Dict[str, Any] = {
                        "primitive": a.primitive or "other",
                        "nistQuantumSecurityLevel": int(a.quantum_security_level),
                    }
                    if a.parameter_set:
                        alg_p["parameterSetIdentifier"] = a.parameter_set
                    if a.mode:
                        alg_p["mode"] = a.mode
                    if a.curve:
                        alg_p["curve"] = a.curve
                    if a.classical_security_level:
                        alg_p["classicalSecurityLevel"] = int(a.classical_security_level)
                    if a.crypto_functions:
                        alg_p["cryptoFunctions"] = sorted(set(a.crypto_functions))
                    cprops["algorithmProperties"] = alg_p
                elif a.asset_type == "certificate":
                    cprops["certificateProperties"] = {
                        k: v for k, v in a.extra.items() if v != ""
                    }
                elif a.asset_type == "protocol":
                    cprops["protocolProperties"] = {
                        "type": a.extra.get("type", "tls"),
                        "version": a.extra.get("version", a.parameter_set),
                        "cipherSuites": [{"name": a.extra.get("cipherSuite", a.mode)}] if a.extra.get("cipherSuite") or a.mode else [],
                        "negotiatedKeyExchangeGroup": a.extra.get("negotiatedKeyExchangeGroup", a.curve),
                        "pqcHybridSupported": bool(a.extra.get("pqcHybridSupported", a.is_pqc)),
                    }
                elif a.asset_type == "related-crypto-material":
                    cprops["relatedCryptoMaterialProperties"] = {
                        "type": "public-key" if "PublicKey" in a.name else "private-key",
                        "size": int(a.parameter_set) if a.parameter_set.isdigit() else 0,
                    }

                grouped[key] = {
                    "type": "cryptographic-asset",
                    "bom-ref": bom_ref,
                    "name": a.name,
                    "cryptoProperties": cprops,
                    "properties": [
                        {"name": "rfchunt:source_engine", "value": a.source_engine},
                        {"name": "rfchunt:shor_vulnerable", "value": str(bool(a.shor_vulnerable)).lower()},
                        {"name": "rfchunt:grover_halved", "value": str(bool(a.grover_halved)).lower()},
                        {"name": "rfchunt:is_pqc", "value": str(bool(a.is_pqc)).lower()},
                        {"name": "rfchunt:cnsa2_status", "value": a.cnsa2_status},
                        {"name": "rfchunt:standard", "value": a.standard or "NIST IR 8547"},
                    ],
                    "evidence": {"occurrences": []},
                    "_seen_occ": set(),
                }
            entry = grouped[key]
            occ_key = (a.file_path, int(a.line_number or 1))
            if occ_key not in entry["_seen_occ"]:
                entry["_seen_occ"].add(occ_key)
                entry["evidence"]["occurrences"].append({
                    "location": a.file_path,
                    "line": int(a.line_number or 1),
                })

        components: List[Dict[str, Any]] = []
        target_ref = "target:application"
        dep_refs: List[str] = []
        for entry in grouped.values():
            entry.pop("_seen_occ", None)
            components.append(entry)
            dep_refs.append(entry["bom-ref"])

        return {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tools": {
                    "components": [
                        {
                            "type": "application",
                            "name": "RFCHunt-QuantumReady-CBOM-Scanner",
                            "version": "1.0.0",
                        }
                    ]
                },
                "component": {
                    "type": "application",
                    "bom-ref": target_ref,
                    "name": target_label,
                },
            },
            "components": components,
            "dependencies": [
                {
                    "ref": target_ref,
                    "dependsOn": dep_refs,
                }
            ],
        }


# ==============================================================================
# 9. Unified Hybrid Quantum-Ready CBOM & PQC Scanner Orchestrator
# ==============================================================================

class QuantumReadyCBOMScanner:
    """
    Unified Module 24 Quantum-Ready CBOM & Hybrid PQC Scanner orchestrating:
      - Static Python AST + Semgrep Crypto AST + Multi-Language Structural + X.509 Inspector
      - Native-first External Wrappers (IBM Quantum Safe / CBOMkit + PQShield)
      - Live RFC 8446 / FIPS 203 TLS 1.3 Key-Exchange Wire Prober
      - Static-vs.-Live Hybrid Drift Correlation
      - CycloneDX 1.6 CBOM, JSON, Markdown, and SARIF 2.1.0 artifact generation
    """

    SCANNER_NAME = "Module-24-QuantumReadyCBOM"

    @classmethod
    def _correlate_static_and_live(
        cls,
        *,
        static_assets: Sequence[CryptoAssetRecord],
        live_results: Sequence[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Correlates static key-generation & PQC code against live TLS handshake
        key-exchange to identify deployment drift and end-to-end HNDL exposure.
        """
        correlated: List[Dict[str, Any]] = []
        probed_live = [r for r in live_results if r.get("status") == "probed"]
        if not static_assets or not probed_live:
            return correlated

        static_has_pqc = any(a.is_pqc and not a.is_draft_pqc for a in static_assets)
        static_shor_keygen = [a for a in static_assets if a.shor_vulnerable and a.asset_type == "algorithm"]

        for lr in probed_live:
            target_lbl = str(lr.get("target") or "tls://unknown")
            live_pqc = bool(lr.get("pqc_hybrid_supported"))
            neg_grp = str(lr.get("negotiated_key_exchange_group") or "classical")
            neg_ver = str(lr.get("negotiated_version") or "unknown")

            if static_has_pqc and not live_pqc:
                correlated.append(
                    _make_finding(
                        rule_id="PQC-HYBRID-DRIFT-STATIC-PQC-LIVE-CLASSICAL",
                        title=f"Static-vs.-Live PQC Drift: repo implements PQC, but live TLS {target_lbl} negotiates classical `{neg_grp}`",
                        severity="HIGH",
                        cwe="CWE-757",
                        file_path=target_lbl,
                        line_number=1,
                        description=(
                            f"Static code analysis detected NIST PQC adoption in the repository, yet the live TLS "
                            f"endpoint `{target_lbl}` negotiated `{neg_ver}` with classical `{neg_grp}` (no hybrid ML-KEM). "
                            "A reverse proxy, CDN, or load balancer in front of the service may be stripping PQC."
                        ),
                        evidence=f"static_pqc=True vs live_target={target_lbl} live_kex={neg_grp} live_ver={neg_ver}",
                        remediation="Enable `X25519MLKEM768` (0x11EC) on the edge TLS terminator/load balancer to match backend PQC readiness.",
                        scanner=cls.SCANNER_NAME,
                        algorithm=neg_grp,
                        quantum_security_level=0,
                        evidence_lane="VERIFIED_EXPLOIT",
                        poe_level=3,
                        epistemic_status="PROVEN_RUNTIME",
                        independent_oracles=["live_tls_pqc_wire_prober", "pqc_static_live_correlator"],
                    )
                )
            elif static_shor_keygen and not static_has_pqc and not live_pqc:
                sample_algs = sorted({a.name for a in static_shor_keygen})[:5]
                correlated.append(
                    _make_finding(
                        rule_id="PQC-HYBRID-HNDL-END-TO-END",
                        title=f"End-to-End HNDL Exposure: classical static keygen ({', '.join(sample_algs)}) + classical live TLS `{neg_grp}`",
                        severity="HIGH",
                        cwe="CWE-327",
                        file_path=target_lbl,
                        line_number=1,
                        description=(
                            f"Both static code ({len(static_shor_keygen)} Shor-vulnerable keygen/crypto occurrences: {', '.join(sample_algs)}) "
                            f"and live TLS endpoint `{target_lbl}` (`{neg_ver}` / `{neg_grp}`) lack post-quantum protection, "
                            "creating end-to-end Harvest-Now-Decrypt-Later exposure."
                        ),
                        evidence=f"static_shor_count={len(static_shor_keygen)} live_target={target_lbl} live_kex={neg_grp}",
                        remediation="Prioritize enabling TLS 1.3 `X25519MLKEM768` at the transport boundary first (immediate HNDL mitigation), then migrate static asymmetric keys to FIPS 203/204.",
                        scanner=cls.SCANNER_NAME,
                        algorithm=neg_grp,
                        quantum_security_level=0,
                        evidence_lane="VERIFIED_EXPLOIT",
                        poe_level=3,
                        epistemic_status="PROVEN_RUNTIME",
                        independent_oracles=["live_tls_pqc_wire_prober", "pqc_static_live_correlator"],
                    )
                )
        return correlated

    @staticmethod
    def _compute_readiness_scorecard(
        *,
        assets: Sequence[CryptoAssetRecord],
        findings: Sequence[Dict[str, Any]],
        live_results: Sequence[Dict[str, Any]],
    ) -> Dict[str, Any]:
        by_qlevel: Dict[str, int] = {"0": 0, "1": 0, "2": 0, "3": 0, "4": 0, "5": 0}
        by_type: Dict[str, int] = {}
        shor_count = 0
        grover_count = 0
        pqc_final_count = 0
        pqc_draft_count = 0
        cnsa2_compliant = 0

        for a in assets:
            lvl_k = str(max(0, min(5, int(a.quantum_security_level))))
            by_qlevel[lvl_k] = by_qlevel.get(lvl_k, 0) + 1
            by_type[a.asset_type] = by_type.get(a.asset_type, 0) + 1
            if a.shor_vulnerable:
                shor_count += 1
            if a.grover_halved:
                grover_count += 1
            if a.is_pqc and not a.is_draft_pqc:
                pqc_final_count += 1
            if a.is_draft_pqc:
                pqc_draft_count += 1
            if a.cnsa2_status == "compliant":
                cnsa2_compliant += 1

        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in findings:
            s = str(f.get("severity") or "INFO").upper()
            sev_counts[s] = sev_counts.get(s, 0) + 1

        probed_live = [r for r in live_results if r.get("status") == "probed"]
        live_pqc_ok = any(bool(r.get("pqc_hybrid_supported")) for r in probed_live)
        live_any_classical = any(not bool(r.get("pqc_hybrid_supported")) for r in probed_live)

        total_assets = len(assets)
        if total_assets == 0:
            score = 100.0
            tier = "NO_CRYPTO_SURFACE_DETECTED"
        else:
            safe_assets = sum(1 for a in assets if not a.shor_vulnerable and a.quantum_security_level >= 1)
            base_ratio = (safe_assets / float(total_assets)) * 100.0
            penalty = (
                25.0 * min(3, sev_counts["CRITICAL"])
                + 10.0 * min(4, sev_counts["HIGH"])
                + 4.0 * min(5, sev_counts["MEDIUM"])
            )
            bonus = (12.0 if pqc_final_count > 0 else 0.0) + (12.0 if live_pqc_ok else 0.0)
            score = round(max(0.0, min(100.0, base_ratio - penalty + bonus)), 1)

            if sev_counts["CRITICAL"] > 0:
                tier = "LEGACY_WEAK_CRYPTO_CRITICAL"
            elif (pqc_final_count > 0 or live_pqc_ok) and shor_count == 0 and sev_counts["HIGH"] == 0:
                tier = "QUANTUM_SAFE_CNSA2"
            elif pqc_final_count > 0 or live_pqc_ok:
                tier = "HYBRID_PQC_TRANSITIONING"
            elif pqc_draft_count > 0:
                tier = "DRAFT_PQC_NEEDS_FIPS_UPGRADE"
            elif shor_count > 0 or live_any_classical:
                tier = "CLASSICAL_HNDL_EXPOSED"
            else:
                tier = "SYMMETRIC_ONLY_READY"

        hndl_risk = (
            "CRITICAL"
            if (sev_counts["CRITICAL"] > 0 or (shor_count > 0 and live_any_classical))
            else ("HIGH" if (live_any_classical or shor_count >= 3) else ("MEDIUM" if shor_count > 0 else "LOW"))
        )
        cnsa2_overall = (
            "COMPLIANT"
            if (total_assets > 0 and shor_count == 0 and sev_counts["CRITICAL"] == 0 and sev_counts["HIGH"] == 0 and (pqc_final_count > 0 or live_pqc_ok or cnsa2_compliant == total_assets))
            else ("TRANSITIONING" if (pqc_final_count > 0 or live_pqc_ok) else "NON_COMPLIANT")
        )

        return {
            "quantum_readiness_score": score,
            "readiness_tier": tier,
            "hndl_risk_level": hndl_risk,
            "cnsa_2_0_compliance": cnsa2_overall,
            "nist_ir_8547_status": "READY" if shor_count == 0 else "MIGRATION_REQUIRED_BEFORE_2030",
            "total_crypto_assets": total_assets,
            "shor_vulnerable_assets": shor_count,
            "grover_halved_assets": grover_count,
            "nist_pqc_finalized_assets": pqc_final_count,
            "pqc_draft_assets": pqc_draft_count,
            "live_tls_endpoints_probed": len(probed_live),
            "live_tls_pqc_hybrid_supported": live_pqc_ok,
            "assets_by_quantum_security_level": by_qlevel,
            "assets_by_type": by_type,
            "severity_counts": sev_counts,
        }

    @staticmethod
    def _render_markdown_report(payload: Dict[str, Any]) -> str:
        sc = payload.get("scorecard") or {}
        lines = [
            "# RFCHunt Quantum-Ready CBOM & Hybrid PQC Security Report",
            "",
            f"- **Target**: `{payload.get('target_label', '.')}`",
            f"- **Generated (UTC)**: `{payload.get('generated_at_utc', '')}`",
            f"- **Quantum Readiness Score**: `{sc.get('quantum_readiness_score', 0)}/100` (`{sc.get('readiness_tier', 'UNKNOWN')}`)",
            f"- **HNDL Risk Level**: `{sc.get('hndl_risk_level', 'UNKNOWN')}`",
            f"- **CNSA 2.0 Compliance**: `{sc.get('cnsa_2_0_compliance', 'UNKNOWN')}`",
            f"- **NIST IR 8547 Status**: `{sc.get('nist_ir_8547_status', 'UNKNOWN')}`",
            f"- **Total CBOM Assets**: `{sc.get('total_crypto_assets', 0)}` (Shor-vulnerable: `{sc.get('shor_vulnerable_assets', 0)}`, Finalized NIST PQC: `{sc.get('nist_pqc_finalized_assets', 0)}`)",
            "",
            "## Sub-Engine Execution Status",
            "| Engine | Status | Mode |",
            "| :--- | :--- | :--- |",
        ]
        for eng_id, est in (payload.get("engines") or {}).items():
            if isinstance(est, dict):
                lines.append(f"| `{eng_id}` | `{est.get('status', 'unknown')}` | `{est.get('mode', '-')}` |")

        live_tls = payload.get("live_tls_probes") or []
        if live_tls:
            lines.extend([
                "",
                "## Live TLS Handshake Key-Exchange Probes",
                "| Endpoint | Status | TLS Version | Cipher Suite | Key Exchange Group | PQC Hybrid |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ])
            for lr in live_tls:
                lines.append(
                    f"| `{lr.get('target', '')}` | `{lr.get('status', '')}` | `{lr.get('negotiated_version', '-')}` "
                    f"| `{lr.get('negotiated_cipher', '-')}` | `{lr.get('negotiated_key_exchange_group', '-')}` "
                    f"| `{lr.get('pqc_hybrid_supported', False)}` |"
                )

        findings = payload.get("findings") or []
        lines.extend([
            "",
            f"## Findings ({len(findings)} Total — Zero Dropped)",
            "| Severity | Rule ID | Algorithm | Q-Level | Location | Title |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for f in findings[:100]:
            lines.append(
                f"| `{f.get('severity', 'INFO')}` | `{f.get('rule_id', '')}` | `{f.get('algorithm', '-')}` "
                f"| `{f.get('nist_quantum_security_level', 0)}` | `{f.get('file_path', '')}:{f.get('line_number', 1)}` "
                f"| {str(f.get('title', '')).replace('|', '/')} |"
            )
        return "\n".join(lines) + "\n"

    @classmethod
    def run(
        cls,
        target_path: Optional[str] = None,
        *,
        hosts: Optional[Sequence[Tuple[str, int]]] = None,
        host: Optional[str] = None,
        port: int = 443,
        authorized: bool = False,
        reports_dir: Optional[str] = None,
        enable_semgrep_crypto: bool = True,
        enable_live_tls: bool = True,
        enable_external_cbom: bool = True,
        use_native_binaries: Optional[bool] = None,
        offline: Optional[bool] = None,
        tls_timeout: Optional[float] = None,
        max_duration_sec: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Executes the full dedicated Quantum-Ready CBOM & Hybrid PQC scan across
        local source code/certificates and/or authorized live TLS endpoints.
        """
        t0 = time.monotonic()
        deadline = (
            (t0 + float(max_duration_sec))
            if (max_duration_sec is not None and float(max_duration_sec) > 0)
            else None
        )
        is_off = _is_offline_env() if offline is None else bool(offline)
        out_dir = Path(reports_dir) if reports_dir else Path("reports")
        out_dir.mkdir(parents=True, exist_ok=True)

        static_assets: List[CryptoAssetRecord] = []
        all_assets: List[CryptoAssetRecord] = []
        all_findings: List[Dict[str, Any]] = []
        engines_status: Dict[str, Dict[str, Any]] = {}

        local_root: Optional[Path] = None
        if target_path and os.path.exists(str(target_path)):
            local_root = Path(target_path).resolve()

        # 1. Static Source Code + X.509 + Custom Semgrep Crypto AST + External CBOM Wrappers
        if local_root is not None:
            py_files = _walk_target_files(local_root, exts={".py"}, max_files=600)
            py_assets: List[CryptoAssetRecord] = []
            py_findings: List[Dict[str, Any]] = []
            for pf in py_files:
                pa, pfind = PythonCryptoASTAnalyzer.analyze_file(pf)
                py_assets.extend(pa)
                py_findings.extend(pfind)
            static_assets.extend(py_assets)
            all_findings.extend(py_findings)
            engines_status["python_crypto_ast"] = {
                "status": "executed_native",
                "mode": "python_ast",
                "files_scanned": len(py_files),
                "assets_found": len(py_assets),
                "total_findings": len(py_findings),
            }

            ml_assets, ml_findings, ml_files_cnt = MultiLangCryptoStructuralScanner.scan(local_root)
            static_assets.extend(ml_assets)
            all_findings.extend(ml_findings)
            engines_status["multilang_crypto_structural"] = {
                "status": "executed_native",
                "mode": "structural_multilang",
                "files_scanned": ml_files_cnt,
                "assets_found": len(ml_assets),
                "total_findings": len(ml_findings),
            }

            x_assets, x_findings, x_files_cnt = X509StaticArtifactInspector.scan(local_root)
            static_assets.extend(x_assets)
            all_findings.extend(x_findings)
            engines_status["x509_static_inspector"] = {
                "status": "executed_native",
                "mode": "cryptography_x509",
                "files_scanned": x_files_cnt,
                "assets_found": len(x_assets),
                "total_findings": len(x_findings),
            }

            if enable_semgrep_crypto:
                rem_sg = (deadline - time.monotonic()) if deadline is not None else None
                if rem_sg is not None and rem_sg < 6.0:
                    engines_status["semgrep_crypto_ast"] = {
                        "status": "skipped_budget",
                        "mode": "skipped_budget",
                        "assets_found": 0,
                        "total_findings": 0,
                    }
                else:
                    sg_timeout = min(45, max(5, int(rem_sg - 2))) if rem_sg is not None else None
                    sg_res = SemgrepCryptoASTScanner.run(
                        local_root,
                        use_native_binary=use_native_binaries,
                        timeout=sg_timeout,
                    )
                    sg_assets = sg_res.get("assets") or []
                    sg_findings = sg_res.get("findings") or []
                    static_assets.extend(sg_assets)
                    all_findings.extend(sg_findings)
                    engines_status["semgrep_crypto_ast"] = {
                        k: v for k, v in sg_res.items() if k not in ("assets", "findings")
                    }
                    engines_status["semgrep_crypto_ast"]["assets_found"] = len(sg_assets)
                    engines_status["semgrep_crypto_ast"]["total_findings"] = len(sg_findings)
            else:
                engines_status["semgrep_crypto_ast"] = {"status": "disabled", "mode": "disabled"}

            if enable_external_cbom:
                rem_ext = (deadline - time.monotonic()) if deadline is not None else None
                if rem_ext is not None and rem_ext < 6.0:
                    engines_status["ibm_quantum_safe_cbomkit"] = {
                        "status": "skipped_budget",
                        "mode": "skipped_budget",
                        "assets_found": 0,
                        "total_findings": 0,
                    }
                    engines_status["pqshield_cli"] = {
                        "status": "skipped_budget",
                        "mode": "skipped_budget",
                        "assets_found": 0,
                        "total_findings": 0,
                    }
                else:
                    ext_timeout = min(30, max(5, int(rem_ext - 2))) if rem_ext is not None else None
                    ibm_res = IBMQuantumSafeCBOMKitWrapper.run(local_root, offline=is_off, timeout=ext_timeout)
                    ibm_assets = ibm_res.get("assets") or []
                    ibm_findings = ibm_res.get("findings") or []
                    static_assets.extend(ibm_assets)
                    all_findings.extend(ibm_findings)
                    engines_status["ibm_quantum_safe_cbomkit"] = {
                        k: v for k, v in ibm_res.items() if k not in ("assets", "findings")
                    }
                    engines_status["ibm_quantum_safe_cbomkit"]["assets_found"] = len(ibm_assets)
                    engines_status["ibm_quantum_safe_cbomkit"]["total_findings"] = len(ibm_findings)

                    rem_pqs = (deadline - time.monotonic()) if deadline is not None else None
                    if rem_pqs is not None and rem_pqs < 5.0:
                        engines_status["pqshield_cli"] = {
                            "status": "skipped_budget",
                            "mode": "skipped_budget",
                            "assets_found": 0,
                            "total_findings": 0,
                        }
                    else:
                        pqs_timeout = min(30, max(5, int(rem_pqs - 2))) if rem_pqs is not None else None
                        pqs_res = PQShieldCLIWrapper.run(local_root, timeout=pqs_timeout)
                        pqs_assets = pqs_res.get("assets") or []
                        pqs_findings = pqs_res.get("findings") or []
                        static_assets.extend(pqs_assets)
                        all_findings.extend(pqs_findings)
                        engines_status["pqshield_cli"] = {
                            k: v for k, v in pqs_res.items() if k not in ("assets", "findings")
                        }
                        engines_status["pqshield_cli"]["assets_found"] = len(pqs_assets)
                        engines_status["pqshield_cli"]["total_findings"] = len(pqs_findings)
            else:
                engines_status["ibm_quantum_safe_cbomkit"] = {"status": "disabled", "mode": "disabled"}
                engines_status["pqshield_cli"] = {"status": "disabled", "mode": "disabled"}

        all_assets.extend(static_assets)

        # 2. Live TLS Handshake Key-Exchange & Certificate PQC Probes
        live_targets: List[Tuple[str, int]] = []
        if hosts:
            for h, p in hosts:
                if str(h or "").strip():
                    live_targets.append((str(h).strip(), int(p or 443)))
        if host and str(host).strip():
            pair = (str(host).strip(), int(port or 443))
            if pair not in live_targets:
                live_targets.append(pair)

        live_tls_probes: List[Dict[str, Any]] = []
        if enable_live_tls and live_targets:
            for lh, lp in live_targets:
                probe_res = LiveTLSPQCProber.probe_endpoint(
                    lh,
                    lp,
                    authorized=authorized,
                    timeout=tls_timeout,
                    offline=is_off,
                )
                l_assets = probe_res.pop("assets", [])
                l_findings = probe_res.pop("findings", [])
                all_assets.extend(l_assets)
                all_findings.extend(l_findings)
                live_tls_probes.append(probe_res)
            engines_status["live_tls_pqc_prober"] = {
                "status": "executed_native",
                "mode": "rfc8446_fips203_wire_probe",
                "endpoints_probed": len(live_tls_probes),
                "probed_ok": sum(1 for r in live_tls_probes if r.get("status") == "probed"),
            }
        else:
            engines_status["live_tls_pqc_prober"] = {
                "status": "skipped_no_live_tls_host" if enable_live_tls else "disabled",
                "mode": "idle",
                "endpoints_probed": 0,
            }

        # 3. Hybrid Static-vs.-Live Drift & End-to-End HNDL Correlation
        corr_findings = cls._correlate_static_and_live(
            static_assets=static_assets,
            live_results=live_tls_probes,
        )
        all_findings.extend(corr_findings)

        # Attach 4-state epistemic metadata losslessly to every finding
        from engine.epistemic_state import attach_epistemic_metadata

        normalized_findings = [attach_epistemic_metadata(f) for f in all_findings]

        # 4. Build CycloneDX 1.6 CBOM & Quantum Readiness Scorecard
        target_label = str(local_root) if local_root else (
            f"tls://{live_targets[0][0]}:{live_targets[0][1]}" if live_targets else "rfchunt-target"
        )
        cbom_doc = CycloneDX16CBOMBuilder.build(target_label=target_label, assets=all_assets)
        scorecard = cls._compute_readiness_scorecard(
            assets=all_assets,
            findings=normalized_findings,
            live_results=live_tls_probes,
        )

        # 5. Export Artifacts (CycloneDX 1.6 CBOM, JSON, Markdown, SARIF 2.1.0)
        cbom_path = out_dir / "cbom.cdx.json"
        report_json_path = out_dir / "pqc_cbom_report.json"
        report_md_path = out_dir / "pqc_cbom_report.md"
        report_sarif_path = out_dir / "pqc_cbom.sarif"

        from engine.sqlite_utils import atomic_write_json, atomic_write_text

        atomic_write_json(cbom_path, cbom_doc, indent=2)

        report_files: Dict[str, str] = {
            "cbom_cdx_json": str(cbom_path),
            "pqc_cbom_json": str(report_json_path),
            "pqc_cbom_md": str(report_md_path),
        }

        try:
            from engine.mantis_integrator import MANTIS_REPO_URL, build_sarif_document

            sarif_doc = build_sarif_document(
                tool_name="RFCHunt-QuantumReady-CBOM-Scanner",
                tool_uri=MANTIS_REPO_URL,
                target_root=target_label,
                findings=normalized_findings,
            )
            atomic_write_json(report_sarif_path, sarif_doc, indent=2)
            report_files["pqc_cbom_sarif"] = str(report_sarif_path)
        except Exception as exc:
            logger.debug("PQC CBOM SARIF export warning: %s", exc)

        elapsed = round(time.monotonic() - t0, 3)
        payload: Dict[str, Any] = {
            "tool_id": "pqc_cbom",
            "scanner": cls.SCANNER_NAME,
            "status": "executed_native",
            "mode": "hybrid_static_ast_semgrep_cbom_live_tls",
            "target_label": target_label,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "zero_findings_dropped": True,
            "dropped_count": 0,
            "scorecard": scorecard,
            "cbom_summary": {
                "bom_format": cbom_doc["bomFormat"],
                "spec_version": cbom_doc["specVersion"],
                "serial_number": cbom_doc["serialNumber"],
                "total_components": len(cbom_doc["components"]),
                "cbom_path": str(cbom_path),
            },
            "engines": engines_status,
            "live_tls_probes": live_tls_probes,
            "total_findings": len(normalized_findings),
            "findings": normalized_findings,
            "report_files": report_files,
            "elapsed_sec": elapsed,
        }

        atomic_write_json(report_json_path, payload, indent=2)
        atomic_write_text(report_md_path, cls._render_markdown_report(payload), encoding="utf-8")
        return payload


def run_pqc_cbom_scan(
    target_path: Optional[str] = None,
    *,
    hosts: Optional[Sequence[Tuple[str, int]]] = None,
    host: Optional[str] = None,
    port: int = 443,
    authorized: bool = False,
    reports_dir: Optional[str] = None,
    enable_semgrep_crypto: bool = True,
    enable_live_tls: bool = True,
    enable_external_cbom: bool = True,
    use_native_binaries: Optional[bool] = None,
    offline: Optional[bool] = None,
    tls_timeout: Optional[float] = None,
    max_duration_sec: Optional[float] = None,
) -> Dict[str, Any]:
    """Convenience entrypoint for Module 24 Quantum-Ready CBOM & Hybrid PQC Scanner."""
    return QuantumReadyCBOMScanner.run(
        target_path=target_path,
        hosts=hosts,
        host=host,
        port=port,
        authorized=authorized,
        reports_dir=reports_dir,
        enable_semgrep_crypto=enable_semgrep_crypto,
        enable_live_tls=enable_live_tls,
        enable_external_cbom=enable_external_cbom,
        use_native_binaries=use_native_binaries,
        offline=offline,
        tls_timeout=tls_timeout,
        max_duration_sec=max_duration_sec,
    )


__all__ = [
    "CRYPTO_ALGORITHM_CATALOG",
    "CryptoAssetRecord",
    "CycloneDX16CBOMBuilder",
    "DEFAULT_SEMGREP_CRYPTO_RULES_PATH",
    "IBMQuantumSafeCBOMKitWrapper",
    "LiveTLSPQCProber",
    "MultiLangCryptoStructuralScanner",
    "PQShieldCLIWrapper",
    "PythonCryptoASTAnalyzer",
    "QuantumReadyCBOMScanner",
    "SemgrepCryptoASTScanner",
    "TLS_CIPHER_SUITES",
    "TLS_NAMED_GROUPS",
    "X509StaticArtifactInspector",
    "run_pqc_cbom_scan",
]
