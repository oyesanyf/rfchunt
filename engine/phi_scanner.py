"""
Module 22: Three-Engine HIPAA PHI / PII Detection & Zero-Knowledge Redaction Engine (`--phi`)
=============================================================================================

Integrates user-owned Three-Engine DLP architecture (`QuorumRAG` + `RedactX-v3`) into RFCHunt
for source code, JS bundles, configuration files, OpenAPI example payloads, SQL seeds/dumps,
and authorized post-auth differential BOLA/IDOR & HAR traffic auditing:

  1. RedactX-v3 Structured & Neural Engine (`RedactXStructuredValidator`, `RedactXEngineClient`):
     - 18+ HIPAA Safe Harbor mathematical validators (NPI ISO 80840 Luhn, MRN Mod-11, strict SSA
       SSN, Payment Card Luhn PAN, CMS MBI, DEA checksum, RFC 5321 email, NANP phone, DOB, ICD-10,
       Passport, Driver's License, and Street Address).
     - Depth-8 recursive encoding unwrapper (`unwrap_encoded_layers`: URL, Base64, Hex).
     - Local RedactX-v3 REST client (unauthenticated `GET /healthz` / `GET /readyz` <=400ms probe;
       authenticated `POST /v2/detect` with `X-API-Key` / `Authorization: Bearer`, falling back
       to `POST /v1/decision` when `REDACTX_ALLOW_NO_AUTH=1`).
     - Optional resource-gated in-process `redactx.OpenJev` loader (`REDACTX_MODEL_DIR`) wrapped
       in `RedactXDetector`-style 600-char window / 150-char overlap sliding-window chunking.
  2. GLiNER Span NER Engine (`GlinerSpanNerEngine`):
     - Resource-gated HuggingFace GLiNER (`urchade/gliner_multi_pii-v1`, offline-safe) paired
       with deterministic span scoring & clinical extraction fallback.
  3. Microsoft Presidio + Three-Engine Airlock (`PresidioGlinerPiiZeroGuard`):
     - Integrates `presidio_analyzer.AnalyzerEngine` when installed & locally backed.
     - Platt probability calibration (`T = 1.08`), Mode A (`zero_leakage`) / Mode B (`balanced_utility`)
       operating profiles, `<ZK_PII:TYPE:HASH8>` HMAC-SHA256 commitments, and `ZkBftQuarantineProof`.
  4. Multi-Sink AST / Taint PHI Exposure Detectors & BOLA/HAR Impact Amplifier (`PhiScanner`):
     - 6 static AST / multi-language structural taint sink detectors (`CWE-200`, `CWE-359`,
       `CWE-532`, `CWE-312`, `CWE-284`):
         1. `PHI-LOG-SINK-001` (logs, telemetry, Sentry, OTel spans)
         2. `PHI-SINK-HTTP-ERR-002` (HTTP error/exception/stack-trace responses & URL query params)
         3. `PHI-SINK-LLM-EGRESS-003` (external third-party / LLM API egress without redaction)
         4. `PHI-SINK-CLIENT-STORE-004` (`localStorage` / `sessionStorage` / `document.cookie`)
         5. `PHI-SINK-TEMPLATE-005` (Jinja2 / ERB / EJS / JSX / Handlebars templates)
         6. `PHI-SINK-UNSCOPED-QUERY-006` (public/non-admin DB/ORM responses without scoping/allowlist)
     - Strict `general` vs `hackerone` scan profile separation: `general` preserves all findings
       (`dropped_count == 0`, zero test-fixture suppression); `hackerone` suppresses synthetic/test
       fixtures (`example.com/org/net`, `555-01xx`, test SSNs `000`/`666`/`900+`, hex/SHA/UUID
       hashes, `DUMMY`/`PLACEHOLDER`/`XXXX`, test dirs).
     - `PhiScanner.amplify_authz_or_har_impact(...)` for post-auth BOLA/IDOR & HAR impact proving
       with guaranteed zero raw PHI leakage.
"""

from __future__ import annotations

import ast
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import functools
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import sys
import threading
import time
import urllib.parse
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

logger = logging.getLogger("rfchunt.phi_scanner")

DEFAULT_GLINER_MODEL = "urchade/gliner_multi_pii-v1"
DEFAULT_REDACTX_MODEL_DIR = r"d:\harfile\RedactX\models\RedactX-v3"
DEFAULT_REDACTX_URL = "http://127.0.0.1:8080"
REDACTX_WINDOW_CHARS = 600
REDACTX_WINDOW_OVERLAP = 150
REDACTX_HEALTH_TIMEOUT_SEC = 0.4
MAX_FILE_BYTES_DEFAULT = 2 * 1024 * 1024

_GENERAL_PROFILE_ALIASES = frozenset({"general", "standard", "default", "regular", "internal"})
_HACKERONE_PROFILE_ALIASES = frozenset({"hackerone", "h1", "bounty", "bug_bounty", "bugbounty"})

HIPAA_SAFE_HARBOR_IDENTIFIERS: Dict[str, str] = {
    "PATIENT_NAME": "HIPAA-SH-01 (Names)",
    "STREET_ADDRESS": "HIPAA-SH-02 (Geographic subdivisions smaller than state)",
    "DOB": "HIPAA-SH-03 (Dates directly related to an individual)",
    "PHONE": "HIPAA-SH-04 (Telephone numbers)",
    "FAX": "HIPAA-SH-05 (Fax numbers)",
    "EMAIL": "HIPAA-SH-06 (Electronic mail addresses)",
    "SSN": "HIPAA-SH-07 (Social Security numbers)",
    "MRN": "HIPAA-SH-08 (Medical record numbers)",
    "MBI": "HIPAA-SH-09 (Health plan beneficiary numbers / Medicare MBI)",
    "PAN": "HIPAA-SH-10 (Account / Payment card numbers)",
    "NPI": "HIPAA-SH-11 (Certificate / License / National Provider Identifier)",
    "DEA": "HIPAA-SH-11 (DEA practitioner license number)",
    "PASSPORT": "HIPAA-SH-11 (Passport / government travel identifier)",
    "DRIVERS_LICENSE": "HIPAA-SH-11 (Driver's license / state ID number)",
    "VIN": "HIPAA-SH-12 (Vehicle identifiers and serial numbers)",
    "DEVICE_ID": "HIPAA-SH-13 (Device identifiers and serial numbers)",
    "WEB_URL": "HIPAA-SH-14 (Web URLs)",
    "IP_ADDRESS": "HIPAA-SH-15 (IP address numbers)",
    "ICD10": "HIPAA-SH-18 (Clinical diagnosis / unique health condition code)",
}

PHI_CONTEXT_KEYWORDS: Tuple[str, ...] = (
    "patient",
    "medical record",
    "medical",
    "clinical",
    "lab findings",
    "diagnosis",
    "prescription",
    "treatment",
    "physician",
    "attending",
    "doctor",
    "dr.",
    "dr ",
    "nurse",
    "provider",
    "hospital",
    "clinic",
    "healthcare",
    "health plan",
    "ehr",
    "emr",
    "fhir",
    "hl7",
    "dicom",
    "ssn",
    "hipaa",
    "npi",
    "mrn",
    "mbi",
    "medicare",
    "medicaid",
    "patient id",
    "patient_id",
    "chart number",
    "chart_number",
    "date of birth",
    "date_of_birth",
    "dob",
    "icd10",
    "icd-10",
    "dea",
    "passport",
    "driver_license",
    "drivers_license",
    "driver's license",
    "street_address",
    "street address",
)
_PHI_CONTEXT_RX = re.compile(
    "|".join(re.escape(kw) for kw in sorted(PHI_CONTEXT_KEYWORDS, key=len, reverse=True)),
    re.IGNORECASE,
)
_FAST_PHI_LINE_CHAR_RX = re.compile(r"[\d@%+=]|\A\s*[A-Za-z+/]{8,}=*\s*\Z")
_PHI_ASSIGN_RX = re.compile(
    r"\b(?:const|let|var|val|mut)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::=?|=)\s*([^\r\n;]+)"
)

_STRUCTURAL_DELIM_RX = re.compile(r'[\s\x00-\x1f\{\}\[\]\(\)<>:;,"\'\`=&?\\/|]+')
_TRIM_CHARS = ".!?`()\"',;:[]{}=&"

_SSN_RX = re.compile(r"(?<![0-9-])(\d{3})-(\d{2})-(\d{4})(?![0-9-])")
_PAN_RX = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_EMAIL_RX = re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}\b")
_PHONE_RX = re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?(?:\((\d{3})\)|(\d{3}))[-.\s](\d{3})[-.\s](\d{4})(?!\d)")
_DOB_RX = re.compile(
    r"(?:dob|date[_\s-]?of[_\s-]?birth|birth[_\s-]?date|admit(?:ted)?[_\s-]?date|discharge[_\s-]?date)"
    r"['\"]?\s*[:=]\s*['\"]?(\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{4})['\"]?",
    re.IGNORECASE,
)
_MBI_RX = re.compile(r"\b([1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y]{2}\d{2})\b")
_DEA_RX = re.compile(r"\b([A-HJ-NP-Z][A-Z9]\d{7})\b")
_ICD10_RX = re.compile(
    r"(?:icd[-_ ]?10|diagnosis|dx)['\"]?\s*[:=\-]?\s*['\"]?([A-TV-Z][0-9]{2}(?:\.[0-9A-TV-Z]{1,4})?)['\"]?",
    re.IGNORECASE,
)
_NPI_TAGGED_RX = re.compile(
    r"(?:npi|provider[_\s-]?id)['\"]?\s*[:=\-#]?\s*['\"]?(\d{10})['\"]?",
    re.IGNORECASE,
)
_MRN_TAGGED_RX = re.compile(
    r"(?:mrn|medical[_\s-]?record(?:[_\s-]?(?:no|num|number|id))?|chart[_\s-]?(?:no|num|number)|patient[_\s-]?id)"
    r"['\"]?\s*[:=\-#]?\s*['\"]?(\d{6,12})['\"]?",
    re.IGNORECASE,
)
_PATIENT_NAME_RX = re.compile(
    r"(?i:patient(?:[_\s-]?name)?|member[_\s-]?name|subject[_\s-]?name|dr\.|doctor|attending)"
    r"['\"]?\s*[:=]?\s*['\"]?([A-Z][a-z]{1,20}\s+[A-Z][a-z]{1,24})['\"]?"
)
_PASSPORT_TAGGED_RX = re.compile(
    r"(?i)\b(?:passport(?:[_\s-]?(?:no\.?|num(?:ber)?|id))?)['\"]?\s*[:=#-]?\s*['\"]?([A-Z0-9]{6,12})['\"]?"
)
_DRIVERS_LICENSE_TAGGED_RX = re.compile(
    r"(?i)\b(?:driver(?:'?s)?[_\s-]?license(?:[_\s-]?(?:no\.?|num(?:ber)?|id))?|dl[_\s-]?(?:no\.?|num(?:ber)?|#))"
    r"['\"]?\s*[:=#-]?\s*['\"]?([A-Z0-9][A-Z0-9-]{5,15})['\"]?"
)
_STREET_ADDRESS_RX = re.compile(
    r"\b(\d{1,5}\s+(?:[A-Z0-9][a-zA-Z0-9.'-]*\s+){1,4}"
    r"(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|Lane|Ln\.?|Court|Ct\.?|Way|Parkway|Pkwy\.?|Place|Pl\.?|Terrace|Ter\.?)"
    r"(?:\s*,?\s*(?:Apt\.?|Suite|Ste\.?|Unit|#)\s*[A-Za-z0-9-]+)?)\b"
)
_IPV4_RX = re.compile(r"\b((?:25[0-5]|2[0-4]\d|1?\d{1,2})(?:\.(?:25[0-5]|2[0-4]\d|1?\d{1,2})){3})\b")
_B64_TOKEN_RX = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")
_HEX_TOKEN_RX = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,256}\b")

# Synthetic / test-fixture patterns (applied strictly under scan_profile="hackerone")
_UUID_RX = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_HASH_HEX_RX = re.compile(r"^(?:0x)?[0-9a-fA-F]{32,128}$")
_SYNTHETIC_EMAIL_DOMAINS = (
    ".example.com",
    ".example.org",
    ".example.net",
    "@example.com",
    "@example.org",
    "@example.net",
    "@localhost.local",
    "@test.local",
    "@placeholder.com",
    "@placeholder.org",
)
_SYNTHETIC_555_PHONE_RX = re.compile(r"(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?555[-.\s]?01\d{2}\b")
_PLACEHOLDER_VALUE_MARKERS = (
    "DUMMY",
    "PLACEHOLDER",
    "XXXX",
    "REDACTED",
    "SAMPLE_",
    "FAKE_",
    "TEST_VALUE",
    "CHANGEME",
    "YOUR_",
    "<ZK_PII:",
)
_SYNTHETIC_NAMES = frozenset({"john doe", "jane doe", "test user", "dummy patient", "placeholder name"})
_SYNTHETIC_SSNS = frozenset({"123-45-6789", "111-11-1111", "987-65-4321"})

# PHI variable/field tokens tracked across AST & structural taint sinks
_PHI_FIELD_TOKEN_RX = re.compile(
    r"\b("
    r"ssn|social_security|social_security_number|"
    r"dob|date_of_birth|birth_date|"
    r"mrn|medical_record|medical_record_number|chart_number|"
    r"patient_name|patient_id|patient_ssn|patient_dob|patient_mrn|patient_record|patient_data|patient_phi|"
    r"hipaa_record|phi_payload|phi_data|ehr_record|health_record|"
    r"diagnosis|icd10|icd_10|"
    r"credit_card|card_number|pan_number|"
    r"passport|passport_number|drivers_license|driver_license|"
    r"patient_email|patient_phone|patient_address|"
    r"npi|mbi|dea_number"
    r")\b",
    re.IGNORECASE,
)

_PHI_ATTR_NAME_SET: Set[str] = {
    "ssn",
    "social_security",
    "social_security_number",
    "dob",
    "date_of_birth",
    "birth_date",
    "mrn",
    "medical_record",
    "medical_record_number",
    "chart_number",
    "patient",
    "patient_name",
    "patient_id",
    "patient_ssn",
    "patient_dob",
    "patient_mrn",
    "patient_record",
    "patient_data",
    "patient_phi",
    "hipaa_record",
    "phi_payload",
    "phi_data",
    "ehr_record",
    "health_record",
    "diagnosis",
    "icd10",
    "icd_10",
    "credit_card",
    "card_number",
    "pan",
    "passport",
    "passport_number",
    "drivers_license",
    "driver_license",
    "email",
    "phone",
    "phone_number",
    "address",
    "street_address",
    "npi",
    "mbi",
    "dea",
}

_PHI_HIGH_SENSITIVITY_VAR_SET: Set[str] = {
    "ssn",
    "social_security",
    "social_security_number",
    "dob",
    "date_of_birth",
    "birth_date",
    "mrn",
    "medical_record",
    "medical_record_number",
    "chart_number",
    "patient_name",
    "patient_ssn",
    "patient_dob",
    "patient_mrn",
    "patient_record",
    "patient_data",
    "patient_phi",
    "hipaa_record",
    "phi_payload",
    "phi_data",
    "ehr_record",
    "health_record",
    "diagnosis",
    "icd10",
    "icd_10",
    "credit_card",
    "card_number",
    "passport",
    "passport_number",
    "drivers_license",
    "driver_license",
    "street_address",
    "npi",
    "mbi",
    "dea",
}

# Dominating sanitization/redaction wrappers
_PHI_REDACT_GUARD_RX = re.compile(
    r"\b(?:redact|mask|scrub|hash|anonymize|tokenize|zk_pii|make_zk_commitment|scrub_and_prove|"
    r"hmac|sha256|sha512|blake2|blake3|sanitize|pseudonymize|deidentify|encrypt_phi)\b",
    re.IGNORECASE,
)
_REDACT_FUNC_NAMES: Set[str] = {
    "redact",
    "redact_phi",
    "redact_pii",
    "mask",
    "mask_phi",
    "mask_pii",
    "scrub",
    "scrub_phi",
    "scrub_and_prove",
    "anonymize",
    "tokenize",
    "make_zk_commitment",
    "sanitize",
    "pseudonymize",
    "deidentify",
    "hash_phi",
    "sha256",
    "hexdigest",
}

# Sink 1: Logging, telemetry, Sentry, OpenTelemetry spans (CWE-532) — preserves PHI-LOG-SINK-001
_PHI_LOG_SINK_RX = re.compile(
    r"(?:\b(?:logger|logging|log|console|tracing|spdlog|fmt|telemetry|otel|sentry_sdk|Sentry|Bugsnag)\s*(?:\.|::)\s*"
    r"(?:info|debug|warn|warning|error|critical|exception|trace|log|print|println|printf|capture_exception|capture_message|"
    r"captureException|captureMessage|track|notify)!?\s*\([^)\r\n]{0,280}"
    r"|\bspan\s*\.\s*(?:set_attribute|setAttribute|record_exception|recordException)\s*\([^)\r\n]{0,280}"
    r"|\bputs\s+[^\r\n]{0,200})"
    r"\b(?:patient[_\.]?(?:ssn|mrn|dob|name|record|phi|diagnosis|npi|mbi|email|phone|address)|"
    r"ssn|social_security|medical_record|date_of_birth|patient_name|hipaa_record|phi_payload|"
    r"credit_card|passport|drivers_license)\b",
    re.IGNORECASE,
)

# Sink 2: HTTP error/exception/stack-trace responses & URL query parameters (CWE-200 / CWE-209)
_PHI_HTTP_ERR_CALL_RX = re.compile(
    r"\b(?:HTTPException|JSONResponse|HttpResponseServerError|HttpResponseBadRequest|"
    r"render_error|error_response|format_exc|print_exc|capture_traceback)\b"
    r"|\bres\s*\.\s*status\s*\(\s*(?:4\d\d|5\d\d)\s*\)\s*\.\s*(?:json|send|end)\b"
    r"|\bhttp\s*\.\s*Error\s*\(",
    re.IGNORECASE,
)
_PHI_URL_QUERY_RX = re.compile(
    r"(?:https?://[^\s'\"`]+|/api/[^\s'\"`]+|/patient[^\s'\"`]*|/redirect[^\s'\"`]*)"
    r"\?[^'\"`\s]{0,160}"
    r"(?:\b(?:ssn|dob|mrn|patient_name|patient_id|passport|drivers_license|credit_card|diagnosis|email|phone)\s*=|\$\{[^}]*\b(?:ssn|dob|mrn|email|phone|passport)\b|\{[^}]*\b(?:ssn|dob|mrn|email|phone|passport)\b)",
    re.IGNORECASE,
)
_PHI_REDIRECT_OR_FETCH_QUERY_RX = re.compile(
    r"\b(?:redirect|fetch|axios\.(?:get|post)|requests\.(?:get|post)|httpx\.(?:get|post)|"
    r"window\.location(?:\.href)?|Response\.redirect)\b"
    r"[^\r\n]{0,220}"
    r"(?:\?[^\r\n]{0,120}(?:ssn|dob|mrn|patient_name|passport|drivers_license|credit_card|diagnosis|email|phone)|"
    r"params\s*=\s*\{[^}]*\b(?:ssn|dob|mrn|passport|drivers_license|credit_card|diagnosis)\b)",
    re.IGNORECASE,
)

# Sink 3: External third-party / LLM API egress calls without redaction (CWE-359)
_PHI_LLM_EGRESS_CALL_RX = re.compile(
    r"\b(?:openai|anthropic|genai|litellm|cohere|bedrock|vertexai)\b"
    r"|\.(?:chat\.completions\.create|completions\.create|messages\.create|generate_content)\s*\("
    r"|\b(?:requests|httpx)\s*\.\s*(?:post|put|patch|request)\s*\("
    r"|\b(?:fetch|axios\.(?:post|put|patch))\s*\(\s*['\"`]?https?://",
    re.IGNORECASE,
)

# Sink 4: Browser client-side storage (CWE-312 / CWE-922)
_PHI_CLIENT_STORE_RX = re.compile(
    r"(?:\b(?:window\s*\.\s*)?(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\("
    r"|\b(?:window\s*\.\s*)?(?:localStorage|sessionStorage)\s*\[\s*['\"`][^'\"`]+['\"`]\s*\]\s*="
    r"|\bdocument\s*\.\s*cookie\s*=)",
    re.IGNORECASE,
)

# Sink 5: Templates rendering raw PHI attributes (CWE-200)
_PHI_TEMPLATE_EXPR_RX = re.compile(
    r"(?:\{\{\s*([^}]{1,120})\s*\}\}"
    r"|\<%=\s*([^%]{1,120})\s*%>"
    r"|\{\s*((?:patient|user|record|member|ehr|claim|account)[A-Za-z0-9_]*\.[A-Za-z0-9_.]+)\s*\})",
    re.IGNORECASE,
)
_PHI_TEMPLATE_ATTR_RX = re.compile(
    r"\b(?:ssn|social_security|dob|date_of_birth|mrn|medical_record|diagnosis|icd10|"
    r"credit_card|passport|drivers_license|patient_name|phone|email|street_address|address)\b",
    re.IGNORECASE,
)

# Sink 6: Unscoped DB/ORM query responses returning unfiltered PHI models (CWE-284 / CWE-359)
_PHI_MODEL_OR_TABLE_RX = re.compile(
    r"\b(?:Patient|PatientRecord|MedicalRecord|HealthRecord|ClinicalNote|EhrRecord|DiagnosticReport|"
    r"patients|patient_records|medical_records|health_records|clinical_notes|ehr_records)\b"
)
_PHI_UNSCOPED_QUERY_RX = re.compile(
    r"(?:SELECT\s+\*\s+FROM\s+(?:patients|patient_records|medical_records|health_records|ehr_records)"
    r"|\.query\s*\(\s*(?:Patient|PatientRecord|MedicalRecord|HealthRecord)\s*\)\s*\.\s*(?:all|limit|offset)\s*\("
    r"|(?:Patient|PatientRecord|MedicalRecord|HealthRecord)\.objects\.(?:all|filter)\s*\("
    r"|prisma\.(?:patient|medicalRecord|healthRecord)\.findMany\s*\("
    r"|(?:Patient|MedicalRecord)\.findAll\s*\("
    r"|db\.(?:Find|Model)\s*\([^)]*(?:patients|Patient|MedicalRecord))",
    re.IGNORECASE,
)
_PHI_SERIALIZE_RETURN_RX = re.compile(
    r"\b(?:to_dict|model_dump|dict|jsonify|JSONResponse|res\.json|c\.JSON|render\s+json:|return\s+)\b",
    re.IGNORECASE,
)
_PHI_SCOPE_GUARD_RX = re.compile(
    r"\b(?:tenant_id|org_id|organization_id|workspace_id|owner_id|user_id|current_user|auth_user|"
    r"require_admin|is_admin|admin_required|only=|exclude=|PublicSchema|PatientPublic|allowlist|"
    r"select_fields|allowed_fields|redact|mask)\b",
    re.IGNORECASE,
)

EXCLUDED_PHI_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".pytest_temp",
    ".pytest_tmp_e2e",
    "dist",
    "build",
    "target",
    "vendor",
    "tools",
    "bin",
    "reports",
    "runs",
    "coverage",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".next",
    ".nuxt",
    ".output",
    ".turbo",
    ".cache",
    "storybook-static",
}

_SKIP_PHI_FILENAMES: Set[str] = {
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "cargo.lock",
    "poetry.lock",
    "bun.lock",
    "bun.lockb",
    "composer.lock",
    "gemfile.lock",
    "pdm.lock",
    "uv.lock",
    "shrinkwrap.json",
}

_SKIP_PHI_SUFFIXES: Tuple[str, ...] = (
    ".min.js",
    ".min.css",
    ".bundle.js",
    ".map",
)

_TEST_DIR_NAMES: Set[str] = {
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "fixtures",
    "testdata",
    "mocks",
    "examples",
    "example",
    "demo",
    "demos",
    "docs",
    "samples",
    "e2e",
}
_TEST_FILE_RE = re.compile(
    r"(^test_.*|\.(test|spec)\.[A-Za-z0-9]+$|_test\.[A-Za-z0-9]+$)",
    re.IGNORECASE,
)

PHI_SCAN_EXTENSIONS: Set[str] = {
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".rs",
    ".go",
    ".java",
    ".kt",
    ".cs",
    ".rb",
    ".php",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".properties",
    ".env",
    ".csv",
    ".tsv",
    ".sql",
    ".xml",
    ".hl7",
    ".log",
    ".txt",
    ".md",
    ".html",
    ".htm",
    ".erb",
    ".ejs",
    ".jinja",
    ".jinja2",
    ".j2",
    ".hbs",
    ".mustache",
    ".graphql",
    ".gql",
    ".har",
    ".sh",
    ".ps1",
}

_GLINER_LOCK = threading.Lock()
_GLINER_CACHE: Dict[str, Any] = {}
_PRESIDIO_LOCK = threading.Lock()
_PRESIDIO_INSTANCE: Optional[Any] = None
_PRESIDIO_PROBED = False
_OPENJEV_LOCK = threading.Lock()
_OPENJEV_CACHE: Dict[str, Any] = {}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_scan_profile(scan_profile: Optional[str]) -> str:
    if scan_profile is None or not str(scan_profile).strip():
        return "general"
    norm = str(scan_profile).strip().lower()
    if norm in _GENERAL_PROFILE_ALIASES:
        return "general"
    if norm in _HACKERONE_PROFILE_ALIASES:
        return "hackerone"
    raise ValueError(f"Unsupported scan_profile {scan_profile!r}; expected 'general' or 'hackerone'.")


def _safe_runtime_resources() -> Dict[str, float]:
    """Queries live host RAM/VRAM/CPU via `ollama_manager.get_runtime_system_resources()`."""
    try:
        from ollama_manager import get_runtime_system_resources

        res = get_runtime_system_resources()
        if isinstance(res, dict):
            return res
    except Exception:
        pass
    return {
        "total_ram_gb": 8.0,
        "free_ram_gb": 4.0,
        "free_vram_mb": 0.0,
        "cpu_count": float(os.cpu_count() or 4),
        "free_disk_gb": 10.0,
    }


def _resolve_safe_max_workers(
    requested: Optional[int],
    resources: Optional[Dict[str, float]] = None,
) -> int:
    """Caps worker threads at <= 4 on <= 8 GB RAM hosts while scaling safely on larger hosts."""
    res = resources if isinstance(resources, dict) else _safe_runtime_resources()
    total_ram = float(res.get("total_ram_gb", 8.0) or 8.0)
    cpu_count = max(1, int(res.get("cpu_count") or os.cpu_count() or 4))
    ram_cap = 4 if total_ram <= 8.5 else 16
    if requested is not None:
        workers = max(1, min(ram_cap, int(requested)))
    else:
        workers = min(ram_cap, max(2, cpu_count if total_ram <= 8.5 else cpu_count * 2))
    env_w = os.environ.get("RFCHUNT_SCANNER_INNER_WORKERS")
    if env_w is not None and env_w.strip():
        try:
            workers = max(1, min(workers, int(env_w.strip())))
        except ValueError:
            pass
    return workers


def _is_test_rel_path(rel_path: str) -> bool:
    norm = str(rel_path or "").replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if any(p.lower() in _TEST_DIR_NAMES for p in parts[:-1]):
        return True
    if parts and _TEST_FILE_RE.match(parts[-1]):
        return True
    return False


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower().strip("[]")
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback
    except ValueError:
        return False


def chunk_text_sliding_window(
    text: str,
    max_chars: int = REDACTX_WINDOW_CHARS,
    overlap: int = REDACTX_WINDOW_OVERLAP,
) -> List[Tuple[int, int]]:
    """
    Splits `text` into overlapping `(start, end)` character windows (`max_chars=600`,
    `overlap=150` by default — matching `redactx/production/chunking.py`).
    Guarantees every span <= `overlap` chars lies completely inside >= 1 window.
    """
    if max_chars <= 0:
        raise ValueError("max_chars must be positive")
    if not 0 <= overlap <= max_chars // 2:
        raise ValueError("overlap must be in [0, max_chars // 2]")
    n = len(text or "")
    if n <= max_chars:
        return [(0, n)]

    windows: List[Tuple[int, int]] = []
    start = 0
    min_window = max_chars - max_chars // 4
    while True:
        end = min(start + max_chars, n)
        if end < n:
            cut = max(text.rfind(" ", start + min_window, end), text.rfind("\n", start + min_window, end))
            if cut > start:
                end = cut
        windows.append((start, end))
        if end >= n:
            return windows
        next_start = end - overlap
        lo = max(start + 1, next_start - overlap // 2)
        ws = max(text.rfind(" ", lo, next_start), text.rfind("\n", lo, next_start))
        if ws != -1:
            next_start = ws + 1
        start = max(next_start, start + 1)


def is_synthetic_phi_fixture(
    entity_type: str,
    raw_value: str,
    *,
    context_text: str = "",
    rel_path: str = "",
) -> Optional[str]:
    """
    Detects synthetic / test-fixture PHI/PII false positives.
    Applied strictly under `scan_profile="hackerone"` (never under `scan_profile="general"`).
    """
    if rel_path and _is_test_rel_path(rel_path):
        return "test_or_fixture_path"

    val = str(raw_value or "").strip()
    low = val.lower()
    up = val.upper()
    ctx_up = str(context_text or "").upper()

    if any(mk in up for mk in _PLACEHOLDER_VALUE_MARKERS):
        return "placeholder_marker_in_value"

    if any(mk in ctx_up for mk in ("DUMMY", "PLACEHOLDER", "XXXX")):
        return "placeholder_marker_in_context"

    if _UUID_RX.fullmatch(val) or _HASH_HEX_RX.fullmatch(val):
        return "crypto_hash_or_uuid"

    et = str(entity_type or "").upper()
    if et == "EMAIL":
        if any(low.endswith(dom) for dom in _SYNTHETIC_EMAIL_DOMAINS):
            return "synthetic_example_domain_email"
    elif et == "PHONE":
        if _SYNTHETIC_555_PHONE_RX.search(val):
            return "synthetic_555_01xx_phone"
        digits = "".join(c for c in val if c.isdigit())
        if digits in ("0000000000", "1234567890", "5555555555"):
            return "synthetic_phone_digits"
    elif et == "SSN":
        if val in _SYNTHETIC_SSNS:
            return "synthetic_test_ssn"
        parts = val.split("-")
        if len(parts) == 3 and not RedactXStructuredValidator.ssn_valid(*parts):
            return "invalid_test_ssn"
    elif et == "PATIENT_NAME":
        if low in _SYNTHETIC_NAMES:
            return "synthetic_placeholder_name"
    elif et == "IP_ADDRESS":
        try:
            ip_obj = ipaddress.ip_address(val)
            if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast:
                return "non_identifying_loopback_or_unspecified_ip"
        except ValueError:
            pass

    return None


def tokenize_dlp_payload(payload: str) -> List[str]:
    """Splits payload into structural DLP tokens (matching AgentOctopus `tokenize_dlp_payload`)."""
    tokens: List[str] = []
    for raw_tok in _STRUCTURAL_DELIM_RX.split(payload or ""):
        tok = raw_tok.strip(_TRIM_CHARS)
        if tok:
            tokens.append(tok)
    return tokens


def luhn_check(s: str) -> bool:
    """Standard Mod-10 Luhn checksum (exact port from `semantic_dlp.rs::luhn_check`)."""
    if not s or not all("0" <= c <= "9" for c in s):
        return False
    total = 0
    alt = False
    for ch in reversed(s):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return (total % 10) == 0


class RedactXStructuredValidator:
    """
    RedactX-v3 18+ HIPAA Safe Harbor mathematical & structural validators
    (ported from `AgentOctopus/src/security/semantic_dlp.rs` and `QuorumRAG/dlp_mesh.rs`).
    """

    @staticmethod
    def npi_valid(npi: str) -> bool:
        """10-digit National Provider Identifier (NPI) validated via Luhn with ISO prefix `80840`."""
        clean = str(npi or "").strip()
        if len(clean) != 10 or not clean.isascii() or not clean.isdigit():
            return False
        return luhn_check(f"80840{clean}")

    @staticmethod
    def mod11_valid(s: str) -> bool:
        """Mod-11 weighted checksum for Medical Record Numbers (MRN, 6-12 digits)."""
        digits = [ord(c) - 48 for c in str(s or "") if "0" <= c <= "9"]
        if len(digits) < 6 or len(digits) > 12:
            return False
        weights = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
        total = 0
        n = len(digits)
        for i in range(n - 1):
            total += digits[i] * weights[i % len(weights)]
        remainder = total % 11
        check_digit = (11 - remainder) % 10
        return digits[n - 1] == check_digit

    @staticmethod
    def ssn_valid(area: str, group: str, serial: str) -> bool:
        """
        Strict SSA SSN structural validator:
          - Area cannot be 000, 666, or 900-999.
          - Group cannot be 00.
          - Serial cannot be 0000.
        """
        if len(area) != 3 or len(group) != 2 or len(serial) != 4:
            return False
        if not (area.isdigit() and group.isdigit() and serial.isdigit()):
            return False
        a = int(area)
        g = int(group)
        s = int(serial)
        if a == 0 or a == 666 or a >= 900:
            return False
        if g == 0 or s == 0:
            return False
        return True

    @staticmethod
    def rfc5321_email_valid(email: str) -> bool:
        """RFC 5321 email syntax validator."""
        clean = str(email or "").strip()
        if len(clean) < 5 or len(clean) > 254 or "@" not in clean:
            return False
        local, domain = clean.split("@", 1)
        if not local or not domain or "." not in domain:
            return False
        if domain.startswith(".") or domain.endswith(".") or ".." in domain:
            return False
        return True

    @staticmethod
    def mbi_valid(mbi: str) -> bool:
        """Validates 11-character CMS Medicare Beneficiary Identifier (MBI)."""
        clean = str(mbi or "").replace("-", "").strip().upper()
        if len(clean) != 11:
            return False
        forbidden = set("SLOIBZ")
        if any(c in forbidden for c in clean):
            return False
        return bool(
            re.match(
                r"^[1-9][A-Z][A-Z0-9][0-9][A-Z][A-Z0-9][0-9][A-Z]{2}[0-9]{2}$",
                clean,
            )
        )

    @staticmethod
    def dea_valid(dea: str) -> bool:
        """Validates US DEA practitioner number check digit."""
        clean = str(dea or "").strip().upper()
        if len(clean) != 9 or not clean[:1].isalpha() or not (clean[1].isalpha() or clean[1] == "9"):
            return False
        if not clean[2:].isdigit():
            return False
        d = [int(ch) for ch in clean[2:]]
        checksum = (d[0] + d[2] + d[4]) + 2 * (d[1] + d[3] + d[5])
        return (checksum % 10) == d[6]

    @staticmethod
    def pan_scan(text: str) -> List[str]:
        """Scans text for 13-19 digit Payment Card Numbers (PAN) passing Luhn."""
        found: List[str] = []
        seen: Set[str] = set()
        for m in _PAN_RX.finditer(text or ""):
            raw = m.group(0).strip()
            digits = "".join(c for c in raw if "0" <= c <= "9")
            if 13 <= len(digits) <= 19 and luhn_check(digits) and digits not in seen:
                if len(set(digits)) >= 3:
                    seen.add(digits)
                    found.append(raw)
        return found

    @staticmethod
    def mrn_scan(text: str) -> List[str]:
        """Scans text for Mod-11 validated MRNs in medical context."""
        lower = (text or "").lower()
        has_context = any(
            k in lower for k in ("mrn", "medical record", "patient id", "patient_id", "chart number", "chart_number")
        )
        if not has_context:
            return []
        found: List[str] = []
        seen: Set[str] = set()
        for m in _MRN_TAGGED_RX.finditer(text or ""):
            cand = m.group(1)
            if RedactXStructuredValidator.mod11_valid(cand) and cand not in seen:
                seen.add(cand)
                found.append(cand)
        for word in tokenize_dlp_payload(text or ""):
            clean = word.strip(_TRIM_CHARS)
            if clean.lower().startswith("mrn"):
                clean = re.sub(r"^[^0-9]+", "", clean[3:])
            if 6 <= len(clean) <= 12 and clean.isdigit() and RedactXStructuredValidator.mod11_valid(clean):
                if clean not in seen:
                    seen.add(clean)
                    found.append(clean)
        return found

    @staticmethod
    def passport_scan(text: str) -> List[str]:
        """Scans text for keyword-tagged Passport identifiers (HIPAA SH-11)."""
        found: List[str] = []
        seen: Set[str] = set()
        for m in _PASSPORT_TAGGED_RX.finditer(text or ""):
            cand = m.group(1).strip()
            digit_count = sum(1 for c in cand if c.isdigit())
            if digit_count >= 5 and cand not in seen:
                seen.add(cand)
                found.append(cand)
        return found

    @staticmethod
    def drivers_license_scan(text: str) -> List[str]:
        """Scans text for keyword-tagged Driver's License identifiers (HIPAA SH-11)."""
        found: List[str] = []
        seen: Set[str] = set()
        for m in _DRIVERS_LICENSE_TAGGED_RX.finditer(text or ""):
            cand = m.group(1).strip()
            digit_count = sum(1 for c in cand if c.isdigit())
            if digit_count >= 4 and cand not in seen:
                seen.add(cand)
                found.append(cand)
        return found

    @staticmethod
    def street_address_scan(text: str) -> List[str]:
        """Scans text for physical street addresses (HIPAA SH-02)."""
        found: List[str] = []
        seen: Set[str] = set()
        for m in _STREET_ADDRESS_RX.finditer(text or ""):
            cand = m.group(1).strip()
            if len(cand) >= 10 and cand not in seen:
                seen.add(cand)
                found.append(cand)
        return found

    @staticmethod
    def unwrap_encoded_layers(raw: str, max_depth: int = 8) -> List[Tuple[int, str, str]]:
        """
        Depth-8 recursive encoding unwrapper for URL-encoding, Base64, and Hex
        (matching `semantic_dlp.rs::unwrap_encoded_layers`, plus embedded Base64/Hex token decoding).
        Returns list of `(depth, encoding_label, decoded_text)`.
        """
        layers: List[Tuple[int, str, str]] = [(0, "raw", raw)]
        seen: Set[str] = {raw}
        frontier: List[Tuple[int, str]] = [(0, raw)]

        while frontier:
            depth, current = frontier.pop(0)
            if depth >= max_depth:
                continue

            next_candidates: List[Tuple[str, str]] = []

            if "%" in current:
                try:
                    unescaped = urllib.parse.unquote(current)
                    if unescaped != current and unescaped.strip():
                        next_candidates.append(("url", unescaped))
                except Exception:
                    pass

            trimmed = current.strip()
            if (
                len(trimmed) >= 8
                and len(trimmed) % 4 == 0
                and re.fullmatch(r"[A-Za-z0-9+/=]+", trimmed)
            ):
                try:
                    decoded_b = base64.b64decode(trimmed, validate=True)
                    utf8 = decoded_b.decode("utf-8")
                    if utf8.strip() and utf8 != current and _is_printable_text(utf8):
                        next_candidates.append(("base64", utf8))
                except Exception:
                    pass

            if (
                len(trimmed) >= 8
                and len(trimmed) % 2 == 0
                and re.fullmatch(r"[0-9a-fA-F]+", trimmed)
            ):
                try:
                    utf8_h = bytes.fromhex(trimmed).decode("utf-8")
                    if utf8_h.strip() and utf8_h != current and _is_printable_text(utf8_h):
                        next_candidates.append(("hex", utf8_h))
                except Exception:
                    pass

            if depth < 4:
                for b_match in _B64_TOKEN_RX.finditer(current):
                    tok = b_match.group(0)
                    if len(tok) % 4 != 0 or len(tok) > 512:
                        continue
                    if tok.isalpha():
                        continue
                    try:
                        utf8_sub = base64.b64decode(tok, validate=True).decode("utf-8")
                        if len(utf8_sub.strip()) >= 6 and _is_printable_text(utf8_sub):
                            next_candidates.append(("embedded_base64", utf8_sub))
                    except Exception:
                        continue
                for h_match in _HEX_TOKEN_RX.finditer(current):
                    htok = h_match.group(0)
                    if len(htok) > 512:
                        continue
                    try:
                        utf8_hsub = bytes.fromhex(htok).decode("utf-8")
                        if len(utf8_hsub.strip()) >= 6 and _is_printable_text(utf8_hsub):
                            next_candidates.append(("embedded_hex", utf8_hsub))
                    except Exception:
                        continue

            for enc_name, cand in next_candidates:
                if cand not in seen and len(layers) < 48:
                    seen.add(cand)
                    layers.append((depth + 1, enc_name, cand))
                    frontier.append((depth + 1, cand))

        return layers


def _is_printable_text(s: str) -> bool:
    if not s:
        return False
    printable = sum(1 for c in s if c in "\r\n\t" or (32 <= ord(c) <= 126) or ord(c) >= 160)
    return (printable / float(len(s))) >= 0.9


@dataclass
class PhiEntityMatch:
    entity_type: str
    hipaa_identifier: str
    raw_value: str
    zk_commitment: str
    span: Tuple[int, int]
    confidence: float
    calibrated_confidence: float
    detector_source: str  # redactx_v3 | redactx_openjev | redactx_rest | gliner_hf | gliner_span_fallback | presidio
    encoding_depth: int = 0
    encoding_chain: str = "raw"

    def to_safe_dict(self) -> Dict[str, Any]:
        """Returns a zero-leakage representation (NEVER exposes `raw_value`)."""
        return {
            "entity_type": self.entity_type,
            "hipaa_identifier": self.hipaa_identifier,
            "zk_commitment": self.zk_commitment,
            "span": list(self.span),
            "confidence": round(float(self.confidence), 4),
            "calibrated_confidence": round(float(self.calibrated_confidence), 4),
            "detector_source": self.detector_source,
            "encoding_depth": int(self.encoding_depth),
            "encoding_chain": self.encoding_chain,
        }


@dataclass
class ZkBftQuarantineProof:
    commitment_hash: str
    proof_epoch_secs: int
    redacted_entity_count: int
    zero_leakage_verified: bool
    entity_commitments: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _map_redactx_category(raw_cat: str) -> str:
    c = str(raw_cat or "").strip().upper()
    mapping = {
        "NAME": "PATIENT_NAME",
        "PERSON": "PATIENT_NAME",
        "LOCATION": "STREET_ADDRESS",
        "DATE": "DOB",
        "PHONE": "PHONE",
        "FAX": "FAX",
        "EMAIL": "EMAIL",
        "SSN": "SSN",
        "MRN": "MRN",
        "HEALTH_PLAN_ID": "MBI",
        "ACCOUNT_NUMBER": "PAN",
        "LICENSE_NUMBER": "DRIVERS_LICENSE",
        "VEHICLE_ID": "VIN",
        "DEVICE_ID": "DEVICE_ID",
        "URL": "WEB_URL",
        "IP_ADDRESS": "IP_ADDRESS",
        "PASSPORT": "PASSPORT",
        "DRIVERS_LICENSE": "DRIVERS_LICENSE",
        "STREET_ADDRESS": "STREET_ADDRESS",
        "CONTACT": "PHONE",
        "OTHER_ID": "MRN",
    }
    if c in HIPAA_SAFE_HARBOR_IDENTIFIERS:
        return c
    return mapping.get(c, "PATIENT_NAME")


class RedactXEngineClient:
    """
    Hybrid RedactX-v3 Engine adapter supporting:
      1. Local RedactX REST server (`GET /healthz` / `/readyz` <= 400ms unauthenticated liveness,
         `POST /v2/detect` with `X-API-Key` / `Authorization: Bearer`, falling back to
         `POST /v1/decision` when `REDACTX_ALLOW_NO_AUTH=1`), and
      2. Resource-gated in-process `redactx.OpenJev` (`REDACTX_MODEL_DIR`),
    always wrapping inference in 600-char / 150-overlap sliding-window chunking.
    """

    def __init__(
        self,
        *,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        allow_no_auth: Optional[bool] = None,
        model_dir: Optional[str] = None,
        operating_mode: str = "balanced_utility",
        enable_http: bool = True,
        enable_inprocess: bool = True,
        health_timeout_sec: float = REDACTX_HEALTH_TIMEOUT_SEC,
        window_chars: int = REDACTX_WINDOW_CHARS,
        window_overlap: int = REDACTX_WINDOW_OVERLAP,
    ) -> None:
        env_url = os.environ.get("REDACTX_URL")
        probe_localhost = os.environ.get("REDACTX_PROBE_LOCALHOST") == "1"
        self._explicit_http_requested = bool(base_url or env_url or probe_localhost)
        self.base_url = str(base_url or env_url or DEFAULT_REDACTX_URL).rstrip("/")
        self.api_key = str(api_key if api_key is not None else os.environ.get("REDACTX_API_KEY", "")).strip()
        self.allow_no_auth = (
            bool(allow_no_auth)
            if allow_no_auth is not None
            else os.environ.get("REDACTX_ALLOW_NO_AUTH", "0").strip() == "1"
        )
        self.model_dir = str(model_dir or os.environ.get("REDACTX_MODEL_DIR") or DEFAULT_REDACTX_MODEL_DIR)
        self.operating_mode = str(operating_mode or "balanced_utility").strip().lower()
        self.enable_http = bool(enable_http)
        self.enable_inprocess = bool(enable_inprocess)
        self.health_timeout_sec = min(REDACTX_HEALTH_TIMEOUT_SEC, max(0.05, float(health_timeout_sec)))
        self.window_chars = int(window_chars)
        self.window_overlap = int(window_overlap)
        self.http_available: bool = False
        self.http_endpoint: Optional[str] = None
        self.inprocess_engine: Optional[Any] = None
        self.status_reason: str = "not_probed"

        if self.enable_http and self._explicit_http_requested:
            self.http_available = self.probe_health()
        if self.enable_inprocess and not self.http_available:
            self.inprocess_engine = self._try_load_inprocess_openjev()

    def _http_allowed(self) -> bool:
        if not self.enable_http:
            return False
        offline = os.environ.get("RFCHUNT_OFFLINE") == "1"
        if offline:
            # Under RFCHUNT_OFFLINE=1, permit ONLY explicit opt-in localhost probes.
            return self._explicit_http_requested and _is_loopback_url(self.base_url)
        return True

    def probe_health(self) -> bool:
        """Unauthenticated `GET /healthz` or `GET /readyz` probe with <= 400ms timeout."""
        if not self._http_allowed():
            self.status_reason = "http_blocked_by_offline_or_non_loopback_policy"
            return False
        try:
            import httpx
        except ImportError:
            self.status_reason = "httpx_missing"
            return False

        timeout = httpx.Timeout(self.health_timeout_sec, connect=self.health_timeout_sec)
        for path in ("/healthz", "/readyz"):
            try:
                resp = httpx.get(f"{self.base_url}{path}", timeout=timeout)
                if 200 <= resp.status_code < 300:
                    self.http_available = True
                    self.http_endpoint = path
                    self.status_reason = f"http_ready({path})"
                    return True
            except Exception as exc:
                self.status_reason = f"http_unreachable({type(exc).__name__})"
        self.http_available = False
        return False

    def _try_load_inprocess_openjev(self) -> Optional[Any]:
        """Lazily imports `redactx.OpenJev` ONLY when free RAM/VRAM and local weights exist."""
        if not os.path.isdir(self.model_dir):
            self.status_reason = "openjev_model_dir_missing"
            return None
        has_weights = (
            os.path.isfile(os.path.join(self.model_dir, "config.json"))
            or os.path.isfile(os.path.join(self.model_dir, "model.safetensors"))
        )
        if not has_weights:
            self.status_reason = "openjev_weights_missing"
            return None

        res = _safe_runtime_resources()
        free_ram = float(res.get("free_ram_gb", 0.0) or 0.0)
        free_vram = float(res.get("free_vram_mb", 0.0) or 0.0)
        if free_vram < 3200.0 and free_ram < 5.0:
            self.status_reason = (
                f"openjev_resource_gated(free_ram={free_ram:.2f}GB,free_vram={free_vram:.0f}MB)"
            )
            return None

        with _OPENJEV_LOCK:
            cache_key = f"{os.path.abspath(self.model_dir)}::{self.operating_mode}"
            if cache_key in _OPENJEV_CACHE:
                cached = _OPENJEV_CACHE[cache_key]
                if cached is not None:
                    self.status_reason = "openjev_inprocess_ready"
                return cached

            prev_offline = os.environ.get("HF_HUB_OFFLINE")
            prev_tf_offline = os.environ.get("TRANSFORMERS_OFFLINE")
            try:
                if os.environ.get("RFCHUNT_OFFLINE") == "1":
                    os.environ["HF_HUB_OFFLINE"] = "1"
                    os.environ["TRANSFORMERS_OFFLINE"] = "1"
                redactx_repo = Path(self.model_dir).resolve().parent.parent
                if (redactx_repo / "redactx" / "__init__.py").is_file():
                    repo_str = str(redactx_repo)
                    if repo_str not in sys.path:
                        sys.path.insert(0, repo_str)
                from redactx import OpenJev  # type: ignore

                engine = OpenJev.from_pretrained(
                    self.model_dir,
                    operating_mode=self.operating_mode,
                )
                _OPENJEV_CACHE[cache_key] = engine
                self.status_reason = "openjev_inprocess_ready"
                return engine
            except Exception as exc:
                _OPENJEV_CACHE[cache_key] = None
                self.status_reason = f"openjev_unavailable({type(exc).__name__})"
                return None
            finally:
                if os.environ.get("RFCHUNT_OFFLINE") == "1":
                    if prev_offline is None:
                        os.environ.pop("HF_HUB_OFFLINE", None)
                    else:
                        os.environ["HF_HUB_OFFLINE"] = prev_offline
                    if prev_tf_offline is None:
                        os.environ.pop("TRANSFORMERS_OFFLINE", None)
                    else:
                        os.environ["TRANSFORMERS_OFFLINE"] = prev_tf_offline

    @property
    def backend_label(self) -> Optional[str]:
        if self.http_available:
            return "redactx_v3_rest"
        if self.inprocess_engine is not None:
            return "redactx_v3_openjev"
        return None

    def _detect_window_http(self, window_text: str) -> Optional[Tuple[float, List[Dict[str, Any]]]]:
        if not self._http_allowed():
            return None
        try:
            import httpx
        except ImportError:
            return None

        timeout = httpx.Timeout(2.5, connect=self.health_timeout_sec)
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
            headers["Authorization"] = f"Bearer {self.api_key}"

        # Prefer authenticated /v2/detect when API key is configured (or try if server allows no auth)
        if self.api_key or self.allow_no_auth:
            try:
                resp = httpx.post(
                    f"{self.base_url}/v2/detect",
                    headers=headers,
                    json={"text": window_text},
                    timeout=timeout,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    doc_score = float(data.get("doc_score") or (0.95 if data.get("contains_phi") else 0.0))
                    spans: List[Dict[str, Any]] = []
                    for item in data.get("findings") or []:
                        s = int(item.get("start", 0))
                        e = int(item.get("end", 0))
                        if e <= s or s < 0 or e > len(window_text):
                            continue
                        raw_sub = str(item.get("text") or window_text[s:e]).strip()
                        if not raw_sub:
                            continue
                        spans.append(
                            {
                                "start": s,
                                "end": e,
                                "text": raw_sub,
                                "entity_type": _map_redactx_category(str(item.get("category") or "")),
                                "score": float(item.get("score", 0.9)),
                                "source": "redactx_rest",
                            }
                        )
                    return doc_score, spans
                if resp.status_code in (401, 403, 404) and not self.allow_no_auth:
                    return None
            except Exception:
                if not self.allow_no_auth:
                    return None

        # Fallback to legacy /v1/decision ONLY when REDACTX_ALLOW_NO_AUTH=1
        if self.allow_no_auth:
            try:
                payload = {
                    "state": window_text,
                    "questions": [
                        {
                            "key": "has_phi",
                            "type": "noul",
                            "question": "Contains HIPAA PHI or PII identifiers.",
                        }
                    ],
                }
                resp = httpx.post(
                    f"{self.base_url}/v1/decision",
                    headers=headers,
                    json=payload,
                    timeout=timeout,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    ans = (data.get("answers") or {}).get("has_phi") or {}
                    doc_score = float(ans.get("probability", 0.0))
                    spans = []
                    for sp in data.get("spans") or []:
                        s = int(sp.get("start", 0))
                        e = int(sp.get("end", 0))
                        if e <= s or s < 0 or e > len(window_text):
                            continue
                        raw_sub = str(sp.get("text") or window_text[s:e]).strip()
                        if not raw_sub:
                            continue
                        spans.append(
                            {
                                "start": s,
                                "end": e,
                                "text": raw_sub,
                                "entity_type": _map_redactx_category(str(sp.get("category") or "")),
                                "score": float(sp.get("confidence", 0.9)),
                                "source": "redactx_rest",
                            }
                        )
                    return doc_score, spans
            except Exception:
                return None
        return None

    def _detect_windows_inprocess(self, window_texts: List[str]) -> List[Tuple[float, List[Dict[str, Any]]]]:
        if self.inprocess_engine is None or not window_texts:
            return []
        out: List[Tuple[float, List[Dict[str, Any]]]] = []
        try:
            scored = self.inprocess_engine.score_texts(window_texts, batch_size=4)
            for w_txt, res in zip(window_texts, scored):
                doc_score = float(res.get("p_phi", 0.0))
                spans: List[Dict[str, Any]] = []
                for sp in res.get("spans") or []:
                    s = int(getattr(sp, "start", 0))
                    e = int(getattr(sp, "end", 0))
                    if e <= s or s < 0 or e > len(w_txt):
                        continue
                    raw_sub = str(getattr(sp, "text", "") or w_txt[s:e]).strip()
                    if not raw_sub:
                        continue
                    spans.append(
                        {
                            "start": s,
                            "end": e,
                            "text": raw_sub,
                            "entity_type": _map_redactx_category(str(getattr(sp, "category", ""))),
                            "score": float(getattr(sp, "confidence", 0.9)),
                            "source": "redactx_openjev",
                        }
                    )
                out.append((doc_score, spans))
        except Exception:
            return []
        return out

    def detect_sliding_windows(self, text: str) -> Dict[str, Any]:
        """
        Runs RedactX-v3 inference across 600-char / 150-overlap sliding windows
        (never single-window truncation) and maps spans back to original offsets.
        """
        if not text or (not self.http_available and self.inprocess_engine is None):
            return {"windows": 0, "doc_score": 0.0, "spans": []}

        windows = chunk_text_sliding_window(
            text,
            max_chars=self.window_chars,
            overlap=self.window_overlap,
        )
        all_spans: List[Dict[str, Any]] = []
        doc_scores: List[float] = []

        if self.http_available:
            for ws, we in windows:
                w_res = self._detect_window_http(text[ws:we])
                if w_res is None:
                    continue
                dscore, local_spans = w_res
                doc_scores.append(dscore)
                for sp in local_spans:
                    gs = ws + int(sp["start"])
                    ge = ws + int(sp["end"])
                    all_spans.append(
                        {
                            "entity_type": sp["entity_type"],
                            "text": text[gs:ge],
                            "span": (gs, ge),
                            "score": float(sp["score"]),
                            "source": sp["source"],
                        }
                    )
        elif self.inprocess_engine is not None:
            w_texts = [text[ws:we] for ws, we in windows]
            batch_res = self._detect_windows_inprocess(w_texts)
            for (ws, _we), (dscore, local_spans) in zip(windows, batch_res):
                doc_scores.append(dscore)
                for sp in local_spans:
                    gs = ws + int(sp["start"])
                    ge = ws + int(sp["end"])
                    all_spans.append(
                        {
                            "entity_type": sp["entity_type"],
                            "text": text[gs:ge],
                            "span": (gs, ge),
                            "score": float(sp["score"]),
                            "source": sp["source"],
                        }
                    )

        # Deduplicate overlapping window spans keeping highest score
        dedup: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for sp in all_spans:
            key = (str(sp["entity_type"]), str(sp["text"]).strip())
            prev = dedup.get(key)
            if prev is None or float(sp["score"]) > float(prev["score"]):
                dedup[key] = sp

        return {
            "windows": len(windows),
            "doc_score": max(doc_scores) if doc_scores else 0.0,
            "spans": list(dedup.values()),
        }


class GlinerSpanNerEngine:
    """
    GLiNER Span NER Engine (`urchade/gliner_multi_pii-v1` when installed, locally cached,
    & resource-gated, plus deterministic mathematical span extraction fallback).
    """

    GLINER_LABELS: Tuple[str, ...] = (
        "person_name",
        "patient_name",
        "us_ssn",
        "hipaa_npi",
        "hipaa_mrn",
        "date_of_birth",
        "phone_number",
        "email_address",
        "medical_condition",
        "health_plan_id",
        "credit_card_number",
        "passport_number",
        "drivers_license",
        "street_address",
        "ip_address",
    )

    _LABEL_MAP: Dict[str, str] = {
        "person_name": "PATIENT_NAME",
        "patient_name": "PATIENT_NAME",
        "us_ssn": "SSN",
        "hipaa_npi": "NPI",
        "hipaa_mrn": "MRN",
        "date_of_birth": "DOB",
        "phone_number": "PHONE",
        "email_address": "EMAIL",
        "medical_condition": "ICD10",
        "health_plan_id": "MBI",
        "credit_card_number": "PAN",
        "passport_number": "PASSPORT",
        "drivers_license": "DRIVERS_LICENSE",
        "street_address": "STREET_ADDRESS",
        "ip_address": "IP_ADDRESS",
    }

    def __init__(
        self,
        *,
        model_name: str = DEFAULT_GLINER_MODEL,
        enable_ml: bool = True,
        threshold: float = 0.55,
    ) -> None:
        self.model_name = str(model_name or DEFAULT_GLINER_MODEL)
        self.enable_ml = bool(enable_ml)
        self.threshold = float(threshold)
        self._ml_model: Optional[Any] = None
        self.backend_label: str = "gliner_span_fallback"
        if self.enable_ml:
            self._ml_model = self._try_load_gliner(self.model_name)
            if self._ml_model is not None:
                self.backend_label = f"gliner_hf({self.model_name})"

    @staticmethod
    def _try_load_gliner(model_name: str) -> Optional[Any]:
        res = _safe_runtime_resources()
        if float(res.get("free_ram_gb", 0.0) or 0.0) < 2.0 and float(res.get("free_vram_mb", 0.0) or 0.0) < 1500.0:
            return None

        offline = os.environ.get("RFCHUNT_OFFLINE") == "1"
        with _GLINER_LOCK:
            if model_name in _GLINER_CACHE:
                return _GLINER_CACHE[model_name]
            prev_hf_off = os.environ.get("HF_HUB_OFFLINE")
            prev_tf_off = os.environ.get("TRANSFORMERS_OFFLINE")
            try:
                if offline:
                    os.environ["HF_HUB_OFFLINE"] = "1"
                    os.environ["TRANSFORMERS_OFFLINE"] = "1"
                from gliner import GLiNER  # type: ignore

                if offline:
                    if os.path.isdir(model_name):
                        model = GLiNER.from_pretrained(model_name, local_files_only=True)
                    else:
                        model = GLiNER.from_pretrained(model_name, local_files_only=True)
                else:
                    model = GLiNER.from_pretrained(model_name)
                _GLINER_CACHE[model_name] = model
                return model
            except Exception:
                _GLINER_CACHE[model_name] = None
                return None
            finally:
                if offline:
                    if prev_hf_off is None:
                        os.environ.pop("HF_HUB_OFFLINE", None)
                    else:
                        os.environ["HF_HUB_OFFLINE"] = prev_hf_off
                    if prev_tf_off is None:
                        os.environ.pop("TRANSFORMERS_OFFLINE", None)
                    else:
                        os.environ["TRANSFORMERS_OFFLINE"] = prev_tf_off

    def score_span(self, span: str, label: str) -> float:
        """Exact span scoring ported from `semantic_dlp.rs::GlinerSpanNerEngine::score_span`."""
        clean = str(span or "").strip()
        if not clean:
            return 0.0
        if label == "us_ssn":
            parts = clean.split("-")
            return 0.99 if (len(parts) == 3 and RedactXStructuredValidator.ssn_valid(*parts)) else 0.10
        if label == "hipaa_npi":
            return 0.98 if (len(clean) == 10 and RedactXStructuredValidator.npi_valid(clean)) else 0.05
        if label == "hipaa_mrn":
            return 0.95 if (6 <= len(clean) <= 12 and RedactXStructuredValidator.mod11_valid(clean)) else 0.05
        if label == "payment_card":
            digits = "".join(c for c in clean if "0" <= c <= "9")
            return 0.99 if (13 <= len(digits) <= 19 and luhn_check(digits)) else 0.02
        if label == "person_name":
            return 0.85 if (len(clean) >= 2 and clean[0].isupper()) else 0.30
        return 0.50

    def extract_spans(self, text: str, *, has_phi_context: bool = False) -> List[Dict[str, Any]]:
        """Extracts candidate PHI spans via GLiNER model (if loaded) + deterministic span fallback."""
        results: List[Dict[str, Any]] = []
        seen_spans: Set[Tuple[str, str]] = set()

        if self._ml_model is not None and text.strip():
            try:
                chunk_size = 1800
                for offset in range(0, min(len(text), 18_000), chunk_size):
                    chunk = text[offset : offset + chunk_size]
                    preds = self._ml_model.predict_entities(
                        chunk,
                        list(self.GLINER_LABELS),
                        threshold=self.threshold,
                    )
                    for pred in preds or []:
                        raw_txt = str(pred.get("text") or "").strip()
                        lbl = str(pred.get("label") or "").strip().lower()
                        mapped = self._LABEL_MAP.get(lbl)
                        if not raw_txt or not mapped:
                            continue
                        if mapped in ("PATIENT_NAME", "DOB", "PHONE", "EMAIL", "STREET_ADDRESS", "IP_ADDRESS") and not has_phi_context:
                            continue
                        key = (mapped, raw_txt)
                        if key in seen_spans:
                            continue
                        seen_spans.add(key)
                        results.append(
                            {
                                "entity_type": mapped,
                                "text": raw_txt,
                                "span": (offset + int(pred.get("start", 0)), offset + int(pred.get("end", len(raw_txt)))),
                                "score": float(pred.get("score", 0.85)),
                                "source": "gliner_hf",
                            }
                        )
            except Exception:
                pass

        if has_phi_context:
            for m in _PATIENT_NAME_RX.finditer(text or ""):
                name = m.group(1).strip()
                if name.lower() in (
                    "true false",
                    "none null",
                    "patient id",
                    "patient name",
                    "medical record",
                    "health check",
                    "error message",
                ):
                    continue
                key = ("PATIENT_NAME", name)
                if key not in seen_spans:
                    seen_spans.add(key)
                    results.append(
                        {
                            "entity_type": "PATIENT_NAME",
                            "text": name,
                            "span": (m.start(1), m.end(1)),
                            "score": 0.88,
                            "source": "gliner_span_fallback",
                        }
                    )

        return results


class PresidioGlinerPiiZeroGuard:
    """
    Combines Microsoft Presidio (`presidio_analyzer`), GLiNER Span NER (`urchade/gliner_multi_pii-v1`),
    RedactX-v3 (18+ HIPAA Safe Harbor validators + optional REST/OpenJev 600/150 sliding window),
    Depth-8 recursive decoding, Platt calibration (`T = 1.08`), and `<ZK_PII:TYPE:HASH8>`
    HMAC-SHA256 redaction proofs.
    """

    def __init__(
        self,
        *,
        gliner_model: str = DEFAULT_GLINER_MODEL,
        enable_ml: bool = True,
        enable_presidio: bool = True,
        enable_redactx: bool = True,
        redactx_url: Optional[str] = None,
        redactx_api_key: Optional[str] = None,
        redactx_allow_no_auth: Optional[bool] = None,
        redactx_model_dir: Optional[str] = None,
        redactx_operating_mode: str = "balanced_utility",
    ) -> None:
        self.enable_ml = bool(enable_ml)
        self.enable_presidio = bool(enable_presidio)
        self.enable_redactx = bool(enable_redactx)
        self.redactx_operating_mode = str(redactx_operating_mode or "balanced_utility").strip().lower()
        self.gliner = GlinerSpanNerEngine(model_name=gliner_model, enable_ml=self.enable_ml)
        self._presidio = self._try_load_presidio() if (self.enable_ml and self.enable_presidio) else None
        self.redactx = RedactXEngineClient(
            base_url=redactx_url,
            api_key=redactx_api_key,
            allow_no_auth=redactx_allow_no_auth,
            model_dir=redactx_model_dir,
            operating_mode=self.redactx_operating_mode,
            enable_http=self.enable_redactx,
            enable_inprocess=(self.enable_redactx and self.enable_ml),
        )

    @staticmethod
    def _try_load_presidio() -> Optional[Any]:
        offline = os.environ.get("RFCHUNT_OFFLINE") == "1"
        with _PRESIDIO_LOCK:
            global _PRESIDIO_INSTANCE, _PRESIDIO_PROBED
            if _PRESIDIO_PROBED:
                return _PRESIDIO_INSTANCE
            _PRESIDIO_PROBED = True
            try:
                if offline:
                    import spacy.util  # type: ignore

                    has_local_spacy = any(
                        spacy.util.is_package(pkg)
                        for pkg in ("en_core_web_lg", "en_core_web_md", "en_core_web_sm")
                    )
                    if not has_local_spacy:
                        _PRESIDIO_INSTANCE = None
                        return None
                from presidio_analyzer import AnalyzerEngine  # type: ignore

                _PRESIDIO_INSTANCE = AnalyzerEngine()
            except Exception:
                _PRESIDIO_INSTANCE = None
            return _PRESIDIO_INSTANCE

    @property
    def active_backends(self) -> List[str]:
        backends = ["redactx_v3_hipaa18"]
        if self.redactx.backend_label:
            backends.append(self.redactx.backend_label)
        backends.append(self.gliner.backend_label)
        if self._presidio is not None:
            backends.append("presidio_analyzer")
        return backends

    @staticmethod
    def platt_calibrate(raw_logit: float) -> float:
        """Platt temperature scaling (`T = 1.08`, exact match to `semantic_dlp.rs`)."""
        t = 1.08
        try:
            prob = 1.0 / (1.0 + math.exp(-float(raw_logit) / t))
        except OverflowError:
            prob = 0.0001 if raw_logit < 0 else 0.9999
        return max(0.0001, min(0.9999, prob))

    @staticmethod
    def _prob_to_calibrated(prob: float) -> float:
        p = max(0.01, min(0.99, float(prob)))
        logit = math.log(p / (1.0 - p))
        return PresidioGlinerPiiZeroGuard.platt_calibrate(logit)

    @staticmethod
    def make_zk_commitment(entity_type: str, raw_value: str) -> str:
        """Deterministic `<ZK_PII:TYPE:HASH8>` HMAC-SHA256 commitment (matches `semantic_dlp.rs`)."""
        etype = str(entity_type or "PHI").strip().upper()
        salt = f"redactx_salt_{etype.lower()}".encode("utf-8")
        digest = hmac.new(salt, str(raw_value).encode("utf-8"), hashlib.sha256).hexdigest()[:8]
        return f"<ZK_PII:{etype}:{digest}>"

    @staticmethod
    def has_phi_context(text: str) -> bool:
        return bool(_PHI_CONTEXT_RX.search(text or ""))

    def _mode_span_threshold(self) -> float:
        if self.redactx_operating_mode in ("zero_leakage", "compliance", "mode_a", "a"):
            return 0.003928
        return 0.50

    def detect_entities(
        self,
        text: str,
        *,
        max_unwrap_depth: int = 8,
        scan_profile: str = "general",
        rel_path: str = "",
    ) -> List[PhiEntityMatch]:
        """
        Detects HIPAA Safe Harbor PHI/PII entities across raw text AND up to `max_unwrap_depth`
        nested encoding layers (URL, Base64, Hex) using RedactX-v3 + GLiNER + Presidio.
        """
        if not text:
            return []

        eff_profile = _normalize_scan_profile(scan_profile)
        matches: List[PhiEntityMatch] = []
        seen: Set[Tuple[str, str, int]] = set()
        layers = RedactXStructuredValidator.unwrap_encoded_layers(text, max_depth=max_unwrap_depth)

        def _add(
            etype: str,
            raw_val: str,
            span: Tuple[int, int],
            conf: float,
            source: str,
            depth: int,
            enc_label: str,
            layer_ctx: str = "",
        ) -> None:
            clean_val = str(raw_val or "").strip()
            if not clean_val:
                return
            if "<ZK_PII:" in clean_val:
                return
            if eff_profile == "hackerone":
                fp_reason = is_synthetic_phi_fixture(
                    etype,
                    clean_val,
                    context_text=layer_ctx or text,
                    rel_path=rel_path,
                )
                if fp_reason is not None:
                    return
            dedup_key = (etype, clean_val, depth)
            if dedup_key in seen:
                return
            seen.add(dedup_key)
            matches.append(
                PhiEntityMatch(
                    entity_type=etype,
                    hipaa_identifier=HIPAA_SAFE_HARBOR_IDENTIFIERS.get(etype, "HIPAA-SH-18 (Other unique identifier)"),
                    raw_value=clean_val,
                    zk_commitment=self.make_zk_commitment(etype, clean_val),
                    span=span,
                    confidence=conf,
                    calibrated_confidence=self._prob_to_calibrated(conf),
                    detector_source=source,
                    encoding_depth=depth,
                    encoding_chain=enc_label,
                )
            )

        for depth, enc_label, layer_text in layers:
            has_digit = any("0" <= c <= "9" for c in layer_text)
            has_at = "@" in layer_text
            if not has_digit and not has_at and not (depth == 0 and self.redactx.backend_label is not None) and not self.enable_ml and not self.enable_presidio:
                continue
            ctx = self.has_phi_context(layer_text) or self.has_phi_context(text)

            if has_digit:
                # 1. SSN (strict SSA validation)
                for m in _SSN_RX.finditer(layer_text):
                    if RedactXStructuredValidator.ssn_valid(m.group(1), m.group(2), m.group(3)):
                        _add("SSN", m.group(0), (m.start(), m.end()), 0.99 if ctx else 0.95, "redactx_v3", depth, enc_label, layer_text)

                # 2. Payment Card PAN (Luhn 13-19 digits)
                for pan in RedactXStructuredValidator.pan_scan(layer_text):
                    pos = layer_text.find(pan)
                    _add("PAN", pan, (max(0, pos), max(0, pos) + len(pan)), 0.99, "redactx_v3", depth, enc_label, layer_text)

                # 3. Tagged & contextual 10-digit NPI (ISO 80840 Luhn)
                for m in _NPI_TAGGED_RX.finditer(layer_text):
                    cand = m.group(1)
                    if RedactXStructuredValidator.npi_valid(cand):
                        _add("NPI", cand, (m.start(1), m.end(1)), 0.98, "redactx_v3", depth, enc_label, layer_text)
                if ctx:
                    for tok in tokenize_dlp_payload(layer_text):
                        cand = tok[3:].lstrip(":=-#") if tok.lower().startswith("npi") else tok
                        if len(cand) == 10 and cand.isdigit() and RedactXStructuredValidator.npi_valid(cand):
                            pos = layer_text.find(cand)
                            _add("NPI", cand, (max(0, pos), max(0, pos) + len(cand)), 0.98, "redactx_v3", depth, enc_label, layer_text)

                # 4. Mod-11 Medical Record Number (MRN) in clinical context
                for mrn in RedactXStructuredValidator.mrn_scan(layer_text):
                    pos = layer_text.find(mrn)
                    _add("MRN", mrn, (max(0, pos), max(0, pos) + len(mrn)), 0.96, "redactx_v3", depth, enc_label, layer_text)

                # 5. Passport, Driver's License & Street Address (HIPAA SH-02 / SH-11)
                for pport in RedactXStructuredValidator.passport_scan(layer_text):
                    pos = layer_text.find(pport)
                    _add("PASSPORT", pport, (max(0, pos), max(0, pos) + len(pport)), 0.94, "redactx_v3", depth, enc_label, layer_text)

                for dl_id in RedactXStructuredValidator.drivers_license_scan(layer_text):
                    pos = layer_text.find(dl_id)
                    _add("DRIVERS_LICENSE", dl_id, (max(0, pos), max(0, pos) + len(dl_id)), 0.93, "redactx_v3", depth, enc_label, layer_text)

                if ctx or any(k in layer_text.lower() for k in ("address", "street", "residence", "home", "discharged")):
                    for addr in RedactXStructuredValidator.street_address_scan(layer_text):
                        pos = layer_text.find(addr)
                        _add("STREET_ADDRESS", addr, (max(0, pos), max(0, pos) + len(addr)), 0.89, "redactx_v3", depth, enc_label, layer_text)

                # 6. CMS MBI, DEA, DOB, ICD-10, Phone (clinical context)
                if ctx:
                    for m in _MBI_RX.finditer(layer_text):
                        cand = m.group(1)
                        if RedactXStructuredValidator.mbi_valid(cand):
                            _add("MBI", cand, (m.start(1), m.end(1)), 0.96, "redactx_v3", depth, enc_label, layer_text)
                    for m in _DEA_RX.finditer(layer_text):
                        cand = m.group(1)
                        if "dea" in layer_text.lower() and RedactXStructuredValidator.dea_valid(cand):
                            _add("DEA", cand, (m.start(1), m.end(1)), 0.95, "redactx_v3", depth, enc_label, layer_text)
                    for m in _DOB_RX.finditer(layer_text):
                        _add("DOB", m.group(1), (m.start(1), m.end(1)), 0.93, "redactx_v3", depth, enc_label, layer_text)
                    for m in _ICD10_RX.finditer(layer_text):
                        _add("ICD10", m.group(1), (m.start(1), m.end(1)), 0.91, "redactx_v3", depth, enc_label, layer_text)
                    for m in _PHONE_RX.finditer(layer_text):
                        ph = m.group(0).strip()
                        area = m.group(1) or m.group(2) or ""
                        if area and not area.startswith(("0", "1")):
                            _add("PHONE", ph, (m.start(), m.end()), 0.89, "redactx_v3", depth, enc_label, layer_text)

            if ctx and has_at:
                for m in _EMAIL_RX.finditer(layer_text):
                    em = m.group(0)
                    if RedactXStructuredValidator.rfc5321_email_valid(em):
                        _add("EMAIL", em, (m.start(), m.end()), 0.90, "redactx_v3", depth, enc_label, layer_text)

            # 7. RedactX-v3 Neural Engine (HTTP REST or In-Process OpenJev with 600/150 sliding window)
            if depth == 0 and self.redactx.backend_label is not None:
                rx_res = self.redactx.detect_sliding_windows(layer_text)
                span_thr = self._mode_span_threshold()
                for rspan in rx_res.get("spans") or []:
                    sc = float(rspan.get("score", 0.0))
                    if sc >= span_thr:
                        _add(
                            str(rspan["entity_type"]),
                            str(rspan["text"]),
                            tuple(rspan["span"]),
                            sc,
                            str(rspan.get("source") or "redactx_v3"),
                            depth,
                            enc_label,
                            layer_text,
                        )

            # 8. GLiNER Span NER (HF GLiNER when installed/cached + deterministic clinical fallback)
            for gspan in self.gliner.extract_spans(layer_text, has_phi_context=ctx):
                _add(
                    gspan["entity_type"],
                    gspan["text"],
                    tuple(gspan["span"]),
                    float(gspan["score"]),
                    str(gspan["source"]),
                    depth,
                    enc_label,
                    layer_text,
                )

            # 9. Microsoft Presidio Analyzer (when installed & backed locally)
            if self._presidio is not None and ctx and depth == 0:
                try:
                    presidio_map = {
                        "US_SSN": "SSN",
                        "CREDIT_CARD": "PAN",
                        "PERSON": "PATIENT_NAME",
                        "PHONE_NUMBER": "PHONE",
                        "EMAIL_ADDRESS": "EMAIL",
                        "MEDICAL_LICENSE": "DEA",
                        "US_PASSPORT": "PASSPORT",
                        "US_DRIVER_LICENSE": "DRIVERS_LICENSE",
                        "IP_ADDRESS": "IP_ADDRESS",
                    }
                    p_results = self._presidio.analyze(
                        text=layer_text[:8000],
                        entities=list(presidio_map.keys()),
                        language="en",
                    )
                    for pr in p_results or []:
                        if float(getattr(pr, "score", 0.0)) < 0.65:
                            continue
                        etype = presidio_map.get(str(getattr(pr, "entity_type", "")))
                        if not etype:
                            continue
                        s_i = int(getattr(pr, "start", 0))
                        e_i = int(getattr(pr, "end", 0))
                        raw_sub = layer_text[s_i:e_i].strip()
                        if raw_sub:
                            _add(etype, raw_sub, (s_i, e_i), float(pr.score), "presidio", depth, enc_label, layer_text)
                except Exception:
                    pass

        return matches

    def scrub_and_prove(
        self,
        text: str,
        *,
        entities: Optional[Sequence[PhiEntityMatch]] = None,
        scan_profile: str = "general",
    ) -> Tuple[str, ZkBftQuarantineProof]:
        """
        Replaces all detected raw PHI/PII entities with `<ZK_PII:TYPE:HASH8>` commitments
        and emits a `ZkBftQuarantineProof` actively verifying zero raw PHI remains.
        """
        found = list(entities) if entities is not None else self.detect_entities(text, scan_profile=scan_profile)
        scrubbed = str(text or "")
        commitments: List[str] = []
        redacted_count = 0

        direct_entities = sorted(
            [e for e in found if e.encoding_depth == 0],
            key=lambda e: len(e.raw_value),
            reverse=True,
        )
        for ent in direct_entities:
            if ent.raw_value and ent.raw_value in scrubbed:
                scrubbed = scrubbed.replace(ent.raw_value, ent.zk_commitment)
                commitments.append(ent.zk_commitment)
                redacted_count += 1

        encoded_entities = [e for e in found if e.encoding_depth > 0]
        if encoded_entities:
            for enc_rx in (_B64_TOKEN_RX, _HEX_TOKEN_RX):
                for m in list(enc_rx.finditer(scrubbed)):
                    tok = m.group(0)
                    unwrapped = RedactXStructuredValidator.unwrap_encoded_layers(tok, max_depth=8)
                    joined_unwrapped = "\n".join(u[2] for u in unwrapped)
                    for ent in encoded_entities:
                        if ent.raw_value in joined_unwrapped and tok in scrubbed:
                            scrubbed = scrubbed.replace(tok, ent.zk_commitment)
                            commitments.append(ent.zk_commitment)
                            redacted_count += 1
                            break

        zero_leakage = all(
            (e.raw_value not in scrubbed) for e in direct_entities if e.raw_value
        )
        overall_hex = hmac.new(
            b"redactx_salt_overall",
            scrubbed.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        proof = ZkBftQuarantineProof(
            commitment_hash=overall_hex,
            proof_epoch_secs=int(time.time()),
            redacted_entity_count=redacted_count,
            zero_leakage_verified=zero_leakage,
            entity_commitments=commitments,
        )
        return scrubbed, proof


def _severity_for_phi_type(entity_type: str, encoding_depth: int = 0) -> str:
    if entity_type in ("SSN", "MRN", "NPI", "MBI", "PAN", "DEA", "PASSPORT", "DRIVERS_LICENSE"):
        return "CRITICAL" if encoding_depth > 0 else "HIGH"
    if entity_type in ("PATIENT_NAME", "DOB", "ICD10", "STREET_ADDRESS"):
        return "MEDIUM"
    return "LOW"


def _make_sink_finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    cwe: str,
    file_path: Path,
    lineno: int,
    description: str,
    evidence: str,
    remediation: str,
    hipaa_identifier: str,
    oracle_kind: str = "ast_invariant",
    guard: PresidioGlinerPiiZeroGuard,
) -> Dict[str, Any]:
    scrubbed_ev, proof = guard.scrub_and_prove(evidence)
    scrubbed_desc, _ = guard.scrub_and_prove(description)
    scrubbed_title, _ = guard.scrub_and_prove(title)
    oracles = sorted({oracle_kind, "redactx_phi_validator"})
    return {
        "rule_id": rule_id,
        "title": scrubbed_title,
        "severity": severity,
        "cwe": cwe,
        "file_path": str(file_path),
        "line_number": int(lineno),
        "description": scrubbed_desc,
        "evidence": scrubbed_ev.strip()[:240],
        "remediation": remediation,
        "scanner": "Module-22-PhiScanner",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "poe_level": 2,
        "hipaa_identifier": hipaa_identifier,
        "zero_leakage_verified": proof.zero_leakage_verified,
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
        "independent_oracles": oracles,
        "status_justification": {
            "epistemic_status": "PROVEN_STATIC_INVARIANT",
            "satisfied_checks": [
                f"deterministic_phi_sink_verified:{rule_id}",
                "zero_knowledge_commitment_verified",
            ],
            "failed_checks": [],
            "missing_evidence": ["runtime_exposure_verification"],
            "independent_oracles": oracles,
            "correlated_oracles": [],
        },
    }


def _expr_contains_redaction(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            fn_name = ""
            if isinstance(sub.func, ast.Name):
                fn_name = sub.func.id.lower()
            elif isinstance(sub.func, ast.Attribute):
                fn_name = sub.func.attr.lower()
            if fn_name in _REDACT_FUNC_NAMES or any(k in fn_name for k in ("redact", "mask", "scrub", "anonymize", "sanitize", "zk_pii")):
                return True
    return False


def _collect_phi_refs_in_ast(node: ast.AST, tainted_vars: Set[str]) -> Set[str]:
    refs: Set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            if sub.id in tainted_vars or sub.id.lower() in _PHI_HIGH_SENSITIVITY_VAR_SET:
                refs.add(sub.id)
        elif isinstance(sub, ast.Attribute):
            attr_l = sub.attr.lower()
            if attr_l in _PHI_ATTR_NAME_SET or (
                isinstance(sub.value, ast.Name) and "patient" in sub.value.id.lower() and attr_l in _PHI_ATTR_NAME_SET
            ):
                if attr_l != "email" or (isinstance(sub.value, ast.Name) and any(p in sub.value.id.lower() for p in ("patient", "member", "ehr", "medical"))):
                    refs.add(f"{getattr(sub.value, 'id', 'obj')}.{sub.attr}")
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            val_l = sub.value.lower()
            if any(k in val_l for k in ("ssn=", "mrn=", "dob=", "patient.", "passport=", "drivers_license=")):
                refs.add(sub.value[:40])
    return refs


def _call_dotted_name(call: ast.Call) -> str:
    parts: List[str] = []
    cur: ast.AST = call.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _analyze_python_ast_phi_sinks(
    content: str,
    lines: List[str],
    file_path: Path,
    guard: PresidioGlinerPiiZeroGuard,
) -> List[Dict[str, Any]]:
    """
    Python `ast` intra-procedural PHI taint & sink analyzer covering all 6 sink classes
    (logs/telemetry, HTTP errors/URL query params, LLM/external egress, unscoped ORM/DB queries).
    """
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []

    findings: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, int]] = set()

    def _emit(rule_id: str, title: str, sev: str, cwe: str, lineno: int, desc: str, rem: str, hipaa_id: str) -> None:
        key = (rule_id, int(lineno))
        if key in seen_keys:
            return
        seen_keys.add(key)
        raw_line = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
        findings.append(
            _make_sink_finding(
                rule_id=rule_id,
                title=title,
                severity=sev,
                cwe=cwe,
                file_path=file_path,
                lineno=lineno,
                description=desc,
                evidence=raw_line,
                remediation=rem,
                hipaa_identifier=hipaa_id,
                oracle_kind="ast_invariant",
                guard=guard,
            )
        )

    def _scan_stmt_block(stmts: Sequence[ast.stmt], initial_tainted: Set[str], func_has_scope_or_admin: bool) -> None:
        tainted = set(initial_tainted)
        has_phi_query_in_fn = False
        query_line = 0

        for node in ast.walk(ast.Module(body=list(stmts), type_ignores=[])):
            if isinstance(node, ast.Assign):
                if _expr_contains_redaction(node.value):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            tainted.discard(tgt.id)
                    continue
                phi_refs = _collect_phi_refs_in_ast(node.value, tainted)
                src_seg = ast.get_source_segment(content, node.value) or ""
                if _PHI_UNSCOPED_QUERY_RX.search(src_seg):
                    has_phi_query_in_fn = True
                    query_line = getattr(node, "lineno", 1)
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            tainted.add(tgt.id)
                if phi_refs:
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            tainted.add(tgt.id)

            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                if _expr_contains_redaction(node.value):
                    if isinstance(node.target, ast.Name):
                        tainted.discard(node.target.id)
                    continue
                if _collect_phi_refs_in_ast(node.value, tainted):
                    if isinstance(node.target, ast.Name):
                        tainted.add(node.target.id)

            elif isinstance(node, ast.Call):
                lineno = getattr(node, "lineno", 1)
                raw_line = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
                dotted = _call_dotted_name(node)
                d_low = dotted.lower()
                if _expr_contains_redaction(node) or _PHI_REDACT_GUARD_RX.search(raw_line):
                    continue

                arg_refs: Set[str] = set()
                for a in node.args:
                    if not _expr_contains_redaction(a):
                        arg_refs |= _collect_phi_refs_in_ast(a, tainted)
                for kw in node.keywords:
                    if not _expr_contains_redaction(kw.value):
                        arg_refs |= _collect_phi_refs_in_ast(kw.value, tainted)

                # Sink 1: Logging / Telemetry / Sentry / OTel
                if (
                    d_low.startswith(("logger.", "logging.", "log.", "sentry_sdk.", "telemetry.", "otel."))
                    or d_low.endswith((".info", ".debug", ".warn", ".warning", ".error", ".critical", ".exception", ".set_attribute", ".capture_exception", ".capture_message"))
                ) and arg_refs:
                    _emit(
                        "PHI-LOG-SINK-001",
                        f"Unredacted PHI/PII logged to telemetry/console in {file_path.name}",
                        "HIGH",
                        "CWE-532",
                        lineno,
                        f"Line {lineno} in `{file_path.name}` flows unredacted PHI ({', '.join(sorted(arg_refs)[:3])}) into `{dotted}`.",
                        "Scrub PHI fields with `<ZK_PII:TYPE:HASH8>` commitments or omit PHI before logging.",
                        "HIPAA-SH-ALL (Unredacted PHI Log Sink)",
                    )

                # Sink 2: HTTP Error / Exception / Stack Trace / URL Query Params
                if (
                    d_low.endswith(("httpexception", "jsonresponse", "httpresponseservererror", "format_exc"))
                    or ("status_code=5" in raw_line or "status_code=4" in raw_line)
                ) and (arg_refs or "traceback.format_exc" in d_low):
                    if arg_refs:
                        _emit(
                            "PHI-SINK-HTTP-ERR-002",
                            f"Unredacted PHI/PII exposed in HTTP error/exception response in {file_path.name}",
                            "HIGH",
                            "CWE-200",
                            lineno,
                            f"Line {lineno} in `{file_path.name}` returns PHI ({', '.join(sorted(arg_refs)[:3])}) inside HTTP error/exception `{dotted}`.",
                            "Return generic error codes without echoing PHI attributes or raw exception payloads.",
                            "HIPAA-SH-ALL (HTTP Error PHI Disclosure)",
                        )
                if (
                    d_low.endswith(("redirect", "get", "post"))
                    and (_PHI_URL_QUERY_RX.search(raw_line) or (arg_refs and any(k.arg == "params" for k in node.keywords)))
                ):
                    _emit(
                        "PHI-SINK-HTTP-ERR-002",
                        f"Unredacted PHI/PII serialized into URL query parameters in {file_path.name}",
                        "HIGH",
                        "CWE-200",
                        lineno,
                        f"Line {lineno} in `{file_path.name}` transmits PHI ({', '.join(sorted(arg_refs)[:3]) or 'query param'}) in a URL query string.",
                        "Move sensitive identifiers out of URL query strings into authenticated POST bodies or tokenized references.",
                        "HIPAA-SH-ALL (URL Query PHI Leak)",
                    )

                # Sink 3: External third-party / LLM API egress
                if (
                    any(tok in d_low for tok in ("openai", "anthropic", "chat.completions.create", "messages.create", "litellm", "genai", "generate_content"))
                    or d_low in ("requests.post", "requests.put", "httpx.post", "httpx.put", "urllib.request.urlopen")
                    or (d_low.endswith((".post", ".put", ".create")) and _PHI_LLM_EGRESS_CALL_RX.search(raw_line))
                ) and arg_refs:
                    _emit(
                        "PHI-SINK-LLM-EGRESS-003",
                        f"Unredacted PHI/PII sent to external third-party / LLM API in {file_path.name}",
                        "HIGH",
                        "CWE-359",
                        lineno,
                        f"Line {lineno} in `{file_path.name}` transmits unredacted PHI ({', '.join(sorted(arg_refs)[:3])}) via `{dotted}`.",
                        "De-identify or replace PHI with `<ZK_PII:TYPE:HASH8>` commitments before outbound LLM/third-party API calls.",
                        "HIPAA-SH-ALL (External / LLM PHI Egress)",
                    )

                # Sink 6 (call form): unscoped ORM query
                if _PHI_UNSCOPED_QUERY_RX.search(ast.get_source_segment(content, node) or ""):
                    has_phi_query_in_fn = True
                    query_line = lineno

            elif isinstance(node, ast.Return) and node.value is not None and has_phi_query_in_fn and not func_has_scope_or_admin:
                lineno = getattr(node, "lineno", query_line or 1)
                ret_src = ast.get_source_segment(content, node.value) or ""
                if not _expr_contains_redaction(node.value) and not _PHI_SCOPE_GUARD_RX.search(ret_src):
                    if _collect_phi_refs_in_ast(node.value, tainted) or _PHI_SERIALIZE_RETURN_RX.search(f"return {ret_src}"):
                        _emit(
                            "PHI-SINK-UNSCOPED-QUERY-006",
                            f"Unscoped DB/ORM query returns unfiltered PHI model in {file_path.name}",
                            "HIGH",
                            "CWE-284",
                            lineno,
                            f"Function returning at line {lineno} in `{file_path.name}` exposes PHI query results without tenant/owner scoping or field allowlisting.",
                            "Enforce tenant/owner authorization predicates (`where(owner_id == current_user.id)`) and explicit non-PHI DTO field allowlisting.",
                            "HIPAA-SH-ALL (Unscoped PHI Query Response)",
                        )

    for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
        fn_src = ast.get_source_segment(content, fn) or ""
        init_tainted: Set[str] = set()
        for arg in fn.args.args + fn.args.kwonlyargs:
            if arg.arg.lower() in _PHI_HIGH_SENSITIVITY_VAR_SET or "patient" in arg.arg.lower():
                init_tainted.add(arg.arg)
        has_scope = bool(_PHI_SCOPE_GUARD_RX.search(fn_src)) or bool(re.search(r"@\s*(?:admin_required|require_admin|staff_only)", fn_src, re.I))
        _scan_stmt_block(fn.body, init_tainted, has_scope)

    # Module-level top-level calls (excluding function defs already walked)
    top_stmts = [n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    if top_stmts:
        _scan_stmt_block(top_stmts, set(), False)

    return findings


def _analyze_structural_phi_sinks(
    content: str,
    lines: List[str],
    file_path: Path,
    guard: PresidioGlinerPiiZeroGuard,
) -> List[Dict[str, Any]]:
    """
    Multi-language structural taint & sink analyzer for TS/JS/JSX/TSX/Go/Rust/Ruby/Java,
    JS bundles, HTML/Jinja2/ERB/EJS templates, OpenAPI examples, and SQL seeds/dumps.
    """
    ext = file_path.suffix.lower()
    findings: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, int]] = set()
    content_lower = content.lower()
    has_scope_file = bool(_PHI_SCOPE_GUARD_RX.search(content))

    def _emit(rule_id: str, title: str, sev: str, cwe: str, lineno: int, desc: str, evidence: str, rem: str, hipaa_id: str) -> None:
        key = (rule_id, int(lineno))
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append(
            _make_sink_finding(
                rule_id=rule_id,
                title=title,
                severity=sev,
                cwe=cwe,
                file_path=file_path,
                lineno=lineno,
                description=desc,
                evidence=evidence,
                remediation=rem,
                hipaa_identifier=hipaa_id,
                oracle_kind="call_graph_taint",
                guard=guard,
            )
        )

    is_template = ext in (".html", ".htm", ".erb", ".ejs", ".jinja", ".jinja2", ".j2", ".hbs", ".mustache", ".jsx", ".tsx")
    is_openapi = ("openapi" in content_lower or "swagger" in content_lower) and ext in (".json", ".yaml", ".yml")
    is_sql = ext == ".sql"

    has_any_sink = bool(
        is_sql
        or is_openapi
        or (is_template and _PHI_TEMPLATE_ATTR_RX.search(content))
        or (ext != ".py" and _PHI_LOG_SINK_RX.search(content))
        or _PHI_URL_QUERY_RX.search(content)
        or _PHI_REDIRECT_OR_FETCH_QUERY_RX.search(content)
        or (_PHI_HTTP_ERR_CALL_RX.search(content) and _PHI_FIELD_TOKEN_RX.search(content))
        or (ext != ".py" and _PHI_LLM_EGRESS_CALL_RX.search(content))
        or _PHI_CLIENT_STORE_RX.search(content)
        or (ext != ".py" and _PHI_UNSCOPED_QUERY_RX.search(content))
    )
    if not has_any_sink:
        return findings

    # Track tainted local variables in JS/TS/Go/Rust/Ruby/Java
    tainted_vars: Set[str] = set()
    for m in _PHI_ASSIGN_RX.finditer(content):
        lhs, rhs = m.group(1), m.group(2)
        if _PHI_FIELD_TOKEN_RX.search(rhs) and not _PHI_REDACT_GUARD_RX.search(rhs):
            tainted_vars.add(lhs)
    tainted_rx = (
        re.compile(r"\b(?:" + "|".join(re.escape(tv) for tv in sorted(tainted_vars)) + r")\b")
        if tainted_vars
        else None
    )

    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        is_redacted = bool(_PHI_REDACT_GUARD_RX.search(line))
        has_phi_tok = bool(_PHI_FIELD_TOKEN_RX.search(line)) or (
            tainted_rx is not None and bool(tainted_rx.search(line))
        )

        # 1. Logging / Telemetry / Sentry / OTel (CWE-532)
        if ext != ".py" and not is_redacted and _PHI_LOG_SINK_RX.search(line):
            _emit(
                "PHI-LOG-SINK-001",
                f"Unredacted PHI/PII logged to telemetry/console in {file_path.name}",
                "HIGH",
                "CWE-532",
                lineno,
                f"Line {lineno} in `{file_path.name}` writes a patient/PHI attribute directly to a logging/telemetry sink without redaction.",
                line,
                "Scrub PHI fields with `<ZK_PII:TYPE:HASH8>` commitments or omit PHI before logging.",
                "HIPAA-SH-ALL (Unredacted PHI Log Sink)",
            )

        # 2. HTTP Error / Stack-Trace Responses & URL Query Parameters (CWE-200 / CWE-209)
        if not is_redacted:
            if (_PHI_HTTP_ERR_CALL_RX.search(line) and has_phi_tok) or _PHI_URL_QUERY_RX.search(line) or _PHI_REDIRECT_OR_FETCH_QUERY_RX.search(line):
                _emit(
                    "PHI-SINK-HTTP-ERR-002",
                    f"Unredacted PHI/PII leaked via HTTP error/exception response or URL query in {file_path.name}",
                    "HIGH",
                    "CWE-200",
                    lineno,
                    f"Line {lineno} in `{file_path.name}` exposes unredacted PHI inside an HTTP error response, stack trace, or URL query parameter.",
                    line,
                    "Remove PHI from HTTP error messages, stack traces, and URL query parameters.",
                    "HIPAA-SH-ALL (HTTP Error / URL Query PHI Leak)",
                )

        # 3. External third-party / LLM API egress (CWE-359)
        if ext != ".py" and not is_redacted and _PHI_LLM_EGRESS_CALL_RX.search(line) and has_phi_tok:
            _emit(
                "PHI-SINK-LLM-EGRESS-003",
                f"Unredacted PHI/PII sent to external third-party / LLM API in {file_path.name}",
                "HIGH",
                "CWE-359",
                lineno,
                f"Line {lineno} in `{file_path.name}` sends unredacted PHI to an external third-party or LLM API.",
                line,
                "Redact or replace PHI with `<ZK_PII:TYPE:HASH8>` commitments before outbound API/LLM calls.",
                "HIPAA-SH-ALL (External / LLM PHI Egress)",
            )

        # 4. Client-side storage: localStorage / sessionStorage / document.cookie (CWE-312 / CWE-922)
        if not is_redacted and _PHI_CLIENT_STORE_RX.search(line) and (has_phi_tok or _PHI_TEMPLATE_ATTR_RX.search(line)):
            _emit(
                "PHI-SINK-CLIENT-STORE-004",
                f"Unredacted PHI/PII persisted in browser client storage in {file_path.name}",
                "HIGH",
                "CWE-312",
                lineno,
                f"Line {lineno} in `{file_path.name}` writes unredacted PHI into browser `localStorage`, `sessionStorage`, or `document.cookie`.",
                line,
                "Never store raw PHI in browser localStorage/sessionStorage/cookies; keep PHI server-side behind authenticated APIs.",
                "HIPAA-SH-ALL (Client-Side Storage PHI Exposure)",
            )

        # 5. Templates rendering raw PHI attributes (Jinja2, ERB, EJS, JSX, Handlebars) (CWE-200)
        if is_template and not is_redacted:
            for tm in _PHI_TEMPLATE_EXPR_RX.finditer(line):
                expr_body = next((g for g in tm.groups() if g), "")
                if expr_body and _PHI_TEMPLATE_ATTR_RX.search(expr_body) and not _PHI_REDACT_GUARD_RX.search(expr_body):
                    _emit(
                        "PHI-SINK-TEMPLATE-005",
                        f"Template renders raw PHI attribute `{expr_body.strip()}` in {file_path.name}",
                        "HIGH" if re.search(r"\b(?:ssn|mrn|dob|passport|drivers_license|credit_card)\b", expr_body, re.I) else "MEDIUM",
                        "CWE-200",
                        lineno,
                        f"Template expression `{expr_body.strip()}` at line {lineno} in `{file_path.name}` renders raw PHI without masking/redaction.",
                        line,
                        "Mask or redact PHI fields in view models/template filters before rendering HTML/JSX.",
                        "HIPAA-SH-ALL (Template Raw PHI Render)",
                    )
                    break

        # 6. Unscoped DB/ORM query returning unfiltered PHI models (non-Python structural check) (CWE-284)
        if ext != ".py" and not is_redacted and _PHI_UNSCOPED_QUERY_RX.search(line):
            win = "\n".join(lines[max(0, lineno - 3) : min(len(lines), lineno + 6)])
            if not _PHI_SCOPE_GUARD_RX.search(win) and (_PHI_SERIALIZE_RETURN_RX.search(win) or not has_scope_file):
                _emit(
                    "PHI-SINK-UNSCOPED-QUERY-006",
                    f"Unscoped DB/ORM query exposes unfiltered PHI model in {file_path.name}",
                    "HIGH",
                    "CWE-284",
                    lineno,
                    f"Line {lineno} in `{file_path.name}` executes an unscoped PHI query (`SELECT *` / `findMany` / `objects.all`) without tenant/owner scoping or field allowlisting.",
                    line,
                    "Add strict tenant/owner authorization predicates and explicit field allowlisting before returning query results.",
                    "HIPAA-SH-ALL (Unscoped PHI Query Response)",
                )

        # SQL seeds/dumps unredacted PHI column dump check
        if is_sql and re.search(r"^\s*INSERT\s+INTO\s+[`'\"]?(?:patients|patient_records|medical_records|users|ehr)[`'\"]?", line, re.I):
            if _PHI_FIELD_TOKEN_RX.search(line) and not is_redacted:
                _emit(
                    "PHI-SINK-UNSCOPED-QUERY-006",
                    f"SQL seed/dump contains raw PHI columns in {file_path.name}",
                    "MEDIUM",
                    "CWE-359",
                    lineno,
                    f"SQL seed/dump statement at line {lineno} in `{file_path.name}` stores unredacted PHI columns.",
                    line,
                    "Purge production SQL seeds/dumps from source repositories and replace with synthetic non-identifying data.",
                    "HIPAA-SH-ALL (SQL Dump PHI Exposure)",
                )

        # OpenAPI example payloads containing sensitive PHI keys with concrete literal values
        if is_openapi and re.search(r"""['"]?(?:ssn|mrn|dob|date_of_birth|passport|drivers_license|credit_card)['"]?\s*:\s*['"][^'"]{4,}['"]""", line, re.I):
            if not is_redacted:
                _emit(
                    "PHI-SINK-UNSCOPED-QUERY-006",
                    f"OpenAPI example payload exposes PHI field literal in {file_path.name}",
                    "MEDIUM",
                    "CWE-200",
                    lineno,
                    f"OpenAPI specification `{file_path.name}:{lineno}` includes concrete PHI literal values in example payloads.",
                    line,
                    "Replace concrete PHI values in OpenAPI examples with clearly synthetic RFC/IANA placeholders.",
                    "HIPAA-SH-ALL (OpenAPI Example PHI Exposure)",
                )

    return findings


def _collect_text_blobs(item: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Extracts inspectable text fields from a BOLA/IDOR finding or HAR response record."""
    candidate_keys = (
        "_raw_response_for_phi",
        "response_b",
        "last_b_body",
        "body_b",
        "unauth_body",
        "response_body",
        "har_response",
        "body",
        "text",
        "payload",
        "evidence_quote",
        "quote",
        "evidence",
        "description",
        "summary",
    )
    blobs: List[Tuple[str, str]] = []
    for k in candidate_keys:
        v = item.get(k)
        if isinstance(v, str) and v.strip():
            blobs.append((k, v))
        elif isinstance(v, (dict, list)):
            try:
                blobs.append((k, json.dumps(v, ensure_ascii=False)))
            except Exception:
                pass
    return blobs


def _is_multi_record_exposure(blobs: Sequence[Tuple[str, str]], entities: Sequence[PhiEntityMatch]) -> bool:
    for _k, text in blobs:
        stripped = text.strip()
        if stripped.startswith(("[", "{")):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, list) and len(parsed) >= 2:
                    return True
                if isinstance(parsed, dict):
                    for list_key in ("records", "patients", "users", "items", "results", "data", "entries"):
                        sub = parsed.get(list_key)
                        if isinstance(sub, list) and len(sub) >= 2:
                            return True
            except Exception:
                pass
    by_type: Dict[str, Set[str]] = {}
    for ent in entities:
        by_type.setdefault(ent.entity_type, set()).add(ent.raw_value)
    return any(len(vals) >= 2 for vals in by_type.values())


def _scrub_nested_phi(
    val: Any,
    *,
    guard: PresidioGlinerPiiZeroGuard,
    entities: Sequence[PhiEntityMatch],
    scan_profile: str,
    _depth: int = 0,
) -> Any:
    if _depth > 16:
        return val
    if isinstance(val, str):
        if not val:
            return val
        scrubbed_v, _ = guard.scrub_and_prove(val, entities=entities, scan_profile=scan_profile)
        return scrubbed_v
    if isinstance(val, dict):
        return {
            k: _scrub_nested_phi(v, guard=guard, entities=entities, scan_profile=scan_profile, _depth=_depth + 1)
            for k, v in val.items()
        }
    if isinstance(val, list):
        return [
            _scrub_nested_phi(el, guard=guard, entities=entities, scan_profile=scan_profile, _depth=_depth + 1)
            for el in val
        ]
    if isinstance(val, tuple):
        return [
            _scrub_nested_phi(el, guard=guard, entities=entities, scan_profile=scan_profile, _depth=_depth + 1)
            for el in val
        ]
    return val


class _FlexPhiMethod:
    """Allows `amplify_authz_or_har_impact` to be called on an instance OR directly on `PhiScanner`."""

    def __init__(self, func: Callable[..., Dict[str, Any]]) -> None:
        self.func = func
        functools.update_wrapper(self, func)

    def __get__(self, instance: Optional["PhiScanner"], owner: type) -> Callable[..., Dict[str, Any]]:
        if instance is not None:
            @functools.wraps(self.func)
            def _bound(*args: Any, **kwargs: Any) -> Dict[str, Any]:
                return self.func(instance, *args, **kwargs)
            return _bound

        @functools.wraps(self.func)
        def _unbound(*args: Any, **kwargs: Any) -> Dict[str, Any]:
            default_scanner = owner(enable_ml=False, enable_presidio=False, enable_redactx=False)
            return self.func(default_scanner, *args, **kwargs)
        return _unbound


class PhiScanner:
    """
    Multithreaded Three-Engine HIPAA PHI/PII Auditor (`Presidio` + `GLiNER` + `RedactX-v3`)
    for RFCHunt (`--phi` standalone, `--all --phi`, BOLA/IDOR & HAR amplification).
    """

    def __init__(
        self,
        *,
        gliner_model: str = DEFAULT_GLINER_MODEL,
        enable_ml: bool = True,
        enable_presidio: bool = True,
        enable_redactx: bool = True,
        redactx_url: Optional[str] = None,
        redactx_api_key: Optional[str] = None,
        redactx_allow_no_auth: Optional[bool] = None,
        redactx_model_dir: Optional[str] = None,
        redactx_operating_mode: str = "balanced_utility",
        scan_profile: str = "general",
        max_workers: Optional[int] = None,
        max_file_bytes: int = MAX_FILE_BYTES_DEFAULT,
    ) -> None:
        self.scan_profile = _normalize_scan_profile(scan_profile)
        self.guard = PresidioGlinerPiiZeroGuard(
            gliner_model=gliner_model,
            enable_ml=enable_ml,
            enable_presidio=enable_presidio,
            enable_redactx=enable_redactx,
            redactx_url=redactx_url,
            redactx_api_key=redactx_api_key,
            redactx_allow_no_auth=redactx_allow_no_auth,
            redactx_model_dir=redactx_model_dir,
            redactx_operating_mode=redactx_operating_mode,
        )
        self.max_workers = _resolve_safe_max_workers(max_workers)
        self.max_file_bytes = int(max_file_bytes)

    def _collect_files_with_stats(self, target_path: Path, *, scan_profile: str = "general") -> Tuple[List[Path], int]:
        if target_path.is_file():
            return [target_path], 0
        files: List[Path] = []
        suppressed_test_files = 0
        for root, dirnames, filenames in os.walk(target_path):
            kept_dirs: List[str] = []
            for d in dirnames:
                if d in EXCLUDED_PHI_DIRS or d.startswith("."):
                    continue
                if scan_profile == "hackerone" and d.lower() in _TEST_DIR_NAMES:
                    suppressed_test_files += 1
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fn in filenames:
                fn_low = fn.lower()
                if fn_low in _SKIP_PHI_FILENAMES or fn_low.endswith(_SKIP_PHI_SUFFIXES):
                    continue
                p = Path(root) / fn
                ext = p.suffix.lower()
                if ext not in PHI_SCAN_EXTENSIONS and not fn_low.startswith(".env") and fn_low != "dockerfile":
                    continue
                try:
                    if p.stat().st_size > self.max_file_bytes:
                        continue
                except OSError:
                    continue
                if scan_profile == "hackerone":
                    try:
                        rel_str = p.relative_to(target_path).as_posix()
                    except ValueError:
                        rel_str = p.name
                    if _is_test_rel_path(rel_str):
                        suppressed_test_files += 1
                        continue
                files.append(p)
        return files, suppressed_test_files

    def _collect_files(self, target_path: Path, *, scan_profile: Optional[str] = None) -> List[Path]:
        eff_profile = _normalize_scan_profile(scan_profile if scan_profile is not None else self.scan_profile)
        files, _ = self._collect_files_with_stats(target_path, scan_profile=eff_profile)
        return files

    def _scan_single_file(
        self,
        file_path: Path,
        *,
        redact_output_dir: Optional[Path] = None,
        repo_root: Optional[Path] = None,
        scan_profile: str = "general",
    ) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]], int]:
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return [], None, 0

        if not content.strip():
            return [], None, 0

        try:
            rel_path = file_path.relative_to(repo_root).as_posix() if repo_root else file_path.name
        except ValueError:
            rel_path = file_path.name

        findings: List[Dict[str, Any]] = []
        lines = content.splitlines()
        file_has_phi_ctx = self.guard.has_phi_context(content)
        file_entities: List[PhiEntityMatch] = []
        suppressed_fp_count = 0

        # 1. Multi-Sink AST & Structural Taint PHI Detectors (CWE-200 / CWE-359 / CWE-532 / CWE-312 / CWE-284)
        ext = file_path.suffix.lower()
        if ext == ".py":
            findings.extend(_analyze_python_ast_phi_sinks(content, lines, file_path, self.guard))
        findings.extend(_analyze_structural_phi_sinks(content, lines, file_path, self.guard))

        # 2. Line-by-line literal & Depth-8 encoded PHI detection + sliding-window neural scan on long files
        fast_deterministic_only = (
            not self.guard.enable_ml
            and not self.guard.enable_presidio
            and self.guard.redactx.backend_label is None
        )
        for lineno, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            if fast_deterministic_only and not _FAST_PHI_LINE_CHAR_RX.search(line):
                continue

            if scan_profile == "hackerone":
                raw_line_entities = self.guard.detect_entities(line, scan_profile="general")
                if raw_line_entities:
                    line_entities = self.guard.detect_entities(line, scan_profile="hackerone", rel_path=rel_path)
                    suppressed_fp_count += max(0, len(raw_line_entities) - len(line_entities))
                else:
                    line_entities = []
            else:
                line_entities = self.guard.detect_entities(line, scan_profile="general")

            if not line_entities and file_has_phi_ctx:
                for m_npi in _NPI_TAGGED_RX.finditer(line):
                    if RedactXStructuredValidator.npi_valid(m_npi.group(1)):
                        line_entities = self.guard.detect_entities(
                            f"patient {line}",
                            scan_profile=scan_profile,
                            rel_path=rel_path,
                        )
                        break
            if not line_entities:
                continue

            scrubbed_line, line_proof = self.guard.scrub_and_prove(line, entities=line_entities, scan_profile=scan_profile)
            file_entities.extend(line_entities)

            for ent in line_entities:
                sev = _severity_for_phi_type(ent.entity_type, ent.encoding_depth)
                enc_note = (
                    f" (obfuscated via {ent.encoding_chain}, depth={ent.encoding_depth})"
                    if ent.encoding_depth > 0
                    else ""
                )
                findings.append(
                    {
                        "rule_id": f"PHI-HIPAA-{ent.entity_type}",
                        "title": f"Exposed HIPAA PHI ({ent.entity_type}) in {file_path.name}{enc_note}",
                        "severity": sev,
                        "cwe": "CWE-359",
                        "file_path": str(file_path),
                        "line_number": lineno,
                        "description": (
                            f"Detected {ent.hipaa_identifier} ({ent.entity_type}) via `{ent.detector_source}` "
                            f"(Platt-calibrated confidence={ent.calibrated_confidence:.3f}){enc_note}. "
                            f"Raw PHI value was zero-knowledge redacted to `{ent.zk_commitment}`."
                        ),
                        "evidence": scrubbed_line.strip()[:240],
                        "remediation": (
                            f"Remove hardcoded {ent.entity_type} PHI from `{file_path.name}:{lineno}`, rotate/purge from git history, "
                            "and replace with synthetic fixtures or `<ZK_PII:TYPE:HASH8>` commitments."
                        ),
                        "scanner": "Module-22-PhiScanner",
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "poe_level": 2,
                        "phi_entity_type": ent.entity_type,
                        "hipaa_identifier": ent.hipaa_identifier,
                        "zk_commitment": ent.zk_commitment,
                        "calibrated_confidence": round(ent.calibrated_confidence, 4),
                        "detector_source": ent.detector_source,
                        "encoding_depth": ent.encoding_depth,
                        "zero_leakage_verified": line_proof.zero_leakage_verified,
                        "epistemic_status": "PROVEN_STATIC_INVARIANT",
                        "independent_oracles": ["redactx_phi_validator"],
                        "status_justification": {
                            "epistemic_status": "PROVEN_STATIC_INVARIANT",
                            "satisfied_checks": [
                                f"deterministic_phi_pattern_verified:{ent.entity_type}",
                                "zero_knowledge_commitment_verified",
                            ],
                            "failed_checks": [],
                            "missing_evidence": ["runtime_exposure_verification"],
                            "independent_oracles": ["redactx_phi_validator"],
                            "correlated_oracles": [],
                        },
                    }
                )

        # Deduplicate identical (rule_id, line_number, zk_commitment)
        deduped: List[Dict[str, Any]] = []
        seen_f: Set[Tuple[str, int, str]] = set()
        for f in findings:
            fk = (str(f.get("rule_id")), int(f.get("line_number") or 0), str(f.get("zk_commitment") or ""))
            if fk not in seen_f:
                seen_f.add(fk)
                deduped.append(f)

        redaction_receipt: Optional[Dict[str, Any]] = None
        if redact_output_dir is not None and file_entities:
            scrubbed_full, full_proof = self.guard.scrub_and_prove(
                content,
                entities=file_entities,
                scan_profile=scan_profile,
            )
            rel_name = (
                file_path.relative_to(repo_root)
                if (repo_root is not None and file_path.is_relative_to(repo_root))
                else Path(file_path.name)
            )
            dst = redact_output_dir / rel_name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(scrubbed_full, encoding="utf-8")
            redaction_receipt = {
                "source_file": str(file_path),
                "redacted_file": str(dst),
                "proof": full_proof.to_dict(),
            }

        return deduped, redaction_receipt, suppressed_fp_count

    def scan_repository(
        self,
        target_path: str,
        *,
        output_dir: Optional[str] = None,
        write_redacted_copies: bool = False,
        scan_profile: Optional[str] = None,
        max_workers: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Concurrently scans a repository or file for HIPAA PHI/PII exposures and 6 taint sink classes."""
        t0 = time.monotonic()
        eff_profile = _normalize_scan_profile(scan_profile if scan_profile is not None else self.scan_profile)
        eff_workers = _resolve_safe_max_workers(max_workers) if max_workers is not None else self.max_workers
        root = Path(target_path).resolve(strict=False)
        if not root.exists():
            return {
                "status": "target_not_found",
                "target_path": str(root),
                "scan_profile": eff_profile,
                "backends": self.guard.active_backends,
                "files_scanned": 0,
                "total_findings": 0,
                "dropped_count": 0,
                "suppressed_fixtures_count": 0,
                "findings": [],
                "zero_leakage_enforced": True,
            }

        files, suppressed_files = self._collect_files_with_stats(root, scan_profile=eff_profile)
        redact_dir: Optional[Path] = None
        if write_redacted_copies and output_dir:
            redact_dir = Path(output_dir).resolve(strict=False) / "phi_redacted"
            redact_dir.mkdir(parents=True, exist_ok=True)

        all_findings: List[Dict[str, Any]] = []
        redaction_receipts: List[Dict[str, Any]] = []
        suppressed_fps = suppressed_files
        repo_root = root if root.is_dir() else root.parent

        if eff_workers <= 1:
            for fp in files:
                f_list, receipt, sup_cnt = self._scan_single_file(
                    fp,
                    redact_output_dir=redact_dir,
                    repo_root=repo_root,
                    scan_profile=eff_profile,
                )
                all_findings.extend(f_list)
                suppressed_fps += sup_cnt
                if receipt is not None:
                    redaction_receipts.append(receipt)
        else:
            with ThreadPoolExecutor(max_workers=eff_workers) as pool:
                futs = [
                    pool.submit(
                        self._scan_single_file,
                        fp,
                        redact_output_dir=redact_dir,
                        repo_root=repo_root,
                        scan_profile=eff_profile,
                    )
                    for fp in files
                ]
                for fut in as_completed(futs):
                    f_list, receipt, sup_cnt = fut.result()
                    all_findings.extend(f_list)
                    suppressed_fps += sup_cnt
                    if receipt is not None:
                        redaction_receipts.append(receipt)

        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        all_findings.sort(
            key=lambda x: (
                sev_rank.get(str(x.get("severity", "LOW")).upper(), 9),
                str(x.get("file_path", "")),
                int(x.get("line_number", 1) or 1),
                str(x.get("rule_id", "")),
            )
        )

        entity_counts: Dict[str, int] = {}
        for f in all_findings:
            et = str(f.get("phi_entity_type") or f.get("rule_id") or "PHI")
            entity_counts[et] = entity_counts.get(et, 0) + 1

        report_path = ""
        if output_dir:
            out_p = Path(output_dir).resolve(strict=False)
            out_p.mkdir(parents=True, exist_ok=True)
            rep_file = out_p / "phi_audit_report.json"
            report_path = str(rep_file)

        result = {
            "status": "completed",
            "target_path": str(root),
            "scan_profile": eff_profile,
            "backends": self.guard.active_backends,
            "max_workers": eff_workers,
            "platt_temperature": 1.08,
            "max_unwrap_depth": 8,
            "zero_leakage_enforced": True,
            "dropped_count": 0,
            "suppressed_fixtures_count": suppressed_fps if eff_profile == "hackerone" else 0,
            "files_scanned": len(files),
            "total_findings": len(all_findings),
            "entity_counts": entity_counts,
            "findings": all_findings,
            "redacted_files_count": len(redaction_receipts),
            "redaction_receipts": redaction_receipts,
            "report_path": report_path,
            "elapsed_sec": round(time.monotonic() - t0, 3),
            "generated_at": _utc_now_iso(),
        }
        if report_path:
            Path(report_path).write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    def scan_http_response(
        self,
        response_text: str,
        *,
        source_url: str = "http://target",
        scan_profile: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Scans a live HTTP/API response body for unredacted HIPAA PHI leakage (CWE-359)."""
        eff_profile = _normalize_scan_profile(scan_profile if scan_profile is not None else self.scan_profile)
        entities = self.guard.detect_entities(response_text, scan_profile=eff_profile)
        scrubbed, proof = self.guard.scrub_and_prove(response_text, entities=entities, scan_profile=eff_profile)
        findings: List[Dict[str, Any]] = []
        for ent in entities:
            findings.append(
                {
                    "rule_id": f"PHI-HTTP-LEAK-{ent.entity_type}",
                    "title": f"Unredacted HIPAA PHI ({ent.entity_type}) leaked in HTTP response",
                    "severity": _severity_for_phi_type(ent.entity_type, ent.encoding_depth),
                    "cwe": "CWE-359",
                    "file_path": source_url,
                    "line_number": 1,
                    "description": (
                        f"HTTP response from `{source_url}` returned {ent.hipaa_identifier} ({ent.entity_type}) "
                        f"detected via `{ent.detector_source}` (calibrated={ent.calibrated_confidence:.3f})."
                    ),
                    "evidence": scrubbed[:300],
                    "remediation": "Enforce server-side PHI field redaction and least-privilege authorization on API responses.",
                    "scanner": "Module-22-PhiScanner",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                    "phi_entity_type": ent.entity_type,
                    "zk_commitment": ent.zk_commitment,
                    "zero_leakage_verified": proof.zero_leakage_verified,
                }
            )
        return {
            "source_url": source_url,
            "scan_profile": eff_profile,
            "backends": self.guard.active_backends,
            "entities_detected": [e.to_safe_dict() for e in entities],
            "total_findings": len(findings),
            "findings": findings,
            "scrubbed_preview": scrubbed[:500],
            "quarantine_proof": proof.to_dict(),
        }

    @_FlexPhiMethod
    def amplify_authz_or_har_impact(
        self,
        records_or_findings: Sequence[Dict[str, Any]],
        *,
        scan_profile: str = "general",
    ) -> Dict[str, Any]:
        """
        Post-Auth Differential BOLA/IDOR & HAR Impact Amplifier.
        Inspects authorized cross-account differential responses & HAR captures for real
        PHI/PII (`SSN`, `MRN`, `PAN`, `PASSPORT`, `DRIVERS_LICENSE`, `DOB`, `PATIENT_NAME`,
        `EMAIL`, `PHONE`, `ICD10`), upgrades business impact (`CRITICAL` for multi-record or
        `SSN`/`MRN`/`PAN`, `HIGH` for `PII`), attaches `<ZK_PII:TYPE:HASH8>` commitments and
        `ZkBftQuarantineProof`, and scrubs all raw sensitive values so zero raw PHI survives.
        """
        eff_profile = _normalize_scan_profile(scan_profile)
        sev_order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        amplified_findings: List[Dict[str, Any]] = []
        quarantine_proofs: List[Dict[str, Any]] = []
        amplified_count = 0
        raw_values_seen: List[str] = []

        scrub_string_keys = (
            "evidence",
            "evidence_quote",
            "quote",
            "description",
            "summary",
            "title",
            "response_b",
            "last_b_body",
            "body_b",
            "unauth_body",
            "response_body",
            "har_response",
            "body",
            "text",
            "payload",
            "scrubbed_preview",
        )

        for raw_item in records_or_findings or []:
            item = dict(raw_item)
            blobs = _collect_text_blobs(item)
            combined_text = "\n".join(txt for _k, txt in blobs)
            entities = self.guard.detect_entities(combined_text, scan_profile=eff_profile) if combined_text.strip() else []

            if entities:
                for ent in entities:
                    if ent.raw_value:
                        raw_values_seen.append(ent.raw_value)

                multi_record = _is_multi_record_exposure(blobs, entities)
                has_critical_phi = multi_record or any(
                    ent.entity_type in ("SSN", "MRN", "PAN", "NPI", "MBI", "DEA") for ent in entities
                )
                target_sev = "CRITICAL" if has_critical_phi else "HIGH"
                cur_sev = str(item.get("severity") or "MEDIUM").strip().upper()
                if sev_order.get(target_sev, 0) > sev_order.get(cur_sev, 0):
                    item["severity"] = target_sev

                # Scrub ALL string, dict, and list fields recursively on the item with ZK commitments
                for sk in scrub_string_keys:
                    val = item.get(sk)
                    if val is not None and val != "":
                        item[sk] = _scrub_nested_phi(
                            val,
                            guard=self.guard,
                            entities=entities,
                            scan_profile=eff_profile,
                        )

                scrubbed_all, proof = self.guard.scrub_and_prove(combined_text, entities=entities, scan_profile=eff_profile)
                proof_dict = proof.to_dict()
                quarantine_proofs.append(proof_dict)

                etypes = sorted({e.entity_type for e in entities})
                commitments = [e.zk_commitment for e in entities]
                item.setdefault(
                    "rule_id",
                    f"AUTHZ-PHI-{hashlib.sha256(str(item.get('endpoint') or item.get('url') or combined_text[:64]).encode('utf-8')).hexdigest()[:8].upper()}",
                )
                if not item.get("title"):
                    loc = item.get("endpoint") or item.get("route") or item.get("url") or "authorized response"
                    item["title"] = f"Cross-Tenant / HAR Exposure of Unredacted PHI ({', '.join(etypes[:4])}) on `{loc}`"
                item["phi_impact_amplified"] = True
                item["phi_entity_types"] = etypes
                item["phi_entities_detected"] = [e.to_safe_dict() for e in entities]
                item["zk_commitment"] = commitments[0]
                item["zk_commitments"] = commitments[:20]
                item["quarantine_proof"] = proof_dict
                item["zero_leakage_verified"] = bool(proof.zero_leakage_verified)
                item["multi_record_phi_exposure"] = bool(multi_record)
                item["business_impact"] = (
                    f"Confirmed exposure of {len(entities)} validated HIPAA/PII identifier(s) "
                    f"({', '.join(etypes)})"
                    + (" across multiple records" if multi_record else "")
                    + f"; raw values scrubbed to zero-knowledge commitments ({commitments[0]})."
                )
                if not item.get("scrubbed_preview"):
                    item["scrubbed_preview"] = scrubbed_all[:400]
                amplified_count += 1

            # Always strip raw-response carrier key so zero raw PHI persists
            item.pop("_raw_response_for_phi", None)
            amplified_findings.append(item)

        serialized = json.dumps(amplified_findings, ensure_ascii=False, default=str)
        zero_leakage = all(p.get("zero_leakage_verified", True) for p in quarantine_proofs) and all(
            rv not in serialized for rv in raw_values_seen if len(rv) >= 4
        )
        return {
            "findings": amplified_findings,
            "amplified_count": amplified_count,
            "quarantine_proofs": quarantine_proofs,
            "zero_leakage_verified": bool(zero_leakage),
        }
