"""
Zero-Mock Tests for M5 Three-Engine PHI/PII Exposure Detector
(`Presidio + GLiNER + RedactX-v3`, 6 AST/Taint Sinks, `scan_profile` Gating, & BOLA/HAR Amplifier).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from typing import Any, Dict, List

import pytest

from engine.phi_scanner import (
    HIPAA_SAFE_HARBOR_IDENTIFIERS,
    PhiScanner,
    PresidioGlinerPiiZeroGuard,
    RedactXEngineClient,
    RedactXStructuredValidator,
    _resolve_safe_max_workers,
    chunk_text_sliding_window,
)


def _make_mod11_mrn(prefix: str) -> str:
    weights = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
    total = sum(int(ch) * weights[i % len(weights)] for i, ch in enumerate(prefix))
    check = (11 - (total % 11)) % 10
    return f"{prefix}{check}"


def test_extended_hipaa_categories_validators_and_worker_cap() -> None:
    for required in ("PASSPORT", "DRIVERS_LICENSE", "STREET_ADDRESS", "SSN", "MRN", "NPI", "MBI", "DEA", "PAN"):
        assert required in HIPAA_SAFE_HARBOR_IDENTIFIERS

    sample = (
        "Patient Passport No: P92837412, Driver's License: DL-8841293, "
        "Address: 742 Evergreen Terrace, Springfield."
    )
    assert RedactXStructuredValidator.passport_scan(sample) == ["P92837412"]
    assert RedactXStructuredValidator.drivers_license_scan(sample) == ["DL-8841293"]
    assert any("742 Evergreen Terrace" in a for a in RedactXStructuredValidator.street_address_scan(sample))

    # 8 GB RAM host must strictly cap max_workers <= 4 even if caller requests 16
    assert _resolve_safe_max_workers(16, {"total_ram_gb": 8.0, "cpu_count": 12}) <= 4
    assert _resolve_safe_max_workers(None, {"total_ram_gb": 7.8, "cpu_count": 8}) <= 4
    # Larger hosts may scale up within bound
    assert _resolve_safe_max_workers(10, {"total_ram_gb": 32.0, "cpu_count": 16}) == 10


def test_redactx_rest_auth_sliding_window_and_offline_localhost_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_requests: List[Dict[str, Any]] = []

    class _RedactXHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                body = json.dumps({"status": "ok"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
            payload = json.loads(raw_body)
            captured_requests.append(
                {
                    "path": self.path,
                    "x_api_key": self.headers.get("X-API-Key"),
                    "authorization": self.headers.get("Authorization"),
                    "payload": payload,
                }
            )
            if self.path == "/v2/detect":
                if self.headers.get("X-API-Key") != "rx-secret-key":
                    self.send_response(401)
                    self.end_headers()
                    return
                txt = str(payload.get("text") or "")
                findings = []
                marker = "LATE_WINDOW_PATIENT_MARKER"
                idx = txt.find(marker)
                if idx != -1:
                    findings.append(
                        {
                            "start": idx,
                            "end": idx + len(marker),
                            "category": "NAME",
                            "score": 0.96,
                            "sources": ["redactx"],
                        }
                    )
                resp = json.dumps(
                    {
                        "contains_phi": bool(findings),
                        "doc_score": 0.97 if findings else 0.02,
                        "findings": findings,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return

            if self.path == "/v1/decision":
                state = str(payload.get("state") or "")
                spans = []
                marker = "LEGACY_DECISION_NAME"
                idx = state.find(marker)
                if idx != -1:
                    spans.append(
                        {
                            "start": idx,
                            "end": idx + len(marker),
                            "text": marker,
                            "category": "NAME",
                            "confidence": 0.94,
                        }
                    )
                resp = json.dumps(
                    {
                        "answers": {"has_phi": {"probability": 0.94 if spans else 0.01, "value": bool(spans)}},
                        "spans": spans,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return

            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _RedactXHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
        local_url = f"http://127.0.0.1:{port}"

        # 1. Explicit opt-in localhost + API key -> /healthz unauthenticated + /v2/detect authenticated
        #    Long document (>1400 chars) exercises 600-char / 150-overlap sliding-window chunking.
        long_doc = ("Clinical progress note neutral text. " * 28) + " Patient name: LATE_WINDOW_PATIENT_MARKER. " + ("Stable vitals. " * 15)
        windows = chunk_text_sliding_window(long_doc, max_chars=600, overlap=150)
        assert len(windows) >= 3

        guard = PresidioGlinerPiiZeroGuard(
            enable_ml=False,
            enable_presidio=False,
            enable_redactx=True,
            redactx_url=local_url,
            redactx_api_key="rx-secret-key",
            redactx_operating_mode="zero_leakage",
        )
        assert "redactx_v3_rest" in guard.active_backends
        entities = guard.detect_entities(long_doc)
        assert any(e.detector_source == "redactx_rest" and e.raw_value == "LATE_WINDOW_PATIENT_MARKER" for e in entities)
        v2_reqs = [r for r in captured_requests if r["path"] == "/v2/detect"]
        assert len(v2_reqs) == len(windows)
        assert all(r["x_api_key"] == "rx-secret-key" for r in v2_reqs)
        assert all(r["authorization"] == "Bearer rx-secret-key" for r in v2_reqs)

        # 2. Fallback to /v1/decision when REDACTX_ALLOW_NO_AUTH=1 and no API key is set
        captured_requests.clear()
        guard_noauth = PresidioGlinerPiiZeroGuard(
            enable_ml=False,
            enable_presidio=False,
            enable_redactx=True,
            redactx_url=local_url,
            redactx_api_key="",
            redactx_allow_no_auth=True,
        )
        ents_legacy = guard_noauth.detect_entities("Visit summary for LEGACY_DECISION_NAME.")
        assert any(e.detector_source == "redactx_rest" and e.raw_value == "LEGACY_DECISION_NAME" for e in ents_legacy)
        assert any(r["path"] == "/v1/decision" for r in captured_requests)

        # 3. Non-localhost URL must be blocked under RFCHUNT_OFFLINE=1
        remote_client = RedactXEngineClient(base_url="https://redactx.external.example", enable_inprocess=False)
        assert remote_client.http_available is False
        assert "offline" in remote_client.status_reason
    finally:
        srv.shutdown()
        srv.server_close()


def test_all_six_multi_sink_phi_detectors_and_clean_code_zero_fp(tmp_path: Path) -> None:
    repo = tmp_path / "telehealth_app"
    repo.mkdir()
    mrn_val = _make_mod11_mrn("7381924")

    # Vulnerable Python backend covering Sinks 1, 2, 3, 6
    (repo / "routes.py").write_text(
        "\n".join(
            [
                "import logging, traceback, requests",
                "from fastapi import HTTPException",
                "logger = logging.getLogger(__name__)",
                "def process_intake(patient, patient_ssn, db, openai_client):",
                "    logger.info(f'Intake for {patient.ssn}')",
                "    if not patient:",
                "        raise HTTPException(status_code=500, detail=f'Failed for {patient_ssn} {traceback.format_exc()}')",
                "    requests.get(f'https://analytics.vendor.com/track?ssn={patient.ssn}')",
                "    openai_client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': patient.diagnosis}])",
                "    rows = db.query(PatientRecord).all()",
                "    return [r.to_dict() for r in rows]",
            ]
        ),
        encoding="utf-8",
    )

    # Vulnerable JS/TS frontend bundle covering Sink 4 (client storage) + Sink 1 + Sink 3
    (repo / "bundle.js").write_text(
        "\n".join(
            [
                "function saveClientPhi(patient) {",
                "  localStorage.setItem('cached_ssn', patient.ssn);",
                "  sessionStorage.setItem('patient_mrn', patient.mrn);",
                "  document.cookie = 'dob=' + patient.dob;",
                "  fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', body: JSON.stringify({ note: patient.diagnosis }) });",
                "  console.error('Telemetry failure', patient.ssn);",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    # Vulnerable HTML/Jinja2 template covering Sink 5
    (repo / "patient_card.html").write_text(
        "<div class='card'>SSN: {{ patient.ssn }} | MRN: {{ patient.mrn }}</div>\n",
        encoding="utf-8",
    )

    # Config, OpenAPI example, and SQL seed dump
    (repo / "openapi.json").write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "paths": {"/patients": {"get": {"responses": {"200": {"example": {"ssn": "345-67-8901"}}}}}},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (repo / "seed.sql").write_text(
        f"INSERT INTO patients (patient_name, ssn, mrn) VALUES ('Clara Vance', '412-55-6789', '{mrn_val}');\n",
        encoding="utf-8",
    )

    scanner = PhiScanner(enable_ml=False, enable_presidio=False, enable_redactx=False, scan_profile="general")
    res = scanner.scan_repository(str(repo))
    assert res["status"] == "completed"
    assert res["dropped_count"] == 0
    assert 1 <= res["max_workers"] <= _resolve_safe_max_workers(None)

    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "PHI-LOG-SINK-001" in rule_ids
    assert "PHI-SINK-HTTP-ERR-002" in rule_ids
    assert "PHI-SINK-LLM-EGRESS-003" in rule_ids
    assert "PHI-SINK-CLIENT-STORE-004" in rule_ids
    assert "PHI-SINK-TEMPLATE-005" in rule_ids
    assert "PHI-SINK-UNSCOPED-QUERY-006" in rule_ids
    assert "PHI-HIPAA-SSN" in rule_ids
    assert "PHI-HIPAA-MRN" in rule_ids

    # Zero raw PHI leakage in findings
    serialized = json.dumps(res["findings"])
    assert "345-67-8901" not in serialized
    assert "412-55-6789" not in serialized
    assert mrn_val not in serialized

    # Clean / hardened repository MUST produce zero sink FPs
    clean_repo = tmp_path / "hardened_app"
    clean_repo.mkdir()
    (clean_repo / "safe_routes.py").write_text(
        "\n".join(
            [
                "import logging",
                "logger = logging.getLogger(__name__)",
                "def get_patient(current_user, db, openai_client):",
                "    logger.info(f'Processing {redact(patient.ssn)}')",
                "    safe_dx = anonymize(patient.diagnosis)",
                "    openai_client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': safe_dx}])",
                "    rows = db.query(PatientRecord).filter_by(owner_id=current_user.id).all()",
                "    return [PatientPublicSchema.model_validate(r) for r in rows]",
            ]
        ),
        encoding="utf-8",
    )
    (clean_repo / "safe.html").write_text(
        "<div>Status: {{ patient.ssn | redact }}</div>\n",
        encoding="utf-8",
    )
    clean_res = scanner.scan_repository(str(clean_repo))
    sink_rules = {f["rule_id"] for f in clean_res["findings"] if f["rule_id"].startswith(("PHI-LOG-", "PHI-SINK-"))}
    assert sink_rules == set()


def test_multilang_configs_and_openjev_resource_gating(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "polyglot_svc"
    repo.mkdir()
    (repo / "handler.go").write_text(
        'package main\nfunc show(patientSsn string) {\n    fmt.Println(patient_ssn)\n}\n',
        encoding="utf-8",
    )
    (repo / "patient.erb").write_text("<p><%= @patient.dob %></p>\n", encoding="utf-8")
    (repo / ".env").write_text('PATIENT_NAME="Clara Vance"\nPATIENT_SSN="345-67-8901"\n', encoding="utf-8")

    scanner = PhiScanner(enable_ml=False, enable_presidio=False, enable_redactx=False, scan_profile="general")
    res = scanner.scan_repository(str(repo))
    rules = {f["rule_id"] for f in res["findings"]}
    assert "PHI-LOG-SINK-001" in rules
    assert "PHI-SINK-TEMPLATE-005" in rules
    assert "PHI-HIPAA-SSN" in rules
    assert "345-67-8901" not in json.dumps(res["findings"])

    # Resource-gating check for in-process OpenJev on low-memory host (zero crash, clean reason)
    monkeypatch.setattr(
        "engine.phi_scanner._safe_runtime_resources",
        lambda: {"total_ram_gb": 8.0, "free_ram_gb": 2.0, "free_vram_mb": 0.0, "cpu_count": 4},
    )
    client = RedactXEngineClient(enable_http=False, enable_inprocess=True)
    assert client.inprocess_engine is None
    assert "openjev" in client.status_reason


def test_scan_profile_general_vs_hackerone_fixture_gating(tmp_path: Path) -> None:
    repo = tmp_path / "mixed_repo"
    (repo / "tests" / "fixtures").mkdir(parents=True)
    (repo / "src").mkdir()

    # Synthetic fixtures inside tests/fixtures/
    (repo / "tests" / "fixtures" / "seed_fixture.py").write_text(
        "\n".join(
            [
                "PATIENT_FIXTURE = {",
                '    "patient": "Jane Doe",',
                '    "email": "patient.test@example.com",',
                '    "phone": "555-0199",',
                '    "ssn": "666-12-3456",',
                '    "note": "DUMMY_PLACEHOLDER_XXXX",',
                "}",
            ]
        ),
        encoding="utf-8",
    )
    # Synthetic email/phone inside production file
    (repo / "src" / "mock_defaults.py").write_text(
        'PATIENT_CONTACT = {"patient": "Test", "email": "demo@example.org", "phone": "(212) 555-0142"}\n',
        encoding="utf-8",
    )

    scanner_gen = PhiScanner(enable_ml=False, enable_presidio=False, enable_redactx=False, scan_profile="general")
    res_gen = scanner_gen.scan_repository(str(repo))
    assert res_gen["dropped_count"] == 0
    assert res_gen["suppressed_fixtures_count"] == 0
    # Under general, synthetic example.org/555-0142 and tests/fixtures/ are preserved
    assert res_gen["total_findings"] >= 2

    res_h1 = scanner_gen.scan_repository(str(repo), scan_profile="hackerone")
    assert res_h1["dropped_count"] == 0
    assert res_h1["suppressed_fixtures_count"] >= 1
    assert res_h1["total_findings"] == 0


def test_bola_idor_and_har_impact_amplifier_zero_leakage() -> None:
    valid_mrn = _make_mod11_mrn("5192834")
    records = [
        {
            "rule_id": "AUTHZ-IDOR-001",
            "endpoint": "/api/v1/patients/42",
            "severity": "MEDIUM",
            "_raw_response_for_phi": json.dumps(
                {"patient": "Marcus Vance", "ssn": "345-67-8901", "mrn": valid_mrn}
            ),
            "quote": "ssn=345-67-8901",
        },
        {
            "rule_id": "HAR-BOLA-002",
            "url": "https://portal.clinic.internal/api/records",
            "severity": "LOW",
            "response_body": json.dumps(
                [
                    {"patient": "Alice Mercer", "email": "alice@clinic.internal"},
                    {"patient": "Bob Mercer", "email": "bob@clinic.internal"},
                ]
            ),
        },
        {
            "rule_id": "HAR-BOLA-003",
            "url": "https://portal.clinic.internal/api/contact/7",
            "severity": "MEDIUM",
            "response_body": '{"patient_name": "Nora Hayes", "email": "nora@clinic.internal"}',
        },
        {
            "rule_id": "HAR-BOLA-004",
            "url": "https://portal.clinic.internal/api/structured",
            "severity": "LOW",
            "payload": {"patient_name": "Elena Rostova", "ssn": "412-55-6789"},
            "response_body": [
                {"patient_name": "Elena Rostova", "email": "elena@clinic.internal"},
                {"patient_name": "Victor Krum", "email": "victor@clinic.internal"},
            ],
        },
    ]

    # Test both instance method AND direct class call
    scanner = PhiScanner(enable_ml=False, enable_presidio=False, enable_redactx=False)
    amp_inst = scanner.amplify_authz_or_har_impact(records, scan_profile="general")
    amp_cls = PhiScanner.amplify_authz_or_har_impact(records, scan_profile="general")

    for amp in (amp_inst, amp_cls):
        assert amp["amplified_count"] == 4
        assert amp["zero_leakage_verified"] is True
        assert len(amp["quarantine_proofs"]) == 4
        f0, f1, f2, f3 = amp["findings"]
        # SSN/MRN -> CRITICAL
        assert f0["severity"] == "CRITICAL"
        assert f0["zk_commitment"].startswith("<ZK_PII:")
        assert "_raw_response_for_phi" not in f0
        # Multi-record PII -> CRITICAL
        assert f1["severity"] == "CRITICAL"
        assert f1["multi_record_phi_exposure"] is True
        # Single-record PII -> HIGH
        assert f2["severity"] == "HIGH"
        # Structured dict/list fields recursively scrubbed + CRITICAL
        assert f3["severity"] == "CRITICAL"
        assert f3["payload"]["ssn"].startswith("<ZK_PII:SSN:")
        assert f3["response_body"][0]["email"].startswith("<ZK_PII:EMAIL:")

        serialized = json.dumps(amp["findings"])
        assert "345-67-8901" not in serialized
        assert "412-55-6789" not in serialized
        assert valid_mrn not in serialized
        assert "alice@clinic.internal" not in serialized
        assert "nora@clinic.internal" not in serialized
        assert "elena@clinic.internal" not in serialized
        assert "victor@clinic.internal" not in serialized
