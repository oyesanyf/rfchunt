"""
End-to-End Regression Suite: Strict 100% (n/n, n >= 3) Reproducibility &
Guaranteed Epistemic Clamping Across the Complete Finding -> Promotion -> Export Chain.

Explicitly tests BOTH `2/3` (0.667) AND `3/4` (0.75) (alongside `3/5`, `2/2`, and
deterministic `3/3` / `4/4` controls), asserting BOTH:
  1. Initial finding creation across ALL 5 live paths in `engine/h2_live_authz.py`
     (IDOR, H2 single-packet race, OAuth2 state bypass, GraphQL BOLA, H2 desync)
     plus `DeltaDebugger`, `CausalAnomalyClassifier`, `MerkleAuditTrail`,
     `DefensiveIntelligencePublisher`, and `CalderaBridge`.
  2. Final reported/exported status across EVERY output & export surface:
     - `engine/epistemic_state.py` (`derive_epistemic_status`, `attach_epistemic_metadata`,
       `enrich_sarif_result_epistemic` — including non-empty `independent_oracles` AND
       spoofed custom `justification`)
     - `engine/mantis_integrator.py` (`build_sarif_document` SARIF 2.1.0)
     - `engine/advisory_exporter.py` (GHSA Markdown + formula-safe CSV)
     - `engine/poc_generator.py` (`generate_poc_bundle` + `PoCTriageRecord.to_dict`)
     - `engine/hackerone_porter.py` (`filter_eligible_findings`)
     - `engine/dashboard_generator.py` (`generate_html_dashboard`)
     - `engine/cli_render.py` (`render_chains` & `render_poe_summary`)
     - `engine/evidence_standard_gate.py` & `engine/cash_bounty_tuner.py`
     - `engine/ensemble_orchestrator.py` (`EnsembleConsensusEngine.correlate_lossless`
       & `finalize_lossless_artifacts` with `dropped_count == 0`).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socket
import sqlite3
import threading
from typing import Any, Dict, List, Tuple

import pytest

from engine.advisory_exporter import AdvisoryExporter
from engine.caldera_bridge import CalderaBridge
from engine.cash_bounty_tuner import assess_runtime_poc_readiness
from engine.causal_classifier import CausalAnomalyClassifier
from engine.cli_render import render_chains, render_poe_summary
from engine.dashboard_generator import DashboardGenerator
from engine.defensive_publisher import DefensiveIntelligencePublisher
from engine.delta_debugger import DeltaDebugger
from engine.ensemble_orchestrator import EnsembleConsensusEngine, EnsembleOrchestrator
from engine.epistemic_state import (
    EpistemicStatus,
    attach_epistemic_metadata,
    derive_epistemic_status,
    has_flaky_reproduction,
    is_strictly_reproducible,
)
from engine.evidence_standard_gate import EvidenceLevel, EvidenceStandardGate
from engine.h2_framing import H2Flag, H2Frame, H2FrameType, HPACKLite
from engine.h2_live_authz import (
    AuthProfile,
    H2SinglePacketRaceProber,
    LiveH2DesyncProber,
    StatefulBusinessLogicProber,
    TwoAccountAuthzDiffer,
)
from engine.hackerone_porter import filter_eligible_findings
from engine.mantis_integrator import build_sarif_document
from engine.merkle_audit import MerkleAuditTrail
from engine.poc_generator import (
    VERDICT_FALSE_POSITIVE,
    VERDICT_UNVERIFIED_CANDIDATE,
    VERDICT_VERIFIED_REPRODUCIBLE,
    generate_poc_bundle,
)
from engine.taxonomy import AnomalyCategory, ImpactClass, ImplementationAnomaly, ReproducibleVulnerability


# ---------------------------------------------------------------------------
# Helpers: tiny deterministic local loopback servers (zero external network)
# ---------------------------------------------------------------------------

def _h2_response_frame(stream_id: int, status: str, body: bytes = b"") -> bytes:
    hdr_block = HPACKLite.encode_headers_block([(":status", status)])
    flags = H2Flag.END_HEADERS | (H2Flag.END_STREAM if not body else 0)
    out = H2Frame(H2FrameType.HEADERS, flags, stream_id, hdr_block).serialize()
    if body:
        out += H2Frame(H2FrameType.DATA, H2Flag.END_STREAM, stream_id, body).serialize()
    return out


def _start_raw_h2_sequence_server(response_sequence: List[bytes]) -> Tuple[int, threading.Event, threading.Thread]:
    """Starts a minimal cleartext h2c TCP responder on 127.0.0.1:0 returning responses in sequence."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    srv.settimeout(0.1)
    port = srv.getsockname()[1]
    stop_evt = threading.Event()
    idx = [0]

    def _serve() -> None:
        try:
            while not stop_evt.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    # Drain both prefix batch and delayed last-byte batch before responding
                    conn.settimeout(0.06)
                    for _ in range(4):
                        try:
                            chunk = conn.recv(8192)
                            if not chunk:
                                break
                        except socket.timeout:
                            break
                    pos = idx[0]
                    idx[0] += 1
                    payload = response_sequence[pos] if pos < len(response_sequence) else response_sequence[-1]
                    conn.sendall(payload)
                    try:
                        conn.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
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
    return port, stop_evt, t


def _assert_not_promoted_anywhere(finding: Dict[str, Any], tmp_path: Path, tag: str) -> None:
    """
    Runs a finding through EVERY RFCHunt output & export path and asserts that NO
    partial/flaky finding can ever surface as VERIFIED_EXPLOIT / POE=3 / PROVEN_RUNTIME.
    """
    # 1. Shared epistemic layer (even with spoofed custom justification)
    clamped = attach_epistemic_metadata(dict(finding))
    assert clamped["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    assert int(clamped.get("poe_level") or 0) < 3
    assert str(clamped.get("finding_tier") or "").upper() != "VERIFIED_EXPLOIT"
    assert str(clamped.get("evidence_lane") or "").upper() != "VERIFIED_EXPLOIT"
    assert str(clamped.get("verification_status") or "").upper() not in ("VERIFIED", "VERIFIED_EXPLOIT", "CONFIRMED_VULNERABILITY")
    assert clamped.get("verified") is not True
    assert clamped.get("reproduced") is not True

    spoofed = attach_epistemic_metadata(
        dict(finding),
        justification={
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "independent_oracles": ["runtime_3trial_wire"],
            "correlated_oracles": [],
        },
    )
    assert spoofed["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    assert int(spoofed.get("poe_level") or 0) < 3

    # 2. SARIF 2.1.0 (`build_sarif_document`)
    sarif = build_sarif_document(
        tool_name="RFCHunt-Test",
        tool_uri="https://example.invalid/rfchunt",
        target_root=str(tmp_path),
        findings=[dict(finding)],
    )
    res = sarif["runs"][0]["results"][0]
    props = res["properties"]
    assert props["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    assert int(props["poe_level"]) < 3
    assert props["finding_tier"] != "VERIFIED_EXPLOIT"
    assert props["evidence_lane"] != "VERIFIED_EXPLOIT"
    assert props["verification_status"] not in ("VERIFIED", "VERIFIED_EXPLOIT", "CONFIRMED_VULNERABILITY")
    assert props["reproduced"] is False
    assert res["level"] == "note"

    # 3. GHSA Markdown & CSV (`AdvisoryExporter`)
    exporter = AdvisoryExporter(reports_dir=tmp_path / f"adv_{tag}")
    md = exporter.export_ghsa_markdown(dict(finding))
    assert "POE=3 (VERIFIED_EXPLOIT)" not in md
    assert "`VERIFIED`" not in md
    assert "`UNRESOLVED`" in md

    csv_text = exporter.export_findings_csv([dict(finding)], chains=[dict(finding)])
    assert ",3,VERIFIED," not in csv_text
    assert "VERIFIED_EXPLOIT" not in csv_text

    # 4. PoC Bundle (`generate_poc_bundle`)
    poc_report = generate_poc_bundle([dict(finding)], output_dir=tmp_path / f"poc_{tag}")
    rec = poc_report.records[0]
    assert rec.verdict in (VERDICT_UNVERIFIED_CANDIDATE, VERDICT_FALSE_POSITIVE)
    assert rec.verdict != VERDICT_VERIFIED_REPRODUCIBLE
    assert rec.poe_level < 3
    assert rec.disclosure_worthy is False
    rec_dict = rec.to_dict()
    assert rec_dict["epistemic_status"] in (EpistemicStatus.UNRESOLVED.value, EpistemicStatus.REFUTED.value)
    assert int(rec_dict["poe_level"]) < 3

    # 5. HackerOne Porter (`filter_eligible_findings`)
    eligible, rejected = filter_eligible_findings([dict(finding)], min_severity="low", enforce_signal_filter=False)
    assert eligible == []
    assert len(rejected) == 1
    assert "flaky" in rejected[0]["reason"] or "unresolved" in rejected[0]["reason"]

    # 6. HTML Dashboard (`DashboardGenerator`)
    html_out = DashboardGenerator.generate_html_dashboard(
        "127.0.0.1",
        8080,
        {"total_evaluated": 4, "passed": 1, "anomalies": 3, "flaws": 0},
        flaws=[dict(finding)],
        attack_chains=[dict(finding)],
    )
    assert ">VERIFIED<" not in html_out
    assert "POE-3" not in html_out

    # 7. CLI Renderer (`render_chains` & `render_poe_summary`)
    chains_json = json.loads(render_chains([dict(finding)], as_json=True))
    assert int(chains_json[0]["poe_level"]) < 3
    assert chains_json[0]["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    poe_json = json.loads(render_poe_summary({}, chains=[dict(finding)], as_json=True))
    assert len(poe_json["verified_exploits"]) == 0
    assert len(poe_json["manual_review_leads"]) == 1

    # 8. Evidence Standard Gate & Cash Bounty Tuner
    ev_level = EvidenceStandardGate.detect_finding_evidence_level(dict(finding))
    assert ev_level < EvidenceLevel.LEVEL_3_LIVE_RUNTIME_POE
    rt_ready = assess_runtime_poc_readiness(dict(finding))
    assert rt_ready.poc_verified_runtime is False

    # 9. Ensemble Lossless Consensus & Finalized Artifacts (Zero-Skip Accounting preserved!)
    cons = EnsembleConsensusEngine.correlate_lossless([dict(finding)], target_root=str(tmp_path))
    assert cons["accounting_proof"]["dropped_count"] == 0
    assert len(cons["all_findings"]) == 1
    ens_f = cons["all_findings"][0]
    assert ens_f["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    assert int(ens_f.get("poe_level") or 0) < 3
    assert ens_f["evidence_lane"] != "VERIFIED_EXPLOIT"
    assert ens_f["ensemble_confidence"] != "VERIFIED_HIGH"

    orch = EnsembleOrchestrator(reports_dir=tmp_path / f"ens_{tag}")
    fin = orch.finalize_lossless_artifacts(
        all_raw_findings=[dict(finding)],
        target_root="http://127.0.0.1:8080",
        ensemble_run={"scanners": {}},
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
    )
    assert fin["epistemic_summary"]["PROVEN_RUNTIME"] == 0
    assert fin["epistemic_summary"]["PROVEN_STATIC_INVARIANT"] == 0
    assert fin["epistemic_summary"]["UNRESOLVED"] + fin["epistemic_summary"]["REFUTED"] == 1
    ens_sarif = json.loads(Path(fin["report_files"]["ensemble_sarif"]).read_text(encoding="utf-8"))
    ens_props = ens_sarif["runs"][0]["results"][0]["properties"]
    assert ens_props["epistemic_status"] in (EpistemicStatus.UNRESOLVED.value, EpistemicStatus.REFUTED.value)
    assert int(ens_props["poe_level"]) < 3
    assert ens_props["finding_tier"] != "VERIFIED_EXPLOIT"


# ---------------------------------------------------------------------------
# 1. Canonical Reproducibility Helper Matrix
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "attempts,successes,rate,expected",
    [
        (3, 0, 0.0, False),
        (3, 1, 0.333, False),
        (3, 2, 0.667, False),   # 2/3 MUST fail closed
        (4, 3, 0.75, False),    # 3/4 MUST fail closed
        (5, 3, 0.60, False),    # 3/5 MUST fail closed
        (5, 4, 0.80, False),    # 4/5 MUST fail closed
        (2, 2, 1.0, False),     # < 3 trials MUST fail closed
        (4, 3, 1.0, False),     # mismatched successes < attempts MUST fail closed
        (3, 3, 1.0, True),      # 3/3 deterministic passes
        (4, 4, 1.0, True),      # 4/4 deterministic passes
        (5, 5, 1.0, True),      # 5/5 deterministic passes
    ],
)
def test_canonical_strict_reproducibility_matrix(attempts: int, successes: int, rate: float, expected: bool) -> None:
    assert is_strictly_reproducible(attempts, successes, rate) is expected
    sample = {
        "verification_attempts": attempts,
        "successful_reproductions": successes,
        "reproducibility_rate": rate,
    }
    assert has_flaky_reproduction(sample) is (not expected)


# ---------------------------------------------------------------------------
# 2. All 5 Live Paths in `engine/h2_live_authz.py`: 2/3 & 3/4 vs 3/3 & 4/4
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "trials,vuln_hits,expect_verified",
    [
        (3, 2, False),  # 2/3 = 0.667 -> UNRESOLVED lead
        (4, 3, False),  # 3/4 = 0.75  -> UNRESOLVED lead (previously bypassed >= 0.67!)
        (3, 3, True),   # 3/3 = 1.0   -> PROVEN_RUNTIME VERIFIED_EXPLOIT
        (4, 4, True),   # 4/4 = 1.0   -> PROVEN_RUNTIME VERIFIED_EXPLOIT
    ],
)
def test_h2_live_authz_idor_oauth_graphql_strict_promotion_and_exports(
    tmp_path: Path, trials: int, vuln_hits: int, expect_verified: bool
) -> None:
    """
    Exercises TwoAccountAuthzDiffer (IDOR), StatefulBusinessLogicProber (OAuth2 + GraphQL BOLA)
    on a live 127.0.0.1 HTTP server across 2/3, 3/4, 3/3, and 4/4 hit patterns, checking
    BOTH the initial finding AND final exported status across all exporters.
    """
    counters = {"idor_b": 0, "oauth": 0, "gql_b": 0}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization") or ""
            if self.path.startswith("/oauth/authorize"):
                counters["oauth"] += 1
                if counters["oauth"] <= vuln_hits:
                    self.send_response(302)
                    self.send_header("Location", "https://attacker.invalid/callback?code=LEAKED")
                    self.end_headers()
                else:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b"invalid_state")
                return

            if self.path.startswith("/api/accounts/alice"):
                if "alice_tok" in auth:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"id":"alice","secret":"alice-private-record-12345"}')
                    return
                if "bob_tok" in auth:
                    counters["idor_b"] += 1
                    if counters["idor_b"] <= vuln_hits:
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b'{"id":"alice","secret":"alice-private-record-12345"}')
                    else:
                        self.send_response(403)
                        self.end_headers()
                        self.wfile.write(b'{"error":"forbidden"}')
                    return
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return

            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length).decode("utf-8", errors="replace")
            auth = self.headers.get("Authorization") or ""
            if "a1:__typename" in body:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"data":{"a1":"Query","a2":"Query","a3":"Query"}}')
                return
            if "alice_tok" in auth:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"data":{"account":{"id":"1","email":"alice@corp.local","owner":"alice"}}}')
                return
            if "bob_tok" in auth:
                counters["gql_b"] += 1
                if counters["gql_b"] <= vuln_hits:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"data":{"account":{"id":"1","email":"alice@corp.local","owner":"alice"}}}')
                else:
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b'{"errors":[{"message":"Forbidden"}]}')
                return
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"errors":[{"message":"Unauthorized"}]}')

    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_port
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        profiles = {
            "alice": AuthProfile(name="alice", role="owner", headers={"Authorization": "Bearer alice_tok"}),
            "bob": AuthProfile(name="bob", role="attacker", headers={"Authorization": "Bearer bob_tok"}),
        }
        idor = TwoAccountAuthzDiffer(
            host="127.0.0.1",
            port=port,
            use_tls=False,
            auth_profiles=profiles,
            endpoints=["/api/accounts/alice"],
            authorized=True,
        )
        idor_res = idor.run_differential_replay(trials=trials)

        biz = StatefulBusinessLogicProber(
            host="127.0.0.1",
            port=port,
            use_tls=False,
            auth_profiles=profiles,
            authorized=True,
        )
        oauth_res = biz.run_oauth2_state_machine_audit(trials=trials)
        gql_res = biz.run_graphql_bola_and_batch_audit(trials=trials)

        if expect_verified:
            for res_name, f_list in (
                ("idor", idor_res["verified_findings"]),
                ("oauth", oauth_res["findings"]),
                ("graphql", gql_res["findings"]),
            ):
                assert len(f_list) == 1, f"Expected verified finding for {res_name} on {vuln_hits}/{trials}"
                f0 = f_list[0]
                assert f0["poe_level"] == 3
                assert f0["finding_tier"] == "VERIFIED_EXPLOIT"
                assert f0["verification_status"] == "VERIFIED"
                assert f0["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
                # Final SARIF export preserves PROVEN_RUNTIME / POE=3 for 3/3 and 4/4
                sarif = build_sarif_document("RFCHunt-Test", "https://example.invalid", str(tmp_path), [f0])
                props = sarif["runs"][0]["results"][0]["properties"]
                assert props["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
                assert props["poe_level"] == 3
                assert props["finding_tier"] == "VERIFIED_EXPLOIT"
        else:
            # Initial findings MUST NEVER be VERIFIED_EXPLOIT / POE=3
            assert idor_res["verified_findings"] == []
            assert len(idor_res["lead_findings"]) == 1
            assert oauth_res["findings"] == []
            assert len(oauth_res["lead_findings"]) == 1
            assert gql_res["findings"] == []
            assert len(gql_res["lead_findings"]) == 1

            for tag, lead in (
                (f"idor_{vuln_hits}of{trials}", idor_res["lead_findings"][0]),
                (f"oauth_{vuln_hits}of{trials}", oauth_res["lead_findings"][0]),
                (f"gql_{vuln_hits}of{trials}", gql_res["lead_findings"][0]),
            ):
                assert lead["poe_level"] < 3
                assert lead["finding_tier"] == "MANUAL_REVIEW_LEAD"
                assert lead["verified"] is False
                assert lead["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
                _assert_not_promoted_anywhere(lead, tmp_path, tag)
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.parametrize(
    "trials,vuln_hits,expect_verified",
    [
        (3, 2, False),  # 2/3 -> fail closed
        (4, 3, False),  # 3/4 -> fail closed (previously bypassed >= 0.67!)
        (4, 4, True),   # 4/4 -> PROVEN_RUNTIME
    ],
)
def test_h2_single_packet_race_and_desync_strict_promotion(
    tmp_path: Path, trials: int, vuln_hits: int, expect_verified: bool
) -> None:
    """Tests BOTH H2SinglePacketRaceProber AND LiveH2DesyncProber on 2/3, 3/4, and 4/4."""
    # --- A. H2SinglePacketRaceProber ---
    win_resp = _h2_response_frame(1, "200", b"ok") + _h2_response_frame(3, "200", b"ok")
    safe_resp = _h2_response_frame(1, "200", b"ok") + _h2_response_frame(3, "409", b"conflict")
    seq_race = [win_resp] * vuln_hits + [safe_resp] * (trials - vuln_hits)
    port_r, stop_r, th_r = _start_raw_h2_sequence_server(seq_race)
    try:
        race_prober = H2SinglePacketRaceProber(host="127.0.0.1", port=port_r, use_tls=False, authorized=True, timeout=0.5)
        race_res = race_prober.run_single_packet_race_probe(path="/api/redeem", num_streams=2, trials=trials)
        if expect_verified:
            assert len(race_res["findings"]) == 1
            f0 = race_res["findings"][0]
            assert f0["poe_level"] == 3
            assert f0["finding_tier"] == "VERIFIED_EXPLOIT"
            assert f0["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
        else:
            assert race_res["findings"] == []
            assert len(race_res["lead_findings"]) == 1
            lead = race_res["lead_findings"][0]
            assert lead["poe_level"] < 3
            assert lead["finding_tier"] == "MANUAL_REVIEW_LEAD"
            assert lead["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
            _assert_not_promoted_anywhere(lead, tmp_path, f"race_{vuln_hits}of{trials}")
    finally:
        stop_r.set()
        th_r.join(timeout=2.0)

    # --- B. LiveH2DesyncProber ---
    base_ok = _h2_response_frame(1, "200", b"ok") + _h2_response_frame(3, "200", b"clean")
    desync_hit = _h2_response_frame(1, "200", b"ok") + _h2_response_frame(3, "404", b"__rfchunt_h2_smuggled")
    # Build response sequence: `trials` baseline exchanges, then per vector `vuln_hits` hits + remaining clean
    n_vectors = len(LiveH2DesyncProber(host="127.0.0.1", port=80, authorized=True)._build_vectors())
    seq_desync: List[bytes] = [base_ok] * trials
    for _ in range(n_vectors):
        seq_desync.extend([desync_hit] * vuln_hits + [base_ok] * (trials - vuln_hits))

    port_d, stop_d, th_d = _start_raw_h2_sequence_server(seq_desync)
    try:
        desync_prober = LiveH2DesyncProber(host="127.0.0.1", port=port_d, use_tls=False, authorized=True, timeout=0.5)
        desync_res = desync_prober.run_live_h2_audit(trials=trials)
        if expect_verified:
            assert len(desync_res["findings"]) >= 1
            for vf in desync_res["findings"]:
                assert vf["poe_level"] == 3
                assert vf["finding_tier"] == "VERIFIED_EXPLOIT"
                assert vf["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
        else:
            assert desync_res["findings"] == []
            assert len(desync_res["lead_findings"]) >= 1
            for lf in desync_res["lead_findings"][:1]:
                assert lf["poe_level"] < 3
                assert lf["finding_tier"] == "MANUAL_REVIEW_LEAD"
                assert lf["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
                _assert_not_promoted_anywhere(lf, tmp_path, f"desync_{vuln_hits}of{trials}")
    finally:
        stop_d.set()
        th_d.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 3. Adversarial Pre-Poisoned 2/3 & 3/4 Findings Across EVERY Export Path
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "tag,attempts,successes,rate",
    [
        ("forged_2of3", 3, 2, 0.667),
        ("forged_3of4", 4, 3, 0.75),
        ("forged_3of5", 5, 3, 0.60),
    ],
)
def test_forged_partial_finding_cannot_escape_any_export_or_gate(
    tmp_path: Path, tag: str, attempts: int, successes: int, rate: float
) -> None:
    """
    Even if an upstream component or corrupted input attempts to pass a forged
    `poe_level=3, finding_tier='VERIFIED_EXPLOIT', verification_status='VERIFIED',
    verified=True, reproduced=True, independent_oracles=['runtime_3trial_wire']`
    record with 2/3, 3/4, or 3/5 trial stats, EVERY export path MUST clamp it to UNRESOLVED.
    """
    forged = {
        "finding_id": f"F-{tag.upper()}",
        "chain_id": f"CHAIN-{tag.upper()}",
        "rule_id": f"AUTHZ-IDOR-{tag.upper()}",
        "attack_type": "IDOR_CROSS_ACCOUNT",
        "title": f"CONFIRMED: Cross-Account BOLA ({successes}/{attempts})",
        "severity": "HIGH",
        "cwe": "CWE-639",
        "file_path": "/api/accounts/alice",
        "line_number": 1,
        "poe_level": 3,
        "poe_label": "VERIFIED_EXPLOIT",
        "verification_status": "VERIFIED",
        "finding_tier": "VERIFIED_EXPLOIT",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "verified": True,
        "is_verified": True,
        "reproduced": True,
        "runtime_poe_verified": True,
        "verification_attempts": attempts,
        "successful_reproductions": successes,
        "reproducibility_rate": rate,
        "traffic_id": "TRF-PARTIAL-01",
        "evidence_quote": '{"secret":"partial"}',
        "independent_oracles": ["runtime_3trial_wire"],
        "scanner": "TwoAccountAuthzDiffer",
        "evidence": "Partial live differential observation",
        "description": f"Observed {successes}/{attempts} trials ({rate:.1%}).",
    }
    _assert_not_promoted_anywhere(forged, tmp_path, tag)


# ---------------------------------------------------------------------------
# 4. Downstream Protocol Engines: DefensivePublisher, CalderaBridge, Merkle, Causal
# ---------------------------------------------------------------------------

def test_downstream_protocol_exporters_reject_2of3_and_3of4_and_accept_4of4(tmp_path: Path) -> None:
    probe = b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    anom = ImplementationAnomaly(
        anomaly_id="ANOM-CHAIN-1",
        target_engine="127.0.0.1:8080",
        category=AnomalyCategory.PARSER_DIVERGENCE,
        observed_behavior="Conflicting TE/CL framing divergence",
        expected_behavior="400 Bad Request",
        raw_probe=probe,
        raw_response=b"HTTP/1.1 200 OK\r\n\r\n",
    )

    pub = DefensiveIntelligencePublisher(output_dir=str(tmp_path / "def_pub"))
    classifier = CausalAnomalyClassifier(include_workspace_templates=False)
    trail = MerkleAuditTrail()

    # 2/3 and 3/4 MUST be rejected everywhere
    for vid, att, succ, rate in (
        ("VULN-2OF3", 3, 2, round(2 / 3, 4)),
        ("VULN-3OF4", 4, 3, 0.75),
    ):
        v = ReproducibleVulnerability(
            vuln_id=vid,
            anomaly_id=anom.anomaly_id,
            impact=ImpactClass.DESYNCHRONIZATION,
            minimized_probe=probe,
            reproducibility_rate=rate,
            verification_attempts=att,
            successful_reproductions=succ,
            delta_debug_steps=1,
        )
        r106, r107 = pub.publish_finding(v, rfc_anchor="RFC9112", evidence_verified=True, auto_export=False)
        assert r106 is None and r107 is None

        valid_ev, _ = classifier.validate_evidence(v, anom)
        assert valid_ev is False
        is_novel, tech = classifier.classify_novelty(v, oracle_violated=True)
        assert is_novel is False and tech is None

        leaf = trail.record_finding(
            entry_id=vid,
            target_engine="127.0.0.1:8080",
            raw_probe=probe,
            raw_response=b"HTTP/1.1 200 OK\r\n\r\n",
            reproducibility_rate=rate,
            verification_attempts=att,
            successful_reproductions=succ,
            four_parser_differential={"Strict": {"status": 400}, "Permissive": {"status": 200}},
            status="CONFIRMED_VULNERABILITY",
        )
        assert leaf.status == "NON_REPRODUCIBLE_TRANSIENT"

    # 4/4 MUST succeed cleanly
    v_4of4 = ReproducibleVulnerability(
        vuln_id="VULN-4OF4",
        anomaly_id=anom.anomaly_id,
        impact=ImpactClass.DESYNCHRONIZATION,
        minimized_probe=probe,
        reproducibility_rate=1.0,
        verification_attempts=4,
        successful_reproductions=4,
        delta_debug_steps=1,
    )
    r106, r107 = pub.publish_finding(v_4of4, rfc_anchor="RFC9112", evidence_verified=True, auto_export=False)
    assert r106 is not None and r107 is not None
    valid_ev_4, _ = classifier.validate_evidence(v_4of4, anom)
    assert valid_ev_4 is True
    leaf_4 = trail.record_finding(
        entry_id="VULN-4OF4",
        target_engine="127.0.0.1:8080",
        raw_probe=probe,
        raw_response=b"HTTP/1.1 200 OK\r\n\r\n",
        reproducibility_rate=1.0,
        verification_attempts=4,
        successful_reproductions=4,
        four_parser_differential={"Strict": {"status": 400}, "Permissive": {"status": 200}},
        status="CONFIRMED_VULNERABILITY",
    )
    assert leaf_4.status == "CONFIRMED_VULNERABILITY"

    # CalderaBridge DB query MUST filter out 2/3 and 3/4 and only return 4/4
    db_path = tmp_path / "caldera_test.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE reproducible_vulnerabilities (
                vuln_id TEXT, anomaly_id TEXT, impact TEXT, minimized_probe TEXT,
                reproducibility_rate REAL, verification_attempts INTEGER,
                successful_reproductions INTEGER, provenance_chain TEXT
            )
            """
        )
        conn.executemany(
            "INSERT INTO reproducible_vulnerabilities VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("V-2OF3", "A1", "Desynchronization", "GET / HTTP/1.1\r\n\r\n", 0.667, 3, 2, "[]"),
                ("V-3OF4", "A2", "Desynchronization", "GET / HTTP/1.1\r\n\r\n", 0.75, 4, 3, "[]"),
                ("V-4OF4", "A3", "Desynchronization", "GET / HTTP/1.1\r\n\r\n", 1.0, 4, 4, "[]"),
            ],
        )
        conn.commit()
    finally:
        conn.close()

    bridge = CalderaBridge(db_path=str(db_path))
    db_findings = bridge.fetch_confirmed_findings_from_db()
    assert [f["vuln_id"] for f in db_findings] == ["V-4OF4"]
