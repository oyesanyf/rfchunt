"""
Regression Suite for Gate 5: RFC/ABNF Parser-Lenience vs. Exploitable Downstream Sink
(`tests/test_parser_spec_vs_sink_gate.py`)
=====================================================================================

Empirically calibrated against HackerOne Ruby #4246031 (`URI.parse` / `URI::MailTo`
preserving raw CR/LF and control characters):
  1. Exact `#4246031` regression (`to_mailtext` zero capability delta + isolated REPL stdout)
     -> `NO_CAPABILITY_DELTA_BY_DESIGN`, routed to `GITHUB_HARDENING_PR` (`informative_prevented`),
     NEVER `SUBMIT_NEXT_SLOT` or `HIGH_ACCURACY_VERIFIED`, zero findings dropped (`dropped_count == 0`).
  2. Standalone `URI.parse("http:foo?a=\r\n")` / URN `?` RFC 3986 deviation without a concrete
     downstream sink -> `SPEC_DEVIATION_NO_DOWNSTREAM_SINK` -> `HARDENING_OR_NON_BOUNDARY` -> `GITHUB_HARDENING_PR`.
  3. Downstream transport layer mitigates CR/LF (`Net::HTTP` / `Net::SMTP`) -> Z3 Dolev-Yao
     `DY_BLOCKED_BY_LAYER` -> `epistemic_status == "REFUTED"`, `REFUTED_INACCURATE`, `HOLD_DO_NOT_SUBMIT`.
  4. Positive control: concrete unescaped downstream sink + strict capability delta + live 3/3
     wire PoE -> `EXPLOITABLE_DOWNSTREAM_SINK_VERIFIED` -> `HIGH_ACCURACY_VERIFIED`.
  5. Negative guard: live HTTP reverse-proxy / server request-smuggling boundary (e.g.
     `HTTPProxyServer` / `oAuthProxy` / `trustedOrigins`) is NEVER falsely suppressed (`NOT_APPLICABLE`).
  6. Z3 `parser_downstream_sink_reachability` formal oracle + lossless SARIF 2.1.0 export.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess

from engine.cash_bounty_tuner import score_finding_cash_ev
from engine.ensemble_orchestrator import EnsembleOrchestrator
from engine.epistemic_state import EpistemicStatus
from engine.evidence_standard_gate import EvidenceStandardGate
from engine.formal_verifier import find_lean4_binary
from engine.parser_sink_gate import (
    ParserSpecVsSinkGate,
    VERDICT_DOWNSTREAM_MITIGATED,
    VERDICT_EXPLOITABLE_SINK,
    VERDICT_NOT_APPLICABLE,
    VERDICT_NO_CAPABILITY_DELTA,
    VERDICT_SPEC_NO_SINK,
)
from engine.proof_oracle_suite import (
    ProofOracleSuite,
    STATUS_DY_BLOCKED_BY_LAYER,
    STATUS_NON_INTERFERING,
    STATUS_SAT_WITNESS,
)
from engine.scan_accuracy_gate import (
    ScanAccuracyGate,
    TIER_HARDENING_OR_NON_BOUNDARY,
    TIER_HIGH_ACCURACY_VERIFIED,
    TIER_REFUTED_INACCURATE,
)
from engine.stride_engine import DynamicStrideThreatEngine


RUBY_PROGRAM_META = {
    "handle": "ruby",
    "name": "Ruby",
    "offers_bounties": True,
    "min_bounty_usd": 500.0,
    "avg_bounty_low_usd": 500.0,
    "avg_bounty_high_usd": 1500.0,
    "resolved_count": 120,
}


def test_ruby_4246031_mailto_to_mailtext_blocked_as_zero_capability_delta(tmp_path: Path) -> None:
    """
    Exact regression for HackerOne Ruby #4246031: even if an isolated Ruby REPL script
    produces stdout showing `\r\n` inside `to_mailtext`, Gate 5 detects zero capability
    delta over RFC 6068 `&name=value` headers and routes to `GITHUB_HARDENING_PR`.
    """
    finding = {
        "rule_id": "RFC3986-MAILTO-CRLF-001",
        "title": "RFC 3986 / RFC 6068 Opaque URI and URI::MailTo Validation Bypass Preserves Raw CR/LF and Control Characters in URI.parse",
        "severity": "HIGH",
        "cwe": "CWE-93",
        "file_path": "lib/uri/mailto.rb",
        "line_number": 148,
        "description": (
            "URI.parse preserves raw CR/LF inside opaque mailto URIs and URI::MailTo#to_mailtext "
            "outputs injected headers without stripping raw newlines."
        ),
        # Deliberately attach REPL stdout & optimistic PoE=3 to prove isolated parser output
        # cannot masquerade as downstream sink exploitation!
        "poe_level": 3,
        "epistemic_status": "PROVEN_RUNTIME",
        "runtime_poe_verified": True,
        "verification_attempts": 3,
        "successful_reproductions": 3,
        "reproducibility_rate": 1.0,
        "poc_output": "To: user@example.com\nSubject: hi\r\nBcc: evil@example.com\n\n",
    }

    ps = ParserSpecVsSinkGate.evaluate(finding, RUBY_PROGRAM_META)
    assert ps.verdict == VERDICT_NO_CAPABILITY_DELTA
    assert ps.is_bounty_eligible is False
    assert ps.grants_capability_beyond_api_design is False
    assert ps.recommended_route == "GITHUB_HARDENING_PR"
    assert ps.target_ticket_state == "informative_prevented"

    # STRIDE boundary verdict must route away from HackerOne bounty
    st = DynamicStrideThreatEngine.evaluate_finding_against_threat_model(finding)
    assert st.verdict == "DOCUMENTED_AS_DESIGNED"
    assert st.crosses_trust_boundary is False
    assert st.recommended_channel == "github_hardening_pr"

    # EvidenceStandardGate must NOT treat REPL stdout as bounty-eligible Level 3 sink proof
    ev = EvidenceStandardGate.evaluate(finding, RUBY_PROGRAM_META)
    assert ev.is_eligible is False
    assert ev.recommended_route == "GITHUB_HARDENING_PR"

    # ScanAccuracyGate must classify as HARDENING_OR_NON_BOUNDARY (lossless)
    acc = ScanAccuracyGate.apply_to_findings([finding], program_meta=RUBY_PROGRAM_META)
    assert acc["summary"]["dropped_count"] == 0
    assert acc["summary"]["parser_spec_hardening_count"] == 1
    out_f = acc["findings"][0]
    assert out_f["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert out_f["scan_accuracy_gate"]["recommended_action"] == "github_hardening_pr"
    assert out_f["parser_sink_verdict"]["verdict"] == VERDICT_NO_CAPABILITY_DELTA

    # CashBountyTuner must route to GITHUB_HARDENING_PR / informative_prevented
    cash = score_finding_cash_ev(finding, program_meta=RUBY_PROGRAM_META, dry_run=True, allow_network_dup_check=False)
    assert cash.recommended_route == "GITHUB_HARDENING_PR"
    assert cash.target_ticket_state == "informative_prevented"
    assert cash.p_valid <= 0.02

    # Create realistic Ruby file so ClaimPreconditionVerifier checks pass file_exists/line_in_bounds/code
    mailto_file = tmp_path / "lib" / "uri" / "mailto.rb"
    mailto_file.parent.mkdir(parents=True, exist_ok=True)
    lines = ["module URI\n", "  class MailTo < Generic\n"] + ["    def noop; end\n"] * 144 + [
        "    def initialize(*arg)\n",
        "      to, header = @opaque.split('?', 2)\n",
        "      unless /\\A(?:[^@,;]+@[^@,;]+(?:\\z|[,;]))*\\z/ =~ to\n",
        "        raise InvalidComponentError\n",
        "      end\n",
        "    end\n",
        "    def to_mailtext\n",
        "      \"To: #{@to}\\n\"\n",
        "    end\n",
        "  end\n",
        "end\n",
    ]
    mailto_file.write_text("".join(lines), encoding="utf-8")

    # Lossless EnsembleOrchestrator + SARIF 2.1.0 must preserve finding (dropped_count == 0)
    # In `general` profile, Gate 5 parser-lenience demotion is skipped completely.
    orch_gen = EnsembleOrchestrator(reports_dir=str(tmp_path / "reports_general"))
    fin_gen = orch_gen.finalize_lossless_artifacts(
        all_raw_findings=[dict(finding)],
        target_root=str(tmp_path),
        ensemble_run={"scanners": {}, "planner": {"target_root": str(tmp_path), "total_files_discovered": 1}},
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        scan_profile="general",
    )
    assert fin_gen["accounting_proof"]["dropped_count"] == 0
    assert fin_gen["scan_accuracy_summary"]["scan_profile"] == "general"
    assert fin_gen["scan_accuracy_summary"]["hackerone_gates_applied"] is False
    assert "parser_sink_verdict" not in fin_gen["all_findings"][0]
    sarif_gen = json.loads(Path(fin_gen["report_files"]["ensemble_sarif"]).read_text(encoding="utf-8"))
    assert sarif_gen["runs"][0]["results"][0]["level"] != "note"

    # In explicit `hackerone` profile with program_meta, Gate 5 annotates SARIF level as "note" with parser_sink_verdict
    orch = EnsembleOrchestrator(reports_dir=str(tmp_path / "reports"))
    fin = orch.finalize_lossless_artifacts(
        all_raw_findings=[dict(finding)],
        target_root=str(tmp_path),
        ensemble_run={"scanners": {}, "planner": {"target_root": str(tmp_path), "total_files_discovered": 1}},
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        scan_profile="hackerone",
        program_meta=RUBY_PROGRAM_META,
    )
    assert fin["accounting_proof"]["dropped_count"] == 0
    assert fin["scan_accuracy_summary"]["scan_profile"] == "hackerone"
    assert fin["scan_accuracy_summary"]["hackerone_gates_applied"] is True
    assert len(fin["all_findings"]) == 1
    sarif_doc = json.loads(Path(fin["report_files"]["ensemble_sarif"]).read_text(encoding="utf-8"))
    sarif_res = sarif_doc["runs"][0]["results"][0]
    assert sarif_res["level"] == "note"
    assert sarif_res["properties"]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert sarif_res["properties"]["parser_sink_verdict"]["verdict"] == VERDICT_NO_CAPABILITY_DELTA


def test_standalone_opaque_uri_rfc3986_deviation_without_sink_routes_to_hardening_pr() -> None:
    finding = {
        "rule_id": "RFC3986-OPAQUE-CTL-002",
        "title": "RFC 3986 Opaque URI (`http:foo?a=1\\r\\n`) Preserves Raw Control Characters in URI.parse",
        "severity": "MEDIUM",
        "cwe": "CWE-20",
        "file_path": "lib/uri/rfc3986_parser.rb",
        "line_number": 50,
        "description": (
            "URI::RFC3986_Parser query regex `[^#]*+` permits raw CR/LF inside opaque URIs and URNs with `?`. "
            "A downstream application could theoretically suffer injection if it passes opaque output unescaped."
        ),
        "poe_level": 2,
        "poc_output": 'opaque => "foo?a=1\\r\\nX-Test: 1"',
    }

    ps = ParserSpecVsSinkGate.evaluate(finding, RUBY_PROGRAM_META)
    assert ps.verdict == VERDICT_SPEC_NO_SINK
    assert ps.is_bounty_eligible is False
    assert ps.grants_capability_beyond_api_design is True
    assert ps.has_verified_downstream_sink is False
    assert ps.recommended_route == "GITHUB_HARDENING_PR"
    assert ps.target_ticket_state == "hardening_pr_only"

    acc = ScanAccuracyGate.evaluate_finding(finding, program_meta=RUBY_PROGRAM_META)
    assert acc["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert acc["scan_accuracy_gate"]["recommended_action"] == "github_hardening_pr"

    cash = score_finding_cash_ev(finding, program_meta=RUBY_PROGRAM_META, dry_run=True, allow_network_dup_check=False)
    assert cash.recommended_route == "GITHUB_HARDENING_PR"
    assert cash.target_ticket_state == "hardening_pr_only"


def test_downstream_sink_sanitizes_ctl_triggers_z3_dy_blocked_refutation() -> None:
    finding = {
        "rule_id": "RFC3986-NETHTTP-003",
        "title": "URI.parse Raw CR/LF Passed to Net::HTTP Header Writer",
        "severity": "HIGH",
        "cwe": "CWE-113",
        "file_path": "lib/uri/rfc3986_parser.rb",
        "line_number": 50,
        "description": (
            "URI.parse retains raw CR/LF in query string, though Net::HTTP already rejects raw CRLF in header values."
        ),
        "downstream_sink_sanitizes_ctl": True,
    }

    ps = ParserSpecVsSinkGate.evaluate(finding, RUBY_PROGRAM_META)
    assert ps.verdict == VERDICT_DOWNSTREAM_MITIGATED
    assert ps.is_bounty_eligible is False

    acc = ScanAccuracyGate.evaluate_finding(finding, program_meta=RUBY_PROGRAM_META)
    assert acc["epistemic_status"] == EpistemicStatus.REFUTED.value
    assert acc["accuracy_tier"] == TIER_REFUTED_INACCURATE
    assert acc["proof_oracle_status"] == STATUS_DY_BLOCKED_BY_LAYER

    cash = score_finding_cash_ev(acc, program_meta=RUBY_PROGRAM_META, dry_run=True, allow_network_dup_check=False)
    assert cash.recommended_route == "HOLD_DO_NOT_SUBMIT"
    assert cash.p_valid == 0.0


def test_positive_control_verified_unescaped_downstream_sink_passes_gate() -> None:
    """
    A real downstream gem/app passing raw URI.parse output into an unescaped SMTP/HTTP socket
    that executes an injected wire command (3/3 verified runtime PoE) MUST pass Gate 5.
    """
    finding = {
        "rule_id": "DOWNSTREAM-SMTP-SPLIT-001",
        "title": "URI.parse Raw CR/LF Reaches Unescaped Raw SMTP Socket in AcmeMailer",
        "severity": "HIGH",
        "cwe": "CWE-93",
        "file_path": "lib/acme_mailer/raw_smtp.rb",
        "line_number": 84,
        "description": (
            "AcmeMailer validates user URLs with URI.parse and writes `uri.opaque` directly to a raw TCPSocket "
            "without stripping CR/LF, enabling unauthenticated SMTP RCPT TO command injection."
        ),
        "is_standalone_parser_finding": True,
        "downstream_sink_verified": True,
        "downstream_sink_target": "lib/acme_mailer/raw_smtp.rb:84",
        "downstream_sink_type": "smtp_socket",
        "downstream_sink_sanitizes_ctl": False,
        "grants_capability_beyond_api_design": True,
        "poe_level": 3,
        "epistemic_status": "PROVEN_RUNTIME",
        "runtime_poe_verified": True,
        "verification_attempts": 3,
        "successful_reproductions": 3,
        "reproducibility_rate": 1.0,
        "poc_output": "250 2.1.5 Ok (injected RCPT TO accepted on live loopback SMTP daemon)",
    }

    ps = ParserSpecVsSinkGate.evaluate(finding, RUBY_PROGRAM_META)
    assert ps.verdict == VERDICT_EXPLOITABLE_SINK
    assert ps.is_bounty_eligible is True
    assert ps.has_verified_downstream_sink is True
    assert ps.recommended_route == "PROCEED"

    acc = ScanAccuracyGate.evaluate_finding(finding, program_meta=RUBY_PROGRAM_META)
    assert acc["accuracy_tier"] == TIER_HIGH_ACCURACY_VERIFIED
    assert acc["scan_accuracy_gate"]["recommended_action"] == "verified_actionable"


def test_negative_guard_live_proxy_and_auth_boundaries_not_suppressed() -> None:
    """Live HTTP proxy/server framing bugs and OAuth origin bypasses must NEVER be suppressed by Gate 5."""
    proxy_finding = {
        "rule_id": "RFC9110-PROXY-SMUGGLE",
        "title": "RFC 9110 Hop-by-Hop Header Desync in HTTPProxyServer",
        "severity": "HIGH",
        "cwe": "CWE-444",
        "file_path": "lib/webrick/httpproxy.rb",
        "line_number": 212,
        "description": "HTTPProxyServer request smuggling via malformed Connection header framing.",
    }
    oauth_finding = {
        "rule_id": "OAUTH-TRUSTED-ORIGIN-001",
        "title": "RFC 3986 Scheme Wildcard Bypass in trustedOrigins Guard",
        "severity": "HIGH",
        "cwe": "CWE-601",
        "file_path": "packages/better-auth/src/origin.ts",
        "line_number": 44,
        "description": "isTrustedOrigin wildcard matcher accepts attacker-controlled URI scheme.",
    }

    assert ParserSpecVsSinkGate.evaluate(proxy_finding).verdict == VERDICT_NOT_APPLICABLE
    assert ParserSpecVsSinkGate.evaluate(oauth_finding).verdict == VERDICT_NOT_APPLICABLE


def test_z3_parser_downstream_sink_reachability_oracle_and_lean4_kernel() -> None:
    # 1. Zero capability delta (to_mailtext) -> NON_INTERFERING
    r_cap = ProofOracleSuite.verify_dolev_yao_protocol(
        "parser_downstream_sink_reachability",
        params={
            "parser_preserves_ctl": True,
            "has_downstream_sink": True,
            "downstream_sink_sanitizes_ctl": False,
            "grants_capability_beyond_api_design": False,
            "sink_crosses_trust_boundary": True,
        },
    )
    assert r_cap.status == STATUS_NON_INTERFERING
    assert r_cap.epistemic_effect == "FORCE_REFUTED"

    # 2. Downstream sink sanitizes CTL (Net::HTTP / Net::SMTP) -> DY_BLOCKED_BY_LAYER
    r_san = ProofOracleSuite.verify_dolev_yao_protocol(
        "parser_downstream_sink_reachability",
        params={
            "parser_preserves_ctl": True,
            "has_downstream_sink": True,
            "downstream_sink_sanitizes_ctl": True,
            "grants_capability_beyond_api_design": True,
            "sink_crosses_trust_boundary": True,
        },
    )
    assert r_san.status == STATUS_DY_BLOCKED_BY_LAYER
    assert r_san.epistemic_effect == "FORCE_REFUTED"

    # 3. Unescaped downstream sink + capability delta -> SAT_WITNESS (still capped at static invariant)
    r_sat = ProofOracleSuite.verify_dolev_yao_protocol(
        "parser_downstream_sink_reachability",
        params={
            "parser_preserves_ctl": True,
            "has_downstream_sink": True,
            "downstream_sink_sanitizes_ctl": False,
            "grants_capability_beyond_api_design": True,
            "sink_crosses_trust_boundary": True,
        },
    )
    assert r_sat.status == STATUS_SAT_WITNESS
    assert r_sat.epistemic_effect == "CAP_STATIC_INVARIANT"

    # 4. Portable Lean 4 machine-check of ProofOracleInvariants.lean (11 theorems, zero sorry)
    lean_bin = find_lean4_binary()
    if lean_bin:
        lean_file = Path(__file__).resolve().parent.parent / "formal" / "lean4" / "ProofOracleInvariants.lean"
        lean_src = lean_file.read_text(encoding="utf-8")
        assert re.search(r"(?m)^\s*sorry\b", lean_src) is None
        assert len(re.findall(r"(?m)^\s*theorem\s+", lean_src)) == 11
        proc = subprocess.run(
            [str(lean_bin), str(lean_file)],
            capture_output=True,
            text=True,
            shell=False,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"Lean 4 failed: {proc.stderr or proc.stdout}"
