"""
engine/evidence_standard_gate.py
================================
Automated Program Evidence Standard Gate for RFCHunt.

Enforces program-specific evidence requirements to prevent Informative/N/A
closures (such as Oppo BBP #4244055 where ColorOS kernel buffer overruns
were closed as Informative due to missing physical hardware reproduction).

Evidence Lattice:
  - Level 1: Static Source Analysis (code snippets, line numbers, AST traces)
  - Level 2: Unit Mock / Symbolic Harness (Z3 proofs, mock asserts)
  - Level 3: Live Runtime PoE (captured container stdout/stderr, HTTP traces, crash dumps)
  - Level 4: Physical On-Device Hardware Artifacts (dmesg, kmsg, tombstone, kasan logs)

Universal Policy:
  - Static code analysis alone (Level 1) is NEVER permitted into bounty queues.
  - Web, API, WASM, and Library targets require Level 3 (Live Runtime PoE).
  - Kernel, OEM, and Mobile targets require Level 4 (Physical Hardware Logs).
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from enum import IntEnum
from typing import Any, Dict, List, Optional


class EvidenceLevel(IntEnum):
    LEVEL_1_STATIC_ANALYSIS = 1       # Line numbers, AST traces, code snippets
    LEVEL_2_MOCK_HARNESS = 2          # Unit test mock, symbolic constraint
    LEVEL_3_LIVE_RUNTIME_POE = 3      # Live HTTP roundtrip, runtime stdout/stderr
    LEVEL_4_ON_DEVICE_HARDWARE = 4    # Physical device dmesg, kmsg, tombstone, kasan


class TargetCategory:
    KERNEL_OEM_HARDWARE = "kernel_oem_hardware"
    CLOUD_WEB_API = "cloud_web_api"
    WASM_SANDBOX_RUNTIME = "wasm_sandbox_runtime"
    LANGUAGE_LIBRARY_GEM = "language_library_gem"


_OEM_KERNEL_PROGRAM_HANDLES = {
    "oppo_bbp",
    "coloros",
    "xiaomi",
    "samsung",
    "qualcomm",
    "mediatek",
    "google-vrp-kernel",
    "huawei",
    "oneplus",
}

_KERNEL_OEM_PATH_RX = re.compile(
    r"(?:^|/)(?:kernel|drivers|arch/arm|procfs|sysfs|oplus|coloros|device_driver|kmod)/"
    r"|\b(?:procfs\.c|io_metrics|kasan|dmesg|kmsg|vmlinux)\b",
    re.IGNORECASE,
)

_PHYSICAL_HARDWARE_LOG_RX = re.compile(
    r"(?:"
    r"\b(?:dmesg|kmsg|pstore|tombstone|kasan_report|logcat)\b"
    r"|\b(?:kernel\s+panic|BUG:\s+KASAN|Unable\s+to\s+handle\s+kernel|CPU:\s+\d+\s+PID:)\b"
    r"|\b(?:hardware_serial|device_model|coloros_build|build\.prop)\b"
    r")",
    re.IGNORECASE,
)

_LIVE_RUNTIME_TRACE_RX = re.compile(
    r"(?:"
    r"\b(?:HTTP/1\.[01]\s+\d{3}|HTTP/2\s+\d{3}|curl\s+-v|Set-Cookie:|access_token|bearer)\b"
    r"|\b(?:panicked\s+at|wasm\s+trap|memory\s+disclosure\s+\(\d+B\)|exit\s+code\s+[1-9])\b"
    r"|\b(?:received\s+response|roundtrip_trace|stdout:\s*\{|stderr:\s*\{)\b"
    r")",
    re.IGNORECASE,
)


@dataclass
class EvidenceStandardVerdict:
    is_eligible: bool
    verdict: str  # EVIDENCE_QUALIFIED | EVIDENCE_STANDARD_UNMET
    finding_evidence_level: EvidenceLevel
    required_evidence_level: EvidenceLevel
    target_category: str
    rationale: str
    recommended_route: str  # PROCEED | RUN_LIVE_POC_FIRST | GITHUB_HARDENING_PR
    target_ticket_state: str  # ready_to_submit | needs_live_poc | hardening_pr_only

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_eligible": self.is_eligible,
            "verdict": self.verdict,
            "finding_evidence_level": int(self.finding_evidence_level),
            "finding_evidence_level_name": self.finding_evidence_level.name,
            "required_evidence_level": int(self.required_evidence_level),
            "required_evidence_level_name": self.required_evidence_level.name,
            "target_category": self.target_category,
            "rationale": self.rationale,
            "recommended_route": self.recommended_route,
            "target_ticket_state": self.target_ticket_state,
        }


class EvidenceStandardGate:
    """Evaluates whether finding evidence meets the specific program and vulnerability tier."""

    @classmethod
    def detect_target_category(
        cls,
        finding: Dict[str, Any],
        program_profile: Optional[Dict[str, Any]] = None,
    ) -> str:
        handle = str((program_profile or {}).get("handle") or finding.get("program_handle") or "").lower()
        if handle in _OEM_KERNEL_PROGRAM_HANDLES:
            return TargetCategory.KERNEL_OEM_HARDWARE

        fp = str(finding.get("file_path") or finding.get("asset_identifier") or "").lower()
        title = str(finding.get("title") or "").lower()
        blob = f"{fp} {title}"

        if _KERNEL_OEM_PATH_RX.search(blob):
            return TargetCategory.KERNEL_OEM_HARDWARE

        if any(k in blob for k in ("wasm", "wasi", "resourcelimiter", "wasmtime", "guest-to-host")):
            return TargetCategory.WASM_SANDBOX_RUNTIME

        if any(k in blob for k in ("gem", "drb", "webrick", "rdoc", "rack", "rails", "pypi", "npm", "lib/uri", "ruby/uri", "uri.parse", "uri::mailto", "mailto.rb", "urlparse", "net/url", "stdlib", "rfc3986", "rfc6068")):
            return TargetCategory.LANGUAGE_LIBRARY_GEM

        return TargetCategory.CLOUD_WEB_API

    @classmethod
    def get_required_evidence_level(
        cls,
        target_category: str,
        program_profile: Optional[Dict[str, Any]] = None,
    ) -> EvidenceLevel:
        prog = program_profile or {}
        if "min_evidence_standard" in prog:
            val = prog["min_evidence_standard"]
            if isinstance(val, EvidenceLevel):
                return val
            if isinstance(val, int):
                return EvidenceLevel(val)

        if target_category == TargetCategory.KERNEL_OEM_HARDWARE:
            return EvidenceLevel.LEVEL_4_ON_DEVICE_HARDWARE

        # Cloud Web, WASM, and Language libraries all require Level 3 live runtime proof
        return EvidenceLevel.LEVEL_3_LIVE_RUNTIME_POE

    @classmethod
    def detect_finding_evidence_level(cls, finding: Dict[str, Any]) -> EvidenceLevel:
        # 1. Check for physical hardware artifacts (Level 4)
        if bool(finding.get("physical_hardware_log")) or bool(finding.get("on_device_reproduced")):
            return EvidenceLevel.LEVEL_4_ON_DEVICE_HARDWARE

        evidence_blob = " ".join([
            str(finding.get("evidence_lane") or ""),
            str(finding.get("poc_output") or ""),
            str(finding.get("runtime_trace") or ""),
            str(finding.get("description") or ""),
        ])

        if _PHYSICAL_HARDWARE_LOG_RX.search(evidence_blob) and ("panic" in evidence_blob.lower() or "dmesg" in evidence_blob.lower()):
            return EvidenceLevel.LEVEL_4_ON_DEVICE_HARDWARE

        # 2. Check for live container / HTTP runtime proof (Level 3)
        from engine.epistemic_state import attach_epistemic_metadata, has_flaky_reproduction

        is_flaky = has_flaky_reproduction(finding)
        norm = attach_epistemic_metadata(dict(finding)) if is_flaky else finding
        poe_level = int(norm.get("poe_level") or 1)
        poc_verified_runtime = 0 if is_flaky else int(norm.get("poc_verified_runtime") or 0)
        has_runtime_output = (not is_flaky) and bool(norm.get("poc_output") or norm.get("runtime_trace"))
        ep_raw = norm.get("epistemic_status")
        ep_status = str(getattr(ep_raw, "value", ep_raw or "")).strip().upper()
        runtime_verified = (not is_flaky) and bool(
            norm.get("runtime_poe_verified") is True
            or (ep_status == "PROVEN_RUNTIME" and poe_level >= 3)
            or str(norm.get("poe_verification_status") or "").strip().lower() == "verified"
            or poc_verified_runtime == 1
        )

        if runtime_verified or (not is_flaky and poe_level >= 3 and has_runtime_output) or (
            not is_flaky and _LIVE_RUNTIME_TRACE_RX.search(evidence_blob)
        ):
            from engine.runtime_fidelity_gate import RuntimeFidelityGate

            rf_v = RuntimeFidelityGate.evaluate_runtime_fidelity(finding)
            if not rf_v.runtime_environment_faithful:
                return EvidenceLevel.LEVEL_2_MOCK_HARNESS
            return EvidenceLevel.LEVEL_3_LIVE_RUNTIME_POE

        # 3. Check for unit mock or symbolic harness (Level 2)
        if poe_level == 2 or "mock" in evidence_blob.lower() or bool(finding.get("z3_witness")):
            return EvidenceLevel.LEVEL_2_MOCK_HARNESS

        # 4. Default: Static source analysis only (Level 1)
        return EvidenceLevel.LEVEL_1_STATIC_ANALYSIS

    @classmethod
    def evaluate(
        cls,
        finding: Dict[str, Any],
        program_profile: Optional[Dict[str, Any]] = None,
    ) -> EvidenceStandardVerdict:
        target_cat = cls.detect_target_category(finding, program_profile)
        req_level = cls.get_required_evidence_level(target_cat, program_profile)
        found_level = cls.detect_finding_evidence_level(finding)

        # Gate 5 parity: isolated parser-output reproduction (e.g. URI.parse REPL stdout)
        # NEVER qualifies as Level 3 downstream-sink exploitation for standalone parser quirks.
        from engine.parser_sink_gate import ParserSpecVsSinkGate

        ps_v = ParserSpecVsSinkGate.evaluate(finding, program_profile)
        if not ps_v.is_bounty_eligible:
            return EvidenceStandardVerdict(
                is_eligible=False,
                verdict="EVIDENCE_STANDARD_UNMET",
                finding_evidence_level=min(found_level, EvidenceLevel.LEVEL_2_MOCK_HARNESS),
                required_evidence_level=req_level,
                target_category=target_cat,
                rationale=ps_v.rationale,
                recommended_route=ps_v.recommended_route,
                target_ticket_state=ps_v.target_ticket_state,
            )

        from engine.runtime_fidelity_gate import RuntimeFidelityGate

        rf_v = RuntimeFidelityGate.evaluate_runtime_fidelity(finding)
        if not rf_v.runtime_environment_faithful:
            return EvidenceStandardVerdict(
                is_eligible=False,
                verdict="EVIDENCE_STANDARD_UNMET",
                finding_evidence_level=min(found_level, EvidenceLevel.LEVEL_2_MOCK_HARNESS),
                required_evidence_level=req_level,
                target_category=target_cat,
                rationale=rf_v.rationale,
                recommended_route="RUN_LIVE_POC_FIRST",
                target_ticket_state="needs_live_poc",
            )

        if found_level >= req_level:
            return EvidenceStandardVerdict(
                is_eligible=True,
                verdict="EVIDENCE_QUALIFIED",
                finding_evidence_level=found_level,
                required_evidence_level=req_level,
                target_category=target_cat,
                rationale=(
                    f"Finding satisfies {target_cat} evidence standard: provided Level "
                    f"{found_level.name} >= required Level {req_level.name}."
                ),
                recommended_route="PROCEED",
                target_ticket_state="ready_to_submit",
            )

        # Evidence standard is NOT met
        if req_level == EvidenceLevel.LEVEL_4_ON_DEVICE_HARDWARE:
            return EvidenceStandardVerdict(
                is_eligible=False,
                verdict="EVIDENCE_STANDARD_UNMET",
                finding_evidence_level=found_level,
                required_evidence_level=req_level,
                target_category=target_cat,
                rationale=(
                    f"Kernel/OEM/Hardware target requires Level 4 Physical On-Device Hardware logs "
                    f"(actual dmesg, kmsg, tombstone, or kasan crash logs). Level {found_level.name} "
                    f"static code analysis results in an automatic Informative closure (precedent: "
                    f"Oppo BBP #4244055). Route to public GitHub hardening PR or hold."
                ),
                recommended_route="GITHUB_HARDENING_PR",
                target_ticket_state="hardening_pr_only",
            )

        # Level 3 required (Web / WASM / Library without live runtime execution)
        return EvidenceStandardVerdict(
            is_eligible=False,
            verdict="EVIDENCE_STANDARD_UNMET",
            finding_evidence_level=found_level,
            required_evidence_level=req_level,
            target_category=target_cat,
            rationale=(
                f"Program requires Level 3 Live Runtime Proof of Concept (captured stdout/stderr, "
                f"HTTP response trace, or memory disclosure). Level {found_level.name} static-only "
                f"analysis cannot be submitted as a bug bounty report."
            ),
            recommended_route="RUN_LIVE_POC_FIRST",
            target_ticket_state="needs_live_poc",
        )
