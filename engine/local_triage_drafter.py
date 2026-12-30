"""
RFCHunt Tier-1 Local Candidate Triage Drafter (`engine/local_triage_drafter.py`).
================================================================================

Bridges the gap between raw static multi-engine JSON reports (`ensemble_report.json`)
and strictly PoC-gated HackerOne API staging (`READY_TO_CLICK_SUBMIT.md`):

  - Writes clean, deduplicated, strictly **local** Markdown triage drafts under
    `<out_root>/local_drafts/` for top **production-code** `HIGH` / `CRITICAL`
    findings corroborated by multiple static engines or Physics Code Field /
    Semantic Boundary analyzers.
  - **Zero Signal Risk**: Local triage drafts are NEVER staged to HackerOne API
    (`hackerone_staged=False`, `auto_submitted=False`) and excluded from Stage 5
    HackerOne QA/staging until a human verifies root cause and builds isolated
    reproduction proof.
  - **Production-Code Noise Filtering**: Drops test suites (`tests/`, `e2e/`,
    `fixtures/`, `*-examples/`, `*_test.go`, `*.spec.ts`), docs, and synthetic
    ungrounded cross-engine collisions before drafting.
  - **Defensive Hygiene**: Redacts potential credentials/tokens from read-only
    source excerpts and produces purely defensive root-cause/remediation triage
    cards (never weaponized exploit payloads).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping, Optional, Sequence

from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

DEFAULT_MAX_LOCAL_DRAFTS_PER_TARGET = 8
DEFAULT_EXCERPT_RADIUS = 6

NON_PRODUCTION_SEGMENTS: frozenset[str] = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "testing",
        "spec",
        "specs",
        "e2e",
        "fixture",
        "fixtures",
        "example",
        "examples",
        "sample",
        "samples",
        "mock",
        "mocks",
        "testdata",
        "benchmark",
        "benchmarks",
        "doc",
        "docs",
        "vendor",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        "third_party",
    }
)
NON_PRODUCTION_SEGMENT_SUFFIXES: tuple[str, ...] = (
    "-examples",
    "-example",
    "-tests",
    "-test",
    "-fixtures",
    "-mocks",
    "-samples",
    "_examples",
    "_tests",
    "_test",
    "_fixtures",
)
NON_PRODUCTION_FILE_SUFFIXES: tuple[str, ...] = (
    "_test.go",
    "_test.py",
    "_test.rs",
    ".test.ts",
    ".test.tsx",
    ".test.js",
    ".test.jsx",
    ".spec.ts",
    ".spec.tsx",
    ".spec.js",
    ".spec.jsx",
    ".md",
    ".rst",
    ".txt",
)

_HIGH_SIGNAL_CWES: frozenset[str] = frozenset(
    {
        "CWE-22",
        "CWE-59",
        "CWE-74",
        "CWE-77",
        "CWE-78",
        "CWE-79",
        "CWE-89",
        "CWE-94",
        "CWE-287",
        "CWE-306",
        "CWE-347",
        "CWE-502",
        "CWE-522",
        "CWE-639",
        "CWE-862",
        "CWE-863",
        "CWE-918",
    }
)

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{24,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{24,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"), "[REDACTED_SLACK_TOKEN]"),
)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffd]")

_CWE_REMEDIATION_HINTS: dict[str, str] = {
    "CWE-22": "Canonicalize paths with `realpath`/`resolve`, verify containment using `os.path.commonpath` or trailing path separator, and reject path separators / `..` segments in untrusted identifiers.",
    "CWE-59": "Resolve symlinks atomically (`O_NOFOLLOW` / realpath verification) before opening or mutating files inside a confined root.",
    "CWE-77": "Avoid shell interpolation; pass explicit argv lists (`shell=False`) and validate untrusted tokens against a strict allowlist.",
    "CWE-78": "Avoid invoking OS shells with untrusted input; use parameterized argv arrays and strict input allowlisting.",
    "CWE-94": "Eliminate untrusted expression/environment interpolation (e.g. pass GitHub Actions inputs via `env:` variables and quote expansions rather than direct `${{ ... }}` script interpolation).",
    "CWE-250": "Apply least privilege to container/pod specs where operationally feasible (drop unnecessary capabilities, disable `privileged: true` / `hostNetwork` unless strictly required by host telemetry).",
    "CWE-269": "Scope `GITHUB_TOKEN` permissions explicitly per job to minimum required read scopes and isolate privileged publish/write steps from untrusted PR triggers.",
    "CWE-287": "Verify cryptographic signatures, issuer/audience/expiration claims, and token binding on every authenticated entry point.",
    "CWE-522": "Pin outbound credential/header injection to an explicit HTTPS host allowlist, refuse redirect credential forwarding, and reject `TRACE`/`TRACK` methods.",
    "CWE-829": "Pin third-party GitHub Actions and external build dependencies to immutable full-length commit SHAs.",
    "CWE-862": "Enforce server-side authorization and ownership checks uniformly across every state-mutating and read handler.",
    "CWE-863": "Verify caller tenant/object ownership and role claims server-side before returning or modifying resources.",
    "CWE-918": "Enforce outbound URL validation (HTTPS-only scheme pin, DNS/IP private-range blocklist, and redirect re-validation or `follow_redirects=False`) before fetching external URLs.",
}


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_text(raw: str) -> str:
    text = _CONTROL_CHAR_RE.sub("", str(raw or ""))
    for pat, repl in _REDACTION_PATTERNS:
        text = pat.sub(repl, text)
    return text


def _normalize_rel_path(file_path: str, target_dir: Path | None = None) -> str:
    raw = str(file_path or "").strip()
    if not raw:
        return ""
    if target_dir is not None:
        try:
            p = Path(raw)
            if p.is_absolute():
                raw = str(p.resolve().relative_to(target_dir.resolve()))
        except (OSError, ValueError):
            pass
    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def is_production_code_path(file_path: str) -> bool:
    """
    Returns True only for production code, CI workflow, or runtime configuration paths,
    filtering out unit tests, e2e suites, examples, fixtures, mocks, and documentation.
    """
    norm = _normalize_rel_path(file_path)
    if not norm or norm.startswith("/") or re.match(r"^[A-Za-z]:/", norm):
        return False
    low = norm.lower()
    parts = [seg for seg in low.split("/") if seg]
    if not parts:
        return False

    for seg in parts[:-1]:
        if seg in NON_PRODUCTION_SEGMENTS:
            return False
        if any(seg.endswith(sfx) for sfx in NON_PRODUCTION_SEGMENT_SUFFIXES):
            return False

    fname = parts[-1]
    if fname == "conftest.py" or fname.startswith("test_"):
        return False
    if any(fname.endswith(sfx) for sfx in NON_PRODUCTION_FILE_SUFFIXES):
        return False
    return True


_LOW_SIGNAL_WORKFLOW_HYGIENE_PREFIXES: tuple[str, ...] = (
    "ZIZMOR-PY-UNPINNED-USES",
    "ZIZMOR-PY-EXCESSIVE-PERMS-",
    "ACTIONLINT-UNPINNED-",
)


def is_low_signal_workflow_hygiene_rule(rule_id: str) -> bool:
    """
    Returns True for routine CI workflow hygiene advisories (unpinned action tags or
    routine `issues: write` / `contents: write` job permissions) that are typically
    closed as Informative/Low on HackerOne. High-impact CI exploit rules such as
    template injection, GITHUB_ENV injection, pwn_request, or missing-perms-privileged
    return False and remain eligible for Tier-1 local triage.
    """
    rid_up = str(rule_id or "").strip().upper()
    return any(rid_up.startswith(pfx) for pfx in _LOW_SIGNAL_WORKFLOW_HYGIENE_PREFIXES)


def _is_synthetic_lean_framing_collision(cluster: Mapping[str, Any]) -> bool:
    """
    Filters synthetic cross-engine collisions where Lean 4's generic HTTP framing witness
    was paired solely with a generic `aiscan` or `mantis` hypothesis in a non-HTTP file.
    """
    title = str(cluster.get("title") or "").strip().lower()
    if not title.startswith("lean 4 http_framing counterexample"):
        return False
    engines = {str(e).strip().lower() for e in (cluster.get("engines") or []) if e}
    if engines <= {"lean4", "aiscan", "mantis"}:
        fp = str(cluster.get("file_path") or "").lower()
        http_markers = ("http", "proxy", "server", "parser", "framing", "request", "gateway", "nginx", "envoy", "h1", "h2")
        if not any(m in fp for m in http_markers):
            return True
    return False


def _extract_primary_rule_id(cluster: Mapping[str, Any]) -> str:
    rid = str(cluster.get("rule_id") or "").strip()
    if rid:
        return rid
    for mf in cluster.get("member_findings") or []:
        if isinstance(mf, Mapping):
            m_rid = str(mf.get("rule_id") or "").strip()
            if m_rid and not m_rid.upper().startswith("LEAN-HTTP_FRAMING"):
                return m_rid
    for mf in cluster.get("member_findings") or []:
        if isinstance(mf, Mapping) and str(mf.get("rule_id") or "").strip():
            return str(mf.get("rule_id")).strip()
    return str(cluster.get("cwe_family") or cluster.get("cwe") or "STATIC-CORROBORATED").strip()


def _compute_priority_score(cluster: Mapping[str, Any], rel_path: str) -> float:
    sev = str(cluster.get("severity") or "MEDIUM").strip().upper()
    score = 100.0 if sev == "CRITICAL" else (70.0 if sev == "HIGH" else 30.0)

    engines = {str(e).strip().lower() for e in (cluster.get("engines") or []) if e}
    if "semantic_boundaries" in engines:
        score += 26.0
    if "physics_code_field" in engines:
        score += 24.0
    if "semgrep" in engines or "z3" in engines:
        score += 20.0
    if {"gha_agent", "zizmor"} <= engines:
        score += 18.0
        if "actionlint" in engines:
            score += 4.0
    if "raptor" in engines:
        score += 10.0

    from engine.ensemble_orchestrator import coerce_confidence_float

    raw_conf = cluster.get("ensemble_confidence")
    if raw_conf is None:
        raw_conf = cluster.get("confidence")
    conf = coerce_confidence_float(raw_conf, default=0.5)
    score += 15.0 * max(0.0, min(1.0, conf))

    cwe = str(cluster.get("cwe_family") or cluster.get("cwe") or "").strip().upper()
    if cwe in _HIGH_SIGNAL_CWES:
        score += 16.0

    # Down-rank expected K8s node-monitoring privileged DaemonSet chart defaults
    # relative to concrete code/workflow injection, SSRF, or path-traversal candidates
    rel_low = rel_path.lower()
    if cwe == "CWE-250" and ("charts/" in rel_low or "daemonset" in rel_low or "values.yaml" in rel_low):
        score -= 22.0

    return round(score, 2)


def _read_source_excerpt(
    target_dir: Path | None,
    rel_path: str,
    line_num: int,
    *,
    radius: int = DEFAULT_EXCERPT_RADIUS,
) -> str:
    if target_dir is None or not rel_path:
        return ""
    try:
        base = target_dir.resolve()
        candidate = (base / rel_path).resolve()
        candidate.relative_to(base)
        if not candidate.is_file() or candidate.stat().st_size > 1_000_000:
            return ""
        lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return ""

    if not lines:
        return ""
    idx = max(1, min(len(lines), int(line_num or 1)))
    lo = max(1, idx - max(1, int(radius)))
    hi = min(len(lines), idx + max(1, int(radius)))
    rendered: list[str] = []
    for ln in range(lo, hi + 1):
        marker = ">>" if ln == idx else "  "
        rendered.append(f"{marker} {ln:4d} | {_sanitize_text(lines[ln - 1])}")
    return "\n".join(rendered)


@dataclass(frozen=True)
class LocalTriageDraftRecord:
    """Metadata record persisted in `local_drafts_manifest.json`."""

    fingerprint: str
    program: str
    repo_name: str
    severity: str
    cwe: str
    rule_id: str
    file_path: str
    line: int
    engines: tuple[str, ...]
    confidence: float
    priority_score: float
    title: str
    markdown_path: str
    created_utc: str
    cycle_id: str
    status: str = "PENDING_MANUAL_TRIAGE"
    hackerone_staged: bool = False
    auto_submitted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def extract_local_triage_candidates(
    target_out_dir: Path,
    *,
    target_dir: Path | None = None,
    max_candidates: Optional[int] = 0,
    include_workflow_hygiene: bool = False,
    require_taint_and_runtime_poc: bool = True,
) -> list[dict[str, Any]]:
    """
    Extracts top production-code HIGH/CRITICAL multi-engine corroborated (or
    `physics_code_field` / `semantic_boundaries`) findings from `target_out_dir`.
    """
    if isinstance(max_candidates, bool):
        raise TypeError("max_candidates must be an integer, not bool.")
    if not target_out_dir.is_dir():
        return []

    from engine.ensemble_orchestrator import coerce_confidence_float

    raw_candidates: list[dict[str, Any]] = []
    seen_local: set[str] = set()

    for json_path in sorted(target_out_dir.rglob("*.json")):
        if json_path.name in ("summary.json", "latest_summary.json", "submission_ledger.json", "fresh_hunt_queue.json"):
            continue
        try:
            data = json.loads(json_path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError, ValueError):
            continue
        if not isinstance(data, Mapping):
            continue
        items: list[Mapping[str, Any]] = []
        for key in ("clusters", "findings", "verified_findings", "ready_findings"):
            arr = data.get(key)
            if isinstance(arr, list):
                items.extend(x for x in arr if isinstance(x, Mapping))
        for item in items:
            sev = str(item.get("severity") or "").strip().upper()
            if sev not in ("CRITICAL", "HIGH"):
                continue
            if bool(item.get("non_production_noise", False)):
                continue
            if (
                bool(item.get("false_positive", False))
                or bool(item.get("formal_signal_shield_refuted", False))
                or str(item.get("epistemic_status") or "").strip().upper() == "REFUTED"
            ):
                continue
            tm = item.get("threat_model")
            if isinstance(tm, Mapping) and tm.get("passed") is False:
                continue

            disp = str(item.get("disposition") or "").strip().upper()
            engines = [str(e).strip() for e in (item.get("engines") or []) if str(e).strip()]
            if not engines and item.get("engine"):
                engines = [str(item.get("engine")).strip()]
            engines_low = {e.lower() for e in engines}
            eng_cnt = max(len(engines_low), int(item.get("engine_count") or 0))

            corroborated = (
                disp in ("ENSEMBLE_CORROBORATED_STATIC", "CONFIRMED", "LIKELY_VALID")
                or eng_cnt >= 2
                or "physics_code_field" in engines_low
                or "semantic_boundaries" in engines_low
            )
            if not corroborated:
                continue
            if _is_synthetic_lean_framing_collision(item):
                continue

            rel_fp = _normalize_rel_path(str(item.get("file_path") or item.get("file") or ""), target_dir=target_dir)
            if not is_production_code_path(rel_fp):
                continue

            line_num = max(1, int(item.get("line") or 1))
            cwe = str(item.get("cwe_family") or item.get("cwe") or "CWE-UNKNOWN").strip().upper()
            rule_id = _extract_primary_rule_id(item)
            if not include_workflow_hygiene and is_low_signal_workflow_hygiene_rule(rule_id):
                continue

            cand_title = _sanitize_text(str(item.get("title") or f"{rule_id} in {rel_fp}:{line_num}"))[:180]
            cand_summary = _sanitize_text(str(item.get("summary") or ""))[:1200]
            r3_probe = dict(item)
            r3_probe.update(
                {
                    "file_path": rel_fp,
                    "line_number": line_num,
                    "cwe": cwe,
                    "rule_id": rule_id,
                    "title": cand_title,
                    "summary": cand_summary,
                }
            )
            r3_res = evaluate_taint_and_runtime_poc_gate(
                r3_probe,
                repo_path=target_dir,
                file_path=rel_fp,
                line_number=line_num,
                verification_meta=(
                    item.get("verification_meta")
                    if isinstance(item.get("verification_meta"), Mapping)
                    else None
                ),
                poc_transcript=str(
                    item.get("poc_transcript")
                    or item.get("runtime_transcript")
                    or item.get("verification_transcript")
                    or item.get("poc_output")
                    or ""
                ),
            )
            if r3_res["uses_hardcoded_constant_only"] or r3_res["is_raw_escalation_narrative"]:
                continue
            if require_taint_and_runtime_poc and not r3_res["passed"]:
                continue

            dedup_k = f"{rel_fp.lower()}|{line_num}|{cwe}|{rule_id.lower()}"
            if dedup_k in seen_local:
                continue
            seen_local.add(dedup_k)

            priority = _compute_priority_score(item, rel_fp)
            member_notes: list[str] = []
            for mf in (item.get("member_findings") or [])[:5]:
                if isinstance(mf, Mapping):
                    m_eng = str(mf.get("engine") or "scanner")
                    m_rid = str(mf.get("rule_id") or "")
                    m_title = _sanitize_text(str(mf.get("title") or ""))[:140]
                    member_notes.append(f"- `{m_eng}` (`{m_rid}`): {m_title}")

            raw_candidates.append(
                {
                    "file_path": rel_fp,
                    "line": line_num,
                    "severity": sev,
                    "cwe": cwe,
                    "rule_id": rule_id,
                    "engines": tuple(sorted(set(engines))),
                    "confidence": round(
                        coerce_confidence_float(
                            item.get("ensemble_confidence")
                            if item.get("ensemble_confidence") is not None
                            else item.get("confidence"),
                            default=0.75,
                        ),
                        4,
                    ),
                    "priority_score": priority,
                    "disposition": disp or "CORROBORATED_STATIC",
                    "title": cand_title,
                    "summary": cand_summary,
                    "member_notes": member_notes,
                    "source_report": str(json_path),
                    "taint_source": r3_res["taint_source"],
                    "vulnerable_mechanism": r3_res["vulnerable_mechanism"],
                    "sink_expression": r3_res["sink_expression"],
                    "has_reproduced_runtime_poc": r3_res["has_reproduced_runtime_poc"],
                    "r3_gate": r3_res,
                    "finding_id": str(item.get("finding_id") or item.get("id") or ""),
                    "epistemic_status": str(item.get("epistemic_status") or "").strip().upper(),
                    "formal_signal_shield_refuted": bool(item.get("formal_signal_shield_refuted", False)),
                    "formal_signal_shield": item.get("formal_signal_shield") if isinstance(item.get("formal_signal_shield"), Mapping) else None,
                    "formal_handoff_proof": item.get("formal_handoff_proof") if isinstance(item.get("formal_handoff_proof"), Mapping) else None,
                    "patch_delta_certified": bool(item.get("patch_delta_certified", False)),
                    "verification_backend": str(item.get("verification_backend") or ""),
                    "spec_origin": str(item.get("spec_origin") or item.get("formal_spec_suite") or ""),
                }
            )

    raw_candidates.sort(
        key=lambda c: (
            1 if c["severity"] == "CRITICAL" else 0,
            float(c["priority_score"]),
            float(c["confidence"]),
            c["file_path"],
            -int(c["line"]),
        ),
        reverse=True,
    )
    parsed_cap = 0 if max_candidates is None else int(max_candidates)
    cap: Optional[int] = None if parsed_cap <= 0 else parsed_cap
    return raw_candidates if cap is None else raw_candidates[:cap]


def _load_manifest(manifest_path: Path) -> dict[str, Any]:
    if not manifest_path.is_file():
        return {"schema": "rfchunt.local_triage_drafts.v1", "updated_utc": "", "drafts": {}}
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("drafts"), dict):
            return data
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    return {"schema": "rfchunt.local_triage_drafts.v1", "updated_utc": "", "drafts": {}}


def _render_draft_markdown(
    *,
    program: str,
    repo_name: str,
    cand: Mapping[str, Any],
    fingerprint: str,
    created_utc: str,
    cycle_id: str,
    source_excerpt: str,
) -> str:
    cwe = str(cand.get("cwe") or "CWE-UNKNOWN").upper()
    rem_hint = _CWE_REMEDIATION_HINTS.get(
        cwe,
        "Validate untrusted inputs at the trust boundary, enforce strict allowlists/least-privilege controls, and add an isolated regression test covering the defect.",
    )
    engines_txt = ", ".join(cand.get("engines") or ()) or "static_ensemble"
    lines = [
        f"# RFCHunt Local Triage Draft — [{cand['severity']}] {cand['title']}",
        "",
        "> **LOCAL TRIAGE DRAFT — NOT STAGED TO HACKERONE (`hackerone_staged=False`, `auto_submitted=False`)**",
        "> Generated from corroborated static analysis for manual developer/researcher review.",
        "> Verify reachability across an untrusted boundary in primary source and build an isolated local verification test before any manual HackerOne staging.",
        "",
        "## Finding Metadata",
        "",
        f"- **Program**: `{program}`",
        f"- **Repository / Target**: `{repo_name}`",
        f"- **Location**: `{cand['file_path']}:{cand['line']}`",
        f"- **Severity**: `{cand['severity']}`",
        f"- **CWE**: `{cwe}`",
        f"- **Primary Rule**: `{cand['rule_id']}`",
        f"- **Corroborating Engines**: `{engines_txt}`",
        f"- **Confidence / Priority**: `{cand['confidence']}` / `{cand['priority_score']}`",
        f"- **Disposition**: `{cand['disposition']}`",
        f"- **Fingerprint**: `{fingerprint}`",
        f"- **Cycle / Created (UTC)**: `{cycle_id}` / `{created_utc}`",
        "- **Triage Status**: `PENDING_MANUAL_TRIAGE`",
        "",
        "## Corroborated Static Summary",
        "",
        cand["summary"] or "Corroborated multi-engine static alert requiring manual source review.",
        "",
    ]
    if cand.get("member_notes"):
        lines.append("### Corroborating Engine Signals")
        lines.append("")
        lines.extend(cand["member_notes"])
        lines.append("")

    if source_excerpt:
        lines.extend(
            [
                "## Primary Source Context (Read-Only Excerpt)",
                "",
                "```text",
                source_excerpt,
                "```",
                "",
            ]
        )

    handoff = cand.get("formal_handoff_proof") if isinstance(cand.get("formal_handoff_proof"), Mapping) else {}
    patch_certified = bool(cand.get("patch_delta_certified", False))
    if handoff or patch_certified:
        h_prover = str(handoff.get("source_prover") or handoff.get("prover") or "").strip()
        h_spec = str(handoff.get("spec_origin") or handoff.get("suite") or cand.get("spec_origin") or "").strip()
        h_hash = str(handoff.get("witness_hash") or handoff.get("seed_hash") or "").strip()
        h_exec = str(handoff.get("runtime_executor") or handoff.get("executor") or cand.get("verification_backend") or "runtime_poe_replay").strip()
        h_confirmed = handoff.get("runtime_confirmed")
        if h_confirmed is None:
            h_confirmed = bool(cand.get("has_reproduced_runtime_poc") or str(cand.get("epistemic_status") or "").upper() == "PROVEN_RUNTIME")
        lines.extend(
            [
                "## Formal Proof & Runtime Handoff Evidence",
                "",
            ]
        )
        if h_prover and h_spec:
            lines.append(f"- **Source Prover / Spec Origin**: `{h_prover}` (`{h_spec}`)")
        elif h_prover:
            lines.append(f"- **Source Prover**: `{h_prover}`")
        elif h_spec:
            lines.append(f"- **Spec Origin**: `{h_spec}`")
        if h_hash:
            lines.append(f"- **Witness Hash**: `{h_hash}`")
        lines.append(f"- **Runtime Replay Executor**: `{h_exec}` (confirmed=`{bool(h_confirmed)}`)")
        if patch_certified:
            lines.append("- **Patch-Delta Certification**: `Fail-Before-Fix / Pass-After-Fix: CERTIFIED`")
        lines.append("")

    lines.extend(
        [
            "## Manual Verification & Signal-Protection Checklist",
            "",
            "- [ ] Confirm the flagged file/function is production code reachable across an untrusted trust boundary (not local-only config, CLI flag, or unit test).",
            "- [ ] Check upstream repository issues, pull requests, and `SECURITY.md` to confirm this is not already known, intended behavior, or out of scope.",
            "- [ ] Confirm the target asset and vulnerability class are eligible under the program's HackerOne policy.",
            "- [ ] Write an isolated local unit/integration verification test demonstrating root cause cleanly before drafting any HackerOne submission.",
            "",
            "## Defensive Remediation Direction",
            "",
            f"- {rem_hint}",
            "",
        ]
    )
    return "\n".join(lines)


def _write_index_markdown(local_drafts_dir: Path, manifest: Mapping[str, Any]) -> Path:
    drafts_map = manifest.get("drafts") if isinstance(manifest.get("drafts"), Mapping) else {}
    records = [r for r in drafts_map.values() if isinstance(r, Mapping)]
    records.sort(
        key=lambda r: (
            1 if str(r.get("severity") or "").upper() == "CRITICAL" else 0,
            float(r.get("priority_score") or 0.0),
            str(r.get("created_utc") or ""),
        ),
        reverse=True,
    )
    lines = [
        f"# RFCHunt Local Triage Drafts Index ({len(records)} total)",
        "",
        "> **Strictly Local — Zero HackerOne API Calls / Zero Signal Risk (`hackerone_staged=False`, `auto_submitted=False`)**",
        "> Review each local draft below, verify root cause in primary source, and only manually promote confirmed, high-signal, in-scope findings.",
        "",
    ]
    if records:
        for rec in records[:150]:
            md_name = Path(str(rec.get("markdown_path") or "")).name
            engs = ", ".join(rec.get("engines") or ())
            lines.append(
                f"- **[{rec.get('program')} | {rec.get('severity')} | {rec.get('cwe')}]** "
                f"`{rec.get('repo_name')}` — `{rec.get('file_path')}:{rec.get('line')}` "
                f"(score=`{rec.get('priority_score')}`, engines=`{engs}`) -> `{md_name}`"
            )
    else:
        lines.append("- *(No local candidate triage drafts generated yet.)*")

    index_path = local_drafts_dir / "INDEX.md"
    index_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return index_path


def _build_prevented_record(item: Mapping[str, Any]) -> dict[str, Any]:
    shield_refuted = bool(item.get("formal_signal_shield_refuted", False))
    shield_meta = item.get("formal_signal_shield") if isinstance(item.get("formal_signal_shield"), Mapping) else {}
    rule_id = _extract_primary_rule_id(item) if "member_findings" in item or "rule_id" in item else str(item.get("rule_id") or "")
    finding_id = str(item.get("finding_id") or item.get("id") or rule_id or item.get("file_path") or "finding").strip()
    prover = str(shield_meta.get("prover") or item.get("prover") or "").strip()
    reason = str(
        shield_meta.get("reason")
        or ("informative_prevented_formal_signal_shield" if shield_refuted else "epistemic_refuted")
    ).strip()
    return {
        "finding_id": finding_id,
        "rule_id": str(rule_id or ""),
        "prover": prover,
        "reason": reason,
        "proof_digest": str(shield_meta.get("proof_digest") or "").strip(),
        "formal_signal_shield_refuted": shield_refuted,
        "epistemic_status": "REFUTED",
    }


def _collect_prevented_findings(target_out_dir: Path) -> list[dict[str, Any]]:
    """Collects REFUTED / Formal Signal Shield suppressed findings across scan outputs for telemetry."""
    if not target_out_dir.is_dir():
        return []
    prevented: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for json_path in sorted(target_out_dir.rglob("*.json")):
        if json_path.name in ("summary.json", "latest_summary.json", "submission_ledger.json", "fresh_hunt_queue.json"):
            continue
        try:
            data = json.loads(json_path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError, ValueError):
            continue
        if not isinstance(data, Mapping):
            continue
        for key in ("clusters", "findings", "verified_findings", "ready_findings"):
            arr = data.get(key)
            if not isinstance(arr, list):
                continue
            for item in arr:
                if not isinstance(item, Mapping):
                    continue
                shield_refuted = bool(item.get("formal_signal_shield_refuted", False))
                ep_up = str(item.get("epistemic_status") or "").strip().upper()
                if not (shield_refuted or ep_up == "REFUTED"):
                    continue
                rec = _build_prevented_record(item)
                dk = f"{rec['finding_id'].lower()}|{rec['rule_id'].lower()}|{rec['reason'].lower()}"
                if dk not in seen_keys:
                    seen_keys.add(dk)
                    prevented.append(rec)
    return prevented


def generate_local_triage_drafts(
    target_out_dir: Path,
    *,
    local_drafts_dir: Path,
    program: str,
    repo_name: str,
    target_dir: Path | None = None,
    cycle_id: str = "",
    max_drafts_per_target: Optional[int] = 0,
    dry_run: bool = False,
    require_taint_and_runtime_poc: bool = True,
) -> dict[str, Any]:
    """
    Extracts top production-code corroborated findings for one target and writes
    deduplicated local Markdown triage drafts into `local_drafts_dir`.
    """
    if isinstance(max_drafts_per_target, bool):
        raise TypeError("max_drafts_per_target must be an integer, not bool.")
    candidates = extract_local_triage_candidates(
        target_out_dir,
        target_dir=target_dir,
        max_candidates=max_drafts_per_target,
        require_taint_and_runtime_poc=require_taint_and_runtime_poc,
    )
    informative_prevented: list[dict[str, Any]] = _collect_prevented_findings(target_out_dir)
    seen_prev_keys = {
        f"{p['finding_id'].lower()}|{p['rule_id'].lower()}|{p['reason'].lower()}"
        for p in informative_prevented
    }
    manifest_path = local_drafts_dir / "local_drafts_manifest.json"
    manifest = _load_manifest(manifest_path) if manifest_path.is_file() else {
        "schema": "rfchunt.local_triage_drafts.v1",
        "updated_utc": "",
        "drafts": {},
    }
    drafts_map: dict[str, Any] = dict(manifest.get("drafts") or {})

    prog_clean = re.sub(r"[^a-z0-9._-]+", "_", str(program or "generic").strip().lower()) or "generic"
    repo_clean = re.sub(r"[^A-Za-z0-9._-]+", "_", str(repo_name or "target").strip())[:48] or "target"
    now_iso = _utc_now_iso()

    created: list[dict[str, Any]] = []
    skipped_duplicates = 0

    for cand in candidates:
        if bool(cand.get("formal_signal_shield_refuted", False)) or (
            str(cand.get("epistemic_status") or "").strip().upper() == "REFUTED"
        ):
            prev_rec = _build_prevented_record(cand)
            dk = f"{prev_rec['finding_id'].lower()}|{prev_rec['rule_id'].lower()}|{prev_rec['reason'].lower()}"
            if dk not in seen_prev_keys:
                seen_prev_keys.add(dk)
                informative_prevented.append(prev_rec)
            continue

        fp_seed = (
            f"{prog_clean}|{repo_clean.lower()}|{cand['file_path'].lower()}|"
            f"{cand['line']}|{cand['cwe'].upper()}|{cand['rule_id'].lower()}"
        )
        fingerprint = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16]
        if fingerprint in drafts_map:
            skipped_duplicates += 1
            continue

        rule_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", str(cand["rule_id"]))[:32].strip("_") or "finding"
        fname = f"local_{prog_clean}_{repo_clean}_{rule_slug}_{fingerprint[:8]}.md"
        md_path = local_drafts_dir / fname

        excerpt = _read_source_excerpt(target_dir, cand["file_path"], int(cand["line"]))
        md_body = _render_draft_markdown(
            program=prog_clean,
            repo_name=repo_name,
            cand=cand,
            fingerprint=fingerprint,
            created_utc=now_iso,
            cycle_id=cycle_id or "manual",
            source_excerpt=excerpt,
        )
        rec = LocalTriageDraftRecord(
            fingerprint=fingerprint,
            program=prog_clean,
            repo_name=repo_name,
            severity=str(cand["severity"]),
            cwe=str(cand["cwe"]),
            rule_id=str(cand["rule_id"]),
            file_path=str(cand["file_path"]),
            line=int(cand["line"]),
            engines=tuple(cand["engines"]),
            confidence=float(cand["confidence"]),
            priority_score=float(cand["priority_score"]),
            title=str(cand["title"]),
            markdown_path=str(md_path),
            created_utc=now_iso,
            cycle_id=cycle_id or "manual",
        )
        rec_dict = rec.to_dict()
        created.append(rec_dict)
        drafts_map[fingerprint] = rec_dict

        if not dry_run:
            local_drafts_dir.mkdir(parents=True, exist_ok=True)
            md_path.write_text(md_body, encoding="utf-8")

    index_path_str = str(local_drafts_dir / "INDEX.md")
    if not dry_run and (created or not (local_drafts_dir / "INDEX.md").is_file()):
        local_drafts_dir.mkdir(parents=True, exist_ok=True)
        manifest["updated_utc"] = now_iso
        manifest["drafts"] = drafts_map
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        _write_index_markdown(local_drafts_dir, manifest)

    signal_shield_suppressed_count = sum(
        1 for p in informative_prevented if bool(p.get("formal_signal_shield_refuted"))
    )
    return {
        "status": "dry_run_planned" if dry_run else ("created" if created else "no_new_candidates"),
        "dry_run": bool(dry_run),
        "candidates_considered": len(candidates),
        "created_count": len(created),
        "skipped_duplicates": skipped_duplicates,
        "informative_prevented_count": len(informative_prevented),
        "signal_shield_suppressed_count": signal_shield_suppressed_count,
        "informative_prevented": informative_prevented,
        "total_local_drafts": len(drafts_map),
        "created_drafts": created,
        "local_drafts_dir": str(local_drafts_dir),
        "index_path": index_path_str,
    }


def backfill_local_triage_drafts_from_cycles(
    out_root: Path,
    *,
    max_drafts_per_target: Optional[int] = 0,
    dry_run: bool = False,
    require_taint_and_runtime_poc: bool = True,
) -> dict[str, Any]:
    """
    Scans existing `cycle_*` directories inside `out_root` and generates deduplicated
    Tier-1 local triage drafts into `<out_root>/local_drafts/`.
    """
    out_root = Path(out_root).resolve()
    local_drafts_dir = out_root / "local_drafts"
    repos_cache = out_root / "repos_cache"
    total_new = 0
    targets_scanned = 0

    for cyc_dir in sorted(out_root.glob("cycle_*")):
        if not cyc_dir.is_dir():
            continue
        # Prefer exact target metadata from cycle summary.json when available
        summary_meta: dict[str, tuple[str, Path | None]] = {}
        cyc_summary = cyc_dir / "summary.json"
        if cyc_summary.is_file():
            try:
                sdoc = json.loads(cyc_summary.read_text(encoding="utf-8", errors="ignore"))
                for tr in (sdoc.get("targets_audited") or []):
                    if not isinstance(tr, Mapping):
                        continue
                    od = str(tr.get("output_dir") or "").strip()
                    tp = str(tr.get("target") or "").strip()
                    ph = str(tr.get("program") or "generic").strip().lower()
                    if od:
                        summary_meta[Path(od).name] = (ph, Path(tp) if tp and Path(tp).is_dir() else None)
            except (OSError, json.JSONDecodeError, ValueError):
                pass

        for sub in sorted(cyc_dir.iterdir()):
            if not sub.is_dir():
                continue
            ens_json = sub / "ensemble_audit" / "ensemble_report.json"
            if not ens_json.is_file():
                continue
            if sub.name in summary_meta:
                prog, target_dir = summary_meta[sub.name]
                repo_dir_name = target_dir.name if target_dir is not None else sub.name
            else:
                m = re.match(r"^\d+_([^_]+(?:-[^_]+)?)_(.+)$", sub.name)
                if m:
                    prog = m.group(1)
                    repo_dir_name = m.group(2)
                else:
                    prog = "generic"
                    repo_dir_name = sub.name
                parts = sub.name.split("_")
                if len(parts) >= 4 and f"{parts[1]}_{parts[2]}" in (
                    "aws_vdp",
                    "chia_network",
                    "common_codes",
                    "transmit_security",
                    "bbpos_limited",
                    "kucoin_bbp",
                ):
                    prog = f"{parts[1]}_{parts[2]}"
                    repo_dir_name = "_".join(parts[3:])
                target_dir = repos_cache / repo_dir_name if (repos_cache / repo_dir_name).is_dir() else None
            repo_display = repo_dir_name.replace("__", "/")
            res = generate_local_triage_drafts(
                sub,
                local_drafts_dir=local_drafts_dir,
                program=prog,
                repo_name=repo_display,
                target_dir=target_dir,
                cycle_id=cyc_dir.name,
                max_drafts_per_target=max_drafts_per_target,
                dry_run=dry_run,
                require_taint_and_runtime_poc=require_taint_and_runtime_poc,
            )
            targets_scanned += 1
            total_new += int(res.get("created_count") or 0)

    manifest = _load_manifest(local_drafts_dir / "local_drafts_manifest.json")
    return {
        "targets_scanned": targets_scanned,
        "created_count": total_new,
        "total_local_drafts": len(manifest.get("drafts") or {}),
        "local_drafts_dir": str(local_drafts_dir),
        "index_path": str(local_drafts_dir / "INDEX.md"),
    }


__all__ = [
    "DEFAULT_EXCERPT_RADIUS",
    "DEFAULT_MAX_LOCAL_DRAFTS_PER_TARGET",
    "LocalTriageDraftRecord",
    "NON_PRODUCTION_SEGMENTS",
    "backfill_local_triage_drafts_from_cycles",
    "extract_local_triage_candidates",
    "generate_local_triage_drafts",
    "is_production_code_path",
]
