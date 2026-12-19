"""
Strictly Local-Only High-Signal Researcher Brief (`engine/local_leads_brief.py`)
================================================================================

Extracts up to top-N unconfirmed multi-engine HIGH/CRITICAL code leads from
`ensemble_report.json` / `fast_ooda_report.json` for local researcher triage ONLY.

Hard guarantees:
  - Never touches `READY_TO_CLICK_SUBMIT.md`, `hackerone_drafts/`, `local_drafts/`,
    or `draft_submit_tracker.sqlite3`.
  - Never auto-stages or submits any HackerOne report.
  - Excludes non-production paths, single-engine findings, pure Lean 4 `http_framing`
    witnesses, `REFUTED` / `PROVEN_RUNTIME` items, hardcoded-constant-only sinks,
    and raw escalation narratives.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

from engine.sqlite_utils import atomic_write_json, atomic_write_text
from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

LOCAL_TRIAGE_HEADER = "LOCAL RESEARCHER TRIAGE ONLY — NEVER AUTO-STAGED OR SUBMITTED TO HACKERONE"

_NON_PROD_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "__mocks__",
        "__fixtures__",
        "doc",
        "docs",
        "documentation",
        "example",
        "examples",
        "sample",
        "samples",
        "demo",
        "demos",
        "bench",
        "benchmark",
        "benchmarks",
        "eval",
        "evals",
        "_vendor",
        "vendor",
        ".git",
        "node_modules",
        "dist",
        "build",
    }
)

_LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "cargo.lock",
        "poetry.lock",
        "composer.lock",
        "gemfile.lock",
        "go.sum",
        "pipfile.lock",
        "uv.lock",
        "bun.lock",
        "bun.lockb",
    }
)

_LEAN_ONLY_ENGINE_NAMES: frozenset[str] = frozenset(
    {
        "lean4",
        "formal_lean4",
        "rfchunt-lean4-prover",
        "lean4_formal_verifier",
    }
)

_SECRET_MASK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END [^-]+-----"),
    re.compile(r"\b(sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{24,})\b"),
    re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    re.compile(r"\b(AIzaSy[A-Za-z0-9_-]{33})\b"),
    re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,48})\b"),
    re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"),
    re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{8,})"),
)


def _mask_secret_token(raw: str) -> str:
    s = str(raw or "").strip()
    if len(s) <= 8:
        return "***"
    return f"{s[:4]}***{s[-4:]}"


def _redact_secret_like_text(text: Any) -> str:
    out = str(text or "")
    if not out:
        return ""
    for idx, rx in enumerate(_SECRET_MASK_PATTERNS):
        if idx == 0:
            out = rx.sub("<REDACTED_PRIVATE_KEY>", out)
        elif idx == len(_SECRET_MASK_PATTERNS) - 1:
            out = rx.sub(lambda m: f"Bearer {_mask_secret_token(m.group(1))}", out)
        else:
            out = rx.sub(lambda m: _mask_secret_token(m.group(1)), out)
    return out


def _normalize_rel_path(raw_path: str) -> str:
    p = str(raw_path or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _is_non_production_path(raw_path: str) -> bool:
    norm = _normalize_rel_path(raw_path).lower()
    if not norm:
        return True
    if "src/compiled/" in norm or norm.startswith("compiled/") or "/src/compiled/" in norm:
        return True
    if norm.startswith(".github/workflows/") or "/.github/workflows/" in norm:
        return True
    parts = [seg for seg in norm.split("/") if seg]
    if any(seg in _NON_PROD_PATH_SEGMENTS for seg in parts[:-1]) or (
        parts and parts[0] in _NON_PROD_PATH_SEGMENTS
    ):
        return True
    filename = parts[-1] if parts else ""
    if filename in _LOCKFILE_NAMES or filename.endswith((".lock", ".md", ".rst")):
        return True
    if (
        filename.startswith("test_")
        or filename.endswith(("_test.py", "_test.go", "_test.rs"))
        or ".test." in filename
        or ".spec." in filename
    ):
        return True
    return False


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _load_report_items(report_path: Path | None) -> list[dict[str, Any]]:
    if report_path is None:
        return []
    p = Path(report_path)
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, ValueError):
        return []
    items: list[dict[str, Any]] = []
    if isinstance(data, list):
        items.extend(dict(x) for x in data if isinstance(x, Mapping))
    elif isinstance(data, Mapping):
        for key in ("clusters", "findings", "verified_findings", "ready_findings"):
            arr = data.get(key)
            if isinstance(arr, list):
                items.extend(dict(x) for x in arr if isinstance(x, Mapping))
    return items


def _hydrate_cluster_item(item: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(item)
    members = [dict(m) for m in (out.get("member_findings") or ()) if isinstance(m, Mapping)]

    engines: list[str] = []
    seen_eng: set[str] = set()
    for raw_e in list(out.get("engines") or ()) + [out.get("engine")] + [m.get("engine") for m in members]:
        eng = str(raw_e or "").strip()
        eng_low = eng.lower()
        if eng and eng_low not in seen_eng:
            seen_eng.add(eng_low)
            engines.append(eng)
    out["_hydrated_engines"] = engines

    for key, alts in (
        ("rule_id", ("rule_id",)),
        ("cwe", ("cwe", "cwe_family", "cwe_id")),
        ("function_name", ("function_name", "func_name", "symbol")),
        ("code_snippet", ("code_snippet", "snippet", "sink_expression", "sink")),
        ("summary", ("summary", "description", "evidence")),
        ("taint_source", ("taint_source", "attacker_entry_point", "source_hint")),
        ("vulnerable_mechanism", ("vulnerable_mechanism",)),
        ("sink_expression", ("sink_expression", "sink")),
    ):
        cur = str(out.get(key) or "").strip()
        if not cur:
            for alt in alts:
                v = str(out.get(alt) or "").strip()
                if v:
                    cur = v
                    break
        if not cur:
            for m in members:
                meta = m.get("metadata") if isinstance(m.get("metadata"), Mapping) else {}
                for alt in alts:
                    v = str(m.get(alt) or meta.get(alt) or "").strip()
                    if v:
                        cur = v
                        break
                if cur:
                    break
        if cur:
            out[key] = cur

    out["_members"] = members
    return out


def _has_multi_engine_code_corroboration(engines: Sequence[str], members: Sequence[Mapping[str, Any]]) -> bool:
    code_engines: set[str] = set()
    for eng in engines:
        e_low = str(eng or "").strip().lower()
        if not e_low or e_low in _LEAN_ONLY_ENGINE_NAMES:
            continue
        # Exclude pure Lean 4 http_framing witness engines if labeled with lean4
        if "lean4" in e_low:
            continue
        code_engines.add(e_low)

    if len(code_engines) >= 2:
        return True

    # Also ensure members are not solely Lean 4 http_framing witnesses
    non_lean_non_framing = set()
    for m in members:
        e_low = str(m.get("engine") or "").strip().lower()
        rid_low = str(m.get("rule_id") or "").strip().lower()
        if not e_low or "lean4" in e_low or ("http_framing" in rid_low and "lean" in e_low):
            continue
        non_lean_non_framing.add(e_low)
    return len(non_lean_non_framing) >= 2


def extract_high_signal_local_leads(
    ensemble_report_path: Path | None,
    *,
    fast_ooda_report_path: Path | None = None,
    repo_path: Path | None = None,
    program: str = "",
    repo_slug: str = "",
    fresh_changed_files: Sequence[str] = (),
    max_leads: int = 3,
) -> list[dict[str, Any]]:
    """
    Extracts up to `max_leads` unconfirmed multi-engine HIGH/CRITICAL production-code
    leads for local researcher triage. Returns clean redacted structured dicts.
    """
    cap = max(0, int(max_leads))
    if cap == 0:
        return []

    raw_items = _load_report_items(ensemble_report_path) + _load_report_items(fast_ooda_report_path)
    if not raw_items:
        return []

    fresh_set = {
        _normalize_rel_path(str(f)).lower()
        for f in (fresh_changed_files or ())
        if str(f or "").strip()
    }

    leads: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int, str]] = set()

    for raw_item in raw_items:
        item = _hydrate_cluster_item(raw_item)
        severity = str(item.get("severity") or "MEDIUM").strip().upper()
        if severity not in ("HIGH", "CRITICAL"):
            continue

        ep_status = str(item.get("epistemic_status") or "").strip().upper()
        disp = str(item.get("disposition") or "").strip().upper()
        if (
            ep_status in ("REFUTED", "PROVEN_RUNTIME")
            or item.get("false_positive") is True
            or item.get("poc_verified_runtime") is True
            or item.get("runtime_poe_verified") is True
            or (_safe_int(item.get("poe_level"), 0) >= 3 and item.get("poc_verified") is True)
            or disp in ("REFUTED", "LOW_CONFIDENCE_NOISE", "HELD_OUT_OF_THREAT_MODEL")
        ):
            continue

        if item.get("non_production_noise") is True:
            continue

        file_path = _normalize_rel_path(str(item.get("file_path") or item.get("file") or ""))
        if _is_non_production_path(file_path):
            continue

        engines = list(item.get("_hydrated_engines") or ())
        members = list(item.get("_members") or ())
        if not _has_multi_engine_code_corroboration(engines, members):
            continue

        line_num = max(1, _safe_int(item.get("line") if item.get("line") is not None else item.get("line_number"), 1))
        rule_id = str(item.get("rule_id") or "").strip()
        cwe = str(item.get("cwe") or item.get("cwe_family") or "").strip()
        func_name = str(item.get("function_name") or "").strip()
        title = _redact_secret_like_text(item.get("title") or rule_id or "Unconfirmed Security Lead")

        gate_cand = dict(item)
        gate_cand.pop("_hydrated_engines", None)
        gate_cand.pop("_members", None)
        gate_res = evaluate_taint_and_runtime_poc_gate(
            gate_cand,
            repo_path=repo_path,
            file_path=file_path,
            line_number=line_num,
        )
        if gate_res.get("uses_hardcoded_constant_only") is True:
            continue
        if gate_res.get("is_raw_escalation_narrative") is True:
            continue

        taint_src = str(gate_res.get("taint_source") or "").strip()
        vuln_mech = str(gate_res.get("vulnerable_mechanism") or "").strip()
        sink_expr = str(gate_res.get("sink_expression") or "").strip()
        has_ast_taint = bool(gate_res.get("has_untrusted_taint_reachability") and (taint_src or sink_expr))

        if taint_src and sink_expr:
            taint_summary = _redact_secret_like_text(
                f"{taint_src} -> {vuln_mech or cwe or 'sink'} -> {sink_expr}"
            )
        elif taint_src or vuln_mech or sink_expr:
            taint_summary = _redact_secret_like_text(
                " -> ".join(p for p in (taint_src, vuln_mech, sink_expr) if p)
            )
        else:
            taint_summary = "Multi-engine static signal (no automated AST source->sink path resolved)"

        norm_fp_low = file_path.lower()
        is_fresh_diff = bool(item.get("changed_in_fresh_diff")) or (
            norm_fp_low in fresh_set
            or any(norm_fp_low.endswith("/" + f) or f.endswith("/" + norm_fp_low) for f in fresh_set)
        )

        dedupe_key = (norm_fp_low, line_num, (rule_id or cwe or title).lower())
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)

        unconfirmed_reason = _redact_secret_like_text(
            gate_res.get("reason")
            or "Corroborated statically across multiple engines; lacks reproduced runtime PoC."
        )
        checklist = [
            f"Inspect `{file_path}:{line_num}`"
            + (f" (`{func_name}`)" if func_name else "")
            + " to confirm untrusted input reaches the sink without dominating sanitization.",
            f"Trace caller entry points for `{taint_src or 'external input'}` -> `{sink_expr or 'flagged sink'}`.",
            "Attempt isolated local reproduction/PoC and verify HackerOne program scope/RoE before drafting.",
        ]

        leads.append(
            {
                "program": str(program or item.get("program") or "").strip(),
                "repo_slug": str(repo_slug or item.get("repo_slug") or "").strip(),
                "file_path": file_path,
                "line": line_num,
                "title": title,
                "severity": severity,
                "cwe": cwe,
                "rule_id": rule_id,
                "function_name": func_name,
                "engines": engines,
                "is_fresh_diff": is_fresh_diff,
                "has_ast_taint_flow": has_ast_taint,
                "taint_summary": taint_summary,
                "unconfirmed_reason": unconfirmed_reason,
                "manual_verify_checklist": checklist,
            }
        )

    leads.sort(
        key=lambda d: (
            0 if d["is_fresh_diff"] else 1,
            0 if d["has_ast_taint_flow"] else 1,
            0 if d["severity"] == "CRITICAL" else 1,
            -len(d["engines"]),
            d["file_path"],
            d["line"],
        )
    )
    return leads[:cap]


def write_local_high_signal_leads(
    out_root: Path,
    leads: Sequence[Mapping[str, Any]],
    *,
    cycle_label: str = "",
) -> dict[str, Any]:
    """
    Atomically writes strictly local-only researcher triage leads to
    `<out_root>/local_leads/HIGH_SIGNAL_LEADS.md` and `high_signal_leads.json`.
    """
    leads_dir = Path(out_root) / "local_leads"
    md_path = leads_dir / "HIGH_SIGNAL_LEADS.md"
    json_path = leads_dir / "high_signal_leads.json"

    leads_list = [dict(x) for x in (leads or ())]
    now_iso = datetime.now(timezone.utc).isoformat()

    payload = {
        "notice": LOCAL_TRIAGE_HEADER,
        "cycle_label": str(cycle_label or ""),
        "generated_utc": now_iso,
        "lead_count": len(leads_list),
        "leads": leads_list,
    }
    atomic_write_json(json_path, payload, indent=2, ensure_ascii=False)

    md_lines: list[str] = [
        f"# {LOCAL_TRIAGE_HEADER}",
        "",
        f"- **Generated (UTC)**: `{now_iso}`",
    ]
    if cycle_label:
        md_lines.append(f"- **Cycle**: `{cycle_label}`")
    md_lines.append(f"- **Lead Count**: `{len(leads_list)}`")
    md_lines.append("")

    if not leads_list:
        md_lines.append("_No high-signal unconfirmed multi-engine leads in this cycle._")
        md_lines.append("")
    else:
        for idx, lead in enumerate(leads_list, start=1):
            sev = lead.get("severity", "HIGH")
            title = lead.get("title", "Lead")
            fp = lead.get("file_path", "")
            ln = lead.get("line", 1)
            eng_str = ", ".join(str(e) for e in (lead.get("engines") or ()))
            md_lines.extend(
                [
                    f"## {idx}. [{sev}] {title}",
                    f"- **Program / Repo**: `{lead.get('program') or 'unknown'}` / `{lead.get('repo_slug') or 'unknown'}`",
                    f"- **Location**: `{fp}:{ln}`" + (f" (`{lead['function_name']}`)" if lead.get("function_name") else ""),
                    f"- **CWE / Rule**: `{lead.get('cwe') or 'N/A'}` / `{lead.get('rule_id') or 'N/A'}`",
                    f"- **Engines**: `{eng_str}`",
                    f"- **Fresh Diff**: `{bool(lead.get('is_fresh_diff', False))}`",
                    f"- **Taint Summary**: {lead.get('taint_summary', '')}",
                    f"- **Why Unconfirmed**: {lead.get('unconfirmed_reason', '')}",
                    "- **Manual Verification Checklist**:",
                ]
            )
            for step in lead.get("manual_verify_checklist") or ():
                md_lines.append(f"  - {step}")
            md_lines.append("")

    atomic_write_text(md_path, "\n".join(md_lines), encoding="utf-8")
    return {
        "status": "ok",
        "lead_count": len(leads_list),
        "markdown_path": str(md_path),
        "json_path": str(json_path),
    }


__all__ = [
    "LOCAL_TRIAGE_HEADER",
    "extract_high_signal_local_leads",
    "write_local_high_signal_leads",
]
