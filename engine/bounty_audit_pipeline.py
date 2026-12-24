"""
Reusable End-to-End Local Bug Bounty Audit, Dedup, STRIDE, EV & Cool-Off Draft Pipeline.

Captures RFCHunt's complete defensive local source-audit workflow as reusable library
functions and a CLI (`python -m engine.bounty_audit_pipeline`):

  1. Deterministic static invariant scanning (`engine/ts_auth_edge_detectors.py`)
  2. Dynamic STRIDE trust-boundary evaluation (`engine/stride_engine.py`)
  3. 3-Pillar deduplication, code freshness & surface congestion gate (`engine/dedup_gate.py`)
  4. Optional read-only GitHub advisory/PR/commit verification (respecting `RFCHUNT_OFFLINE=1`)
  5. Cash EV & cool-off slot ranking (`engine/cash_bounty_tuner.py`)
  6. Strictly defensive local cool-off Markdown draft rendering & SQLite persistence
     (`engine/hackerone_porter.py`, `state="held_cool_off"`)

Non-Negotiable Safety Guardrails:
  - Strictly read-only against target repositories; NEVER executes target code or probes
    remote hosts.
  - Strictly local cool-off draft mode (`held_cool_off`); NEVER submits reports to
    HackerOne or generates functional exploit scripts / weaponized payloads.
  - Zero `shell=True`; subprocess calls pass argv lists with `CREATE_NO_WINDOW` on Windows.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import subprocess
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from engine.cash_bounty_tuner import score_finding_cash_ev
from engine.dedup_gate import evaluate_dedup_gate
from engine.epistemic_state import EpistemicStatus
from engine.hackerone_porter import HackerOneReportDraft, HackerOneTicketStore
from engine.scan_accuracy_gate import (
    SCAN_PROFILE_GENERAL,
    SCAN_PROFILE_HACKERONE,
    ScanAccuracyGate,
    resolve_scan_profile,
)
from engine.stride_engine import DynamicStrideThreatEngine
from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate
from engine.ts_auth_edge_detectors import scan_repository_ts_auth_edge

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


def _to_plain_dict(obj: Any) -> Dict[str, Any]:
    if isinstance(obj, dict):
        return dict(obj)
    if dataclasses.is_dataclass(obj):
        return dataclasses.asdict(obj)
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return dict(obj.to_dict())
    return dict(vars(obj))


def get_repo_head_sha(repo_path: Union[str, Path]) -> str:
    """Returns full HEAD commit SHA of `repo_path` via shell-free git, or '' if unavailable."""
    root = Path(repo_path).resolve(strict=False)
    if not (root / ".git").exists():
        return ""
    try:
        from engine.host_containment import silent_subprocess_run

        proc = silent_subprocess_run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=None,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except Exception:
        pass
    return ""


def inspect_github_upstream_security(
    github_repo: str,
    file_paths: Sequence[str],
    *,
    allow_network: bool = False,
    timeout_sec: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Read-only GitHub API lookup for recent security advisories and recent commits
    touching `file_paths`. Strictly disabled when `RFCHUNT_OFFLINE=1` or
    `allow_network=False`.
    """
    if not allow_network or os.environ.get("RFCHUNT_OFFLINE") == "1" or not github_repo:
        return {"network_checked": False, "advisories": [], "file_commits": {}}

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "rfchunt-reusable-bounty-audit",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    def _get(url: str) -> Any:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    advisories: List[Dict[str, str]] = []
    try:
        raw_adv = _get(f"https://api.github.com/repos/{github_repo}/security-advisories?per_page=30")
        if isinstance(raw_adv, list):
            for a in raw_adv:
                advisories.append(
                    {
                        "ghsa_id": str(a.get("ghsa_id") or ""),
                        "severity": str(a.get("severity") or ""),
                        "published_at": str(a.get("published_at") or "")[:10],
                        "summary": str(a.get("summary") or ""),
                    }
                )
    except Exception as exc:
        advisories = [{"error": str(exc)}]

    file_commits: Dict[str, List[Dict[str, str]]] = {}
    for fp in sorted(set(p for p in file_paths if p)):
        try:
            q = urllib.parse.quote(fp)
            raw_cm = _get(f"https://api.github.com/repos/{github_repo}/commits?path={q}&per_page=5")
            if isinstance(raw_cm, list):
                file_commits[fp] = [
                    {
                        "sha": str(c.get("sha") or "")[:10],
                        "date": str((c.get("commit") or {}).get("author", {}).get("date") or "")[:10],
                        "message": str((c.get("commit") or {}).get("message") or "").splitlines()[0][:120],
                    }
                    for c in raw_cm
                ]
        except Exception as exc:
            file_commits[fp] = [{"error": str(exc)}]

    return {
        "network_checked": True,
        "advisories": advisories,
        "file_commits": file_commits,
    }


def make_stable_draft_fingerprint(program_handle: str, github_repo: str, finding: Dict[str, Any]) -> str:
    raw = "|".join(
        [
            str(program_handle or "local").strip().lower(),
            str(github_repo or "").strip().lower(),
            str(finding.get("rule_id") or finding.get("id") or ""),
            str(finding.get("file_path") or ""),
            str(finding.get("function_name") or ""),
            str(finding.get("cwe") or ""),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def render_defensive_cool_off_draft(
    finding: Dict[str, Any],
    *,
    program_name: str,
    github_repo: str,
    head_sha: str,
    stride_eval: Dict[str, Any],
    dedup_eval: Dict[str, Any],
    ev_eval: Dict[str, Any],
) -> str:
    """
    Renders a strictly defensive, analytical cool-off vulnerability draft in Markdown
    (root cause, exact pinned GitHub permalinks, trust-boundary trace, theoretical
    impact, and remediation guidance; NEVER generates exploit scripts or payloads).
    """
    rel_file = str(finding.get("file_path") or "")
    line_start = int(finding.get("line_start") or finding.get("line_number") or 1)
    line_end = int(finding.get("line_end") or line_start)
    permalink = (
        f"https://github.com/{github_repo}/blob/{head_sha}/{rel_file}#L{line_start}-L{line_end}"
        if github_repo and head_sha and rel_file
        else f"{rel_file}#L{line_start}-L{line_end}"
    )
    related = finding.get("related_files") or []
    related_lines = "\n".join(
        f"  - `https://github.com/{github_repo}/blob/{head_sha}/{rf}`"
        if github_repo and head_sha
        else f"  - `{rf}`"
        for rf in related
    )

    lines = [
        f"# [DRAFT / COOL-OFF HOLD] {finding.get('title', 'Security Invariant Violation')}",
        "",
        f"- **Program**: {program_name} (`https://github.com/{github_repo}`)" if github_repo else f"- **Program**: {program_name}",
        "- **Status**: `held_cool_off` (LOCAL DRAFT ONLY — NOT SUBMITTED)",
        f"- **Rule ID**: `{finding.get('rule_id', 'RFCHUNT-STATIC')}`",
        f"- **Epistemic Status**: `{finding.get('epistemic_status', EpistemicStatus.PROVEN_STATIC_INVARIANT.value)}`",
        f"- **STRIDE Verdict**: `{stride_eval.get('verdict', '')}` — {stride_eval.get('stride_category', '')} (`{stride_eval.get('target_boundary', '')}`)",
        f"- **Severity / CWE**: `{str(finding.get('severity', 'medium')).upper()}` / `{finding.get('cwe', 'CWE-284')}`",
        f"- **Estimated Cash EV**: `\\${float(ev_eval.get('cash_ev_usd', 0.0)):,.2f}` (expected payout `\\${float(ev_eval.get('expected_payout_usd', 0.0)):,.2f}`, `p_valid={ev_eval.get('p_valid', 0.0)}`, `p_dup={ev_eval.get('p_duplicate', 0.0)}`)",
        "- **Pinned Source Reference**:",
        f"  - `{permalink}`",
    ]
    if related_lines:
        lines.append(related_lines)

    lines.extend(
        [
            "",
            "---",
            "",
            "## 1. Root Cause Analysis",
            "",
            str(finding.get("summary") or finding.get("description") or ""),
            "",
            f"- **Enclosing Function**: `{finding.get('function_name', 'unknown')}`",
            f"- **Static Evidence**: `{finding.get('evidence', '')}`",
            "",
            "---",
            "",
            "## 2. Security Impact",
            "",
            str(finding.get("impact") or ""),
            "",
            "---",
            "",
            "## 3. Recommended Defensive Remediation",
            "",
            str(finding.get("remediation") or ""),
            "",
            "---",
            "",
            "## 4. Verification & Dedup Gate Summary",
            "",
            f"- **Dedup Verdict**: `{dedup_eval.get('gate_verdict', '')}` (congestion=`{dedup_eval.get('congestion_score', 0.0)}` `{dedup_eval.get('congestion_tier', '')}`, freshness=`{dedup_eval.get('freshness_tier', '')}`, local cross-report similarity=`{dedup_eval.get('cross_report_similarity', 0.0)}`)",
            f"- **Dedup Rationale**: {dedup_eval.get('rationale', '')}",
            "- **Pre-Submission Requirement**: Run a local defensive unit test verifying the invariant violation and fix on the latest target release before considering any disclosure after cool-off.",
            "",
        ]
    )
    return "\n".join(lines)


def _discover_schema_and_js_targets(
    root: Path,
    *,
    max_files: int = 200,
) -> Tuple[List[Path], List[Path]]:
    """Bounded local discovery for GraphQL/OpenAPI schemas and JS bundles (zero-hang)."""
    skip_dirs = {
        ".git",
        "node_modules",
        "vendor",
        "dist",
        "build",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        "target",
    }
    schema_files: List[Path] = []
    js_files: List[Path] = []
    if not root.exists() or not root.is_dir():
        return schema_files, js_files
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".")]
        for fname in filenames:
            scanned += 1
            if scanned > 2500:
                return schema_files, js_files
            low = fname.lower()
            fpath = Path(dirpath) / fname
            if low.endswith((".graphql", ".gql")) or (
                ("openapi" in low or "swagger" in low) and low.endswith((".json", ".yaml", ".yml"))
            ):
                if len(schema_files) < max_files:
                    schema_files.append(fpath)
            elif low.endswith((".js", ".mjs")) and (
                "bundle" in low or "chunk" in low or "main" in low or "app" in low or low.endswith(".min.js")
            ):
                if len(js_files) < 25:
                    js_files.append(fpath)
    return schema_files, js_files


def _merge_findings_monotonic_fallback(
    existing: Dict[str, Any],
    incoming: Dict[str, Any],
) -> Dict[str, Any]:
    """Additive lossless merge preserving strongest severity/epistemic proof and unioning provenance."""
    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    ep_rank = {"PROVEN_RUNTIME": 3, "PROVEN_STATIC_INVARIANT": 2, "UNRESOLVED": 1, "LLM_HEURISTIC": 1, "REFUTED": 0}
    ex_ep = str(existing.get("epistemic_status") or "UNRESOLVED").strip().upper()
    in_ep = str(incoming.get("epistemic_status") or "UNRESOLVED").strip().upper()
    ex_sev = str(existing.get("severity") or "MEDIUM").strip().upper()
    in_sev = str(incoming.get("severity") or "MEDIUM").strip().upper()

    primary = dict(incoming if ep_rank.get(in_ep, 1) > ep_rank.get(ex_ep, 1) else existing)
    secondary = existing if primary is not existing else incoming
    if sev_rank.get(in_sev, 2) > sev_rank.get(ex_sev, 2):
        primary["severity"] = in_sev

    scanners: List[str] = []
    for src in (existing, incoming):
        for s in [src.get("scanner")] + list(src.get("corroborating_scanners") or []):
            ss = str(s or "").strip()
            if ss and ss not in scanners:
                scanners.append(ss)
    primary["corroborating_scanners"] = scanners

    oracles: List[str] = []
    for src in (existing, incoming):
        for o in list(src.get("independent_oracles") or []):
            oo = str(o or "").strip()
            if oo and oo not in oracles:
                oracles.append(oo)
    if oracles:
        primary["independent_oracles"] = oracles

    ev_parts: List[str] = []
    for src in (existing, incoming):
        ev = str(src.get("evidence") or "").strip()
        if ev and ev not in ev_parts:
            ev_parts.append(ev)
    if ev_parts:
        primary["evidence"] = " | ".join(ev_parts)[:1000]

    for k, v in secondary.items():
        if k not in primary or primary[k] in (None, "", []):
            primary[k] = v
    return primary


def _collect_generalized_bounty_findings(
    root: Path,
    *,
    scan_profile: str = "hackerone",
    har_path: Optional[Union[str, Path]] = None,
    js_bundle_db: Optional[Union[str, Path]] = None,
    enable_phi_scan: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Runs generalized M1 + M4 + M5 detectors across `root`, returning deduped
    findings and per-stage diagnostics via lossless monotonic merge.
    """
    try:
        from engine.epistemic_state import merge_findings_monotonic as _merge_fn
    except ImportError:
        _merge_fn = _merge_findings_monotonic_fallback

    stage_stats: Dict[str, Any] = {}
    collected: List[Dict[str, Any]] = []
    seen_map: Dict[Tuple[str, str, int], int] = {}

    def _push(items: Sequence[Dict[str, Any]], default_scanner: str) -> int:
        added = 0
        for item in items or ():
            if not isinstance(item, dict):
                continue
            f = dict(item)
            f.setdefault("scanner", default_scanner)
            rid = str(f.get("rule_id") or "")
            fp = str(f.get("file_path") or "")
            try:
                ln = int(f.get("line_start") or f.get("line_number") or f.get("line") or 0)
            except (TypeError, ValueError):
                ln = 0
            key = (rid, fp, ln)
            if key in seen_map and rid and fp:
                idx = seen_map[key]
                collected[idx] = _merge_fn(collected[idx], f)
                continue
            if rid or fp:
                seen_map[key] = len(collected)
            collected.append(f)
            added += 1
        return added

    # 1. M1 Generalized Multi-Language Semantic Boundary Detectors
    try:
        from engine.semantic_boundary_detectors import scan_repository_semantic_boundaries

        sem_res = scan_repository_semantic_boundaries(root, scan_profile=scan_profile)
        sem_findings = list(sem_res.get("findings") or []) if isinstance(sem_res, dict) else []
        n_sem = _push(sem_findings, "RFCHunt-SemanticBoundary")
        stage_stats["semantic_boundaries"] = {
            "status": (sem_res or {}).get("status", "ok") if isinstance(sem_res, dict) else "ok",
            "files_scanned": int((sem_res or {}).get("files_scanned", 0)) if isinstance(sem_res, dict) else 0,
            "findings_count": n_sem,
        }
    except Exception as exc:
        stage_stats["semantic_boundaries"] = {"status": "error", "error": str(exc)}

    # Preserve TS auth-edge parity (merges any TS-specific findings not already emitted by M1)
    try:
        ts_findings = scan_repository_ts_auth_edge(root)
        n_ts = _push(ts_findings, "RFCHunt-TsAuthEdgeDetector")
        stage_stats["ts_auth_edge"] = {"status": "ok", "extra_findings_count": n_ts}
    except Exception as exc:
        stage_stats["ts_auth_edge"] = {"status": "error", "error": str(exc)}

    # 2. M4 GraphQL / OpenAPI Schema Auth Auditor & JS Bundle Delta Monitor
    schema_files, js_files = _discover_schema_and_js_targets(root)
    gql_findings: List[Dict[str, Any]] = []
    if schema_files:
        try:
            from engine.api_jwt_sdjwt_auditor import audit_graphql_schema

            for sf in schema_files[:40]:
                try:
                    raw = sf.read_text(encoding="utf-8", errors="replace")
                    res = audit_graphql_schema(raw, file_path=str(sf))
                    if isinstance(res, list):
                        gql_findings.extend(res)
                except Exception:
                    continue
        except Exception as exc:
            stage_stats["graphql_openapi"] = {"status": "error", "error": str(exc)}
    n_gql = _push(gql_findings, "RFCHunt-GraphQLOpenAPI")
    stage_stats.setdefault(
        "graphql_openapi",
        {"status": "ok", "schemas_checked": len(schema_files), "findings_count": n_gql},
    )

    if js_files:
        try:
            from engine.ml_diff_and_recon_ranker import JSBundleDeltaMonitor

            mon = JSBundleDeltaMonitor(db_path=str(js_bundle_db) if js_bundle_db else None)
            bundles_payload = []
            for jf in js_files[:15]:
                try:
                    if jf.stat().st_size <= 512_000:
                        bundles_payload.append(
                            {
                                "url": str(jf.relative_to(root)),
                                "content": jf.read_text(encoding="utf-8", errors="replace"),
                            }
                        )
                except Exception:
                    continue
            if bundles_payload and hasattr(mon, "observe_bundles"):
                js_res = mon.observe_bundles(bundles_payload, program_handle=root.name)
                n_js = _push((js_res or {}).get("findings") or [], "RFCHunt-JSBundleDelta")
                stage_stats["js_bundle_delta"] = {
                    "status": "ok",
                    "bundles_checked": len(bundles_payload),
                    "findings_count": n_js,
                }
        except Exception as exc:
            stage_stats["js_bundle_delta"] = {"status": "error", "error": str(exc)}

    # 3. M4 Two-Account BOLA / HAR Differential Replay (offline static HAR diff if provided)
    if har_path:
        try:
            from engine.h2_live_authz import TwoAccountAuthzDiffer

            differ = TwoAccountAuthzDiffer(host="localhost", authorized=False)
            har_res = differ.analyze_har_and_replay(
                str(har_path),
                allow_live_replay=False,
                scan_profile=scan_profile,
            )
            har_findings = list((har_res or {}).get("findings") or []) if isinstance(har_res, dict) else []
            n_har = _push(har_findings, "RFCHunt-TwoAccountAuthzDiffer")
            stage_stats["two_account_authz_diff"] = {"status": "ok", "findings_count": n_har}
        except Exception as exc:
            stage_stats["two_account_authz_diff"] = {"status": "error", "error": str(exc)}

    # 4. M5 Three-Engine PHI/PII Scanner + BOLA/HAR Impact Amplifier
    if enable_phi_scan:
        try:
            from engine.phi_scanner import PhiScanner

            phi = PhiScanner(scan_profile=scan_profile)
            phi_res = phi.scan_repository(root, scan_profile=scan_profile)
            phi_findings = list((phi_res or {}).get("findings") or []) if isinstance(phi_res, dict) else []
            n_phi = _push(phi_findings, "RFCHunt-PhiScanner")
            if hasattr(phi, "amplify_authz_or_har_impact") and collected:
                try:
                    amp = phi.amplify_authz_or_har_impact(collected, scan_profile=scan_profile)
                    amp_list = amp.get("findings") if isinstance(amp, dict) else (amp if isinstance(amp, list) else None)
                    if isinstance(amp_list, list) and len(amp_list) == len(collected):
                        collected[:] = amp_list
                except Exception:
                    pass
            stage_stats["phi_scanner"] = {"status": "ok", "findings_count": n_phi}
        except Exception as exc:
            stage_stats["phi_scanner"] = {"status": "error", "error": str(exc)}

    return collected, stage_stats


def _scrub_leak_markers(text: str, markers: Sequence[str]) -> str:
    cleaned = str(text or "")
    for marker in markers:
        if marker:
            cleaned = re.sub(re.escape(marker), "[SCRUBBED]", cleaned, flags=re.IGNORECASE)
    return cleaned


def _record_harness2_audit_reflection(
    *,
    root: Path,
    eff_profile: str,
    evaluated: Sequence[dict[str, Any]],
    output_dir: str | Path | None,
    harness2_runs_dir: str | Path | None,
    dry_run: bool,
) -> dict[str, Any]:
    """
    Records an anonymized, verdict-scrubbed Harness² experience entry into the
    profile-isolated `Library` (`general` vs `hackerone`) without leaking
    benchmark verdicts, bounty payouts, or triage outcomes.
    """
    from engine.harness2_engine import (
        RFCHUNT_SURFACE,
        Harness2SecurityHarnessEngine,
        LeakFirewall,
        Library,
    )

    lib_root = (
        Path(harness2_runs_dir)
        if harness2_runs_dir is not None
        else (Path(output_dir) / "harness2_library" if output_dir else Path("reports") / "harness2_library")
    )
    domain = "security_audit"

    rule_ids: list[str] = []
    cwes: list[str] = []
    actionable_cnt = 0
    h1_eligible_cnt = 0
    for item in evaluated:
        f = item.get("finding") or {}
        rid = str(f.get("rule_id") or "").strip()
        if rid and rid not in rule_ids:
            rule_ids.append(rid)
        cwe = str(f.get("cwe") or "").strip()
        if cwe and cwe not in cwes:
            cwes.append(cwe)
        if item.get("general_actionable"):
            actionable_cnt += 1
        if item.get("hackerone_eligible"):
            h1_eligible_cnt += 1

    rules_preview = ", ".join(rule_ids[:4]) if rule_ids else "semantic_boundary_invariants"
    cwes_preview = ", ".join(cwes[:4]) if cwes else "CWE-284"
    scrubbed_rules = _scrub_leak_markers(rules_preview, LeakFirewall.DEFAULT_LEAK_MARKERS)
    scrubbed_cwes = _scrub_leak_markers(cwes_preview, LeakFirewall.DEFAULT_LEAK_MARKERS)
    repo_label = _scrub_leak_markers(root.name or "repository", LeakFirewall.DEFAULT_LEAK_MARKERS)

    experience = {
        "cue": (
            f"When auditing repository `{repo_label}` under `{eff_profile}` profile "
            f"covering {scrubbed_cwes}"
        ),
        "lesson": (
            f"Prioritize verified structural patterns ({scrubbed_rules}) while preserving "
            f"dropped_count == 0 and `{eff_profile}` profile isolation."
        ),
        "evidence": (
            f"Evaluated {len(evaluated)} findings under `{eff_profile}` "
            f"(general_actionable={actionable_cnt}, hackerone_eligible={h1_eligible_cnt}, dropped_count=0)."
        ),
    }
    LeakFirewall.assert_tree_clean({f"experience/{k}": v for k, v in experience.items()})

    if dry_run:
        return {
            "status": "dry_run_skipped",
            "recorded": False,
            "scan_profile": eff_profile,
            "leak_firewall_clean": True,
            "experience": experience,
        }

    eng = Harness2SecurityHarnessEngine(
        runs_root=lib_root,
        surface=RFCHUNT_SURFACE,
        scan_profile=eff_profile,
    )
    adopted_tree = eng.build_base_harness(domain)
    LeakFirewall.assert_tree_clean(adopted_tree)

    lib = Library.for_profile(
        lib_root,
        scan_profile=eff_profile,
        domain=domain,
        surface=RFCHUNT_SURFACE,
    )
    task_id = f"audit_{repo_label}_{eff_profile}"
    edir = lib.record(
        task_id,
        adopted_tree,
        experience,
        picked_label=f"{eff_profile}_flywheel",
        contrast_score=float(actionable_cnt),
        confidence=round(min(1.0, actionable_cnt / float(max(1, len(evaluated)))), 4)
        if evaluated
        else 0.0,
    )
    return {
        "status": "recorded",
        "recorded": True,
        "scan_profile": eff_profile,
        "library_dir": str(lib.dir),
        "entry_dir": str(edir),
        "leak_firewall_clean": True,
        "experience": experience,
    }


def run_reusable_bounty_audit(
    repo_path: str | Path,
    *,
    github_repo: str = "",
    program_handle: str = "vercel",
    program_name: str = "Vercel Open Source Bug Bounty",
    submit_url: str = "https://hackerone.com/vercel/reports/new",
    db_path: str | Path | None = None,
    output_dir: str | Path | None = None,
    findings_override: Sequence[dict[str, Any]] | None = None,
    allow_network: bool = False,
    cool_off_active: bool = True,
    write_drafts: bool = False,
    persist_sqlite: bool = False,
    resolved_count: int = 1,
    dry_run: bool = False,
    scan_profile: str | None = "hackerone",
    har_path: str | Path | None = None,
    enable_poe_escalation: bool = True,
    enable_phi_scan: bool = True,
    enable_harness2_reflection: bool = False,
    harness2_runs_dir: str | Path | None = None,
    policy_text: str = "",
    structured_scopes: Sequence[dict[str, Any]] | None = None,
    external_policy_urls: Sequence[str] = (),
    external_policy_docs: Mapping[str, str] | None = None,
    policy_scopes_html: str = "",
    program_schema: Any | None = None,
) -> dict[str, Any]:
    """
    Runs the complete reusable defensive audit pipeline on a local repository:
    M1/M4/M5 generalized detectors -> M2/M3 pre-staging triage & GitHub duplicate check
    -> M2 FastPoEEscalator (runtime PoE) -> ScanAccuracyGate -> (under `hackerone` profile)
    STRIDE -> 3-pillar dedup -> cash EV -> M2 QA check -> optional local cool-off Markdown
    drafts + SQLite persistence (`held_cool_off`), or (under `general` profile) lossless
    general security audit preserving all severities without HackerOne policy demotions.
    Preserves lossless zero-skip accounting (`dropped_count == 0`).
    """
    root = Path(repo_path).resolve(strict=False)
    head_sha = get_repo_head_sha(root)
    net_allowed = bool(allow_network and os.environ.get("RFCHUNT_OFFLINE") != "1")
    eff_profile = resolve_scan_profile("hackerone" if scan_profile is None else scan_profile)

    active_program_schema: Any | None = None
    pre_test_schema_check: dict[str, Any] = {"status": "skipped_general_profile", "allowed": True}
    program_schema_summary: dict[str, Any] = {"status": "skipped_general_profile"}
    rl_reports_dir = Path(output_dir).parent if output_dir else Path("reports")
    if eff_profile == SCAN_PROFILE_HACKERONE:
        from engine.gmail_h1_rl_ingester import run_pre_hunt_h1_email_rl_sync
        from engine.program_scope_schema import (
            enforce_program_schema_before_testing,
            evaluate_target_against_program_schema,
        )

        pre_hunt_rl = run_pre_hunt_h1_email_rl_sync(reports_dir=rl_reports_dir, dry_run=dry_run)
        eff_rl_priors = pre_hunt_rl.get("priors")
        if program_schema is not None:
            active_program_schema = program_schema
            chk_obj = evaluate_target_against_program_schema(
                active_program_schema,
                repo_path=root if root.exists() else None,
                target_repo=github_repo,
                mode="static",
            )
        else:
            active_program_schema, chk_obj = enforce_program_schema_before_testing(
                program_handle,
                repo_path=root if root.exists() else None,
                target_repo=github_repo,
                mode="static",
                program_name=program_name,
                policy_text=policy_text,
                structured_scopes=structured_scopes,
                policy_scopes_html=policy_scopes_html,
                external_policy_urls=external_policy_urls,
                external_policy_docs=external_policy_docs,
                reports_dir=rl_reports_dir,
                allow_network=False,
                dry_run=dry_run,
                persist=not dry_run,
            )
        pre_test_schema_check = chk_obj.to_dict()
        program_schema_summary = active_program_schema.to_summary_dict()
        if not chk_obj.allowed and findings_override is None:
            return {
                "status": "blocked_by_program_scope_schema",
                "repo_path": str(root),
                "github_repo": github_repo,
                "head_sha": head_sha,
                "scan_profile": eff_profile,
                "hackerone_gates_applied": True,
                "dropped_count": 0,
                "program_scope_schema": program_schema_summary,
                "pre_test_schema_check": pre_test_schema_check,
                "scan_accuracy_summary": {"scan_profile": eff_profile, "dropped_count": 0},
                "pre_hunt_email_rl": pre_hunt_rl,
                "stage_stats": {},
                "poe_escalation": {"status": "skipped_blocked_by_program_scope_schema"},
                "findings_count": 0,
                "evaluated_findings": [],
                "drafts_written": [],
                "upstream_github_summary": {"status": "skipped_blocked_by_program_scope_schema"},
                "harness2_reflection": {"status": "disabled", "recorded": False},
            }
    else:
        pre_hunt_rl = {"status": "skipped_general_profile", "ran": False}
        eff_rl_priors = None

    stage_stats: dict[str, Any] = {}
    if findings_override is not None:
        raw_findings = [dict(f) for f in findings_override]
    else:
        raw_findings, stage_stats = _collect_generalized_bounty_findings(
            root,
            scan_profile=eff_profile,
            har_path=har_path,
            enable_phi_scan=enable_phi_scan,
        )

    # M2 Behavioral PoE escalation (bounded, offline-safe, non-destructive)
    poe_report_summary: dict[str, Any] = {"status": "skipped"}
    if enable_poe_escalation and raw_findings and not dry_run:
        try:
            from engine.fast_poe_escalator import escalate_candidates_fast

            poe_res = escalate_candidates_fast(
                raw_findings,
                repo_path=str(root),
                scan_profile=eff_profile,
                max_candidates=10,
                max_workers=1,
                time_budget_sec=None,
                enable_behavioral_reproducer=True,
                enable_evidence_ladder=True,
            )
            poe_report_summary = (
                poe_res.to_dict() if hasattr(poe_res, "to_dict") else _to_plain_dict(poe_res)
            )
        except (ImportError, RuntimeError, ValueError, TypeError, OSError) as exc:
            poe_report_summary = {"status": "error", "error": str(exc)}

    store: HackerOneTicketStore | None = None
    prior_sigs: list[dict[str, Any]] = []
    program_meta: dict[str, Any] | None = None
    if eff_profile == SCAN_PROFILE_HACKERONE and db_path:
        store = HackerOneTicketStore(str(db_path))
        if hasattr(store, "list_prior_signatures"):
            prior_sigs = list(store.list_prior_signatures())
        if hasattr(store, "list_bounty_programs"):
            progs = store.list_bounty_programs()
            program_meta = next(
                (p for p in progs if str(p.get("handle", "")).lower() == program_handle.lower()),
                None,
            )

    # Profile-aware lossless ScanAccuracyGate (zero HackerOne demotions in `general`)
    accuracy_res = ScanAccuracyGate.apply_to_findings(
        raw_findings,
        target_root=str(root) if root.exists() else None,
        policy_text=policy_text if eff_profile == SCAN_PROFILE_HACKERONE else "",
        program_meta=program_meta if eff_profile == SCAN_PROFILE_HACKERONE else None,
        scan_profile=eff_profile,
        reports_dir=rl_reports_dir,
        program_schema=active_program_schema if eff_profile == SCAN_PROFILE_HACKERONE else None,
    )
    raw_findings = list(accuracy_res.get("findings") or raw_findings)
    scan_accuracy_summary = dict(accuracy_res.get("summary") or {})

    stride: DynamicStrideThreatEngine | None = None
    stride_model: dict[str, Any] = {}
    if eff_profile == SCAN_PROFILE_HACKERONE:
        stride = DynamicStrideThreatEngine()
        spec = stride.extract_target_threat_model_spec(str(root))
        stride_model = {"target_threat_model_spec": _to_plain_dict(spec)}
    repo_url = f"https://github.com/{github_repo}" if github_repo else ""

    evaluated: list[dict[str, Any]] = []
    drafts_written: list[str] = []

    for idx, finding in enumerate(raw_findings, start=1):
        ep_upper = str(finding.get("epistemic_status") or "").strip().upper()
        tier_upper = str(finding.get("accuracy_tier") or "").strip().upper()
        is_refuted = (
            ep_upper == EpistemicStatus.REFUTED.value
            or tier_upper == "REFUTED_INACCURATE"
        )
        general_actionable = not is_refuted

        slug = re.sub(
            r"[^A-Z0-9]+",
            "_",
            f"{program_handle}_{root.name}_{finding.get('rule_id', idx)}".upper(),
        ).strip("_")
        draft_id = str(finding.get("draft_id") or f"H1-{slug[:44]}-{idx:03d}")
        bundle_path = ""
        qa_dict: dict[str, Any] = {}

        if eff_profile != SCAN_PROFILE_HACKERONE:
            # General security scan profile: zero HackerOne gating, drafting, or SQLite bounty tickets
            st = {
                "verdict": "SKIPPED_GENERAL_PROFILE",
                "crosses_trust_boundary": True,
                "scan_profile": SCAN_PROFILE_GENERAL,
            }
            dg = {
                "gate_verdict": "GENERAL_AUDIT",
                "scan_profile": SCAN_PROFILE_GENERAL,
            }
            gh_dup = {
                "is_duplicate": False,
                "duplicate_check_status": "skipped_general_profile",
            }
            triage_dict = {
                "verdict": "SKIPPED_GENERAL_PROFILE",
                "is_rejected": False,
            }
            ev = {
                "cash_ev_usd": 0.0,
                "expected_payout_usd": 0.0,
                "p_valid": 0.0,
                "p_duplicate": 0.0,
                "scan_profile": SCAN_PROFILE_GENERAL,
            }
            r3_gate: dict[str, Any] | None = None
            h1_sev_eligible = False
        else:
            assert stride is not None
            st = _to_plain_dict(stride.evaluate_finding_against_threat_model(finding, stride_model))
            dg = _to_plain_dict(
                evaluate_dedup_gate(
                    finding,
                    program_handle=program_handle,
                    resolved_count=resolved_count,
                    prior_signatures=prior_sigs,
                    local_repo_path=str(root),
                    repo_url=repo_url,
                    allow_network=net_allowed,
                    dry_run=dry_run,
                )
            )
            ev = _to_plain_dict(
                score_finding_cash_ev(
                    finding,
                    program_meta=program_meta,
                    stride_model=stride_model,
                    cool_off_active=cool_off_active,
                    allow_network_dup_check=False,
                    prior_signatures=prior_sigs,
                    local_repo_path=str(root),
                    dry_run=dry_run,
                    rl_priors=eff_rl_priors,
                )
            )

            # M3 GitHub public issue/advisory/commit duplicate check
            gh_dup = {"is_duplicate": False, "duplicate_check_status": "not_checked"}
            if github_repo or root.exists():
                try:
                    from engine.freshness_watcher import check_public_issue_duplicates

                    gh_dup = check_public_issue_duplicates(
                        github_repo,
                        finding,
                        allow_network=net_allowed,
                        local_repo_path=str(root),
                    )
                except (ImportError, RuntimeError, ValueError, TypeError, OSError) as exc:
                    gh_dup = {"is_duplicate": False, "duplicate_check_status": f"error:{exc}"}

            # M2 Pre-staging triage verdict
            triage_dict = {"verdict": "VALID_RUNTIME_CANDIDATE", "is_rejected": False}
            try:
                from engine.draft_triager import triage_draft_candidate

                triage_res = triage_draft_candidate(
                    draft_id=str(finding.get("draft_id") or f"{program_handle}-{idx}"),
                    program_handle=program_handle,
                    rule_id=str(finding.get("rule_id") or ""),
                    title=str(finding.get("title") or ""),
                    cwe=str(finding.get("cwe") or ""),
                    scanner=str(finding.get("scanner") or ""),
                    file_path=str(finding.get("file_path") or ""),
                    line_number=int(finding.get("line_start") or finding.get("line_number") or 0),
                    epistemic_status=str(finding.get("epistemic_status") or ""),
                    submission_eligible=bool(finding.get("poc_verified_runtime")),
                    evidence=str(finding.get("evidence") or ""),
                    description=str(finding.get("summary") or finding.get("description") or ""),
                    repo_path=str(root),
                )
                triage_dict = triage_res.to_dict() if hasattr(triage_res, "to_dict") else _to_plain_dict(triage_res)
                triage_dict["is_rejected"] = bool(getattr(triage_res, "is_rejected", False))
            except (ImportError, RuntimeError, ValueError, TypeError, OSError) as exc:
                triage_dict["triage_error"] = str(exc)

            sev_low = str(finding.get("severity") or "medium").strip().lower()
            triage_rejected = bool(triage_dict.get("is_rejected"))
            gh_is_dup = bool(gh_dup.get("is_duplicate"))
            r3_gate = evaluate_taint_and_runtime_poc_gate(
                finding,
                repo_path=root,
                file_path=str(finding.get("file_path") or ""),
                line_number=int(finding.get("line_start") or finding.get("line_number") or 0),
                verification_meta=(
                    finding.get("verification_meta")
                    if isinstance(finding.get("verification_meta"), dict)
                    else None
                ),
                poc_transcript=str(
                    finding.get("poc_transcript")
                    or finding.get("runtime_transcript")
                    or finding.get("verification_transcript")
                    or finding.get("poc_output")
                    or ""
                ),
            )
            ps_v = finding.get("program_schema_verdict")
            schema_blocked = isinstance(ps_v, dict) and ps_v.get("allowed") is False
            h1_sev_eligible = (
                sev_low in ("high", "critical")
                and not triage_rejected
                and not gh_is_dup
                and not is_refuted
                and not schema_blocked
                and bool(r3_gate["passed"])
            )

            if write_drafts and output_dir and h1_sev_eligible:
                out_dir = Path(output_dir)
                out_dir.mkdir(parents=True, exist_ok=True)
                md_path = out_dir / f"DRAFT_{slug[:56]}_{idx:03d}.md"
                md_text = render_defensive_cool_off_draft(
                    finding,
                    program_name=program_name,
                    github_repo=github_repo,
                    head_sha=head_sha,
                    stride_eval=st,
                    dedup_eval=dg,
                    ev_eval=ev,
                )
                try:
                    from engine.draft_qa_checker import audit_draft_text

                    qa_res = audit_draft_text(
                        report_id=idx,
                        title=str(finding.get("title") or draft_id),
                        body=md_text,
                        program=program_handle,
                        repo_root=str(root),
                    )
                    qa_dict = _to_plain_dict(qa_res)
                    if getattr(qa_res, "repaired_body", None):
                        md_text = str(qa_res.repaired_body)
                except (ImportError, RuntimeError, ValueError, TypeError, OSError) as exc:
                    qa_dict = {"status": "error", "error": str(exc)}
                md_path.write_text(md_text, encoding="utf-8")
                bundle_path = str(md_path)
                drafts_written.append(bundle_path)

            if persist_sqlite and store is not None:
                fp = make_stable_draft_fingerprint(program_handle, github_repo, finding)
                is_runtime = bool(finding.get("poc_verified_runtime")) or (
                    str(finding.get("epistemic_status") or "") == EpistemicStatus.PROVEN_RUNTIME.value
                )
                poe_lvl = int(finding.get("poe_level") or (3 if is_runtime else 1))
                if triage_rejected:
                    raw_t_state = str(triage_dict.get("target_ticket_state") or "informative_prevented").strip()
                    persist_state = (
                        raw_t_state
                        if raw_t_state in ("informative_prevented", "hardening_pr_only", "duplicate_risk_hold", "needs_live_poc")
                        else "informative_prevented"
                    )
                    persist_reason = f"triage_rejected:{triage_dict.get('reason_code', 'fp')}"
                elif gh_is_dup:
                    persist_state = "duplicate_risk_hold"
                    persist_reason = "github_public_duplicate_match"
                elif h1_sev_eligible:
                    persist_state = "held_cool_off"
                    persist_reason = "reusable_pipeline_defensive_cool_off_draft"
                elif schema_blocked:
                    persist_state = "informative_prevented"
                    persist_reason = f"program_scope_schema_blocked:{ps_v.get('verdict', 'rule_violation')}"
                elif r3_gate is not None and not r3_gate["passed"] and sev_low in ("high", "critical"):
                    persist_state = "hardening_pr_only"
                    persist_reason = f"r3_blocked:{r3_gate['rejection_code']}"
                else:
                    persist_state = "hardening_pr_only"
                    persist_reason = "below_hackerone_high_critical_floor"
                f_verif_meta = (
                    finding.get("verification_meta")
                    if isinstance(finding.get("verification_meta"), dict)
                    else {}
                )
                draft = HackerOneReportDraft(
                    draft_id=draft_id,
                    fingerprint=fp,
                    program_handle=program_handle,
                    submit_url=submit_url,
                    title=str(finding.get("title") or draft_id),
                    weakness_cwe=str(finding.get("cwe") or "CWE-284"),
                    severity_rating=sev_low,
                    asset_identifier=repo_url or root.name,
                    evidence_lane="PROVEN_RUNTIME" if is_runtime else "DETERMINISTIC_STATIC",
                    poe_level=poe_lvl,
                    vulnerability_information=str(finding.get("summary") or ""),
                    impact=str(finding.get("impact") or ""),
                    source_rule_id=str(finding.get("rule_id") or "RFCHUNT-STATIC"),
                    source_scanner=str(finding.get("scanner") or "RFCHunt-SemanticBoundary"),
                    epistemic_status=str(
                        finding.get("epistemic_status") or EpistemicStatus.PROVEN_STATIC_INVARIANT.value
                    ),
                    draft_only_cool_off=True,
                    site_draft_saved=False,
                    cash_ev_usd=float(ev.get("cash_ev_usd") or 0.0),
                    expected_payout_usd=float(ev.get("expected_payout_usd") or 0.0),
                    p_valid=float(ev.get("p_valid") or 0.0),
                    p_duplicate=float(ev.get("p_duplicate") or 0.0),
                    stride_category=str(st.get("stride_category") or ""),
                    stride_boundary_verdict=str(st.get("verdict") or ""),
                    required_runtime=str((ev.get("runtime_poc") or {}).get("required_runtime") or "python"),
                    poc_verified_runtime=is_runtime,
                    verification_backend=str(
                        finding.get("verification_backend") or f_verif_meta.get("backend") or ""
                    ),
                    poc_transcript=str(
                        finding.get("poc_transcript")
                        or finding.get("runtime_transcript")
                        or finding.get("verification_transcript")
                        or ""
                    ),
                    taint_slice=finding.get("taint_slice"),
                    taint_path=str(finding.get("taint_path") or ""),
                    attacker_entry_point=str(finding.get("attacker_entry_point") or ""),
                    trust_boundary=str(finding.get("trust_boundary") or st.get("target_boundary") or ""),
                    sink_expression=str(finding.get("sink_expression") or finding.get("sink") or ""),
                    repo_path=str(root),
                    file_path=str(finding.get("file_path") or ""),
                    line_number=int(finding.get("line_start") or finding.get("line_number") or 0),
                )
                store.upsert_draft(
                    draft,
                    state=persist_state,
                    bundle_path=bundle_path,
                    program_name=program_name,
                    offers_bounties=True,
                    reason=persist_reason,
                    actor="rfchunt-bounty-audit-pipeline",
                    target_boundary=str(st.get("target_boundary") or ""),
                    duplicate_check_status=str(gh_dup.get("duplicate_check_status") or dg.get("gate_verdict") or ""),
                )

        evaluated.append(
            {
                "draft_id": draft_id,
                "hackerone_eligible": h1_sev_eligible,
                "general_actionable": general_actionable,
                "scan_profile": eff_profile,
                "finding": finding,
                "stride": st,
                "dedup": dg,
                "github_duplicate": gh_dup,
                "triage": triage_dict,
                "qa": qa_dict,
                "ev": ev,
                "r3_gate": r3_gate,
                "bundle_path": bundle_path,
            }
        )

    upstream = inspect_github_upstream_security(
        github_repo,
        [str(f.get("file_path") or "") for f in raw_findings],
        allow_network=net_allowed,
    )

    if enable_harness2_reflection:
        harness2_reflection = _record_harness2_audit_reflection(
            root=root,
            eff_profile=eff_profile,
            evaluated=evaluated,
            output_dir=output_dir,
            harness2_runs_dir=harness2_runs_dir,
            dry_run=dry_run,
        )
    else:
        harness2_reflection = {"status": "disabled", "recorded": False}

    return {
        "repo_path": str(root),
        "github_repo": github_repo,
        "head_sha": head_sha,
        "scan_profile": eff_profile,
        "hackerone_gates_applied": eff_profile == SCAN_PROFILE_HACKERONE,
        "dropped_count": 0,
        "program_scope_schema": program_schema_summary,
        "pre_test_schema_check": pre_test_schema_check,
        "scan_accuracy_summary": scan_accuracy_summary,
        "pre_hunt_email_rl": pre_hunt_rl,
        "stage_stats": stage_stats,
        "poe_escalation": poe_report_summary,
        "findings_count": len(evaluated),
        "evaluated_findings": evaluated,
        "drafts_written": drafts_written,
        "upstream_github_summary": upstream,
        "harness2_reflection": harness2_reflection,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="RFCHunt Reusable Local Bug Bounty Static Audit, STRIDE, Dedup & Cool-Off Draft Pipeline"
    )
    parser.add_argument("--folder", "--repo", dest="repo_path", required=True, help="Local repository folder to audit")
    parser.add_argument("--github-repo", default="", help="GitHub owner/repo for permalinks and optional dedup lookup")
    parser.add_argument("--program-handle", default="vercel", help="Bug bounty program handle")
    parser.add_argument("--program-name", default="Vercel Open Source Bug Bounty", help="Display program name")
    parser.add_argument("--db", dest="db_path", default="", help="Path to hackerone_tickets.db")
    parser.add_argument("--output-dir", default="", help="Directory for local defensive cool-off Markdown drafts")
    parser.add_argument("--allow-network", action="store_true", help="Enable read-only GitHub API advisory/PR lookup")
    parser.add_argument("--write-drafts", action="store_true", help="Write strictly defensive local Markdown drafts")
    parser.add_argument("--persist-sqlite", action="store_true", help="Upsert held_cool_off drafts into SQLite")
    parser.add_argument(
        "--scan-profile",
        choices=["general", "hackerone"],
        default="hackerone",
        help="Scan policy profile ('hackerone' default for bounty audit, or 'general' for lossless non-bounty audit)",
    )
    parser.add_argument("--json-out", default="", help="Optional path to write full JSON summary")
    args = parser.parse_args(argv)

    summary = run_reusable_bounty_audit(
        args.repo_path,
        github_repo=args.github_repo,
        program_handle=args.program_handle,
        program_name=args.program_name,
        db_path=args.db_path or None,
        output_dir=args.output_dir or None,
        allow_network=args.allow_network,
        cool_off_active=True,
        write_drafts=args.write_drafts,
        persist_sqlite=args.persist_sqlite,
        scan_profile=args.scan_profile,
    )
    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")

    print(
        json.dumps(
            {
                "repo_path": summary["repo_path"],
                "github_repo": summary["github_repo"],
                "head_sha": summary["head_sha"],
                "findings_count": summary["findings_count"],
                "drafts_written": summary["drafts_written"],
                "rules": [
                    {
                        "draft_id": e["draft_id"],
                        "rule_id": e["finding"].get("rule_id"),
                        "severity": e["finding"].get("severity"),
                        "file_path": e["finding"].get("file_path"),
                        "line": e["finding"].get("line_start"),
                        "cash_ev_usd": e["ev"].get("cash_ev_usd"),
                        "stride": e["stride"].get("verdict"),
                        "dedup": e["dedup"].get("gate_verdict"),
                    }
                    for e in summary["evaluated_findings"]
                ],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
