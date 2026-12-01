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
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from engine.cash_bounty_tuner import score_finding_cash_ev
from engine.dedup_gate import evaluate_dedup_gate
from engine.epistemic_state import EpistemicStatus
from engine.hackerone_porter import HackerOneReportDraft, HackerOneTicketStore
from engine.stride_engine import DynamicStrideThreatEngine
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
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
            creationflags=_CREATE_NO_WINDOW,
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
    timeout_sec: int = 15,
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
            f"- **Pre-Submission Requirement**: Run a local defensive unit test verifying the invariant violation and fix on the latest target release before considering any disclosure after cool-off.",
            "",
        ]
    )
    return "\n".join(lines)


def run_reusable_bounty_audit(
    repo_path: Union[str, Path],
    *,
    github_repo: str = "",
    program_handle: str = "vercel",
    program_name: str = "Vercel Open Source Bug Bounty",
    submit_url: str = "https://hackerone.com/vercel/reports/new",
    db_path: Optional[Union[str, Path]] = None,
    output_dir: Optional[Union[str, Path]] = None,
    findings_override: Optional[Sequence[Dict[str, Any]]] = None,
    allow_network: bool = False,
    cool_off_active: bool = True,
    write_drafts: bool = False,
    persist_sqlite: bool = False,
    resolved_count: int = 1,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """
    Runs the complete reusable defensive audit pipeline on a local repository:
    static detectors -> STRIDE -> 3-pillar dedup -> cash EV -> optional local cool-off
    Markdown drafts + SQLite persistence (`held_cool_off`).
    """
    root = Path(repo_path).resolve(strict=False)
    head_sha = get_repo_head_sha(root)
    net_allowed = bool(allow_network and os.environ.get("RFCHUNT_OFFLINE") != "1")

    from engine.gmail_h1_rl_ingester import run_pre_hunt_h1_email_rl_sync

    rl_reports_dir = Path(output_dir).parent if output_dir else Path("reports")
    pre_hunt_rl = run_pre_hunt_h1_email_rl_sync(reports_dir=rl_reports_dir, dry_run=dry_run)
    eff_rl_priors = pre_hunt_rl.get("priors")

    raw_findings: List[Dict[str, Any]] = (
        [dict(f) for f in findings_override]
        if findings_override is not None
        else scan_repository_ts_auth_edge(root)
    )

    store: Optional[HackerOneTicketStore] = None
    prior_sigs: List[Dict[str, Any]] = []
    program_meta: Optional[Dict[str, Any]] = None
    if db_path:
        store = HackerOneTicketStore(str(db_path))
        if hasattr(store, "list_prior_signatures"):
            prior_sigs = list(store.list_prior_signatures())
        if hasattr(store, "list_bounty_programs"):
            progs = store.list_bounty_programs()
            program_meta = next(
                (p for p in progs if str(p.get("handle", "")).lower() == program_handle.lower()),
                None,
            )

    stride = DynamicStrideThreatEngine()
    spec = stride.extract_target_threat_model_spec(str(root))
    stride_model = {"target_threat_model_spec": _to_plain_dict(spec)}
    repo_url = f"https://github.com/{github_repo}" if github_repo else ""

    evaluated: List[Dict[str, Any]] = []
    drafts_written: List[str] = []

    for idx, finding in enumerate(raw_findings, start=1):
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

        sev_low = str(finding.get("severity") or "medium").strip().lower()
        h1_sev_eligible = sev_low in ("high", "critical")

        slug = re.sub(r"[^A-Z0-9]+", "_", f"{program_handle}_{root.name}_{finding.get('rule_id', idx)}".upper()).strip("_")
        draft_id = str(finding.get("draft_id") or f"H1-{slug[:44]}-{idx:03d}")
        bundle_path = ""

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
            md_path.write_text(md_text, encoding="utf-8")
            bundle_path = str(md_path)
            drafts_written.append(bundle_path)

        if persist_sqlite and store is not None:
            fp = make_stable_draft_fingerprint(program_handle, github_repo, finding)
            draft = HackerOneReportDraft(
                draft_id=draft_id,
                fingerprint=fp,
                program_handle=program_handle,
                submit_url=submit_url,
                title=str(finding.get("title") or draft_id),
                weakness_cwe=str(finding.get("cwe") or "CWE-284"),
                severity_rating=sev_low,
                asset_identifier=repo_url or root.name,
                evidence_lane="DETERMINISTIC_STATIC",
                poe_level=1,
                vulnerability_information=str(finding.get("summary") or ""),
                impact=str(finding.get("impact") or ""),
                source_rule_id=str(finding.get("rule_id") or "RFCHUNT-STATIC"),
                source_scanner=str(finding.get("scanner") or "RFCHunt-TsAuthEdgeDetector"),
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
                required_runtime=str((ev.get("runtime_poc") or {}).get("required_runtime") or "node_js"),
                poc_verified_runtime=False,
            )
            store.upsert_draft(
                draft,
                state="held_cool_off" if h1_sev_eligible else "hardening_pr_only",
                bundle_path=bundle_path,
                program_name=program_name,
                offers_bounties=True,
                reason=(
                    "reusable_pipeline_defensive_cool_off_draft"
                    if h1_sev_eligible
                    else "below_hackerone_high_critical_floor"
                ),
                actor="rfchunt-bounty-audit-pipeline",
                target_boundary=str(st.get("target_boundary") or ""),
                duplicate_check_status=str(dg.get("gate_verdict") or ""),
            )

        evaluated.append(
            {
                "draft_id": draft_id,
                "hackerone_eligible": h1_sev_eligible,
                "finding": finding,
                "stride": st,
                "dedup": dg,
                "ev": ev,
                "bundle_path": bundle_path,
            }
        )

    upstream = inspect_github_upstream_security(
        github_repo,
        [str(f.get("file_path") or "") for f in raw_findings],
        allow_network=net_allowed,
    )

    return {
        "repo_path": str(root),
        "github_repo": github_repo,
        "head_sha": head_sha,
        "pre_hunt_email_rl": pre_hunt_rl,
        "findings_count": len(evaluated),
        "evaluated_findings": evaluated,
        "drafts_written": drafts_written,
        "upstream_github_summary": upstream,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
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
