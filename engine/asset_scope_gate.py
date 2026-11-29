"""
RFCHunt Pillar 1: Asset Scope & Active Maintenance Gate
======================================================
Enforces pre-submission verification of repository scope and maintenance vitality:
1. Program Scope Matching:
   - Validates that target repository matches explicit in-scope assets declared
     in program policy (`in_scope_repos_json`).
   - Rejects unlisted repos for programs requiring explicit repo scope.
2. Active Maintenance Verification:
   - Scans README, package metadata, and commit history for deprecation/archival notices.
   - Prevents reports on unmaintained/abandoned/retired components (e.g. Ruby #4244460:
     "WEBrick is no longer part of Ruby since Ruby 3.0").
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union


_DEPRECATION_ARCHIVE_RX = re.compile(
    r"(?:"
    r"\b(?:this\s+(?:repository|repo|project|package|gem|module|library)\s+is\s+)?(?:archived|deprecated|unmaintained|abandoned|end\s+of\s+life|eol|retired)\b"
    r"|\bno\s+longer\s+(?:part\s+of|maintained|supported|developed|in\s+active\s+development)\b"
    r"|\bhas\s+been\s+(?:deprecated|archived|retired|superseded|discontinued)\b"
    r"|\bplease\s+(?:use|migrate\s+to)\s+[^.\n]+instead\b"
    r")",
    re.IGNORECASE,
)


@dataclass
class AssetScopeVerdict:
    """Verdict on repository scope validity and active maintenance status."""

    repo_identifier: str
    program_handle: str
    in_scope: bool
    actively_maintained: bool
    verdict: str  # ASSET_QUALIFIED | ASSET_OUT_OF_SCOPE | ASSET_DEPRECATED_OR_ARCHIVED
    last_commit_utc: Optional[str] = None
    age_days: Optional[float] = None
    matched_deprecation_notice: str = ""
    rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AssetScopeGate:
    """Verifies that a repository is both explicitly in-scope and actively maintained."""

    @classmethod
    def evaluate_asset(
        cls,
        repo_path: Union[str, Path],
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        github_repo: str = "",
    ) -> AssetScopeVerdict:
        root = Path(repo_path).resolve()
        prog = program_meta or {}
        handle = str(prog.get("handle") or "").strip().lower()

        ident = github_repo or root.name
        in_scope_repos_raw = prog.get("in_scope_repos_json") or prog.get("in_scope_repos") or []
        if isinstance(in_scope_repos_raw, str):
            try:
                in_scope_repos = json.loads(in_scope_repos_raw)
            except Exception:
                in_scope_repos = []
        else:
            in_scope_repos = list(in_scope_repos_raw)

        # 1. In-Scope Validation
        in_scope = True
        rationale_bits: List[str] = []

        if in_scope_repos:
            # If program lists explicit source code scopes, repo must match at least one
            norm_targets = [r.rstrip("/").lower() for r in in_scope_repos if r]
            ident_norm = ident.rstrip("/").lower()
            matched = any(
                ident_norm.endswith(t.split("github.com/")[-1]) or t.endswith(ident_norm) or ident_norm in t
                for t in norm_targets
            )
            if not matched:
                in_scope = False
                rationale_bits.append(f"Repository '{ident}' not found in program in-scope list ({len(in_scope_repos)} declared assets).")

        # 2. Deprecation / Archival Notice Scan in README & package configs
        deprecation_found = ""
        doc_candidates = ("README.md", "README", "readme.markdown", "package.json", "SECURITY.md")
        for doc_name in doc_candidates:
            p = root / doc_name
            if p.is_file():
                try:
                    txt = p.read_text(encoding="utf-8", errors="ignore")[:10_000]
                    m = _DEPRECATION_ARCHIVE_RX.search(txt)
                    if m:
                        deprecation_found = f"{doc_name}: '{m.group(0).strip()}'"
                        break
                except OSError:
                    continue

        # 3. Commit Recency Check (via git log if available)
        last_commit_iso: Optional[str] = None
        age_days: Optional[float] = None
        if (root / ".git").exists():
            try:
                res = subprocess.run(
                    ["git", "log", "-1", "--format=%ct"],
                    cwd=str(root),
                    capture_output=True,
                    text=True,
                    shell=False,
                    check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
                )
                if res.returncode == 0 and res.stdout.strip().isdigit():
                    ts = int(res.stdout.strip())
                    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
                    last_commit_iso = dt.isoformat()
                    age_days = (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0
            except Exception:
                pass

        # Evaluate vitality
        actively_maintained = True
        if deprecation_found:
            actively_maintained = False
            rationale_bits.append(f"Deprecation/archival notice detected ({deprecation_found}).")
        elif age_days is not None and age_days > 730:  # > 2 years no commits
            actively_maintained = False
            rationale_bits.append(f"Inactive commit history ({age_days:.0f} days since last commit).")

        # Compute final verdict
        if not in_scope:
            v_str = "ASSET_OUT_OF_SCOPE"
        elif not actively_maintained:
            v_str = "ASSET_DEPRECATED_OR_ARCHIVED"
        else:
            v_str = "ASSET_QUALIFIED"

        if not rationale_bits:
            rationale_bits.append("Repository is actively maintained and explicitly in-scope.")

        return AssetScopeVerdict(
            repo_identifier=ident,
            program_handle=handle,
            in_scope=in_scope,
            actively_maintained=actively_maintained,
            verdict=v_str,
            last_commit_utc=last_commit_iso,
            age_days=round(age_days, 1) if age_days is not None else None,
            matched_deprecation_notice=deprecation_found,
            rationale="; ".join(rationale_bits),
        )


__all__ = [
    "AssetScopeGate",
    "AssetScopeVerdict",
]
