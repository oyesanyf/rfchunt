#!/usr/bin/env python3
"""Defensive Weird Machine (DWM) analyzer.

Analyzes a supplied, declarative application model and normalized security findings.
It performs no network access, probing, exploitation, payload generation, or code execution.
The output is a prioritization aid, not proof of exploitability.
"""
from __future__ import annotations

import argparse
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys
from typing import Any

# CWE-to-capability mapping is intentionally conservative and descriptive.
# It labels classes of potentially exposed behavior; it does not test them.
CWE_CAPABILITIES: dict[str, tuple[str, str]] = {
    "CWE-22": ("filesystem_access", "Path traversal can expose unintended file access."),
    "CWE-23": ("filesystem_access", "Relative path traversal can expose unintended file access."),
    "CWE-36": ("filesystem_access", "Absolute path traversal can expose unintended file access."),
    "CWE-78": ("process_execution", "OS command injection can expose process execution."),
    "CWE-89": ("database_query", "SQL injection can expose unintended database operations."),
    "CWE-94": ("code_evaluation", "Code injection can expose unintended code evaluation."),
    "CWE-95": ("code_evaluation", "Dynamic evaluation injection can expose code evaluation."),
    "CWE-125": ("memory_disclosure", "Out-of-bounds reads can expose process memory."),
    "CWE-190": ("memory_corruption", "Integer overflow can contribute to unsafe memory operations."),
    "CWE-200": ("information_disclosure", "Information exposure may reveal sensitive data."),
    "CWE-269": ("privilege_boundary", "Improper privilege management can weaken privilege boundaries."),
    "CWE-276": ("privilege_boundary", "Incorrect default permissions can expose protected resources."),
    "CWE-287": ("authentication", "Improper authentication can weaken identity checks."),
    "CWE-306": ("authentication", "Missing authentication can expose a protected operation."),
    "CWE-319": ("transport_confidentiality", "Cleartext transmission can expose sensitive information."),
    "CWE-352": ("request_integrity", "CSRF can cause unintended authenticated actions."),
    "CWE-434": ("file_upload", "Unrestricted file upload can introduce untrusted content."),
    "CWE-502": ("object_deserialization", "Unsafe deserialization can instantiate attacker-controlled objects."),
    "CWE-611": ("xml_external_entity", "XXE can expose unintended file or network access."),
    "CWE-639": ("object_authorization", "Authorization bypass can expose another user's objects."),
    "CWE-668": ("resource_exposure", "Resource exposure can cross intended security boundaries."),
    "CWE-732": ("filesystem_permissions", "Incorrect permissions can expose protected resources."),
    "CWE-798": ("credential_exposure", "Hard-coded credentials can expose privileged access."),
    "CWE-862": ("authorization", "Missing authorization can expose protected operations."),
    "CWE-863": ("authorization", "Incorrect authorization can expose protected operations."),
    "CWE-918": ("server_side_request", "SSRF can expose server-side network access."),
}

SENSITIVE_TYPES = {
    "database",
    "database_cluster",
    "secrets",
    "secret_store",
    "identity_provider",
    "privileged_api",
    "admin_console",
    "payment_system",
    "phi_store",
    "object_storage",
    "production_control_plane",
    "execution_service",
}

SENSITIVE_CAPABILITIES = {
    "process_execution",
    "code_evaluation",
    "credential_exposure",
    "privilege_boundary",
    "authorization",
    "authentication",
    "database_query",
    "filesystem_access",
    "server_side_request",
    "object_deserialization",
    "xml_external_entity",
    "memory_corruption",
    "memory_disclosure",
    "object_authorization",
}

SEVERITY_WEIGHT = {
    "critical": 40,
    "high": 30,
    "medium": 18,
    "low": 8,
    "info": 2,
    "unknown": 5,
}


@dataclass
class Finding:
    finding_id: str
    asset_id: str
    severity: str
    cwe: str | None
    title: str
    status: str = "open"
    confidence: str = "medium"
    source: str = "unspecified"
    cve: str | None = None
    fixed_version: str | None = None


@dataclass
class FindingSignal:
    finding_id: str
    asset_id: str
    severity: str
    capability: str
    title: str
    explanation: str
    source: str
    confidence: str
    status: str


@dataclass
class RiskPath:
    entrypoint: str
    sensitive_target: str
    path: list[str]
    path_edges: list[dict[str, Any]]
    finding_ids: list[str]
    capabilities: list[str]
    score: int
    reasons: list[str]


def _require_list(data: dict[str, Any], key: str) -> list[Any]:
    value = data.get(key, [])
    if not isinstance(value, list):
        raise ValueError(f"'{key}' must be a list")
    return value


def load_model(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read input JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Input root must be a JSON object")
    for key in ("assets", "relationships", "findings"):
        _require_list(data, key)
    return data


def normalize_cwe(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().upper()
    if not text:
        return None
    if text.isdigit():
        return f"CWE-{text}"
    if text.startswith("CWE-") and text[4:].isdigit():
        return text
    return None


def parse_findings(raw_findings: list[dict[str, Any]], asset_ids: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    for i, raw in enumerate(raw_findings):
        if not isinstance(raw, dict):
            raise ValueError(f"findings[{i}] must be an object")
        fid = str(raw.get("id", "")).strip()
        aid = str(raw.get("asset_id", "")).strip()
        if not fid or fid in seen:
            raise ValueError(f"findings[{i}] needs a unique non-empty 'id'")
        if aid not in asset_ids:
            raise ValueError(f"Finding {fid!r} references unknown asset_id {aid!r}")
        sev = str(raw.get("severity", "unknown")).lower()
        if sev not in SEVERITY_WEIGHT:
            sev = "unknown"
        confidence = str(raw.get("confidence", "medium")).lower()
        if confidence not in {"high", "medium", "low"}:
            confidence = "medium"
        findings.append(
            Finding(
                finding_id=fid,
                asset_id=aid,
                severity=sev,
                cwe=normalize_cwe(raw.get("cwe")),
                title=str(raw.get("title", "Untitled finding")),
                status=str(raw.get("status", "open")).lower(),
                confidence=confidence,
                source=str(raw.get("source", "unspecified")),
                cve=str(raw["cve"]) if raw.get("cve") else None,
                fixed_version=str(raw["fixed_version"]) if raw.get("fixed_version") else None,
            )
        )
        seen.add(fid)
    return findings


def shortest_path(
    adjacency: dict[str, list[dict[str, Any]]], start: str, goal: str
) -> tuple[list[str], list[dict[str, Any]]] | None:
    queue = deque([start])
    previous: dict[str, tuple[str, dict[str, Any]] | None] = {start: None}
    while queue:
        node = queue.popleft()
        if node == goal:
            break
        for edge in adjacency.get(node, []):
            nxt = edge["target"]
            if nxt not in previous:
                previous[nxt] = (node, edge)
                queue.append(nxt)
    if goal not in previous:
        return None
    nodes = [goal]
    edges: list[dict[str, Any]] = []
    cur = goal
    while previous[cur] is not None:
        parent, edge = previous[cur]  # type: ignore[misc]
        edges.append(edge)
        nodes.append(parent)
        cur = parent
    return list(reversed(nodes)), list(reversed(edges))


def analyze(data: dict[str, Any]) -> dict[str, Any]:
    raw_assets = _require_list(data, "assets")
    raw_edges = _require_list(data, "relationships")
    raw_findings = _require_list(data, "findings")

    assets: dict[str, dict[str, Any]] = {}
    for i, asset in enumerate(raw_assets):
        if not isinstance(asset, dict):
            raise ValueError(f"assets[{i}] must be an object")
        aid = str(asset.get("id", "")).strip()
        if not aid or aid in assets:
            raise ValueError(f"assets[{i}] needs a unique non-empty 'id'")
        assets[aid] = {
            **asset,
            "id": aid,
            "type": str(asset.get("type", "service")).lower(),
            "exposure": str(asset.get("exposure", "internal")).lower(),
        }

    findings = parse_findings(raw_findings, set(assets))
    by_asset: dict[str, list[Finding]] = defaultdict(list)
    signals: list[FindingSignal] = []
    for finding in findings:
        by_asset[finding.asset_id].append(finding)
        mapped = CWE_CAPABILITIES.get(finding.cwe or "")
        if mapped and finding.status not in {"closed", "fixed", "false_positive", "accepted"}:
            cap, explanation = mapped
            signals.append(
                FindingSignal(
                    finding_id=finding.finding_id,
                    asset_id=finding.asset_id,
                    severity=finding.severity,
                    capability=cap,
                    title=finding.title,
                    explanation=explanation,
                    source=finding.source,
                    confidence=finding.confidence,
                    status=finding.status,
                )
            )

    adjacency: dict[str, list[dict[str, Any]]] = defaultdict(list)
    normalized_edges: list[dict[str, Any]] = []
    for i, edge in enumerate(raw_edges):
        if not isinstance(edge, dict):
            raise ValueError(f"relationships[{i}] must be an object")
        src, dst = str(edge.get("source", "")), str(edge.get("target", ""))
        if src not in assets or dst not in assets:
            raise ValueError(f"relationships[{i}] references unknown asset: {src!r} -> {dst!r}")
        normalized = {
            "source": src,
            "target": dst,
            "kind": str(edge.get("kind", "depends_on")),
            "authn": bool(edge.get("authn", False)),
            "authz": bool(edge.get("authz", False)),
            "validated_input": bool(edge.get("validated_input", False)),
            "notes": str(edge.get("notes", "")),
        }
        adjacency[src].append(normalized)
        normalized_edges.append(normalized)

    entrypoints = [a for a in assets.values() if a["exposure"] in {"internet", "public", "external"}]
    sensitive_targets = [
        a for a in assets.values() if a["type"] in SENSITIVE_TYPES or a.get("sensitive") is True
    ]

    risk_paths: list[RiskPath] = []
    for entry in entrypoints:
        for target in sensitive_targets:
            if entry["id"] == target["id"]:
                path_result = ([entry["id"]], [])
            else:
                path_result = shortest_path(adjacency, entry["id"], target["id"])
            if not path_result:
                continue
            nodes, edges = path_result
            path_findings = [
                f
                for node in nodes
                for f in by_asset.get(node, [])
                if f.status not in {"closed", "fixed", "false_positive", "accepted"}
            ]
            if not path_findings:
                # A relationship-only path is not enough to claim a vulnerability.
                continue
            path_signals = [s for s in signals if s.asset_id in nodes]
            reasons: list[str] = [
                "A declared dependency/data-flow path connects an externally exposed component to a sensitive asset.",
                f"{len(path_findings)} open finding(s) are associated with assets on this path.",
            ]
            missing_auth = [e for e in edges if not e["authn"] or not e["authz"]]
            if missing_auth:
                reasons.append(
                    f"{len(missing_auth)} relationship(s) do not declare both authentication and authorization controls; verify whether controls exist elsewhere."
                )
            unvalidated = [e for e in edges if not e["validated_input"]]
            if unvalidated:
                reasons.append(
                    f"{len(unvalidated)} relationship(s) do not declare input validation; verify the applicable validation boundary."
                )
            capabilities = sorted({s.capability for s in path_signals})
            if capabilities:
                reasons.append("Mapped potentially exposed capabilities: " + ", ".join(capabilities) + ".")

            score = min(100, sum(SEVERITY_WEIGHT.get(f.severity, 5) for f in path_findings))
            if entry["exposure"] in {"internet", "public", "external"}:
                score = min(100, score + 15)
            if target["type"] in SENSITIVE_TYPES or target.get("sensitive") is True:
                score = min(100, score + 15)
            if missing_auth:
                score = min(100, score + 10)
            if any(s.capability in SENSITIVE_CAPABILITIES for s in path_signals):
                score = min(100, score + 5)

            risk_paths.append(
                RiskPath(
                    entrypoint=entry["id"],
                    sensitive_target=target["id"],
                    path=nodes,
                    path_edges=edges,
                    finding_ids=sorted({f.finding_id for f in path_findings}),
                    capabilities=capabilities,
                    score=score,
                    reasons=reasons,
                )
            )

    risk_paths.sort(key=lambda p: (-p.score, p.entrypoint, p.sensitive_target))

    # Findings on public assets are also reported even if no declared path reaches a sink.
    exposed_findings = []
    for entry in entrypoints:
        for finding in by_asset.get(entry["id"], []):
            if finding.status not in {"closed", "fixed", "false_positive", "accepted"}:
                exposed_findings.append(finding.finding_id)

    return {
        "report_version": "1.0",
        "analysis_mode": "declarative_defensive_only",
        "disclaimer": (
            "A modeled path is a review signal, not proof of exploitability. "
            "The analyzer does not probe or execute the application."
        ),
        "summary": {
            "asset_count": len(assets),
            "relationship_count": len(normalized_edges),
            "finding_count": len(findings),
            "mapped_open_finding_count": len(signals),
            "external_entrypoint_count": len(entrypoints),
            "sensitive_target_count": len(sensitive_targets),
            "modeled_risk_path_count": len(risk_paths),
            "open_findings_on_external_entrypoints": sorted(set(exposed_findings)),
        },
        "finding_signals": [asdict(s) for s in signals],
        "risk_paths": [asdict(p) for p in risk_paths],
        "recommendations": [
            "Confirm each modeled relationship against source code, deployed configuration, and runtime architecture.",
            "Validate authentication and authorization at every trust boundary; do not infer protection from network location alone.",
            "Prioritize open Critical/High findings on paths to sensitive assets, then validate severity and reachability with an authorized reviewer.",
            "After remediation, add deterministic regression tests for the security property and re-run this analysis.",
            "Treat unmapped CWEs and missing relationship metadata as coverage gaps, not evidence that a path is safe.",
        ],
    }


def markdown_report(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Defensive Weird Machine Analysis",
        "",
        "> Declarative defensive analysis only. Modeled paths are review signals, not proof of exploitability. No live probing or execution is performed.",
        "",
        "## Summary",
        "",
        f"- Assets: **{s['asset_count']}**",
        f"- Relationships: **{s['relationship_count']}**",
        f"- Findings: **{s['finding_count']}** (mapped open findings: **{s['mapped_open_finding_count']}**)",
        f"- External entrypoints: **{s['external_entrypoint_count']}**",
        f"- Sensitive targets: **{s['sensitive_target_count']}**",
        f"- Modeled risk paths: **{s['modeled_risk_path_count']}**",
        "",
        "## Modeled paths",
        "",
    ]
    if not report["risk_paths"]:
        lines.append(
            "No modeled path with an open finding was identified from the supplied model. "
            "This is not proof of safety; incomplete topology or unmapped findings can hide relationships."
        )
    for i, path in enumerate(report["risk_paths"], 1):
        lines += [
            f"### {i}. {path['entrypoint']} → {path['sensitive_target']}",
            f"- **Review score:** {path['score']}/100 (heuristic; not CVSS)",
            f"- **Path:** `{' → '.join(path['path'])}`",
            f"- **Finding IDs:** {', '.join(path['finding_ids'])}",
            f"- **Potential capabilities:** {', '.join(path['capabilities']) or 'None mapped'}",
        ]
        lines.extend(f"- {reason}" for reason in path["reasons"])
        lines.append("")
    lines += ["## Finding signals", ""]
    if not report["finding_signals"]:
        lines.append("No open findings matched the built-in CWE-to-capability map.")
    else:
        lines += ["| Finding | Asset | Severity | CWE capability | Source |", "|---|---|---:|---|---|"]
        for sig in report["finding_signals"]:
            lines.append(
                f"| {sig['finding_id']} | {sig['asset_id']} | {sig['severity']} | {sig['capability']} | {sig['source']} |"
            )
    lines += ["", "## Recommendations", ""]
    lines.extend(f"- {item}" for item in report["recommendations"])
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze a declarative application model for defensive risk paths.")
    parser.add_argument("input", type=Path, help="Input JSON model")
    parser.add_argument("--json-out", type=Path, default=Path("dwm-report.json"), help="JSON report path")
    parser.add_argument("--markdown-out", type=Path, default=Path("dwm-report.md"), help="Markdown report path")
    args = parser.parse_args()
    try:
        report = analyze(load_model(args.input))
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        args.markdown_out.write_text(markdown_report(report), encoding="utf-8")
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report["summary"], indent=2))
    print(f"Wrote {args.json_out} and {args.markdown_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
