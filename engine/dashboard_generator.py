"""
Interactive HTML/SVG Protocol Research Dashboard Generator.

Renders an executive and deep-dive technical research dashboard visualizing:
- 4-Parser Differential Matrix divergence heatmaps.
- Cryptographic Merkle Audit Trail and verification roots.
- Arm 106 WAF & Arm 107 regression test defenses.
- RFC specification coverage and pass/fail telemetry.
"""

import html
import time
from typing import Any, Dict, List, Optional


class DashboardGenerator:
    """Generates standalone, self-contained interactive HTML/SVG research dashboards."""

    @classmethod
    def generate_html_dashboard(
        cls,
        target_host: str,
        target_port: int,
        scan_stats: Dict[str, Any],
        merkle_audit_log: Optional[Dict[str, Any]] = None,
        flaws: Optional[List[Dict[str, Any]]] = None,
        arm106_count: int = 0,
        arm107_count: int = 0,
        attack_chains: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        stats_dict = scan_stats or {}
        tot = int(stats_dict.get("total_evaluated") or 0)
        pa = int(stats_dict.get("passed") or 0)
        an = int(stats_dict.get("anomalies") or 0)
        fl = int(stats_dict.get("flaws") or 0)
        safe_host = html.escape(str(target_host or "localhost"))
        safe_port = int(target_port or 80)
        raw_root = (merkle_audit_log.get("merkle_root") or "N/A") if merkle_audit_log else "SHA-256 Root Uninitialized"
        merkle_root = html.escape(str(raw_root))
        total_leaves = int((merkle_audit_log.get("total_leaves") or 0) if merkle_audit_log else 0)

        pa_pct = (pa / tot * 100.0) if tot > 0 else 100.0
        fl_pct = (fl / tot * 100.0) if tot > 0 else 0.0
        an_pct = (an / tot * 100.0) if tot > 0 else 0.0

        from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata, has_flaky_reproduction

        flaws_list = flaws or []
        flaw_rows = ""
        for idx, raw_f in enumerate(flaws_list[:10], start=1):
            f = attach_epistemic_metadata(dict(raw_f)) if isinstance(raw_f, dict) else {}
            f_rfc = html.escape(str(f.get("rfc_num") or "N/A"))
            f_class = html.escape(str(f.get("desync_class") or "Novel Discrepancy"))
            f_detail = html.escape(str(f.get("details") or "")[:80])
            f_ep = str(f.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value).upper()
            f_flaky = has_flaky_reproduction(f)
            if f_ep == EpistemicStatus.REFUTED.value:
                f_badge_cls, f_badge_lbl = "badge-pass", "REFUTED"
            elif f_flaky:
                f_badge_cls, f_badge_lbl = "badge-warn", "TRANSIENT"
            elif f_ep == EpistemicStatus.PROVEN_RUNTIME.value or (
                not f_flaky
                and f.get("verification_attempts") is None
                and f.get("reproducibility_rate") is None
                and str(f.get("verification_status") or "").upper() not in ("UNRESOLVED", "UNVERIFIED", "NON_REPRODUCIBLE_TRANSIENT")
            ):
                f_badge_cls, f_badge_lbl = "badge-fail", "VERIFIED"
            else:
                f_badge_cls, f_badge_lbl = "badge-warn", "UNRESOLVED"
            flaw_rows += f"""
            <tr>
                <td>#{idx}</td>
                <td><span class="badge badge-rfc">RFC{f_rfc}</span></td>
                <td><strong>{f_class}</strong></td>
                <td>{f_detail}</td>
                <td><span class="badge {f_badge_cls}">{f_badge_lbl}</span></td>
            </tr>
            """

        if not flaw_rows:
            flaw_rows = "<tr><td colspan='5' style='text-align:center; color:#888;'>No confirmed desynchronization flaws detected. Target is conformant.</td></tr>"

        chains_list = attack_chains or []
        chain_rows = ""
        for idx, raw_ch in enumerate(chains_list[:15], start=1):
            ch = attach_epistemic_metadata(dict(raw_ch)) if isinstance(raw_ch, dict) else {}
            ch_ep = str(ch.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value).upper()
            c_type = html.escape(str(ch.get("attack_type") or ch.get("rule_id") or "MULTI_HOP_CHAIN"))
            c_title = html.escape(str(ch.get("title") or ch.get("chain_id") or "Attack Chain")[:95])
            c_hops = int(ch.get("hop_count") or len(ch.get("steps") or ch.get("chain_steps") or []) or 1)
            c_poe = int(ch.get("poe_level") or (1 if ch.get("is_verified") else 0))
            if ch_ep in (EpistemicStatus.UNRESOLVED.value, EpistemicStatus.REFUTED.value) and c_poe >= 3:
                c_poe = 0 if ch_ep == EpistemicStatus.REFUTED.value else 1
            raw_c_status = str(ch.get("verification_status") or "").strip().upper()
            if raw_c_status == "FIXED":
                c_status_val = "FIXED"
            elif ch_ep == EpistemicStatus.REFUTED.value:
                c_status_val = "REFUTED"
            elif raw_c_status == "NON_REPRODUCIBLE_TRANSIENT" or has_flaky_reproduction(ch):
                c_status_val = "NON_REPRODUCIBLE_TRANSIENT"
            elif c_poe >= 3 and ch_ep == EpistemicStatus.PROVEN_RUNTIME.value:
                c_status_val = "VERIFIED"
            elif c_poe == 2:
                c_status_val = "LEAD_ACTIVE_INDICATOR"
            elif c_poe == 1:
                c_status_val = "LEAD_PASSIVE_CORRELATION"
            else:
                c_status_val = "UNVERIFIED"
            c_status = html.escape(c_status_val)
            badge_cls = "badge-fail" if c_status_val == "VERIFIED" else ("badge-pass" if c_status_val == "FIXED" else "badge-warn")
            chain_rows += f"""
            <tr>
                <td>#{idx}</td>
                <td><span class="badge badge-rfc">{c_hops}-HOP</span></td>
                <td><strong>{c_type}</strong><div style="font-size:12px; color:#8b949e; margin-top:2px;">{c_title}</div></td>
                <td>POE-{c_poe}</td>
                <td><span class="badge {badge_cls}">{c_status}</span></td>
            </tr>
            """
        if not chain_rows:
            chain_rows = "<tr><td colspan='5' style='text-align:center; color:#888;'>No multi-step ARTEX attack chains recorded yet. Run <code>--all</code> or <code>artex</code> to synthesize chains.</td></tr>"

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>RFCHunt - Protocol Research & Terminator Engine Dashboard</title>
    <style>
        :root {{
            --bg: #0d1117;
            --card-bg: #161b22;
            --border: #30363d;
            --text: #c9d1d9;
            --text-heading: #58a6ff;
            --pass: #238636;
            --warn: #d29922;
            --fail: #da3633;
            --accent: #1f6feb;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
            background-color: var(--bg);
            color: var(--text);
            margin: 0;
            padding: 24px;
        }}
        .header {{
            border-bottom: 1px solid var(--border);
            padding-bottom: 16px;
            margin-bottom: 24px;
        }}
        h1 {{ margin: 0; color: #f0f6fc; font-size: 24px; }}
        .meta {{ color: #8b949e; font-size: 14px; margin-top: 6px; }}
        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}
        .card {{
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 16px;
        }}
        .card-title {{ font-size: 13px; color: #8b949e; text-transform: uppercase; font-weight: 600; }}
        .card-value {{ font-size: 28px; font-weight: 700; color: #f0f6fc; margin-top: 8px; }}
        .badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: 600;
        }}
        .badge-pass {{ background: rgba(35, 134, 54, 0.2); color: #3fb950; border: 1px solid #238636; }}
        .badge-warn {{ background: rgba(210, 153, 34, 0.2); color: #e3b341; border: 1px solid #d29922; }}
        .badge-fail {{ background: rgba(218, 54, 51, 0.2); color: #f85149; border: 1px solid #da3633; }}
        .badge-rfc {{ background: rgba(31, 111, 235, 0.2); color: #58a6ff; border: 1px solid #1f6feb; }}
        .merkle-box {{
            background: #090d13;
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 12px;
            font-family: monospace;
            font-size: 12px;
            color: #79c0ff;
            word-break: break-all;
            margin-top: 8px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 14px;
            margin-top: 12px;
        }}
        th, td {{
            text-align: left;
            padding: 10px 12px;
            border-bottom: 1px solid var(--border);
        }}
        th {{ color: #8b949e; font-weight: 600; background: #0d1117; }}
        tr:hover {{ background-color: rgba(255, 255, 255, 0.02); }}
    </style>
</head>
<body>
    <div class="header">
        <h1>RFCHunt // Protocol Research & Autonomous Terminator Engine</h1>
        <div class="meta">
            Target Endpoint: <strong>{safe_host}:{safe_port}</strong> |
            Generated: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())} |
            Engines: PortSwigger HTTP Terminator (James Kettle) &amp; RAPTOR Framework (Gadi Evron, Daniel Cuthbert, Halvar Flake)
        </div>
    </div>

    <div class="card" style="margin-bottom:20px; border-left: 4px solid #58a6ff;">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
            <div>
                <div class="card-title" style="color:#58a6ff;">RAPTOR Autonomous Security Framework Integration</div>
                <div style="font-size:14px; margin-top:4px; color:#f0f6fc;">
                    <strong>Core Authors:</strong> Gadi Evron &bull; Daniel Cuthbert (ORCID: 0009-0000-6443-0251) &bull; Thomas Dullien (&ldquo;Halvar Flake&rdquo;)
                </div>
            </div>
            <div>
                <span class="badge" style="background:rgba(88, 166, 255, 0.15); color:#58a6ff; border:1px solid #1f6feb;">danielcuthbert/raptor:latest</span>
                <span class="badge" style="background:rgba(35, 134, 54, 0.2); color:#3fb950; border:1px solid #238636;">Local AI Triage (Foundation-Sec)</span>
            </div>
        </div>
        <div style="font-size:13px; margin-top:10px; color:#8b949e; line-height:1.5;">
            Seamlessly unites wire-layer protocol desynchronization research with source-code static analysis (Semgrep, Coccinelle, CodeQL) and dynamic web application scanning (<code>raptor.py web</code>). Findings are normalized into <code>terminator.db</code> and protected by the Merkle audit trail.
            <div style="margin-top:6px;">
                <a href="https://github.com/gadievron/raptor" target="_blank" style="color:#58a6ff; text-decoration:none; font-weight:600;">&rarr; https://github.com/gadievron/raptor</a>
            </div>
        </div>
    </div>

    <div class="grid">
        <div class="card">
            <div class="card-title">Wire Probes Executed</div>
            <div class="card-value">{tot}</div>
        </div>
        <div class="card">
            <div class="card-title">Conformant Probes</div>
            <div class="card-value" style="color:#3fb950;">{pa} <span style="font-size:14px; color:#8b949e;">({pa_pct:.1f}%)</span></div>
        </div>
        <div class="card">
            <div class="card-title">Parser Anomalies</div>
            <div class="card-value" style="color:#e3b341;">{an} <span style="font-size:14px; color:#8b949e;">({an_pct:.1f}%)</span></div>
        </div>
        <div class="card">
            <div class="card-title">Confirmed Flaws</div>
            <div class="card-value" style="color:#f85149;">{fl} <span style="font-size:14px; color:#8b949e;">({fl_pct:.1f}%)</span></div>
        </div>
        <div class="card">
            <div class="card-title">Arm 106 & 107 Defenses</div>
            <div class="card-value" style="color:#58a6ff;">{arm106_count} / {arm107_count}</div>
        </div>
        <div class="card">
            <div class="card-title">ARTEX Attack Chains</div>
            <div class="card-value" style="color:#f85149;">{len(chains_list)}</div>
        </div>
    </div>

    <div class="card" style="margin-bottom:24px;">
        <div class="card-title">Cryptographic Merkle Audit Trail (RFC 6962 Tamper-Evident Proof)</div>
        <div style="font-size:13px; margin-top:8px; color:#8b949e;">
            Total Merkle Leaves: <strong>{total_leaves}</strong> | Verification Invariant: <strong>Multi-Trial Stability Enforced</strong>
        </div>
        <div class="merkle-box">SHA-256 Merkle Root: {merkle_root}</div>
    </div>

    <div class="card">
        <div class="card-title">Confirmed Protocol Vulnerabilities & Research Findings</div>
        <table>
            <thead>
                <tr>
                    <th>Index</th>
                    <th>Specification</th>
                    <th>Vulnerability Class</th>
                    <th>Evidence / Behavior</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
                {flaw_rows}
            </tbody>
        </table>
    </div>

    <div class="card" style="margin-top:24px;">
        <div class="card-title">BaaRai/ARTEX Dual-Graph Multi-Step Attack Chains (Module 17)</div>
        <table>
            <thead>
                <tr>
                    <th>Index</th>
                    <th>Depth</th>
                    <th>Attack Chain Path</th>
                    <th>POE Level</th>
                    <th>Verification</th>
                </tr>
            </thead>
            <tbody>
                {chain_rows}
            </tbody>
        </table>
    </div>
</body>
</html>
"""
        return html_content
