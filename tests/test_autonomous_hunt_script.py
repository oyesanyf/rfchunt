"""
Zero-Mock Tests for `scripts/autonomous_hunt.py` (Standalone Headless Hunting Runner).
Verifies safety violation checks, ProgramEligibilityDB gating, repo-slug validation,
dry-run planning, and real end-to-end single-cycle embedded execution with zero mocks.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import hunt as root_hunt
import rfc_hunt_swarm
from bugbounty_mcp_server import BugBountyMCPServer
from engine.ensemble_orchestrator import EnsembleOrchestrator
from engine.hackerone_porter import (
    DEFAULT_BUG_HUNT_URL,
    HackerOneCampaign,
    HackerOneComputerUsePorter,
    HackerOnePorter,
    HackerOneReportDraft,
    extract_unlocked_programs_and_repos_from_page_data,
    validate_bug_hunt_url,
)
from engine.hunt_dedup_db import HuntDedupDB
from engine.program_eligibility_db import ProgramEligibilityDB
from mcp_server import TerminatorMCPServer
from scripts.autonomous_hunt import (
    build_parser,
    check_program_eligibility,
    execute_hunt_cycle,
    extract_verified_findings_from_cycle,
    is_non_draft_markdown,
    open_urls_in_chrome,
    scan_draft_safety_violations,
    validate_repo_slug,
)
from scripts.autonomous_hunt import (
    main as hunt_main,
)


def test_safety_violation_scanner_catches_secrets_entities_and_control_chars() -> None:
    clean_draft = "# Valid Draft\n\nConfirmed CWE-22 at `src/store.ts:48` (`len < 64`).\n"
    assert scan_draft_safety_violations(clean_draft) == []

    # Synthetic fake token format + HTML entity leak + BEL control char
    dirty_draft = (
        "Title: `test` with &lt; comparison\n"
        "Leaked: AKIAIOSFODNN7EXAMPLE\n"
        "Control: bad\x07char\n"
    )
    violations = scan_draft_safety_violations(dirty_draft)
    codes = {v["code"] for v in violations}
    assert "SECRET_LEAK:aws_access_key" in codes
    assert "HTML_ENTITY_CORRUPTION" in codes
    assert "CONTROL_CHAR_OR_MOJIBAKE" in codes


def test_repo_slug_validation_blocks_traversal_and_shell_chars() -> None:
    assert validate_repo_slug("Shopify/shopify-app-js") == "Shopify/shopify-app-js"
    for bad in ("../etc/passwd", "owner/repo;rm -rf /", "owner/repo$(id)", "just_one_part"):
        with pytest.raises(ValueError):
            validate_repo_slug(bad)


def test_program_eligibility_gate_blocks_signal_locked_and_allows_unlocked(tmp_path: Path) -> None:
    db_path = tmp_path / "elig.sqlite3"
    db = ProgramEligibilityDB(db_path=db_path)
    db.upsert(
        "locked_prog",
        "BLOCKED_SIGNAL",
        signal_required=1.0,
        submit_url="https://hackerone.com/locked_prog/reports/new",
    )
    db.upsert(
        "open_prog",
        "UNLOCKED",
        signal_required=0.0,
        submit_url="https://hackerone.com/open_prog/reports/new",
    )

    ok_locked, reason_locked = check_program_eligibility("locked_prog", eligibility_db_path=str(db_path))
    assert not ok_locked
    assert "BLOCKED_SIGNAL" in reason_locked

    ok_open, reason_open = check_program_eligibility("open_prog", eligibility_db_path=str(db_path))
    assert ok_open
    assert reason_open == "unlocked"


def test_autonomous_hunt_dry_run_and_embedded_cycle(tmp_path: Path) -> None:
    repo_dir = tmp_path / "sample_repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    out_dir = tmp_path / "hunt_out"
    parser = build_parser()
    dry_args = parser.parse_args(
        [
            "--target",
            str(repo_dir),
            "--program",
            "generic",
            "--out",
            str(out_dir),
            "--dry-run",
            "--skip-freshness",
            "--skip-lean",
        ]
    )
    dry_summary = execute_hunt_cycle(dry_args, 1)
    assert dry_summary["dry_run"] is True
    assert dry_summary["browser_used"] is False
    assert dry_summary["auto_submit_forbidden"] is True
    assert not out_dir.exists()

    # Real headless embedded cycle on the temporary workspace (zero mocks, zero network)
    rc = hunt_main(
        [
            "--target",
            str(repo_dir),
            "--program",
            "generic",
            "--out",
            str(out_dir),
            "--embedded",
            "--no-llm",
            "--no-external-scanners",
            "--skip-freshness",
            "--skip-lean",
            "--skip-qa-drafts",
            "--skip-check-drafts",
        ]
    )
    assert rc == 0
    latest_json = out_dir / "latest_summary.json"
    latest_md = out_dir / "latest_summary.md"
    ready_md = out_dir / "READY_TO_CLICK_SUBMIT.md"
    assert latest_json.is_file()
    assert latest_md.is_file()
    assert ready_md.is_file()
    parsed = json.loads(latest_json.read_text(encoding="utf-8"))
    assert parsed["browser_used"] is False
    assert parsed["anti_junk_guard_enabled"] is True
    assert parsed["safety_violations_count"] == 0
    assert len(parsed["targets_audited"]) == 1


def test_extract_verified_findings_filters_noise_and_stage_draft_blocks_submit(tmp_path: Path) -> None:
    report_path = tmp_path / "fast_ooda_report.json"
    report_path.write_text(
        json.dumps(
            {
                "clusters": [
                    {
                        "title": "Unverified speculative alert",
                        "file_path": "src/a.py",
                        "line": 10,
                        "disposition": "SPECULATIVE",
                        "poc_verified": False,
                    },
                    {
                        "title": "Verified symlink escape",
                        "file_path": "src/store.ts",
                        "line": 48,
                        "cwe": "CWE-59",
                        "severity": "HIGH",
                        "disposition": "CONFIRMED",
                        "poc_verified": True,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    verified = extract_verified_findings_from_cycle(tmp_path)
    assert len(verified) == 1
    assert verified[0]["file_path"] == "src/store.ts"
    assert verified[0]["evidence_lane"] == "LANE_1_POC"

    camp = HackerOneCampaign(
        handle="common_codes",
        name="Common Codes",
        url="https://hackerone.com/common_codes",
        submit_url="https://hackerone.com/common_codes/reports/new",
    )
    draft = HackerOneReportDraft(
        draft_id="H1-COMMON-1234",
        fingerprint="1234abcd",
        program_handle="common_codes",
        submit_url="https://hackerone.com/common_codes/reports/new",
        title="Verified symlink escape via req.body['archive']",
        weakness_cwe="CWE-59",
        severity_rating="high",
        asset_identifier="github.com/common-codes/app",
        evidence_lane="VERIFIED_EXPLOIT",
        poe_level=3,
        epistemic_status="PROVEN_RUNTIME",
        poc_verified_runtime=True,
        verification_backend="linux_poc_runner",
        poc_transcript="exit_code=0 stdout='RFCHUNT_SYMLINK_ESCAPE_VERIFIED'",
        taint_path="req.body['archive'] -> extract_tar(archive) -> symlink arbitrary write",
        attacker_entry_point="HTTP upload req.body['archive']",
        trust_boundary="untrusted tar archive entry -> host filesystem write",
        sink_expression="open(dest_path, 'wb').write(member_bytes)",
        vulnerability_information="Reproducible PoC: untrusted tar symlink writes outside extraction root (`exit_code=0 stdout='RFCHUNT_SYMLINK_ESCAPE_VERIFIED'`).",
        impact="Arbitrary write",
        source_rule_id="PARITY-SYMLINK",
        source_scanner="parity_auditor",
        scope_match_status="in_scope",
    )
    res = HackerOneComputerUsePorter().stage_draft_ready_to_submit(camp, draft, dry_run=True)
    assert res["status"] == "dry_run_draft_stage_planned"
    assert res["auto_submit_forbidden"] is True
    assert res["captcha_bypass_forbidden"] is True
    assert res["final_submit_blocked_for_hitl"] is True
    assert res["auto_submitted"] is False

    # Chrome launcher validates strictly pinned https://hackerone.com/... URLs and rejects external domains
    chrome_plan = open_urls_in_chrome(
        ["https://hackerone.com/reports/4244042", "https://hackerone.com/reports/4244042"],
        dry_run=True,
    )
    assert chrome_plan["status"] == "dry_run_chrome_planned"
    assert chrome_plan["opened_urls"] == ["https://hackerone.com/reports/4244042"]
    with pytest.raises((ValueError, PermissionError)):
        open_urls_in_chrome(["https://evil.example.com/phish"], dry_run=True)


def test_python_hunt_entrypoint_builds_full_turnkey_argv(tmp_path: Path) -> None:
    ns_default = root_hunt.build_parser().parse_args([])
    argv_default = root_hunt.build_hunt_argv(ns_default)
    assert "--start-modelfusion" in argv_default
    assert "--clone-unlocked" in argv_default
    assert "--from-eligibility-db" in argv_default
    assert "--stage-drafts" in argv_default
    assert "--open-chrome" in argv_default
    assert "--watch" in argv_default

    ns_once = root_hunt.build_parser().parse_args(["--target", "repo_x", "--program", "common_codes", "--once", "--dry-run"])
    argv_once = root_hunt.build_hunt_argv(ns_once)
    assert "--target" in argv_once
    assert "common_codes" in argv_once
    assert "--watch" not in argv_once
    assert "--dry-run" in argv_once
    assert "--open-chrome" in argv_once

    # Bare `python hunt.py --dry-run` MUST NOT enter infinite --watch loop and MUST execute cleanly with 0 side effects
    ns_dry = root_hunt.build_parser().parse_args(["--dry-run"])
    argv_dry = root_hunt.build_hunt_argv(ns_dry)
    assert "--dry-run" in argv_dry
    assert "--watch" not in argv_dry
    dry_out = tmp_path / "hunt_dry_test"
    rc = root_hunt.main(["--dry-run", "--sync-public-directory", "--out", str(dry_out), "--json"])
    assert rc == 0
    assert not dry_out.exists()


def test_rfc_hunt_swarm_master_cli_hunt_dry_run_and_embedded_cycle(tmp_path: Path) -> None:
    repo_dir = tmp_path / "swarm_hunt_repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "app.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")

    # 1. Verify argument translation from master CLI (`rfc_hunt_swarm.py --hunt ...`)
    raw_argv = [
        "--hunt",
        "--target",
        str(repo_dir),
        "--repo",
        "Shopify/shopify-app-js",
        "--program",
        "common_codes",
        "--sync-public-directory",
        "--min-efficiency",
        "85",
        "--portfolio-capacity",
        "4",
        "--once",
        "--headless-only",
        "--dry-run",
        "--json",
    ]
    parsed = rfc_hunt_swarm.parse_swarm_arguments(raw_argv)
    assert parsed.enable_autonomous_hunt is True
    forwarded = rfc_hunt_swarm.build_autonomous_hunt_argv(parsed, raw_argv=raw_argv)
    assert "--target" in forwarded and str(repo_dir) in forwarded
    assert "--repo" in forwarded and "Shopify/shopify-app-js" in forwarded
    assert "--program" in forwarded and "common_codes" in forwarded
    assert "--sync-public-directory" in forwarded
    assert "--once" in forwarded
    assert "--headless-only" in forwarded
    assert "--dry-run" in forwarded
    assert "--model" not in forwarded  # Preserves dynamic RAM-gated abliterated selector by default
    assert "--out" not in forwarded  # Preserves hunt.py default out/autonomous_hunt

    # 2. Live subprocess dry-run via master CLI (`rfc_hunt_swarm.py --hunt --sync-public-directory --dry-run`)
    dry_out = tmp_path / "swarm_hunt_dry"
    swarm_script = Path(__file__).resolve().parents[1] / "rfc_hunt_swarm.py"
    proc = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--hunt",
            "--sync-public-directory",
            "--dry-run",
            "--out",
            str(dry_out),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    assert not dry_out.exists()
    dry_payload = json.loads(proc.stdout)
    assert dry_payload["dry_run"] is True
    assert dry_payload["auto_submit_forbidden"] is True
    planned_cmds = [s.get("command") or [] for s in (dry_payload.get("steps") or []) if s.get("command")]
    assert planned_cmds and all(
        ("rfc_hunt_swarm.py" in str(cmd[1]) or str(cmd[0]) == "har_threat_hunt")
        for cmd in planned_cmds
        if len(cmd) > 1
    )

    # 2b. Live standalone 3-Stage Parallel OODA Funnel via master CLI (`--fast-ooda`) and `--all --fast-ooda --start-modelfusion --dry-run`
    ooda_out = tmp_path / "swarm_fast_ooda_out"
    proc_ooda = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--fast-ooda",
            "--repo",
            str(repo_dir),
            "--program",
            "generic",
            "--embedded",
            "--no-llm",
            "--blackboard-db",
            str(tmp_path / "ooda_bb.sqlite3"),
            "--out",
            str(ooda_out),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert proc_ooda.returncode == 0, f"stderr={proc_ooda.stderr}\nstdout={proc_ooda.stdout}"
    ooda_doc = json.loads(proc_ooda.stdout)
    assert ooda_doc["status"] == "completed"
    assert "stage1" in ooda_doc and "stage2" in ooda_doc and "stage3" in ooda_doc
    assert (ooda_out / "fast_ooda_report.json").is_file()

    proc_combo_dry = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--all",
            "--fast-ooda",
            "--start-modelfusion",
            "--repo",
            str(repo_dir),
            "--dry-run",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        check=False,
    )
    assert proc_combo_dry.returncode == 0, f"stderr={proc_combo_dry.stderr}\nstdout={proc_combo_dry.stdout}"
    assert json.loads(proc_combo_dry.stdout).get("dry_run") is True

    # 3. Live embedded single cycle via `rfc_hunt_swarm.py --hunt --once --embedded --headless-only`
    emb_out = tmp_path / "swarm_hunt_emb"
    proc_emb = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--hunt",
            "--target",
            str(repo_dir),
            "--program",
            "generic",
            "--once",
            "--headless-only",
            "--embedded",
            "--no-llm",
            "--out",
            str(emb_out),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert proc_emb.returncode == 0, f"stderr={proc_emb.stderr}\nstdout={proc_emb.stdout}"
    assert (emb_out / "latest_summary.json").is_file()
    assert (emb_out / "READY_TO_CLICK_SUBMIT.md").is_file()


def test_regular_pentest_all_and_ensemble_use_all_tools_without_hunt(tmp_path: Path) -> None:
    repo_dir = tmp_path / "pentest_polyglot_repo"
    (repo_dir / "src").mkdir(parents=True, exist_ok=True)
    (repo_dir / "web").mkdir(parents=True, exist_ok=True)

    # Real JS bundle with DOM sinks, sourceMappingURL, and hidden admin endpoint
    (repo_dir / "web" / "app.bundle.js").write_text(
        'const ep = "/api/admin/export";\n'
        "function render(u) { document.body.innerHTML = u; eval(u); }\n"
        "//# sourceMappingURL=app.bundle.js.map\n",
        encoding="utf-8",
    )
    # Real JWT signature verification disabled bug
    (repo_dir / "src" / "auth.py").write_text(
        'import jwt\ndef decode_tok(t):\n    return jwt.decode(t, options={"verify_signature": False})\n',
        encoding="utf-8",
    )

    # 1. Regular pentest dry-run WITHOUT --hunt routes to regular pentest planner (NOT --hunt)
    swarm_script = Path(__file__).resolve().parents[1] / "rfc_hunt_swarm.py"
    dry_pentest = subprocess.run(
        [sys.executable, str(swarm_script), "--all", "--repo", str(repo_dir), "--dry-run", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        check=False,
    )
    assert dry_pentest.returncode == 0, f"stderr={dry_pentest.stderr}\nstdout={dry_pentest.stdout}"
    dry_doc = json.loads(dry_pentest.stdout)
    assert dry_doc.get("dry_run") is True

    # 2. --ensemble (without --hunt) executes js_bundle + api_jwt_sdjwt + ACDSO Stage-2 ranking
    ens_out = tmp_path / "ens_out"
    orch = EnsembleOrchestrator(program="generic", embedded=True, enable_llm_verify=False)
    rep = orch.run(repo_dir, out_dir=ens_out)
    executed = set(orch.last_telemetry.get("engines_executed") or [])
    assert {"js_bundle", "api_jwt_sdjwt", "trufflehog", "parity_auditor", "lean4"}.issubset(executed)
    assert any("js_bundle" in c.engines for c in rep.clusters)
    assert "acdso_stage2" in orch.last_telemetry

    # 3. Regular --all (WITHOUT --hunt AND WITHOUT --ensemble) STILL invokes exhaustive local tools + JS + ACDSO
    all_out = tmp_path / "all_out"
    env_off = os.environ.copy()
    env_off["RFCHUNT_OFFLINE"] = "1"
    all_proc = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--all",
            "--repo",
            str(repo_dir),
            "--output-dir",
            str(all_out),
            "--no-preflight-live",
            "--no-include-models",
            "--no-auto-install",
            "--no-external-scanners",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env_off,
        timeout=180,
        check=False,
    )
    assert all_proc.returncode == 0, f"stderr={all_proc.stderr}\nstdout={all_proc.stdout}"
    all_doc = json.loads(all_proc.stdout)
    elt = (all_doc.get("engines") or {}).get("exhaustive_local_tools") or {}
    assert elt.get("status") == "completed"
    elt_engines = set(elt.get("engines_executed") or [])
    assert {"js_bundle", "api_jwt_sdjwt", "trufflehog", "parity_auditor", "lean4"}.issubset(elt_engines)
    assert "acdso_stage2" in elt


def test_mcp_agent_tools_expose_hunt_and_bounty_engines_in_both_servers(tmp_path: Path) -> None:
    # 1. BugBountyMCPServer exposes bb_run_autonomous_hunt, bb_sync_public_directory, bb_qa_drafts, bb_check_drafts
    bb = BugBountyMCPServer()
    bb_list = bb.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    bb_names = {t["name"] for t in bb_list["result"]["tools"]}
    assert {
        "bb_run_autonomous_hunt",
        "bb_sync_public_directory",
        "bb_qa_drafts",
        "bb_check_drafts",
    }.issubset(bb_names)

    hunt_dry_resp = bb.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "bb_run_autonomous_hunt",
                "arguments": {
                    "sync_public_directory": True,
                    "dry_run": True,
                    "out_dir": str(tmp_path / "mcp_hunt_dry"),
                },
            },
        }
    )
    assert hunt_dry_resp["result"]["isError"] is False
    hunt_dry_data = json.loads(hunt_dry_resp["result"]["content"][0]["text"])
    assert hunt_dry_data["returncode"] == 0
    assert hunt_dry_data["auto_submit_forbidden"] is True
    assert hunt_dry_data["invoked_via"] == "rfc_hunt_swarm.py --hunt"
    assert not (tmp_path / "mcp_hunt_dry").exists()

    snap_file = tmp_path / "h1_snap.json"
    snap_file.write_text(
        json.dumps(
            {
                "programs": [
                    {
                        "handle": "acme_vdp",
                        "status": "UNLOCKED",
                        "response_efficiency_pct": 95.0,
                        "is_vdp": True,
                        "offers_bounties": False,
                        "in_scope_repos": ["acme/webapp"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    elig_db_p = tmp_path / "mcp_elig.sqlite3"
    sync_resp = bb.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "bb_sync_public_directory",
                "arguments": {
                    "eligibility_db_path": str(elig_db_p),
                    "snapshot_json": str(snap_file),
                },
            },
        }
    )
    assert sync_resp["result"]["isError"] is False
    sync_data = json.loads(sync_resp["result"]["content"][0]["text"])
    assert sync_data["upserted"] == ["acme_vdp"]

    qa_resp = bb.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "bb_qa_drafts",
                "arguments": {
                    "title": "Test Draft",
                    "program": "acme_vdp",
                    "markdown_body": "# Summary\nCheck `len &lt; 10`.\n",
                    "verify_sources": False,
                    "qa_db_path": str(tmp_path / "qa.sqlite3"),
                },
            },
        }
    )
    assert qa_resp["result"]["isError"] is False
    qa_data = json.loads(qa_resp["result"]["content"][0]["text"])
    assert qa_data["total_audited"] == 1
    assert "len < 10" in qa_data["results"][0]["repaired_body"]

    chk_resp = bb.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "bb_check_drafts",
                "arguments": {
                    "db_path": str(tmp_path / "chk.sqlite3"),
                    "seed_only": True,
                },
            },
        }
    )
    assert chk_resp["result"]["isError"] is False
    chk_data = json.loads(chk_resp["result"]["content"][0]["text"])
    assert chk_data["auto_submit_forbidden"] is True
    assert chk_data["total_drafts"] >= 1

    # 2. Primary TerminatorMCPServer (`mcp_server.py`) exposes run_autonomous_hunt + bounty/ML/QA tools
    with TerminatorMCPServer(db_path=str(tmp_path / "term.db")) as srv:
        t_list_resp = srv.handle_request({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
        t_names = {t["name"] for t in t_list_resp["result"]["tools"]}
        assert {
            "run_autonomous_hunt",
            "run_fast_ooda",
            "rank_bounty_programs",
            "sync_hackerone_directory",
            "score_fresh_commits",
            "cluster_recon_assets",
            "analyze_js_bundles",
            "classify_http_responses",
            "qa_bounty_drafts",
            "check_bounty_drafts",
        }.issubset(t_names)

        res_hunt_rpc = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "run_autonomous_hunt",
                    "arguments": {
                        "dry_run": True,
                        "sync_public_directory": True,
                        "out_dir": str(tmp_path / "term_hunt_dry"),
                    },
                },
            }
        )
        res_hunt = json.loads(res_hunt_rpc["result"]["content"][0]["text"])
        assert res_hunt["returncode"] == 0
        assert res_hunt["auto_submit_forbidden"] is True

        res_rank_rpc = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "rank_bounty_programs",
                    "arguments": {"eligibility_db_path": str(elig_db_p)},
                },
            }
        )
        res_rank = json.loads(res_rank_rpc["result"]["content"][0]["text"])
        assert "ranked_programs" in res_rank

        res_js_rpc = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "analyze_js_bundles",
                    "arguments": {
                        "bundles": [
                            {
                                "url": "app.js",
                                "content": 'fetch("/api/admin/users"); document.body.innerHTML = x;',
                            }
                        ]
                    },
                },
            }
        )
        res_js = json.loads(res_js_rpc["result"]["content"][0]["text"])
        assert res_js["total_endpoints_discovered"] >= 1
        assert res_js["total_dom_sinks"] >= 1


def test_help_and_docs_include_examples_for_all_flags() -> None:
    parser = rfc_hunt_swarm.build_swarm_parser()
    help_text = parser.format_help()
    cli_doc = (Path(__file__).resolve().parents[1] / "docs" / "CLI_REFERENCE.md").read_text(encoding="utf-8")

    missing_help_examples: list[str] = []
    missing_doc_flags: list[str] = []
    for act in parser._actions:
        opts = [o for o in act.option_strings if o.startswith("--")]
        if not opts or "--help" in opts:
            continue
        if "example:" not in (act.help or "").lower():
            missing_help_examples.append(opts[0])
        if not any(o in cli_doc for o in opts):
            missing_doc_flags.append(opts[0])

    assert missing_help_examples == [], f"Flags missing Example: in --help: {missing_help_examples[:15]}"
    assert missing_doc_flags == [], f"Flags missing from docs/CLI_REFERENCE.md: {missing_doc_flags[:15]}"
    assert "Example:" in help_text
    assert "--hunt" in help_text and "--fast-ooda" in help_text and "--start-modelfusion" in help_text


def test_scan_repo_and_folder_and_hunt_together(tmp_path: Path) -> None:
    repo_dir = tmp_path / "local_repo"
    folder_dir = tmp_path / "extra_folder"
    repo_dir.mkdir(parents=True, exist_ok=True)
    folder_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "service.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (folder_dir / "widget.js").write_text(
        'const ep = "/api/admin/audit"; document.body.innerHTML = ep;\n',
        encoding="utf-8",
    )
    swarm_script = Path(__file__).resolve().parents[1] / "rfc_hunt_swarm.py"

    # 1. --hunt with BOTH local --repo AND local --folder AND --clone-unlocked (dry-run)
    p1 = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--hunt",
            "--repo",
            str(repo_dir),
            "--folder",
            str(folder_dir),
            "--clone-unlocked",
            "--dry-run",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        check=False,
    )
    assert p1.returncode == 0, f"stderr={p1.stderr}\nstdout={p1.stdout}"
    d1 = json.loads(p1.stdout)
    audited_paths_1 = [str(t.get("target") or "") for t in (d1.get("targets_audited") or [])]
    assert any(Path(p).resolve() == repo_dir.resolve() for p in audited_paths_1)
    assert any(Path(p).resolve() == folder_dir.resolve() for p in audited_paths_1)
    assert len(audited_paths_1) >= 3  # Both local dirs + unlocked watchlist repos planned!

    # 2. --hunt with remote GitHub --repo slug AND local --folder together (dry-run)
    p2 = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--hunt",
            "--repo",
            "anthropics/claude-code",
            "--folder",
            str(folder_dir),
            "--program",
            "anthropic",
            "--dry-run",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        check=False,
    )
    assert p2.returncode == 0, f"stderr={p2.stderr}\nstdout={p2.stdout}"
    d2 = json.loads(p2.stdout)
    audited_paths_2 = [str(t.get("target") or "") for t in (d2.get("targets_audited") or [])]
    assert any(Path(p).resolve() == folder_dir.resolve() for p in audited_paths_2)
    assert any("anthropics__claude-code" in p for p in audited_paths_2)

    # 3. Positional repo + folder directly on --hunt (real embedded cycle, 0 mocks)
    emb_out = tmp_path / "pos_hunt_out"
    p3 = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--hunt",
            str(repo_dir),
            str(folder_dir),
            "--once",
            "--headless-only",
            "--embedded",
            "--no-llm",
            "--out",
            str(emb_out),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert p3.returncode == 0, f"stderr={p3.stderr}\nstdout={p3.stdout}"
    d3 = json.loads(p3.stdout)
    assert len(d3.get("targets_audited") or []) == 2

    # 4. Combined --all + --repo + --folder + --hunt --clone-unlocked --dry-run
    p4 = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--all",
            "--repo",
            str(repo_dir),
            "--folder",
            str(folder_dir),
            "--hunt",
            "--clone-unlocked",
            "--dry-run",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        check=False,
    )
    assert p4.returncode == 0, f"stderr={p4.stderr}\nstdout={p4.stdout}"
    d4 = json.loads(p4.stdout)
    assert d4["status"] == "dry_run_combined_all_and_hunt_planned"
    assert d4["all_scan_plan"]["dry_run"] is True
    assert d4["autonomous_hunt_plan"]["dry_run"] is True
    assert len(d4["autonomous_hunt_plan"]["targets_audited"]) >= 3

    # 5. Regular --all with BOTH --repo AND --folder (no --hunt) audits both local directories
    all_out = tmp_path / "all_two_dirs"
    env_off = os.environ.copy()
    env_off["RFCHUNT_OFFLINE"] = "1"
    p5 = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--all",
            "--repo",
            str(repo_dir),
            "--folder",
            str(folder_dir),
            "--output-dir",
            str(all_out),
            "--no-preflight-live",
            "--no-include-models",
            "--no-auto-install",
            "--no-external-scanners",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env_off,
        timeout=180,
        check=False,
    )
    assert p5.returncode == 0, f"stderr={p5.stderr}\nstdout={p5.stdout}"
    d5 = json.loads(p5.stdout)
    extra = d5.get("additional_local_targets") or []
    assert len(extra) == 1
    assert Path(extra[0]["target_path"]).resolve() == folder_dir.resolve()
    assert extra[0]["status"] == "completed"


def test_interactive_browser_hunt_url_validation_extraction_and_dry_run(tmp_path: Path) -> None:
    # 1. Fail-closed bug hunt URL allowlist validation
    assert validate_bug_hunt_url(DEFAULT_BUG_HUNT_URL) == DEFAULT_BUG_HUNT_URL
    assert validate_bug_hunt_url("https://hackerone.com/anthropic") == "https://hackerone.com/anthropic"
    assert validate_bug_hunt_url("https://bugcrowd.com/engagements") == "https://bugcrowd.com/engagements"
    assert validate_bug_hunt_url("https://immunefi.com/bug-bounty/") == "https://immunefi.com/bug-bounty/"
    assert validate_bug_hunt_url("https://app.intigriti.com/programs") == "https://app.intigriti.com/programs"
    for bad_url in (
        "http://hackerone.com/opportunities/all",
        "https://evil.example.com/opportunities/all",
        "https://hackerone.com.evil.com/anthropic",
        "https://user:pass@hackerone.com/opportunities/all",
        "javascript:alert(1)",
        "https://hackerone.com/opportunities/all\r\nX-Inject: 1",
    ):
        with pytest.raises(PermissionError):
            validate_bug_hunt_url(bad_url)

    # 2. Zero-mock browser page data extraction -> SQLite WAL persistence (ProgramEligibilityDB + DraftSubmitTrackerDB)
    elig_db_p = tmp_path / "browser_elig.sqlite3"
    tracker_db_p = tmp_path / "browser_tracker.sqlite3"
    extracted = extract_unlocked_programs_and_repos_from_page_data(
        hunt_url="https://hackerone.com/opportunities/all",
        current_user={"username": "researcher_x", "signal": 0.5, "impact": 12.0},
        probe_report={
            "state": "Draft",
            "substate": "editing",
            "abilities": {"can_submit_draft?": True, "can_delete_draft?": True},
            "team": {"handle": "anthropic"},
            "title": "Probe Draft",
        },
        probe_report_id=4243972,
        inbox_counts={"open_reports": 4, "triaged_reports": 1, "draft_reports": 12},
        program_cards=[
            {
                "handle": "open_bounty_prog",
                "name": "Open Bounty Program",
                "submission_state": "open",
                "offers_bounties": True,
                "response_efficiency_pct": 94.0,
                "bounty_min_usd": 500,
                "bounty_max_usd": 15000,
                "signal_required": 0.0,
                "policy_text": "Rate limit 5 requests per second. Source: https://github.com/open-org/core-gateway",
                "links": ["https://github.com/open-org/core-gateway", "https://github.com/features/actions"],
            },
            {
                "handle": "signal_locked_prog",
                "name": "Locked Signal Program",
                "submission_state": "open",
                "offers_bounties": True,
                "signal_required": 3.0,
                "policy_text": "Your signal is too low. Source: https://github.com/locked-org/secret-repo",
                "links": ["https://github.com/locked-org/secret-repo"],
            },
            {
                "handle": "paused_prog",
                "name": "Paused Program",
                "submission_state": "paused",
                "links": ["https://github.com/paused-org/paused-repo"],
            },
        ],
        eligibility_db_path=elig_db_p,
        draft_tracker_db_path=tracker_db_p,
    )
    assert extracted["authenticated_user"] == "researcher_x"
    assert extracted["signal_score"] == 0.5
    assert extracted["cooldown_status"] == "CLEARED"
    assert extracted["cooldown_cleared"] is True
    assert extracted["unlocked_programs_count"] == 1
    assert extracted["blocked_programs_count"] == 2
    assert [r["repo"] for r in extracted["discovered_repos"]] == ["open-org/core-gateway"]
    assert elig_db_p.is_file()
    assert tracker_db_p.is_file()
    elig_db = ProgramEligibilityDB(db_path=elig_db_p)
    assert elig_db.is_eligible("open_bounty_prog") is True
    assert elig_db.is_eligible("signal_locked_prog") is False
    assert elig_db.is_eligible("paused_prog") is False

    # 3. Master CLI `--hunt` dry-run plans full 4-phase interactive browser hunt with 0 side effects
    swarm_script = Path(__file__).resolve().parents[1] / "rfc_hunt_swarm.py"
    prof_dir = tmp_path / "h1_profile"
    p_ok = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--hunt",
            "--hunt-url",
            "https://hackerone.com/anthropic",
            "--cdp-url",
            "http://127.0.0.1:9222",
            "--browser-profile",
            str(prof_dir),
            "--login-timeout",
            "180",
            "--probe-report-id",
            "4243972",
            "--dry-run",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        check=False,
    )
    assert p_ok.returncode == 0, f"stderr={p_ok.stderr}\nstdout={p_ok.stdout}"
    d_ok = json.loads(p_ok.stdout)
    assert d_ok["dry_run"] is True
    assert d_ok["browser_used"] is False
    assert d_ok["browser_hunt_enabled"] is True
    assert d_ok["auto_submit_forbidden"] is True
    assert d_ok["captcha_bypass_forbidden"] is True
    b_sess = d_ok["browser_hunt_session"]
    assert b_sess["status"] == "dry_run_browser_hunt_planned"
    assert b_sess["hunt_url"] == "https://hackerone.com/anthropic"
    assert b_sess["cdp_url"] == "http://127.0.0.1:9222"
    assert b_sess["login_timeout_sec"] == 180.0
    assert b_sess["final_submit_blocked_for_hitl"] is True
    assert len(b_sess["phases"]) == 4
    assert not prof_dir.exists()

    # 4. Untrusted --hunt-url fails closed with non-zero exit code
    p_bad = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--hunt",
            "--hunt-url",
            "https://evil.example.com/phish",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    assert p_bad.returncode != 0

    # 5. MCP tool `bb_run_autonomous_hunt` supports browser_hunt + hunt_url + swarm safely and fails closed on bad URL
    bb = BugBountyMCPServer()
    mcp_ok = bb.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": "bb_run_autonomous_hunt",
                "arguments": {
                    "browser_hunt": True,
                    "hunt_url": "https://hackerone.com/opportunities/all",
                    "swarm": True,
                    "swarm_workers": 3,
                    "dry_run": True,
                    "out_dir": str(tmp_path / "mcp_bh_dry"),
                },
            },
        }
    )
    assert mcp_ok["result"]["isError"] is False
    mcp_data = json.loads(mcp_ok["result"]["content"][0]["text"])
    assert mcp_data["browser_hunt_enabled"] is True
    assert mcp_data["swarm_enabled"] is True
    assert mcp_data["swarm_workers"] == 3
    assert mcp_data["browser_hunt_session"]["status"] == "dry_run_browser_hunt_planned"

    mcp_bad = bb.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 92,
            "method": "tools/call",
            "params": {
                "name": "bb_run_autonomous_hunt",
                "arguments": {
                    "browser_hunt": True,
                    "hunt_url": "https://evil.example.com/nope",
                    "dry_run": True,
                },
            },
        }
    )
    assert mcp_bad["result"]["isError"] is True


def test_swarm_flag_standalone_combined_and_embedded(tmp_path: Path) -> None:
    repo_dir = tmp_path / "swarm_repo_a"
    folder_dir = tmp_path / "swarm_folder_b"
    repo_dir.mkdir(parents=True, exist_ok=True)
    folder_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "main.py").write_text("def hello():\n    return 'ok'\n", encoding="utf-8")
    (folder_dir / "helper.py").write_text("def square(x: int) -> int:\n    return x * x\n", encoding="utf-8")
    swarm_script = Path(__file__).resolve().parents[1] / "rfc_hunt_swarm.py"

    # 1. Standalone `--swarm --repo <dir> --dry-run --json` activates Swarm + Ensemble + --all plan
    p1 = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--swarm",
            "--swarm-workers",
            "4",
            "--repo",
            str(repo_dir),
            "--dry-run",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=90,
        check=False,
    )
    assert p1.returncode == 0, f"stderr={p1.stderr}\nstdout={p1.stdout}"
    d1 = json.loads(p1.stdout)
    assert d1["dry_run"] is True
    assert d1["swarm"] is True
    assert d1["swarm_workers"] == 4
    assert d1["ensemble"] is True
    assert any("MultiAgentSwarmOrchestrator" in m for m in d1["planned_modules"])

    # 2. Combined `--swarm --swarm-workers 2 --hunt` real parallel embedded cycle over both local targets
    out_dir = tmp_path / "swarm_hunt_out"
    p2 = subprocess.run(
        [
            sys.executable,
            str(swarm_script),
            "--swarm",
            "--swarm-workers",
            "2",
            "--hunt",
            "--repo",
            str(repo_dir),
            "--folder",
            str(folder_dir),
            "--once",
            "--headless-only",
            "--embedded",
            "--no-llm",
            "--out",
            str(out_dir),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert p2.returncode == 0, f"stderr={p2.stderr}\nstdout={p2.stdout}"
    d2 = json.loads(p2.stdout)
    assert d2["swarm_enabled"] is True
    assert d2["swarm_workers"] == 2
    assert len(d2["targets_audited"]) == 2
    assert all(t.get("swarm_parallel") is True for t in d2["targets_audited"])

    # 3. Invalid `--swarm-workers 0` fails closed
    p3 = subprocess.run(
        [sys.executable, str(swarm_script), "--swarm", "--swarm-workers", "0", "--dry-run"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    assert p3.returncode != 0


def test_sqlite_hunt_dedup_eliminates_duplicate_scans_and_drafts(tmp_path: Path) -> None:
    dedup_db_path = tmp_path / "hunt_state.sqlite3"
    db = HuntDedupDB(dedup_db_path)

    # 1. Seeded + live HackerOne reports sync into SQLite WAL and block duplicate re-drafting
    synced_seed = db.sync_from_draft_tracker(seed_defaults=True)
    assert synced_seed >= 40
    synced_live = db.sync_from_live_hackerone_reports(
        [
            {
                "id": 9900123,
                "team": {"handle": "anthropic"},
                "title": "anthropics/skills (run_eval.py): Path traversal write/delete via SKILL.md frontmatter",
                "state": "Draft",
                "substate": "editing",
                "severity_rating": "medium",
                "url": "/reports/9900123",
            },
            {
                "id": 4244523,
                "team": {"handle": "anthropic"},
                "title": "claude-code-action: Plaintext GitHub token written to .git/config on untrusted PR",
                "state": "Closed",
                "substate": "informative",
                "severity_rating": "high",
                "url": "https://hackerone.com/reports/4244523",
            },
        ]
    )
    assert synced_live == 2

    # Existing live HackerOne draft on `run_eval.py` MUST be detected as duplicate!
    dup_anchor = db.find_duplicate(
        "anthropic",
        title="Path traversal write via SKILL.md frontmatter in run_eval.py",
        file_path="anthropics/skills/run_eval.py",
        rule_id="PARITY-PATH-TRAVERSAL",
        cwe="CWE-22",
        staged_or_remote_only=True,
    )
    assert dup_anchor is not None
    assert dup_anchor["matched_delivery_mode"] == "hackerone_existing_draft"

    # Existing closed Informative Anthropic report MUST be detected as duplicate!
    dup_closed = db.find_duplicate(
        "anthropic",
        title="claude-code-action: Plaintext GitHub token written to .git/config on untrusted PR",
        file_path=".git/config",
        staged_or_remote_only=True,
    )
    assert dup_closed is not None
    assert dup_closed["matched_remote_report_id"] == 4244523
    assert dup_closed["matched_delivery_mode"] == "hackerone_closed"

    # Unrelated brand-new bug on a brand-new file MUST NOT false-positive!
    no_dup = db.find_duplicate(
        "anthropic",
        title="New OAuth PKCE downgrade in verifier_v2.ts",
        file_path="src/oauth/verifier_v2.ts",
        rule_id="AUTH-PKCE-001",
        cwe="CWE-287",
    )
    assert no_dup is None

    # 2. HackerOnePorter wired with shared ledger + SQLite dedup blocks repeat porting across separate cycle dirs
    shared_ledger = tmp_path / "submission_ledger.json"
    finding = {
        "title": "New OAuth PKCE downgrade in verifier_v2.ts",
        "description": "PKCE challenge verifier accepts plain downgrade.",
        "file_path": "src/oauth/verifier_v2.ts",
        "line_number": 42,
        "rule_id": "AUTH-PKCE-001",
        "scanner": "parity_auditor",
        "independent_oracles": ["linux_poc_runner", "parity_auditor"],
        "cwe": "CWE-287",
        "severity": "high",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "poc_verified_runtime": True,
        "verification_backend": "linux_poc_runner",
        "poc_transcript": "exit_code=0 stdout='RFCHUNT_PKCE_DOWNGRADE_VERIFIED'",
        "taint_path": "req.query['code_challenge_method'] -> verifyPkce(req) -> accept plain downgrade",
        "attacker_entry_point": "HTTP query req.query['code_challenge_method']",
        "trust_boundary": "untrusted OAuth callback param -> PKCE S256 enforcement",
        "sink_expression": "verifyPkce(req.query['code_challenge_method'])",
        "evidence": "Reproduced PKCE downgrade trace.",
    }
    porter_run1 = HackerOnePorter(
        output_dir=str(tmp_path / "cycle1_drafts"),
        ledger_path=shared_ledger,
        dedup_db=db,
    )
    res1 = porter_run1.port_findings([finding], program_handle="common_codes", dry_run=False)
    assert res1["eligible_drafts_count"] == 1

    # Second run in a DIFFERENT cycle dir with line shifted (42 -> 55) MUST still be blocked via SQLite dedup!
    finding_shifted = {**finding, "line_number": 55}
    porter_run2 = HackerOnePorter(
        output_dir=str(tmp_path / "cycle2_drafts"),
        ledger_path=shared_ledger,
        dedup_db=db,
    )
    res2 = porter_run2.port_findings([finding_shifted], program_handle="common_codes", dry_run=False)
    assert res2["eligible_drafts_count"] == 0
    assert any("duplicate" in str(r.get("reason") or "").lower() for r in res2["rejected"])

    # 3. End-to-end back-to-back CLI runs skip unchanged processed target in Run #2 via SQLite `processed_targets`,
    #    and `--force-rescan` re-runs the scan cleanly when requested!
    repo_dir = tmp_path / "dedup_local_repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "calc.py").write_text("def mul(a: int, b: int) -> int:\n    return a * b\n", encoding="utf-8")
    hunt_out = tmp_path / "dedup_hunt_out"
    swarm_script = Path(__file__).resolve().parents[1] / "rfc_hunt_swarm.py"

    base_cmd = [
        sys.executable,
        str(swarm_script),
        "--hunt",
        "--repo",
        str(repo_dir),
        "--program",
        "generic",
        "--dedup-db",
        str(dedup_db_path),
        "--once",
        "--headless-only",
        "--no-stage-drafts",
        "--embedded",
        "--no-llm",
        "--out",
        str(hunt_out),
        "--json",
    ]
    r1 = subprocess.run(base_cmd, capture_output=True, text=True, encoding="utf-8", timeout=120, check=False)
    assert r1.returncode == 0, f"r1 stderr={r1.stderr}\nstdout={r1.stdout}"
    d1 = json.loads(r1.stdout)
    assert d1["targets_audited"][0]["fast_ooda_status"] == "ok"
    assert d1["dedup_db"]["processed_targets_count"] >= 1

    # Run #2 on the EXACT same unchanged folder -> automatically skipped via SQLite `processed_targets`!
    r2 = subprocess.run(base_cmd, capture_output=True, text=True, encoding="utf-8", timeout=90, check=False)
    assert r2.returncode == 0, f"r2 stderr={r2.stderr}\nstdout={r2.stdout}"
    d2 = json.loads(r2.stdout)
    assert d2["targets_audited"][0]["status"] == "skipped_already_processed"
    assert d2["failed_steps"] == []

    # Run #3 with `--force-rescan` -> re-runs the audit cleanly!
    r3 = subprocess.run(
        [*base_cmd, "--force-rescan"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert r3.returncode == 0, f"r3 stderr={r3.stderr}\nstdout={r3.stdout}"
    d3 = json.loads(r3.stdout)
    assert d3["targets_audited"][0]["fast_ooda_status"] == "ok"


def test_stage5_excludes_fresh_hunt_queue_and_non_draft_markdown(tmp_path: Path) -> None:
    cycle_dir = tmp_path / "cycle_test"
    drafts_dir = cycle_dir / "hackerone_drafts"
    bundle_dir = cycle_dir / "client_audit_bundle"
    drafts_dir.mkdir(parents=True, exist_ok=True)
    bundle_dir.mkdir(parents=True, exist_ok=True)

    # Queue tables, renamed freshness queues, client bundle docs, and PoC transcripts must be excluded
    assert is_non_draft_markdown(cycle_dir / "fresh_hunt_queue.md", base_dir=cycle_dir) is True
    assert is_non_draft_markdown(cycle_dir / "fresh_hunt_queue_20261127.md", base_dir=cycle_dir) is True
    assert (
        is_non_draft_markdown(
            cycle_dir / "daily_targets.md",
            "# RFCHunt Daily Fresh Hunt Queue\n\n| Score | Repo |\n",
            base_dir=cycle_dir,
        )
        is True
    )
    assert is_non_draft_markdown(bundle_dir / "01_EXECUTIVE_SUMMARY.md", base_dir=cycle_dir) is True
    assert is_non_draft_markdown(cycle_dir / "poc_transcript_01.md", base_dir=cycle_dir) is True

    # Real HackerOne report drafts MUST still be scanned by Stage 5 qa-drafts
    valid_draft = drafts_dir / "H1-ANTHROPIC-001.md"
    valid_body = (
        "# Summary\nConcrete issue.\n\n"
        "## Steps to Reproduce\n1. Run test.\n\n"
        "## Impact\nPrivilege boundary bypass.\n\n"
        "## Remediation\nValidate input.\n"
    )
    assert is_non_draft_markdown(valid_draft, valid_body, base_dir=cycle_dir) is False
    assert is_non_draft_markdown(cycle_dir / "private_invitations_inbox.md", base_dir=cycle_dir) is True


def test_parse_target_spec_and_signal_aware_eligibility(tmp_path: Path) -> None:
    from scripts.autonomous_hunt import parse_target_spec

    repo_a = tmp_path / "chia_rs"
    repo_b = tmp_path / "ibm-iam-operator"
    repo_a.mkdir()
    repo_b.mkdir()

    prog_a, path_a = parse_target_spec(f"chia_network={repo_a}", "generic")
    assert prog_a == "chia_network"
    assert path_a == repo_a.resolve()

    prog_b, path_b = parse_target_spec(f"{repo_b}::ibm", "generic")
    assert prog_b == "ibm"
    assert path_b == repo_b.resolve()

    prog_c, path_c = parse_target_spec(str(repo_a), "chia_network")
    assert prog_c == "chia_network"
    assert path_c == repo_a.resolve()

    db_path = tmp_path / "elig_signal.sqlite3"
    db = ProgramEligibilityDB(db_path=db_path)
    db.upsert("chia_network", "BLOCKED_SIGNAL", signal_required=0.0)
    db.upsert("aveva", "BLOCKED_SIGNAL", signal_required=1.0)

    # Without live signal score, BLOCKED_SIGNAL remains blocked
    ok0, _ = check_program_eligibility("chia_network", eligibility_db_path=str(db_path))
    assert ok0 is False
    # Live Signal 0.33 unlocks signal_required=0.0, while keeping signal_required=1.0 blocked!
    ok_chia, reason_chia = check_program_eligibility("chia_network", eligibility_db_path=str(db_path), signal_score=0.33)
    assert ok_chia is True
    assert "unlocked_by_live_signal" in reason_chia

    ok_aveva, reason_aveva = check_program_eligibility("aveva", eligibility_db_path=str(db_path), signal_score=0.33)
    assert ok_aveva is False
    assert "BLOCKED_SIGNAL" in reason_aveva


def test_har_discovery_host_attribution_and_autohunt_stage3b(tmp_path: Path) -> None:
    import hunt
    from engine.cli_cmd_scanners import build_autonomous_hunt_argv
    from engine.cli_parser import build_swarm_parser
    from scripts.autonomous_hunt import (
        build_parser,
        discover_har_targets,
        execute_hunt_cycle,
        infer_har_program_handle,
    )

    har_dir = tmp_path / "har_drop"
    har_dir.mkdir(parents=True, exist_ok=True)
    har_file = har_dir / "kucoin_session.har"
    ignored_txt = har_dir / "notes.txt"
    ignored_txt.write_text("not a har file", encoding="utf-8")

    har_payload = {
        "log": {
            "version": "1.2",
            "creator": {"name": "rfchunt-test", "version": "1.0"},
            "entries": [
                {
                    "startedDateTime": "2026-12-12T20:00:00.000Z",
                    "request": {
                        "method": "GET",
                        "url": "https://api.kucoin.com/api/v1/account/profile?redirect=http://169.254.169.254/latest/meta-data/",
                        "headers": [
                            {"name": "Origin", "value": "https://evil.example.org"},
                            {"name": "Host", "value": "api.kucoin.com"},
                        ],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Access-Control-Allow-Origin", "value": "https://evil.example.org"},
                            {"name": "Access-Control-Allow-Credentials", "value": "true"},
                            {"name": "Content-Type", "value": "application/json"},
                        ],
                        "content": {
                            "mimeType": "application/json",
                            "text": '{"email":"victim@example.com","apiKey":"test-placeholder-token"}',
                        },
                    },
                }
            ],
        }
    }
    har_file.write_text(json.dumps(har_payload), encoding="utf-8")

    # 1. Discovery (explicit program=path + directory watch + deduplication)
    found, watched = discover_har_targets(
        [f"kucoin_bbp={har_file}"],
        [str(har_dir)],
        include_default_dirs=False,
        workspace_root=tmp_path,
    )
    assert len(found) == 1
    assert found[0][0] == "kucoin_bbp"
    assert found[0][1] == har_file.resolve()
    assert str(har_dir.resolve()) in watched

    # 2. Automatic host -> program inference via ProgramEligibilityDB
    elig_path = tmp_path / "elig_har.sqlite3"
    db = ProgramEligibilityDB(db_path=elig_path)
    db.upsert(
        "kucoin_bbp",
        "UNLOCKED",
        in_scope_assets=["*.kucoin.com", "api.kucoin.com"],
        out_of_scope_assets=["blog.kucoin.com"],
    )
    inferred = infer_har_program_handle(har_file, eligibility_db=db)
    assert inferred == "kucoin_bbp"

    # 3. CLI forwarding parity (`rfc_hunt_swarm.py --hunt --har ... --har-watch-dir ... --stage-drafts-api`)
    swarm_parser = build_swarm_parser()
    ns_swarm = swarm_parser.parse_args(
        [
            "--hunt",
            "--har",
            str(har_file),
            "--har-watch-dir",
            str(har_dir),
            "--stage-drafts-api",
            "--once",
            "--dry-run",
        ]
    )
    hunt_argv = build_autonomous_hunt_argv(ns_swarm)
    assert "--har" in hunt_argv and str(har_file) in hunt_argv
    assert "--har-dir" in hunt_argv and str(har_dir) in hunt_argv
    assert "--stage-drafts-api" in hunt_argv
    ns_hunt = hunt.build_parser().parse_args(hunt_argv)
    fwd_argv = hunt.build_hunt_argv(ns_hunt)
    assert "--har" in fwd_argv and "--har-dir" in fwd_argv and "--stage-drafts-api" in fwd_argv

    # 4. End-to-end Stage 3B HAR hunt execution + Cycle 2 content-digest dedup + Cycle 3 re-hunt on change
    out_dir = tmp_path / "autohunt_har_out"
    ah_parser = build_parser()
    base_args = [
        "--har-dir",
        str(har_dir),
        "--eligibility-db",
        str(elig_path),
        "--out",
        str(out_dir),
        "--embedded",
        "--no-llm",
        "--no-browser-hunt",
        "--no-stage-drafts",
        "--skip-freshness",
        "--skip-ensemble",
        "--skip-lean",
        "--skip-qa-drafts",
        "--skip-check-drafts",
        "--skip-email-sync",
        "--skip-ml-ranking",
        "--signal-score",
        "0.33",
    ]
    res1 = execute_hunt_cycle(ah_parser.parse_args(base_args), cycle_num=1)
    assert res1["har_hunt"]["discovered_count"] == 1
    assert res1["har_hunt"]["hunted_count"] == 1
    assert res1["har_hunt"]["skipped_count"] == 0
    assert res1["har_hunt"]["findings_count"] >= 1
    assert res1["har_hunt"]["files"][0]["status"] == "ok"
    assert res1["har_hunt"]["files"][0]["program"] == "kucoin_bbp"
    md_text = (out_dir / "latest_summary.md").read_text(encoding="utf-8")
    assert "## HAR Files Hunted" in md_text
    assert "kucoin_session.har" in md_text

    # Cycle 2: unchanged HAR file is skipped cleanly via content digest
    res2 = execute_hunt_cycle(ah_parser.parse_args(base_args), cycle_num=2)
    assert res2["har_hunt"]["discovered_count"] == 1
    assert res2["har_hunt"]["hunted_count"] == 0
    assert res2["har_hunt"]["skipped_count"] == 1

    # Cycle 3: modified HAR file is automatically re-hunted
    har_payload["log"]["entries"][0]["request"]["url"] += "&v=2"
    har_file.write_text(json.dumps(har_payload), encoding="utf-8")
    res3 = execute_hunt_cycle(ah_parser.parse_args(base_args), cycle_num=3)
    assert res3["har_hunt"]["hunted_count"] == 1
    assert res3["har_hunt"]["skipped_count"] == 0
    assert res3["memory_reclaim"]["status"] in ("reclaimed", "dry_run")
    assert "Auto Memory Clean" in (out_dir / "latest_summary.md").read_text(encoding="utf-8")

    # Opt-out flag `--no-auto-reclaim-memory` disables Stage 6 reclaim cleanly
    res4 = execute_hunt_cycle(ah_parser.parse_args([*base_args, "--no-auto-reclaim-memory"]), cycle_num=4)
    assert res4["memory_reclaim"]["status"] == "disabled"



