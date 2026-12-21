from __future__ import annotations

import ast
from datetime import UTC, datetime
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any
from unittest.mock import MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# Bug 1: Stale Signal 0.0 clobber & open-program eligibility re-evaluation
# ---------------------------------------------------------------------------


def test_bug1_update_account_state_never_clobbers_established_signal_with_zero(tmp_path: Path) -> None:
    from engine.program_eligibility_db import ProgramEligibilityDB

    db = ProgramEligibilityDB(db_path=tmp_path / "elig.sqlite3")
    st1 = db.update_account_state(
        signal_established=True,
        signal_score=1.0,
        reputation_score=107.0,
        source="hackerone_live",
    )
    assert st1.signal_established is True
    assert st1.signal_score == pytest.approx(1.0)
    assert st1.reputation_score == pytest.approx(107.0)
    hist_before = db.get_signal_history(limit=10)

    # Stale/default 0.0 fallback MUST NOT overwrite established live Signal or Reputation
    st2 = db.update_account_state(
        signal_established=False,
        signal_score=0.0,
        reputation_score=0.0,
        source="autonomous_hunt",
    )
    assert st2.signal_established is True
    assert st2.signal_score == pytest.approx(1.0)
    assert st2.reputation_score == pytest.approx(107.0)
    assert len(db.get_signal_history(limit=10)) == len(hist_before)

    # Stale RL JSON with 0.0 signal also MUST NOT overwrite established 1.0
    rl_json = tmp_path / "gmail_h1_rl_state.json"
    rl_json.write_text(
        json.dumps({"account_state": {"signal_score": 0.0, "reputation_score": 0.0, "signal_established": False}}),
        encoding="utf-8",
    )
    st3 = db.sync_account_state_from_rl_json(rl_json)
    assert st3.signal_established is True
    assert st3.signal_score == pytest.approx(1.0)
    assert st3.reputation_score == pytest.approx(107.0)

    # Explicit authoritative allow_zero_overwrite=True still works when intentionally requested
    st4 = db.update_account_state(
        signal_score=0.0,
        source="explicit_zero_live",
        allow_zero_overwrite=True,
    )
    assert st4.signal_score == pytest.approx(0.0)


def test_bug1_reevaluate_signal_eligibility_unlocks_open_programs_le_signal(tmp_path: Path) -> None:
    from engine.program_eligibility_db import ProgramEligibilityDB

    db = ProgramEligibilityDB(db_path=tmp_path / "elig_reeval.sqlite3")
    db.upsert("prog_zero", "BLOCKED_SIGNAL", signal_required=0.0, submission_state="open", offers_bounties=True)
    db.upsert("prog_half", "BLOCKED_SIGNAL", signal_required=0.5, submission_state="open", offers_bounties=True)
    db.upsert("prog_one", "BLOCKED_SIGNAL", signal_required=1.0, submission_state="open", offers_bounties=True)
    db.upsert("prog_three", "BLOCKED_SIGNAL", signal_required=3.0, submission_state="open", offers_bounties=True)
    db.upsert("prog_unknown_req", "BLOCKED_SIGNAL", signal_required=None, submission_state="open", offers_bounties=True)
    db.upsert("prog_paused", "PAUSED", signal_required=0.5, submission_state="paused", offers_bounties=True)

    db.update_account_state(signal_established=True, signal_score=1.0, reputation_score=107.0, source="live")
    res = db.reevaluate_signal_eligibility(1.0)
    assert res["unlocked"] == 3
    assert set(res["unlocked_handles"]) == {"prog_zero", "prog_half", "prog_one"}
    assert res["still_blocked"] == 2
    assert db.get("prog_zero").status == "UNLOCKED"
    assert db.get("prog_half").status == "UNLOCKED"
    assert db.get("prog_one").status == "UNLOCKED"
    assert db.get("prog_three").status == "BLOCKED_SIGNAL"
    assert db.get("prog_unknown_req").status == "BLOCKED_SIGNAL"
    assert db.get("prog_paused").status == "PAUSED"


def test_bug1_hackerone_porter_browser_capture_preserves_signal_and_ignores_percentile(tmp_path: Path) -> None:
    from engine.hackerone_porter import extract_unlocked_programs_and_repos_from_page_data
    from engine.program_eligibility_db import ProgramEligibilityDB

    elig_p = tmp_path / "elig_porter.sqlite3"
    db = ProgramEligibilityDB(db_path=elig_p)
    db.update_account_state(signal_established=True, signal_score=1.0, reputation_score=107.0, source="live")
    db.upsert("vercel", "BLOCKED_SIGNAL", signal_required=1.0, submission_state="open", offers_bounties=True)

    # Zero fallback + signal_percentile=75 MUST NOT clobber 1.0 or treat percentile as Signal
    extracted = extract_unlocked_programs_and_repos_from_page_data(
        hunt_url="https://hackerone.com/opportunities/all",
        current_user={"username": "oyesanyf", "signal": 0.0, "signal_percentile": 75.0},
        program_cards=[
            {
                "handle": "vercel",
                "submission_state": "open",
                "offers_bounties": True,
                "signal_required": 1.0,
                "policy_text": "Open bug bounty program",
                "in_scope_repos": ["https://github.com/vercel/ai"],
            }
        ],
        eligibility_db_path=elig_p,
    )
    assert extracted["signal_score"] == pytest.approx(1.0)
    assert extracted["reputation_score"] == pytest.approx(107.0)
    assert db.get_account_state().signal_score == pytest.approx(1.0)
    assert db.get("vercel").status == "UNLOCKED"

    # Percentile-only payload (no signal key) also does NOT overwrite with 75.0
    extracted2 = extract_unlocked_programs_and_repos_from_page_data(
        hunt_url="https://hackerone.com/opportunities/all",
        current_user={"username": "oyesanyf", "signal_percentile": 75.0, "reputation": 115},
        eligibility_db_path=elig_p,
    )
    assert extracted2["signal_score"] == pytest.approx(1.0)
    assert extracted2["reputation_score"] == pytest.approx(115.0)
    assert db.get_account_state().reputation_score == pytest.approx(115.0)


def test_bug1_autonomous_hunt_hydrates_signal_without_clobber(tmp_path: Path) -> None:
    import scripts.autonomous_hunt as ah
    from engine.program_eligibility_db import ProgramEligibilityDB

    parser = ah.build_parser()
    ns_default = parser.parse_args([])
    assert ns_default.signal_score is None
    assert ns_default.no_llm is False

    elig_p = tmp_path / "elig_cycle.sqlite3"
    db = ProgramEligibilityDB(db_path=elig_p)
    db.update_account_state(signal_established=True, signal_score=1.0, reputation_score=107.0, source="live")

    repo_dir = tmp_path / "tiny_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("def ok(x):\n    return x\n", encoding="utf-8")
    out_dir = tmp_path / "hunt_out"

    rc = ah.main(
        [
            "--target",
            str(repo_dir),
            "--program",
            "generic",
            "--eligibility-db",
            str(elig_p),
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
    # Established live Signal/Reputation in DB MUST remain untouched
    acct_after = db.get_account_state()
    assert acct_after.signal_score == pytest.approx(1.0)
    assert acct_after.signal_established is True
    assert acct_after.reputation_score == pytest.approx(107.0)

    summary = json.loads((out_dir / "latest_summary.json").read_text(encoding="utf-8"))
    assert summary["account_state"]["signal_score"] == pytest.approx(1.0)
    assert summary["account_state"]["reputation_score"] == pytest.approx(107.0)
    assert summary["auto_submit_forbidden"] is True
    assert summary["auto_accept_forbidden"] is True


# ---------------------------------------------------------------------------
# Bug 2: Stale READY_TO_CLICK_SUBMIT.md & ghost draft/invite reconciliation
# ---------------------------------------------------------------------------


def test_bug2_ready_to_click_submit_guard_and_pruning(tmp_path: Path) -> None:
    from engine.hackerone_porter import (
        is_temp_or_pytest_artifact_path,
        is_valid_ready_submit_entry,
        prune_stale_ready_to_click_submit_md,
    )

    leaked_md = (
        r"C:\Users\oyesa\AppData\Local\Temp\rfchunt_gate1_nc_b4"
        r"\test_synthesize_calls_fast_poe0\out_h1\anthropic_cmd.md"
    )
    assert is_temp_or_pytest_artifact_path(leaked_md) is True
    assert is_temp_or_pytest_artifact_path("/tmp/pytest-of-user/test_foo0/draft.md") is True

    # Missing file is always rejected
    ok_missing, reason_missing = is_valid_ready_submit_entry({"markdown_path": leaked_md})
    assert ok_missing is False
    assert reason_missing == "missing_markdown_file_on_disk"

    # Existing temp file MUST be rejected when target READY_TO_CLICK_SUBMIT.md is a non-temp path
    temp_md = tmp_path / "draft_in_temp.md"
    temp_md.write_text("# Draft\n", encoding="utf-8")
    fake_prod_ready = Path(r"C:\workspace_prod_not_temp\out\autonomous_hunt\READY_TO_CLICK_SUBMIT.md")
    ok_temp, reason_temp = is_valid_ready_submit_entry(
        {"markdown_path": str(temp_md)},
        ready_md_path=fake_prod_ready,
        allow_same_temp_workspace=True,
    )
    assert ok_temp is False
    assert reason_temp == "temp_or_pytest_artifact_path"

    # Missing verification archive (.zip) is rejected even when .md exists in same workspace
    ready_in_same_tmp = tmp_path / "READY_TO_CLICK_SUBMIT.md"
    ok_zip, reason_zip = is_valid_ready_submit_entry(
        {"markdown_path": str(temp_md), "attachment_zip_path": str(tmp_path / "missing.zip")},
        ready_md_path=ready_in_same_tmp,
        allow_same_temp_workspace=True,
    )
    assert ok_zip is False
    assert reason_zip == "missing_verification_archive_on_disk"

    # Prune stale deleted pytest entry from READY_TO_CLICK_SUBMIT.md
    ready_in_same_tmp.write_text(
        "# Ready To Review & Click Submit (Cycle #3)\n\n"
        "> Final submission is **always manual**.\n\n"
        "- **[High] `anthropic` — Stale pytest finding** (`H1-ANTHROPIC-0FCE3BC9`, `CWE-78`)\n"
        "  - Draft-Only HITL: https://hackerone.com/anthropic/reports/new\n"
        f"  - Staged Markdown: `{leaked_md}`\n"
        f"  - Verification Archive (.zip): `{leaked_md}.zip`\n",
        encoding="utf-8",
    )
    prune_res = prune_stale_ready_to_click_submit_md(ready_in_same_tmp, write=True)
    assert prune_res["pruned_count"] == 1
    assert prune_res["kept_count"] == 0
    assert prune_res["rewritten"] is True
    cleaned_txt = ready_in_same_tmp.read_text(encoding="utf-8")
    assert "rfchunt_gate1_nc_b4" not in cleaned_txt
    assert "No new QA-verified findings ready to submit in this cycle." in cleaned_txt


def test_bug2_draft_submit_tracker_safe_reconciliation(tmp_path: Path) -> None:
    from engine.draft_submit_checker import DraftSubmitTrackerDB
    from engine.hackerone_porter import extract_unlocked_programs_and_repos_from_page_data

    db_path = tmp_path / "draft_submit_tracker.sqlite3"
    tracker = DraftSubmitTrackerDB(db_path)
    tracker.seed_default_queue()
    initial_drafts = tracker.list_drafts(only_drafts=True)
    assert len(initial_drafts) > 0

    # Fail-closed when live source is NOT verified
    res_unverified = tracker.reconcile_live_drafts([], live_verified=False)
    assert res_unverified["reconciled"] is False
    assert len(tracker.list_drafts(only_drafts=True)) == len(initial_drafts)

    # Reconcile via extract_unlocked_programs_and_repos_from_page_data when live H1 reports 0 drafts
    extracted = extract_unlocked_programs_and_repos_from_page_data(
        hunt_url="https://hackerone.com/opportunities/all",
        current_user={"username": "oyesanyf", "signal": 1.0, "reputation": 107},
        inbox_counts={"total_visible": 5, "draft_reports": 0, "open_reports": 1, "closed_reports": 4},
        live_reports=[{"id": 4243555, "state": "Closed", "substate": "duplicate"}],
        live_drafts_verified=True,
        draft_tracker_db_path=db_path,
    )
    rec_info = extracted["draft_reconciliation"]
    assert rec_info["reconciled"] is True
    assert rec_info["active_drafts_after"] == 0
    assert rec_info["updated_from_live_count"] >= 1
    assert len(tracker.list_drafts(only_drafts=True)) == 0

    # Subsequent seed_default_queue() MUST NOT resurrect reconciled ghost drafts
    tracker.seed_default_queue()
    assert len(tracker.list_drafts(only_drafts=True)) == 0


def test_bug2_private_invitations_safe_reconciliation_and_expiry(tmp_path: Path) -> None:
    from engine.hackerone_porter import reconcile_private_invitations

    ref_now = datetime(2026, 12, 20, 18, 30, 0, tzinfo=UTC)
    cached = [
        {
            "source_platform": "hackerone",
            "program_handle": "expired_prog",
            "program_name": "Expired Program",
            "invitation_url": "https://hackerone.com/invitations/aaaaaaaa11111111",
            "expires_at": "Fri, Dec 18, 2026 @ 11:09PM",
        },
        {
            "source_platform": "hackerone",
            "program_handle": "american_airlines",
            "program_name": "American Airlines",
            "invitation_url": "https://hackerone.com/invitations/aa543540ec1164f80ed0d6ddd703ac8b",
            "expires_at": "Mon, Dec 28, 2026 @ 09:35AM",
        },
    ]

    # Offline/unverified: prunes expired only, preserves unexpired fail-closed
    res_unverified = reconcile_private_invitations(cached, live_verified=False, now=ref_now)
    assert res_unverified["expired_pruned_count"] == 1
    assert res_unverified["reconciled_absent_count"] == 0
    assert len(res_unverified["private_invitations"]) == 1
    assert res_unverified["private_invitations"][0]["program_handle"] == "american_airlines"
    assert res_unverified["auto_accept_forbidden"] is True
    assert res_unverified["nda_local_only"] is True

    # Live verified empty list: reconciles ghost H1 invites safely to 0
    res_live_empty = reconcile_private_invitations(
        cached,
        live_pending_invites=[],
        live_verified=True,
        now=ref_now,
    )
    assert res_live_empty["live_reconciled"] is True
    assert res_live_empty["expired_pruned_count"] == 1
    assert res_live_empty["reconciled_absent_count"] == 1
    assert res_live_empty["private_invitations"] == []
    assert res_live_empty["auto_accept_forbidden"] is True


# ---------------------------------------------------------------------------
# Bug 3: Giant monorepo diff-scoped prioritization & cash-BBP ranking
# ---------------------------------------------------------------------------


def test_bug3_giant_monorepo_diff_dependency_slice_and_priority_walk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from engine.ensemble_orchestrator import _walk_target_files
    from engine.freshness_watcher import (
        build_diff_dependency_slice,
        collect_fresh_commit_changed_files,
        materialize_diff_slice_workspace,
    )

    repo = tmp_path / "spotify__backstage"
    (repo / "packages" / "auth").mkdir(parents=True)
    (repo / "packages" / "unrelated").mkdir(parents=True)
    (repo / "plugins" / "catalog").mkdir(parents=True)
    (repo / "pnpm-workspace.yaml").write_text("packages:\n  - 'packages/*'\n  - 'plugins/*'\n", encoding="utf-8")
    (repo / "package.json").write_text('{"name":"backstage","workspaces":["packages/*"]}\n', encoding="utf-8")
    (repo / "packages" / "auth" / "utils.ts").write_text("export function parseTok(s: string) { return s; }\n", encoding="utf-8")
    (repo / "packages" / "auth" / "verify.ts").write_text(
        "import { parseTok } from './utils';\nexport function verify(t: string) { return parseTok(t); }\n",
        encoding="utf-8",
    )
    (repo / "packages" / "auth" / "handler.ts").write_text(
        "import { verify } from './verify';\nexport function handle(t: string) { return verify(t); }\n",
        encoding="utf-8",
    )
    (repo / "packages" / "unrelated" / "a_noise.ts").write_text("export const x = 1;\n", encoding="utf-8")

    # Initialize git repo and make a recent commit modifying packages/auth/verify.ts
    win_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    def _git(*args: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            capture_output=True,
            text=True,
            shell=False,
            creationflags=win_flags if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )

    _git("init")
    _git("config", "user.email", "test@example.com")
    _git("config", "user.name", "Test")
    _git("add", ".")
    _git("commit", "-m", "initial")
    (repo / "packages" / "auth" / "verify.ts").write_text(
        "import { parseTok } from './utils';\nexport function verify(t: string) { return parseTok(t.trim()); }\n",
        encoding="utf-8",
    )
    _git("add", "packages/auth/verify.ts")
    _git("commit", "-m", "fix verify")

    recent = collect_fresh_commit_changed_files(repo, max_commits=1)
    assert "packages/auth/verify.ts" in recent

    slice_info = build_diff_dependency_slice(
        repo,
        ["packages/auth/verify.ts"],
        repo_slug="spotify/backstage",
        max_hops=1,
    )
    assert slice_info["is_giant_monorepo"] is True
    assert slice_info["diff_scope_recommended"] is True
    assert "packages/auth/verify.ts" in slice_info["priority_files"]
    assert "packages/auth/utils.ts" in slice_info["dependency_files"]
    assert "packages/auth/handler.ts" in slice_info["dependency_files"]

    # Materialize diff slice workspace (also verify path traversal is rejected)
    ws_dir = tmp_path / "slice_ws"
    mat = materialize_diff_slice_workspace(
        repo,
        [*slice_info["priority_files"], "../escape.txt"],
        ws_dir,
    )
    assert mat["files_copied"] >= 3
    assert (ws_dir / "packages" / "auth" / "verify.ts").is_file()
    assert (ws_dir / "packages" / "auth" / "utils.ts").is_file()
    assert (ws_dir / "package.json").is_file()
    assert not (ws_dir / "escape.txt").exists()

    # _walk_target_files orders priority_files strictly BEFORE unrelated alphabetical files
    prio_json = tmp_path / "prio.json"
    prio_json.write_text(json.dumps({"priority_files": slice_info["priority_files"]}), encoding="utf-8")
    monkeypatch.setenv("RFCHUNT_PRIORITY_FILES_JSON", str(prio_json))
    walked = _walk_target_files(repo, max_files=20)
    walked_rel = [p.resolve().relative_to(repo.resolve()).as_posix() for p in walked]
    assert walked_rel[0] == "packages/auth/verify.ts"
    assert walked_rel.index("packages/auth/utils.ts") < walked_rel.index("packages/unrelated/a_noise.ts")


def test_bug3_cash_bbp_prioritized_ahead_of_vdp_and_saturated_monorepos() -> None:
    import hunt
    import scripts.autonomous_hunt as ah

    # Zero step timeouts by default
    assert ah.compute_stage2_fast_ooda_timeout(None) == (None, 0)
    assert ah.compute_stage3_ensemble_timeout(None) == (None, 0)

    # All 6 priority cash BBPs beat VDP and saturated monorepos
    k_vdp = ah.compute_watchlist_sort_key(
        "aws_vdp", 95.0, in_cooldown=False, already_done=False, orig_idx=0, env={}, offers_bounties=False, is_vdp=True
    )
    k_backstage = ah.compute_watchlist_sort_key(
        "spotify",
        99.0,
        in_cooldown=False,
        already_done=False,
        orig_idx=1,
        env={},
        repo_slug="spotify/backstage",
        offers_bounties=True,
        is_vdp=False,
    )
    k_workerd = ah.compute_watchlist_sort_key(
        "cloudflare",
        99.0,
        in_cooldown=False,
        already_done=False,
        orig_idx=2,
        env={},
        repo_slug="cloudflare/workerd",
        offers_bounties=True,
        is_vdp=False,
    )
    for prog in ("common_codes", "anthropic", "crypto", "vercel", "coinbase", "shopify"):
        k_cash = ah.compute_watchlist_sort_key(
            prog,
            25.0,
            in_cooldown=False,
            already_done=False,
            orig_idx=10,
            env={},
            repo_slug=f"{prog}/small-service",
            offers_bounties=True,
            is_vdp=False,
        )
        assert k_cash < k_vdp, f"{prog} should outrank VDP"
        assert k_cash < k_backstage, f"{prog} should outrank saturated spotify/backstage"
        assert k_cash < k_workerd, f"{prog} should outrank saturated cloudflare/workerd"

    # hunt.py forwards monorepo diff flags cleanly
    h_ns = hunt.build_parser().parse_args(
        ["--once", "--headless-only", "--no-monorepo-diff-first", "--monorepo-full-tree-fallback", "--signal-score", "1.0"]
    )
    fwd = hunt.build_hunt_argv(h_ns)
    assert "--no-monorepo-diff-first" in fwd
    assert "--monorepo-full-tree-fallback" in fwd
    assert "--signal-score" in fwd


# ---------------------------------------------------------------------------
# Bug 4: End-to-end PoE + formal_diff_fuzzer + signal_shield wiring & hygiene
# ---------------------------------------------------------------------------


def test_bug4_stage3_wires_real_repo_root_poe_signal_shield_and_formal_diff_fuzzer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import engine.fast_poe_escalator as fpe
    import engine.formal_diff_fuzzer as fdf
    import scripts.autonomous_hunt as ah

    repo_dir = tmp_path / "target_repo"
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "src" / "auth.py").write_text("def verify(tok):\n    return tok == 'ok'\n", encoding="utf-8")

    out_root = tmp_path / "out_hunt"
    cycle_dir = out_root / "cycle_0001"
    cycle_dir.mkdir(parents=True)

    captured_poe_calls: list[dict[str, Any]] = []
    captured_diff_calls: list[dict[str, Any]] = []

    def _fake_run_step(label: str, cmd: list[str], **kwargs: Any) -> dict[str, Any]:
        if label.startswith("stage3_ensemble_audit:"):
            out_idx = cmd.index("--out") + 1
            ens_out = Path(cmd[out_idx])
            ens_out.mkdir(parents=True, exist_ok=True)
            (ens_out / "ensemble_report.json").write_text(
                json.dumps(
                    {
                        "clusters": [
                            {
                                "title": "JWT verification bypass candidate",
                                "severity": "HIGH",
                                "file_path": "src/auth.py",
                                "line": 1,
                                "rule_id": "JWT-BYPASS-01",
                                "cwe": "CWE-347",
                                "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                                "engines": ["semgrep", "aiscan"],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
        return {"label": label, "status": "ok", "exit_code": 0, "duration_sec": 0.01}

    def _fake_escalate(candidates: Any, **kwargs: Any) -> fpe.FastPoEEscalationReport:
        captured_poe_calls.append({"candidates": list(candidates), **kwargs})
        if candidates:
            candidates[0]["formal_signal_shield_refuted"] = True
        return fpe.FastPoEEscalationReport(
            status="completed",
            evaluated_count=len(candidates),
            refuted_fp_count=1,
            signal_shield_suppressed_fp=1,
            formal_handoff_promoted=0,
        )

    def _fake_diff_fuzzer(target: Any, **kwargs: Any) -> Any:
        captured_diff_calls.append({"target": target, **kwargs})
        disc = MagicMock()
        disc.patch_delta_certified = True
        disc.to_finding.return_value = {
            "title": "Formal diff fuzzer JWT discrepancy",
            "file_path": "src/auth.py",
            "line": 1,
            "severity": "HIGH",
            "rule_id": "DIFF-JWT-01",
            "epistemic_status": "PROVEN_RUNTIME",
            "poc_verified_runtime": True,
            "poe_level": 3,
            "patch_delta_certified": True,
        }
        rep = MagicMock()
        rep.status = "completed"
        rep.cases_executed = 12
        rep.discrepancies = [disc]
        rep.to_dict.return_value = {"status": "completed", "cases_executed": 12}
        return rep

    monkeypatch.setattr(ah, "run_step", _fake_run_step)
    monkeypatch.setattr(fpe, "escalate_candidates_fast", _fake_escalate)
    monkeypatch.setattr(fdf, "run_formal_diff_fuzzer", _fake_diff_fuzzer)

    args = ah.build_parser().parse_args(
        [
            "--target",
            str(repo_dir),
            "--program",
            "generic",
            "--out",
            str(out_root),
            "--no-local-drafts",
        ]
    )
    ctx: dict[str, Any] = {
        "args": args,
        "cycle_id": "cycle_0001",
        "out_root": out_root,
        "cycle_dir": cycle_dir,
        "env": {},
        "dedup_db": None,
        "shared_ledger_path": out_root / "submission_ledger.json",
        "blackboard_db": str(out_root / "bb.sqlite3"),
        "steps": [],
        "targets_to_audit": [("generic", repo_dir)],
        "target_repo_slug_by_path": {},
        "per_target_results": [],
        "cycle_reclaimer": None,
        "cycle_sql_paths": lambda: [],
        "fresh_changed_files_by_repo": {},
        "ranked_roi_by_handle": {},
        "pending_clone_items": [],
        "pause_sentinel": out_root / ".pause_scheduled_hunt",
    }

    ah._stage_audit_targets(ctx)

    assert len(captured_poe_calls) == 1
    poe_call = captured_poe_calls[0]
    assert poe_call["repo_path"] == str(repo_dir.resolve())
    assert poe_call["repo_root"] == str(repo_dir.resolve())
    assert poe_call["max_candidates"] is None
    assert poe_call["time_budget_sec"] is None
    assert poe_call["enable_formal_provers"] is True
    assert poe_call["enable_signal_shield"] is True

    assert len(captured_diff_calls) == 1
    df_call = captured_diff_calls[0]
    assert Path(df_call["target"]).resolve() == repo_dir.resolve()
    assert df_call["suite"] == "all"
    assert df_call["verify_patch_delta"] is True
    assert df_call["authorized"] is False
    assert df_call["allowed_root"] == str(repo_dir.resolve())
    assert df_call["timeout"] is None

    assert len(ctx["per_target_results"]) == 1
    tr = ctx["per_target_results"][0]
    assert tr["repo_root"] == str(repo_dir.resolve())
    assert tr["signal_shield_suppressed_fp"] == 1
    assert tr["formal_diff_fuzzer_discrepancies"] == 1
    assert tr["formal_diff_fuzzer_patch_delta_certified"] == 1


def test_bug4_hygiene_zero_bare_except_shell_true_winreg() -> None:
    rfchunt_root = Path(__file__).resolve().parent.parent
    checked_files = (
        "engine/program_eligibility_db.py",
        "engine/draft_submit_checker.py",
        "engine/hackerone_porter.py",
        "engine/freshness_watcher.py",
        "engine/fast_poe_escalator.py",
        "scripts/autonomous_hunt.py",
        "bugbounty_mcp_server.py",
        "revenue_cli.py",
        "hunt.py",
    )
    for rel in checked_files:
        src = (rfchunt_root / rel).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=rel)
        for node in ast.walk(tree):
            assert not (isinstance(node, ast.ExceptHandler) and node.type is None), f"Bare except in {rel}:{node.lineno}"
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                        assert kw.value.value is not True, f"shell=True in {rel}:{node.lineno}"
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "winreg", f"winreg import in {rel}:{node.lineno}"
            elif isinstance(node, ast.ImportFrom):
                assert (node.module or "") != "winreg", f"winreg import in {rel}:{node.lineno}"


def test_watchlist_freshness_tier_round_robin_and_stage325_non_production_filter() -> None:
    import scripts.autonomous_hunt as ah

    # 1. Fresh high-signal cash-BBP (`fresh_score >= 50.0`) beats stale `fast_payments=True`
    k_fresh_cash = ah.compute_watchlist_sort_key(
        "acme_bbp",
        65.0,
        in_cooldown=False,
        already_done=False,
        orig_idx=5,
        env={},
        repo_slug="acme/gateway",
        offers_bounties=True,
        is_vdp=False,
        fast_payments=False,
    )
    k_stale_fast = ah.compute_watchlist_sort_key(
        "chia_network",
        0.0,
        in_cooldown=False,
        already_done=False,
        orig_idx=0,
        env={},
        repo_slug="Chia-Network/chia-blockchain",
        offers_bounties=True,
        is_vdp=False,
        fast_payments=True,
    )
    assert k_fresh_cash < k_stale_fast

    # VDP, deprioritized, saturated, cooldown, and already-done still rank behind clean cash-BBPs
    k_vdp_fresh = ah.compute_watchlist_sort_key(
        "some_vdp", 99.0, in_cooldown=False, already_done=False, orig_idx=0, env={}, offers_bounties=False, is_vdp=True
    )
    k_sat_fresh = ah.compute_watchlist_sort_key(
        "spotify", 99.0, in_cooldown=False, already_done=False, orig_idx=0, env={}, repo_slug="spotify/backstage", offers_bounties=True, is_vdp=False
    )
    k_cd_fresh = ah.compute_watchlist_sort_key(
        "acme_bbp", 99.0, in_cooldown=True, already_done=False, orig_idx=0, env={}, offers_bounties=True, is_vdp=False
    )
    k_done_fresh = ah.compute_watchlist_sort_key(
        "acme_bbp", 99.0, in_cooldown=False, already_done=True, orig_idx=0, env={}, offers_bounties=True, is_vdp=False
    )
    assert k_stale_fast < k_vdp_fresh
    assert k_stale_fast < k_sat_fresh
    assert k_stale_fast < k_cd_fresh
    assert k_stale_fast < k_done_fresh

    # 1b. Untouched never-scanned open cash program outranks already-cloned stale fast-payment monorepo
    k_untouched_cash = ah.compute_watchlist_sort_key(
        "omarchy",
        0.0,
        in_cooldown=False,
        already_done=False,
        orig_idx=20,
        env={},
        repo_slug="basecamp/omarchy",
        offers_bounties=True,
        is_vdp=False,
        fast_payments=False,
        never_scanned_local=True,
    )
    k_repeat_chia = ah.compute_watchlist_sort_key(
        "chia_network",
        0.0,
        in_cooldown=False,
        already_done=False,
        orig_idx=0,
        env={},
        repo_slug="Chia-Network/chia-blockchain",
        offers_bounties=True,
        is_vdp=False,
        fast_payments=True,
        never_scanned_local=False,
    )
    assert k_untouched_cash < k_repeat_chia
    # Fresh high-signal cash BBP still beats stale untouched cash program
    assert k_fresh_cash < k_untouched_cash

    # 2. interleave_watchlist_by_program round-robins 1 repo per distinct program per pass with zero drops
    wl_sorted = [
        {"program": "chia_network", "repo": "Chia-Network/r1"},
        {"program": "chia_network", "repo": "Chia-Network/r2"},
        {"program": "chia_network", "repo": "Chia-Network/r3"},
        {"program": "chia_network", "repo": "Chia-Network/r4"},
        {"program": "anthropic", "repo": "anthropics/a1"},
        {"program": "anthropic", "repo": "anthropics/a2"},
        {"program": "coinbase", "repo": "coinbase/c1"},
        {"program": "shopify", "repo": "Shopify/s1"},
    ]
    interleaved = ah.interleave_watchlist_by_program(wl_sorted)
    assert len(interleaved) == len(wl_sorted)
    assert [it["repo"] for it in interleaved[:4]] == [
        "Chia-Network/r1",
        "anthropics/a1",
        "coinbase/c1",
        "Shopify/s1",
    ]
    assert [it["repo"] for it in interleaved[4:]] == [
        "Chia-Network/r2",
        "anthropics/a2",
        "Chia-Network/r3",
        "Chia-Network/r4",
    ]

    # 2b. With tier_key set, active unscanned cash-BBP 2nd repo MUST rank ahead of VDP or already_done 1st repo
    tiered_items = [
        {"program": "anthropic", "repo": "anthropics/a1", "tier": (0, 0, 0, 0, 0)},
        {"program": "anthropic", "repo": "anthropics/a2", "tier": (0, 0, 0, 0, 0)},
        {"program": "plaid", "repo": "plaid/p1", "tier": (0, 0, 0, 0, 0)},
        {"program": "plaid", "repo": "plaid/p2", "tier": (0, 0, 0, 0, 0)},
        {"program": "ibm_vdp", "repo": "IBM/v1", "tier": (0, 0, 0, 1, 0)},
        {"program": "coinbase", "repo": "coinbase/done1", "tier": (0, 1, 0, 0, 0)},
    ]
    tiered_out = ah.interleave_watchlist_by_program(tiered_items, tier_key=lambda it: it["tier"])
    assert [it["repo"] for it in tiered_out] == [
        "anthropics/a1",
        "plaid/p1",
        "anthropics/a2",
        "plaid/p2",
        "IBM/v1",
        "coinbase/done1",
    ]

    # 3. Stage 3.25 `_is_low_signal_poe_candidate` filters non-production dirs, basenames, and doc PHI/framing noise
    non_prod_cases = [
        ("vendors/pkg/mod.py", "R1", "Bug"),
        ("third_party/curl/client.c", "R1", "Bug"),
        ("node_modules/dep/index.js", "R1", "Bug"),
        ("tests/auth_helper.py", "R1", "Bug"),
        ("op-tests/harness.py", "R1", "Bug"),
        ("testdata/sample.py", "R1", "Bug"),
        ("fixtures/mock.py", "R1", "Bug"),
        ("__fixtures__/data.ts", "R1", "Bug"),
        ("documents/spec.py", "R1", "Bug"),
        ("examples/run.py", "R1", "Bug"),
        ("samples/demo.ts", "R1", "Bug"),
        ("benchmarks/bench.py", "R1", "Bug"),
        ("clvm-fuzzing/benchmark-clvm-fuzzer.py", "R1", "Bug"),
        ("sdk_example/app.py", "R1", "Bug"),
        ("sdk_examples/app.py", "R1", "Bug"),
        ("api-example/app.ts", "R1", "Bug"),
        ("api-examples/app.ts", "R1", "Bug"),
        ("setup.py", "R1", "Bug"),
        ("conftest.py", "R1", "Bug"),
        ("noxfile.py", "R1", "Bug"),
        ("pkg/test_auth.py", "R1", "Bug"),
        ("pkg/auth_test.py", "R1", "Bug"),
        ("pkg/auth_test.go", "R1", "Bug"),
        ("web/app.test.ts", "R1", "Bug"),
        ("web/app.test.js", "R1", "Bug"),
        ("web/app.spec.ts", "R1", "Bug"),
        ("web/app.spec.js", "R1", "Bug"),
        ("tools/generate-keccak-tests.py", "R1", "Bug"),
        ("tools/generate_type_stubs.py", "R1", "Bug"),
        ("generator-tests/case1.py", "R1", "Bug"),
        ("quality-string-tests/case2.py", "R1", "Bug"),
        ("chia/simulator/ssl_certs_1.py", "R1", "Bug"),
        ("pkg/mocks/fake_client.py", "R1", "Bug"),
        ("build_scripts/check_dependency_artifacts.py", "R1", "Bug"),
        (".github/scripts/dcr_fetch.py", "R1", "Bug"),
        ("installhelper.py", "R1", "Bug"),
        ("poetry-check.py", "R1", "Bug"),
        ("scripts/bump-version.py", "R1", "Bug"),
        ("scripts/bump_version.py", "R1", "Bug"),
        ("docs_site/index.html", "PHI-HIPAA-PAN", "Exposed HIPAA PHI (PAN) in html"),
        ("notes/readme.md", "LEAN-HTTP-FRAMING", "Lean 4 http_framing issue"),
        ("out/report.txt", "PAN-SCAN", "Matched PHI (PAN) token"),
        ("guide/api.rst", "HIPAA-1", "hipaa data leak"),
    ]
    for fp, rid, title in non_prod_cases:
        assert ah._is_low_signal_poe_candidate({"title": title}, fp, rid) is True, (fp, rid, title)

    # Synthetic Lean 4 http_framing collisions on non-HTTP files are filtered, while real HTTP parsers stay eligible
    assert ah._is_low_signal_poe_candidate(
        {"title": "Lean 4 http_framing counterexample on struct_stream", "engines": ["lean4", "aiscan"]},
        "chia_rs/struct_stream.py",
        "LEAN-HTTP_FRAMING",
    ) is True
    assert ah._is_low_signal_poe_candidate(
        {"title": "Lean 4 http_framing counterexample on sized_byte_class", "engines": ["lean4", "mantis"]},
        "chia/types/sized_byte_class.py",
        "LEAN-HTTP_FRAMING",
    ) is True
    assert ah._is_low_signal_poe_candidate(
        {"title": "Lean 4 http_framing counterexample on header parse", "engines": ["lean4", "aiscan"]},
        "src/http_parser.py",
        "LEAN-HTTP_FRAMING",
    ) is False

    prod_cases = [
        ("src/auth/verify.py", "PY-AUTH-1", "Auth bypass"),
        ("lib/parser.ts", "TS-SMUGGLE-1", "HTTP framing bug"),
        ("pkg/proxy/handler.go", "GO-SSRF-1", "SSRF in proxy"),
        ("app.py", "PY-SQLI-1", "SQL injection"),
        ("server.ts", "TS-XSS-1", "Reflected XSS"),
        (".github/workflows/pwn.yml", "GHA-PWN", "Untrusted pull_request_target checkout"),
    ]
    for fp, rid, title in prod_cases:
        assert ah._is_low_signal_poe_candidate({"title": title}, fp, rid) is False, (fp, rid, title)
