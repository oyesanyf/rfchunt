"""
Unit and Integration Tests for Milestone 1: Generalized Dual-Profile Harness² Engine
(`engine/harness2_engine.py`), `RFCHUNT_AGENT_SURFACE`, Hooks/Script-Ref/Cap Validation,
`LeakFirewall`, Profile-Isolated `Library` Causal Ordering, `BlindCandidateSelector`,
and `Harness2SecurityHarnessEngine` (`general` vs `hackerone`).
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from engine.harness2_engine import (
    DEFAULT_LEAK_MARKERS,
    RFCHUNT_AGENT_SURFACE,
    RFCHUNT_SURFACE,
    BlindCandidateSelector,
    Harness2SecurityHarnessEngine,
    LeakFirewall,
    Library,
    RunView,
    autotrigger,
    is_allowed,
    skill_names,
    validate_hooks_config,
    validate_script_references,
    validate_tree,
)


def _minimal_agent_tree() -> dict[str, str]:
    return {
        "AGENTS.md": "# Agent Rules\n- Keep `dropped_count == 0`.\n- Load `boundary_check` when auditing routes.\n",
        ".agents/skills/boundary_check/SKILL.md": (
            "---\n"
            "name: boundary_check\n"
            "description: auditing auth parity and proxy secret boundaries\n"
            "---\n"
            "# Boundary Check\n"
            "Run `python3 scripts/helper.py`.\n"
        ),
        "scripts/helper.py": "def run_check() -> int:\n    return 1\n",
        "sub_agents/arbiter/AGENT.md": (
            "---\n"
            "mode: subagent\n"
            "description: epistemic arbiter\n"
            "---\n"
            "# Arbiter\n"
        ),
        ".codex/hooks.json": json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [{"type": "command", "command": "python3 scripts/helper.py"}],
                        }
                    ],
                    "PostToolUse": [
                        {
                            "hooks": [{"type": "command", "command": "python3 scripts/helper.py"}]
                        }
                    ],
                    "SessionStart": [
                        {
                            "hooks": [{"type": "command", "command": "python3 scripts/helper.py"}]
                        }
                    ],
                }
            }
        ),
    }


def test_rfchunt_agent_surface_and_hooks_validation():
    """Verifies RFCHUNT_AGENT_SURFACE allowed paths, skill scripts, and hooks.json validation."""
    assert RFCHUNT_AGENT_SURFACE.always_on == ("AGENTS.md",)
    assert RFCHUNT_AGENT_SURFACE.always_on_max == 24_000
    assert RFCHUNT_AGENT_SURFACE.reject_empty_always_on is True
    assert RFCHUNT_AGENT_SURFACE.hooks_file == ".codex/hooks.json"
    assert RFCHUNT_AGENT_SURFACE.hook_events == frozenset(
        {"PreToolUse", "PostToolUse", "SessionStart"}
    )

    assert is_allowed(RFCHUNT_AGENT_SURFACE, "AGENTS.md")
    assert is_allowed(RFCHUNT_AGENT_SURFACE, ".agents/skills/my_audit/SKILL.md")
    assert is_allowed(RFCHUNT_AGENT_SURFACE, ".agents/skills/my_audit/scripts/check.py")
    assert is_allowed(RFCHUNT_AGENT_SURFACE, "sub_agents/arbiter/AGENT.md")
    assert is_allowed(RFCHUNT_AGENT_SURFACE, "scripts/helper.py")
    assert is_allowed(RFCHUNT_AGENT_SURFACE, ".codex/hooks.json")
    assert not is_allowed(RFCHUNT_AGENT_SURFACE, "plugin/guard.ts")
    assert not is_allowed(RFCHUNT_AGENT_SURFACE, "../AGENTS.md")

    tree = _minimal_agent_tree()
    tree[".agents/skills/boundary_check/scripts/local_tool.py"] = "x = 1\n"
    assert skill_names(RFCHUNT_AGENT_SURFACE, tree) == ["boundary_check"]
    validate_tree(
        RFCHUNT_AGENT_SURFACE,
        tree,
        check_script_refs=True,
        require_skill_triggers=True,
    )

    # Disallowed hook event & malformed hooks JSON must fail
    assert validate_hooks_config("{bad json")
    bad_event_errs = validate_hooks_config(
        json.dumps(
            {
                "hooks": {
                    "UnknownEvent": [
                        {"hooks": [{"type": "command", "command": "echo hi"}]}
                    ]
                }
            }
        )
    )
    assert any("disallowed hook event" in e for e in bad_event_errs)

    bad_tree = dict(tree)
    bad_tree[".codex/hooks.json"] = json.dumps(
        {
            "hooks": {
                "PreToolUse": [{"hooks": [{"type": "http", "command": ""}]}]
            }
        }
    )
    with pytest.raises(ValueError, match="invalid hooks config"):
        validate_tree(RFCHUNT_AGENT_SURFACE, bad_tree)


def test_script_reference_and_cap_aware_autotrigger_validation():
    """Verifies validate_script_references, cap-aware autotrigger, and backward-compatible defaults."""
    tree = _minimal_agent_tree()

    # Reserved script references (read_doc.py, pack.py, unpack.py) do not need to exist in tree
    reserved_tree = dict(tree)
    reserved_tree[".agents/skills/boundary_check/SKILL.md"] += "Use `python3 scripts/read_doc.py`.\n"
    assert validate_script_references(RFCHUNT_AGENT_SURFACE, reserved_tree) == []

    # Non-reserved missing script must be caught when check_script_refs=True
    missing_tree = dict(tree)
    missing_tree[".agents/skills/boundary_check/SKILL.md"] += "Run `python3 scripts/missing_tool.py`.\n"
    errs = validate_script_references(RFCHUNT_AGENT_SURFACE, missing_tree)
    assert len(errs) == 1 and "scripts/missing_tool.py" in errs[0]

    # Default validate_tree keeps check_script_refs=False for backward compatibility
    validate_tree(RFCHUNT_AGENT_SURFACE, missing_tree)
    with pytest.raises(ValueError, match="missing script"):
        validate_tree(RFCHUNT_AGENT_SURFACE, missing_tree, check_script_refs=True)

    # Cap-aware autotrigger refuses to overflow always_on_max
    cap_tree = _minimal_agent_tree()
    cap_tree[".agents/skills/extra_audit/SKILL.md"] = (
        "---\n"
        "name: extra_audit\n"
        "description: auditing extra boundary conditions across gateways\n"
        "---\n"
        "# Extra Audit\n"
    )
    tight_cap = len(cap_tree["AGENTS.md"]) + 5
    injected = autotrigger(RFCHUNT_AGENT_SURFACE, cap_tree, always_on_max=tight_cap)
    assert injected == []
    assert len(cap_tree["AGENTS.md"]) <= tight_cap

    # Default require_skill_triggers=False passes; require_skill_triggers=True rejects untriggered skill
    validate_tree(RFCHUNT_AGENT_SURFACE, cap_tree)
    with pytest.raises(ValueError, match="no always-on trigger"):
        validate_tree(RFCHUNT_AGENT_SURFACE, cap_tree, require_skill_triggers=True)

    # With sufficient cap, autotrigger injects the trigger and strict validation passes
    injected_ok = autotrigger(RFCHUNT_AGENT_SURFACE, cap_tree)
    assert injected_ok == ["extra_audit"]
    validate_tree(
        RFCHUNT_AGENT_SURFACE,
        cap_tree,
        check_script_refs=True,
        require_skill_triggers=True,
    )


def test_leak_firewall_blocks_tree_and_disk_markers(tmp_path: Path):
    """Verifies LeakFirewall rejects grader verdicts, payout markers, and leak filenames."""
    assert "ground_truth_verdict" in DEFAULT_LEAK_MARKERS
    assert "bounty_payout_usd" in DEFAULT_LEAK_MARKERS

    clean_tree = _minimal_agent_tree()
    LeakFirewall.assert_tree_clean(clean_tree)

    for marker in ("ground_truth_verdict", "bounty_payout_usd", "deterministic_eval_summary"):
        poisoned = dict(clean_tree)
        poisoned["AGENTS.md"] += f"\n# leaked: {marker} = PASS\n"
        with pytest.raises(ValueError, match="LeakFirewall"):
            LeakFirewall.assert_tree_clean(poisoned)

    poisoned_path = dict(clean_tree)
    poisoned_path["scripts/answer_key_helper.py"] = "x = 1\n"
    with pytest.raises(ValueError, match="LeakFirewall"):
        LeakFirewall.assert_tree_clean(poisoned_path)

    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True)
    (evidence_dir / "clean_notes.md").write_text("Regular boundary notes\n", encoding="utf-8")
    LeakFirewall.assert_dir_clean(evidence_dir)

    (evidence_dir / "triage_report.json").write_text(
        json.dumps({"triage_outcome": "resolved", "bounty_payout_usd": 1500}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="LeakFirewall"):
        LeakFirewall.assert_dir_clean(evidence_dir)


def test_library_profile_isolation_and_causal_forget_retain(tmp_path: Path):
    """Verifies Library.for_profile isolation, backward compat, forget(), retain(), and rebuild_index()."""
    # Legacy Library(root, domain) remains root / domain
    legacy = Library(root=tmp_path / "lib", domain="http11_framing")
    assert legacy.dir == tmp_path / "lib" / "http11_framing"

    gen_lib = Library.for_profile(
        tmp_path / "lib",
        scan_profile="general",
        domain="authz_parity",
        surface=RFCHUNT_AGENT_SURFACE,
    )
    h1_lib = Library.for_profile(
        tmp_path / "lib",
        scan_profile="hackerone",
        domain="authz_parity",
        surface=RFCHUNT_AGENT_SURFACE,
    )
    assert gen_lib.dir == tmp_path / "lib" / "general" / "authz_parity"
    assert h1_lib.dir == tmp_path / "lib" / "hackerone" / "authz_parity"
    assert gen_lib.dir != h1_lib.dir

    with pytest.raises(ValueError, match="Unsupported scan_profile"):
        Library.for_profile(tmp_path / "lib", scan_profile="unknown_profile", domain="authz_parity")

    tree = _minimal_agent_tree()
    for idx, tid in enumerate(("T1", "T2", "T3"), start=1):
        gen_lib.record(
            tid,
            tree,
            {
                "cue": f"cue-{tid}",
                "lesson": f"lesson-{tid}",
                "evidence": f"evidence-{tid}",
            },
            picked_label="agg1",
            contrast_score=float(idx * 5),
            confidence=0.8,
        )
        time.sleep(0.02)

    h1_lib.record(
        "H1_ONLY",
        tree,
        {"cue": "h1-cue", "lesson": "h1-lesson", "evidence": "h1-ev"},
        picked_label="agg1",
        contrast_score=12.0,
    )
    assert gen_lib.entries() == ["T1", "T2", "T3"]
    assert h1_lib.entries() == ["H1_ONLY"]

    # forget('T2') removes only T2 and rebuilds INDEX.md
    removed_f = gen_lib.forget(["T2"])
    assert removed_f == 1
    assert gen_lib.entries() == ["T1", "T3"]
    idx_txt = gen_lib.index.read_text(encoding="utf-8")
    assert "`T1`" in idx_txt and "`T3`" in idx_txt and "`T2`" not in idx_txt

    # retain(['T1']) keeps strictly T1 (causal < T2 filtering)
    removed_r = gen_lib.retain(["T1"])
    assert removed_r == 1
    assert gen_lib.entries() == ["T1"]
    idx_after_retain = gen_lib.index.read_text(encoding="utf-8")
    assert "`T1`" in idx_after_retain and "`T3`" not in idx_after_retain
    assert h1_lib.entries() == ["H1_ONLY"]


def test_blind_candidate_selector_determinism_and_base_fallback():
    """Verifies SHA-256 seeded anonymous IDs, coverage->correctness->conformance ranking, and base fallback."""
    map1 = BlindCandidateSelector.assign_anonymous_ids(
        ["agg2", "base1", "agg1"], task_id="AUTH-001", k=2, mode="agg"
    )
    map2 = BlindCandidateSelector.assign_anonymous_ids(
        ["base1", "agg1", "agg2"], task_id="AUTH-001", k=2, mode="agg"
    )
    assert map1 == map2
    assert set(map1.keys()) == {"A", "B", "C"}
    assert set(map1.values()) == {"base1", "agg1", "agg2"}

    # Candidate agg2 outperforms base1 on coverage & correctness
    res_win = BlindCandidateSelector.select_candidate(
        {
            "base1": RunView(
                label="base1",
                task_id="AUTH-001",
                probes_executed=3,
                simulated_vulns=1,
                active_skills=["s1"],
            ),
            "agg1": RunView(
                label="agg1",
                task_id="AUTH-001",
                probes_executed=4,
                simulated_vulns=1,
                false_positives=2,
                active_skills=["s1", "s2"],
            ),
            "agg2": RunView(
                label="agg2",
                task_id="AUTH-001",
                probes_executed=4,
                simulated_vulns=3,
                parser_divergences=1,
                false_positives=0,
                active_skills=["s1", "s2"],
            ),
        },
        task_id="AUTH-001",
        k=2,
        mode="agg",
        base_label="base1",
    )
    assert res_win.chosen_is_base is False
    assert res_win.chosen_label == "agg2"

    # When no candidate outperforms base (or fell back), selector falls back neutrally to base1
    res_base = BlindCandidateSelector.select_candidate(
        {
            "base1": RunView(
                label="base1",
                task_id="AUTH-001",
                probes_executed=5,
                simulated_vulns=2,
                active_skills=["s1", "s2"],
            ),
            "agg1": RunView(
                label="agg1",
                task_id="AUTH-001",
                probes_executed=4,
                simulated_vulns=1,
                active_skills=["s1"],
            ),
            "agg2": RunView(
                label="agg2",
                task_id="AUTH-001",
                probes_executed=5,
                simulated_vulns=2,
                active_skills=["s1", "s2"],
                fell_back=True,
            ),
        },
        task_id="AUTH-001",
        k=2,
        mode="agg",
        base_label="base1",
    )
    assert res_base.chosen_is_base is True
    assert res_base.chosen_label == "base1"


def test_security_harness_engine_general_and_hackerone_profiles(tmp_path: Path):
    """Runs real non-mocked Harness2SecurityHarnessEngine on synthetic repo files in general & hackerone profiles."""
    sample_repo = tmp_path / "sample_repo"
    sample_repo.mkdir()
    (sample_repo / "proxy.py").write_text(
        "import hmac\n"
        "def forward_request(req, secret):\n"
        "    sig = hmac.new(secret.encode(), req.body, 'sha256').hexdigest()\n"
        "    return {'x-proxy-secret': secret, 'sig': sig}\n",
        encoding="utf-8",
    )
    (sample_repo / "iam.json").write_text(
        json.dumps(
            {
                "Statement": [
                    {"Effect": "Allow", "Action": "*", "Resource": "*"}
                ]
            }
        ),
        encoding="utf-8",
    )

    runs_root = tmp_path / "h2_security_runs"

    # 1. General profile (parallel mode, k=1 -> R=4, P=3)
    gen_engine = Harness2SecurityHarnessEngine(
        runs_root=runs_root,
        surface=RFCHUNT_AGENT_SURFACE,
        scan_profile="general",
        target_folder=sample_repo,
    )
    res_gen = gen_engine.run_mode("parallel", "PROXY-IAM-AUDIT", k=1, domain="proxy_egress")
    assert res_gen.ok
    assert res_gen.scan_profile == "general"
    assert res_gen.kept_base is False
    assert res_gen.adopted_label == "agg1"
    assert res_gen.leak_firewall_clean is True
    assert res_gen.blind_selection is not None
    assert res_gen.ledger is not None
    assert res_gen.ledger.rollouts_count == 4
    assert res_gen.ledger.sessions_count == 3
    assert Path(res_gen.library_dir) == (
        runs_root / "default" / "agg" / "general" / "proxy_egress"
    )
    assert (Path(res_gen.library_dir) / "INDEX.md").is_file()

    # 2. HackerOne profile (sequential mode, k=2 -> R=8, P=6), isolated directory
    h1_engine = Harness2SecurityHarnessEngine(
        runs_root=runs_root,
        surface=RFCHUNT_AGENT_SURFACE,
        scan_profile="hackerone",
        target_folder=sample_repo,
    )
    res_h1 = h1_engine.run_mode("sequential", "H1-PROXY-AUDIT", k=2, domain="proxy_egress")
    assert res_h1.ok
    assert res_h1.scan_profile == "hackerone"
    assert res_h1.kept_base is False
    assert res_h1.adopted_label in ("c1", "c2")
    assert res_h1.ledger is not None
    assert res_h1.ledger.rollouts_count == 8
    assert res_h1.ledger.sessions_count == 6
    assert Path(res_h1.library_dir) == (
        runs_root / "default" / "seq" / "hackerone" / "proxy_egress"
    )

    # 2b. Backward-compatible RFCHUNT_SURFACE also works on Harness2SecurityHarnessEngine
    legacy_surface_engine = Harness2SecurityHarnessEngine(
        runs_root=runs_root / "legacy_surface",
        surface=RFCHUNT_SURFACE,
        scan_profile="general",
        target_folder=sample_repo,
    )
    res_legacy_s = legacy_surface_engine.run_mode("parallel", "AUTH-LEGACY-SURFACE", k=1)
    assert res_legacy_s.ok
    assert res_legacy_s.ledger is not None
    assert res_legacy_s.ledger.rollouts_count == 4
    assert res_legacy_s.ledger.sessions_count == 3

    # 3. LeakFirewall blocks poisoned evidence_dir before proposers run
    poison_ev = tmp_path / "poison_ev"
    poison_ev.mkdir()
    (poison_ev / "grader.txt").write_text("ground_truth_verdict: VULNERABLE\n", encoding="utf-8")
    with pytest.raises(ValueError, match="LeakFirewall"):
        gen_engine.run_mode("parallel", "POISONED-TASK", k=1, evidence_dir=poison_ev)

    # 4. KEEP_BASE abstention when no candidate beats base (delta <= 0)
    def flat_evaluator(label: str, task_id: str, domain: str, tree: dict[str, str], profile: str) -> RunView:
        _ = (domain, tree, profile)
        return RunView(
            label=label,
            task_id=task_id,
            probes_executed=4,
            simulated_vulns=1,
            false_positives=0,
            behavioral_score=15.0,
            active_skills=["security_boundary_audit"],
        )

    abstain_engine = Harness2SecurityHarnessEngine(
        runs_root=tmp_path / "abstain_runs",
        surface=RFCHUNT_AGENT_SURFACE,
        scan_profile="general",
        probe_evaluator=flat_evaluator,
    )
    res_abstain = abstain_engine.run_mode("parallel", "FLAT-TASK", k=1, domain="general_security")
    assert res_abstain.ok
    assert res_abstain.kept_base is True
    assert res_abstain.adopted_label == "KEEP_BASE"
    assert res_abstain.blind_selection is not None
    assert res_abstain.blind_selection.chosen_is_base is True
    assert res_abstain.confidence == 0.0
    assert res_abstain.to_dict()["kept_base_abstention"] is True
