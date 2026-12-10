"""
Real-Execution Tests for RFCHunt Next-Gen RL/RSI + DAPO/Dr.GRPO + Lean 4 Invariants
(`tests/test_dream_nextgen_rl_and_dapo.py`)
===================================================================================

Verifies (zero mocks, zero skipped tests):
  1. Experience-Handoff RL (ACE-RL): ProtocolTraceReflector + ProtocolPlaybookCurator
     held-out non-degrading promotion gate and bounded priority boosting.
  2. R2-Flow + RSIPO Skill Co-Evolution: verifier-gated zero-noise `admit_protocol_skill_gate`,
     Flow-Share deduplication, and Empirical Bayes shrinkage within the convex hull.
  3. `DreamRSIOptimizer.evolve_nextgen_policy_from_replay()` + `DreamPolicyStore` round-trip.
  4. 6-policy matched-seed empirical benchmark (`Disabled`, `Random`, `Heuristic`, `NoLearning`,
     `DreamRSI_Learned`, `DreamRSI_NextGen`) with explicit `simulator_backend` & 95% Student-t CIs.
  5. OpenPipe ART DAPO / Dr. GRPO RLVR (`DAPOGrpoConfig`, `filter_zero_variance_groups`,
     `compute_dr_grpo_group_advantages`, `compute_dapo_surrogate_loss`,
     `apply_bounded_soft_overlong_penalty`, `DreamReplayToArtExporter`, `OpenPipeArtBridge`,
     and `engine/openpipe_art_worker.py --dry-run`).
  6. `ArxivSecurityBridge` PR #3 (`PaperPipelineStrategy`) & PR #4 (`Next-Gen RL/DAPO`) probes.
  7. CLI flags (`--dream-nextgen`, `--art-dapo`, `--art-algorithm`, `--art-eps-low`, `--art-eps-high`)
     and MCP `export_art_trajectories` DAPO parameters.
  8. `formal/lean4/NextGenRLInvariants.lean` zero-`sorry`, zero-custom-axiom check (+ live Lean 4
     verification when `lean` is installed).
"""

from __future__ import annotations

import json
import math
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from engine.arxiv_security_bridge import ArxivSecurityBridge
from engine.dream_nextgen_rl import (
    ProtocolExperiencePlaybook,
    ProtocolPlaybookCurator,
    ProtocolSkillLibrary,
    ProtocolTraceReflector,
    admit_protocol_skill_gate,
    empirical_bayes_shrinkage,
)
from engine.dream_policy_store import DreamPolicyStore
from engine.dream_replay_pool import DiscoveryTree, ReplayNode, ReplayTreePool
from engine.dream_rl_benchmark import (
    NEXTGEN_POLICY_ORDER,
    POLICY_ORDER,
    run_replay_benchmark,
)
from engine.dream_rsi_optimizer import DreamPolicy, DreamRSIOptimizer
from engine.dream_world_model import ProtocolWorldModel
from engine.formal_verifier import find_lean4_binary
from engine.openpipe_art_bridge import (
    FLOOR_SAFETY_VIOLATION,
    DAPOGrpoConfig,
    DreamReplayToArtExporter,
    OpenPipeArtBridge,
    apply_bounded_soft_overlong_penalty,
    build_gpu_handoff_recipes,
    compute_dapo_surrogate_loss,
    compute_dr_grpo_group_advantages,
    filter_zero_variance_groups,
)


def _build_synthetic_replay_pool(count: int = 8) -> ReplayTreePool:
    """Builds realistic multi-lineage DiscoveryTree objects with both high-yield and noisy branches."""
    trees: list[DiscoveryTree] = []
    for idx in range(count):
        tree = DiscoveryTree(
            tree_id=f"tree_{idx:02d}",
            task_id=f"task_{idx:02d}",
            stack_profile="nginx",
        )
        root = ReplayNode(
            node_id="root",
            parent_node_id="",
            node_type="GOAL",
            domain="http11_framing",
            mutator_family="TE_CL_DUAL_HEADER",
            source_kind="abnf_seed",
            step_cost=1,
            is_anomaly=True,
        )
        good_child = ReplayNode(
            node_id="n_good",
            parent_node_id="root",
            node_type="CONFIRMED_EXPLOIT",
            domain="http11_framing",
            mutator_family="TE_CL_DUAL_HEADER",
            source_kind="abnf_seed",
            step_cost=1,
            is_confirmed_vuln=True,
            is_attack_chain=True,
            is_anomaly=True,
            poe_level=3,
        )
        good_h2 = ReplayNode(
            node_id="n_h2",
            parent_node_id="root",
            node_type="CONFIRMED_EXPLOIT",
            domain="h2_translation",
            mutator_family="CRLF_DELIMITER_SPLIT",
            source_kind="cascade_intent",
            step_cost=1,
            is_confirmed_vuln=True,
            is_anomaly=True,
            poe_level=3,
        )
        noisy_child = ReplayNode(
            node_id="n_noise",
            parent_node_id="root",
            node_type="INTENT",
            domain="http11_framing",
            mutator_family="RANDOM_WHITESPACE_PAD",
            source_kind="llm_candidate",
            step_cost=1,
            is_noise_discard=True,
        )
        tree.nodes = {
            "root": root,
            "n_good": good_child,
            "n_h2": good_h2,
            "n_noise": noisy_child,
        }
        tree.finalize_topology()
        trees.append(tree)
    pool = ReplayTreePool()
    for tree in trees:
        pool.add_tree(tree)
    return pool


def test_protocol_experience_handoff_and_rsipo_skill_library() -> None:
    pool = _build_synthetic_replay_pool(6)
    trees = pool.list_trees()
    cand_pb = ProtocolTraceReflector.reflect_from_trees(trees, stack_profile="nginx")
    assert isinstance(cand_pb, ProtocolExperiencePlaybook)
    assert len(cand_pb.rules) >= 2
    assert any(r.action == "prefer" for r in cand_pb.rules)
    assert any(r.action == "avoid" for r in cand_pb.rules)
    assert cand_pb.score_node_adjustment(mutator_family="TE_CL_DUAL_HEADER", domain="http11_framing", stack_profile="nginx") > 0.0
    assert cand_pb.score_node_adjustment(mutator_family="RANDOM_WHITESPACE_PAD", domain="http11_framing", stack_profile="nginx") < 0.0

    incumbent = ProtocolExperiencePlaybook(version=0, stack_profile="nginx", rules=[])
    # Non-degrading promotion: worse candidate held-out score must NOT promote
    kept_pb, rep_bad = ProtocolPlaybookCurator.curate_and_promote(
        incumbent=incumbent,
        candidates=[cand_pb],
        eval_fn=lambda pb: 10.0 if pb.version == 0 else 9.5,
    )
    assert rep_bad["playbook_promoted"] is False
    assert kept_pb.version == 0

    # Strictly better held-out score promotes cleanly
    upgraded_pb, rep_ok = ProtocolPlaybookCurator.curate_and_promote(
        incumbent=incumbent,
        candidates=[cand_pb],
        eval_fn=lambda pb: 5.0 if pb.version == 0 else 8.2,
    )
    assert rep_ok["playbook_promoted"] is True
    assert upgraded_pb.version == 1
    assert len(upgraded_pb.rules) >= 2

    # Zero-noise admission gate (mirrors NextGenRLInvariants.protocol_skill_admission_forbids_noise)
    assert admit_protocol_skill_gate(verified_vuln_hits=1, verified_chain_hits=0, noise_hits=0) is True
    assert admit_protocol_skill_gate(verified_vuln_hits=0, verified_chain_hits=1, noise_hits=0) is True
    assert admit_protocol_skill_gate(verified_vuln_hits=3, verified_chain_hits=2, noise_hits=1) is False
    assert admit_protocol_skill_gate(verified_vuln_hits=0, verified_chain_hits=0, noise_hits=0) is False

    # R2-Flow/RSIPO SkillLibrary: admits verified lineages, rejects noisy ones, deduplicates Flow-Share
    lib = ProtocolSkillLibrary()
    stats = lib.extract_from_trees(trees)
    assert stats["skills_admitted"] >= 1
    assert stats["skills_merged_flow_share"] >= 1
    assert all(s.noise_hits == 0 for s in lib.skills.values())
    assert not any("RANDOM_WHITESPACE_PAD" in s.mutator_sequence for s in lib.skills.values())

    # Empirical Bayes shrinkage stays strictly in [min(sample, prior), max(sample, prior)]
    shrunk, w = empirical_bayes_shrinkage(sample_mean=9.0, sample_var=4.0, n=2, prior_mean=3.0, prior_tau2=2.0)
    assert shrunk == pytest.approx(6.0)
    assert w == pytest.approx(0.5)
    collapsed, w0 = empirical_bayes_shrinkage(sample_mean=9.0, sample_var=4.0, n=2, prior_mean=3.0, prior_tau2=0.0)
    assert collapsed == pytest.approx(3.0)
    assert w0 == pytest.approx(0.0)


def test_dream_rsi_nextgen_evolution_store_and_6policy_95ci_benchmark(tmp_path: Path) -> None:
    pool = _build_synthetic_replay_pool(8)
    wm = ProtocolWorldModel(target_host="127.0.0.1", target_port=5006)
    opt = DreamRSIOptimizer(wm)

    pol = opt.evolve_nextgen_policy_from_replay(
        pool,
        generations=2,
        population_size=6,
        budget_steps=16,
        stack_profile="nginx",
        seed=42,
    )
    assert isinstance(pol, DreamPolicy)
    assert "nextgen_rl" in opt.last_evolution_report
    assert isinstance(pol.playbook, dict)
    assert isinstance(pol.skill_library, dict)
    assert len(pol.skill_weights) >= 1

    # Round-trip through DreamPolicyStore
    store = DreamPolicyStore(storage_path=str(tmp_path / "dream_policies.json"))
    store.save_policy(pol)
    loaded = store.get_latest_policy(stack_profile="nginx")
    assert loaded is not None
    assert loaded.enable_nextgen_rl == pol.enable_nextgen_rl
    assert loaded.skill_weights == pol.skill_weights
    assert loaded.playbook == pol.playbook

    # 6-policy matched-seed 95% Student-t CI benchmark (explicit backend label)
    assert len(POLICY_ORDER) == 5
    assert "DreamRSI_NextGen" in NEXTGEN_POLICY_ORDER
    report = run_replay_benchmark(
        pool,
        num_seeds=4,
        budget_steps=16,
        generations=2,
        population_size=6,
        include_nextgen=True,
    )
    assert report.simulator_backend
    for pname in ("Disabled", "Random", "Heuristic", "NoLearning", "DreamRSI_Learned", "DreamRSI_NextGen"):
        assert pname in report.policies
    assert "NextGen_vs_DreamRSI_Learned" in report.paired_comparisons
    ng_ci = report.policies["DreamRSI_NextGen"].cumulative_reward
    assert ng_ci.ci_low <= ng_ci.mean <= ng_ci.ci_high


def test_openpipe_art_dapo_dr_grpo_and_worker_dry_run(tmp_path: Path) -> None:
    # 1. Clip-Higher bounds validation
    cfg = DAPOGrpoConfig(algorithm="dapo", eps_low=0.20, eps_high=0.28).validate()
    assert cfg.to_dict()["clip_low"] == pytest.approx(0.80)
    assert cfg.to_dict()["clip_high"] == pytest.approx(1.28)
    with pytest.raises(ValueError):
        DAPOGrpoConfig(algorithm="dapo", eps_low=0.30, eps_high=0.20).validate()

    # 2. Dr. GRPO zero-sum centered advantages
    advs = compute_dr_grpo_group_advantages([12.0, 4.0, -4.0, 0.0], remove_std_normalization=True)
    assert math.isclose(sum(advs), 0.0, abs_tol=1e-7)
    assert advs[0] > advs[1] > advs[3] > advs[2]

    # 3. Dynamic Sampling drops zero-variance and single-rollout groups
    groups = [
        {"group_id": "g_zero", "trajectories": [{"reward": 4.0}, {"reward": 4.0}]},
        {"group_id": "g_single", "trajectories": [{"reward": 8.0}]},
        {"group_id": "g_good", "trajectories": [{"reward": 12.0}, {"reward": -4.0}]},
    ]
    kept, stats = filter_zero_variance_groups(groups)
    assert len(kept) == 1
    assert kept[0]["group_id"] == "g_good"
    assert stats["groups_dropped_zero_variance"] == 1
    assert stats["groups_dropped_small"] == 1

    # 4. Bounded soft overlong penalty strictly preserves safety floor separation (-10.0)
    safe_shaped, pen = apply_bounded_soft_overlong_penalty(-7.5, 4096, safety_violation=False, config=cfg)
    assert pen == pytest.approx(2.0)
    assert safe_shaped > FLOOR_SAFETY_VIOLATION
    unsafe_shaped, unsafe_pen = apply_bounded_soft_overlong_penalty(16.0, 100, safety_violation=True, config=cfg)
    assert unsafe_shaped == FLOOR_SAFETY_VIOLATION
    assert unsafe_pen == 0.0

    # 5. DAPO Clip-Higher surrogate loss (token-level weighted)
    loss_res = compute_dapo_surrogate_loss(
        logprob_ratios=[1.25, 0.75, 1.35],
        advantages=[2.0, -1.5, 1.0],
        token_counts=[120, 80, 200],
        config=cfg,
    )
    assert loss_res["algorithm"] == "dapo"
    assert loss_res["token_level_weighted"] is True
    assert loss_res["clip_low"] == pytest.approx(0.80)
    assert loss_res["clip_high"] == pytest.approx(1.28)
    assert loss_res["clip_fraction_low"] > 0.0
    assert loss_res["clip_fraction_high"] > 0.0

    # 6. DreamReplayToArtExporter with Dynamic Sampling + Dr. GRPO export
    good_tree = SimpleNamespace(
        tree_id="t_var",
        stack_profile="nginx",
        nodes={
            "n1": SimpleNamespace(
                node_id="n1",
                mutator_family="cl_te_desync",
                domain="http_framing",
                source_kind="abnf_seed",
                outcome=SimpleNamespace(vulns=1, anomalies=1, noise_discards=0),
            ),
            "n2": SimpleNamespace(
                node_id="n2",
                mutator_family="random_pad",
                domain="http_framing",
                source_kind="llm_candidate",
                outcome=SimpleNamespace(vulns=0, anomalies=0, noise_discards=2),
            ),
        },
    )
    flat_tree = SimpleNamespace(
        tree_id="t_flat",
        stack_profile="nginx",
        nodes={
            "f1": SimpleNamespace(
                node_id="f1",
                mutator_family="noop_a",
                domain="http_framing",
                source_kind="llm_candidate",
                outcome=SimpleNamespace(vulns=0, anomalies=0, noise_discards=0),
            ),
            "f2": SimpleNamespace(
                node_id="f2",
                mutator_family="noop_b",
                domain="http_framing",
                source_kind="llm_candidate",
                outcome=SimpleNamespace(vulns=0, anomalies=0, noise_discards=0),
            ),
        },
    )
    out_jsonl = tmp_path / "dapo_dream.art.jsonl"
    exp = DreamReplayToArtExporter.export_trees_to_jsonl(
        [good_tree, flat_tree],
        out_jsonl,
        dynamic_sampling=True,
        dapo_config=cfg,
    )
    assert exp["groups_exported"] == 1
    assert exp["zero_variance_groups_dropped"] == 1
    assert exp["rl_algorithm"] == "dapo"

    # 7. GPU handoff recipe & worker dry-run subprocess (real execution, shell=False)
    recipes = build_gpu_handoff_recipes(out_jsonl, rl_algorithm="dapo", eps_low=0.20, eps_high=0.28)
    assert recipes["rl_config"]["algorithm"] == "dapo"
    qlora_argv = recipes["target_tiers"]["local_gpu_grpo_qlora"]["worker_argv"]
    assert "--rl-algorithm" in qlora_argv and "dapo" in qlora_argv
    assert "--dynamic-sampling" in qlora_argv

    worker_script = Path(__file__).resolve().parent.parent / "engine" / "openpipe_art_worker.py"
    proc = subprocess.run(
        [
            sys.executable,
            str(worker_script),
            "--jsonl",
            str(out_jsonl),
            "--mode",
            "local_gpu_grpo_qlora",
            "--rl-algorithm",
            "dapo",
            "--eps-low",
            "0.20",
            "--eps-high",
            "0.28",
            "--dynamic-sampling",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"Worker dry-run failed: {proc.stderr or proc.stdout}"
    worker_out = json.loads(proc.stdout)
    assert worker_out["status"] == "dry_run_validated"
    assert worker_out["rl_algorithm"] == "dapo"
    assert worker_out["clip_low"] == pytest.approx(0.80)
    assert worker_out["clip_high"] == pytest.approx(1.28)
    assert worker_out["groups_loaded"] == 1
    assert worker_out["dr_grpo_zero_sum_max_abs"] <= 1e-6

    # Bridge run_training dry-run with DAPO params
    br = OpenPipeArtBridge()
    dry = br.run_training(
        out_jsonl,
        dry_run=True,
        offline=True,
        rl_algorithm="dapo",
        eps_low=0.20,
        eps_high=0.28,
        dynamic_sampling=True,
        resources_override={"total_ram_gb": 32.0, "free_ram_gb": 24.0, "free_vram_gb": 24.0, "cpu_count": 8, "free_disk_gb": 80.0},
    )
    assert dry["status"] == "dry_run_ready"
    assert dry["rl_config"]["algorithm"] == "dapo"
    assert "--rl-algorithm" in dry["planned_argv"]


def test_cli_mcp_arxiv_bridge_and_lean4_nextgen_invariants(tmp_path: Path) -> None:
    import rfc_hunt_swarm
    from mcp_server import TerminatorMCPServer

    # 1. CLI parser flags
    parser = rfc_hunt_swarm.build_swarm_parser()
    parsed = parser.parse_args(
        [
            "--mode",
            "dream",
            "--dream-benchmark",
            "--dream-nextgen",
            "--art-dapo",
            "--art-algorithm",
            "dr_grpo",
            "--art-eps-low",
            "0.18",
            "--art-eps-high",
            "0.30",
        ]
    )
    assert parsed.dream_nextgen is True
    assert parsed.art_dapo is True
    assert parsed.art_algorithm == "dr_grpo"
    assert parsed.art_eps_low == pytest.approx(0.18)
    assert parsed.art_eps_high == pytest.approx(0.30)

    # 2. MCP schema exposes DAPO params on export_art_trajectories & Next-Gen params on arxiv bridge
    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_ng.db")) as srv:
        defs = {t["name"]: t for t in srv._get_tool_definitions()}
        art_props = defs["export_art_trajectories"]["inputSchema"]["properties"]
        assert {"algorithm", "eps_low", "eps_high", "dynamic_sampling"}.issubset(art_props.keys())
        arxiv_props = defs["arxiv_discover_and_convert_security_research"]["inputSchema"]["properties"]
        assert {"use_nextgen_rl", "strategy"}.issubset(arxiv_props.keys())

    # 3. ArxivSecurityBridge PR #3 / PR #4 integration surface check
    bridge = ArxivSecurityBridge()
    assert hasattr(bridge, "discover_and_convert_research")

    # 4. Lean 4 NextGenRLInvariants.lean static zero-sorry + theorem count + live check
    lean_file = Path(__file__).resolve().parent.parent / "formal" / "lean4" / "NextGenRLInvariants.lean"
    assert lean_file.is_file()
    src = lean_file.read_text(encoding="utf-8")
    assert re.search(r"(?m)^\s*sorry\b", src) is None
    assert re.search(r"(?m)^\s*axiom\s+", src) is None
    assert len(re.findall(r"(?m)^\s*theorem\s+", src)) >= 8
    lean_bin = find_lean4_binary()
    if lean_bin:
        proc = subprocess.run(
            [str(lean_bin), str(lean_file)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            shell=False,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"Lean 4 failed on NextGenRLInvariants.lean: {proc.stderr or proc.stdout}"
