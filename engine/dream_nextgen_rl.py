"""
Module 14b: Next-Gen Dream-RSI Recursive Self-Improvement (`engine/dream_nextgen_rl.py`).

Layers two late-2026 CPU-native RSI paradigms cleanly onto RFCHunt's Dream-RSI
Replay-Tree optimizer (`engine/dream_rsi_optimizer.py`) with zero GPU or network overhead:

1. Protocol Experience-Handoff RL (ACE-RL, arXiv:2611.16409):
   - Reflects on recorded `DiscoveryTree` lineages and optional HackerOne triage priors
     (`engine/gmail_h1_rl_ingester.py`) to distill structured stack-specific playbooks
     (`ProtocolPlaybookRule`, `ProtocolExperiencePlaybook`) rather than compressing
     multi-step protocol telemetry into raw scalars alone.
   - Promotes candidate playbooks strictly via held-out validation gating
     (`ProtocolPlaybookCurator`: `val_candidate > val_incumbent + min_gain`).

2. R^2 Flow + RSIPO Skill-Policy Co-Evolution (arXiv:2609.33867 & arXiv:2610.15772):
   - Extracts recurring verified 2-3 step parent->child probe chains into versioned,
     zero-noise-gated `ProtocolSkill` procedures (`ProtocolSkillLibrary`).
   - Enforces Flow-Share canonical trace deduplication over `(stack_profile, sequence, domain)`
     so equivalent attack paths merge instead of causing strategy collapse.
   - Applies RSIPO Empirical Bayes shrinkage (`empirical_bayes_shrinkage`) so noisy or
     low-sample arms/skills shrink smoothly toward the stack/global prior.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from engine.dream_replay_pool import DiscoveryTree, ReplayNode
from engine.harness2_engine import LeakFirewall
from engine.scan_accuracy_gate import (
    SCAN_PROFILE_GENERAL,
    SCAN_PROFILE_HACKERONE,
    resolve_scan_profile,
)

# =============================================================================
# 1. RSIPO Empirical Bayes Shrinkage (arXiv:2610.15772)
# =============================================================================


def empirical_bayes_shrinkage(
    sample_mean: float,
    sample_var: float,
    n: int,
    prior_mean: float,
    prior_tau2: float = 1.0,
) -> tuple[float, float]:
    """
    Computes the Empirical Bayes shrinkage estimator:
        mu_hat_EB = w * sample_mean + (1 - w) * prior_mean
    where w = tau^2 / (tau^2 + s^2 / n) in [0, 1].

    Machine-checked in `formal/lean4/NextGenRLInvariants.lean`:
      - Strictly bounded inside `[min(sample_mean, prior_mean), max(sample_mean, prior_mean)]`.
      - Collapses to `prior_mean` when `n <= 0` or `prior_tau2 <= 0`.
    """
    if not math.isfinite(prior_mean):
        prior_mean = 0.0
    if not math.isfinite(sample_mean) or n <= 0:
        return round(float(prior_mean), 6), 0.0
    tau2 = max(0.0, float(prior_tau2)) if math.isfinite(prior_tau2) else 0.0
    if tau2 <= 0.0:
        return round(float(prior_mean), 6), 0.0

    safe_var = max(1e-6, float(sample_var)) if math.isfinite(sample_var) else 1.0
    obs_var = max(1e-6, safe_var / float(max(1, int(n))))
    weight = max(0.0, min(1.0, tau2 / (tau2 + obs_var)))
    shrunk = weight * float(sample_mean) + (1.0 - weight) * float(prior_mean)
    return round(shrunk, 6), round(weight, 6)


def compute_sample_mean_var(values: Sequence[float]) -> tuple[float, float]:
    """Returns `(mean, variance)` over finite floats (high variance=4.0 for n=1)."""
    clean = [float(v) for v in values if math.isfinite(float(v))]
    n = len(clean)
    if n == 0:
        return 0.0, 4.0
    mean = sum(clean) / float(n)
    if n == 1:
        return mean, 4.0
    var = sum((x - mean) ** 2 for x in clean) / float(n - 1)
    return mean, max(1e-6, var)


def _node_step_signal(nd: ReplayNode) -> float:
    """Deterministic per-node protocol signal matching `compute_replay_reward` semantics."""
    sig = -0.15 * float(max(0, nd.step_cost))
    if nd.is_confirmed_vuln:
        sig += 15.0
    elif nd.is_anomaly:
        sig += 2.0
    if nd.is_attack_chain:
        sig += 4.0
    if nd.is_noise_discard and not nd.is_confirmed_vuln:
        sig -= 6.0
    return sig


# =============================================================================
# 2. Protocol Experience-Handoff RL (ACE-RL, arXiv:2611.16409)
# =============================================================================


@dataclass
class ProtocolPlaybookRule:
    """A single curated protocol exploration lesson bound to stack/mutator/domain."""

    rule_id: str
    stack_profile: str
    mutator_family: str
    domain: str = ""
    action: str = "prefer"  # "prefer" | "avoid"
    rationale: str = ""
    confidence: float = 0.5
    evidence_count: int = 1
    eb_reward_estimate: float = 0.0
    source_tree_ids: list[str] = field(default_factory=list)

    def clamp_safe(self) -> ProtocolPlaybookRule:
        act = str(self.action or "prefer").strip().lower()
        if act not in ("prefer", "avoid"):
            act = "prefer"
        return ProtocolPlaybookRule(
            rule_id=str(self.rule_id)[:64],
            stack_profile=str(self.stack_profile or "generic").strip().lower()[:48] or "generic",
            mutator_family=str(self.mutator_family or "GENERIC_PROBE").strip()[:80],
            domain=str(self.domain or "").strip().lower()[:80],
            action=act,
            rationale=str(self.rationale or "")[:240],
            confidence=round(max(0.0, min(1.0, float(self.confidence))), 4),
            evidence_count=max(1, int(self.evidence_count)),
            eb_reward_estimate=round(float(self.eb_reward_estimate), 4)
            if math.isfinite(float(self.eb_reward_estimate))
            else 0.0,
            source_tree_ids=[str(x)[:80] for x in (self.source_tree_ids or [])[:16]],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProtocolPlaybookRule:
        return cls(
            rule_id=str(data.get("rule_id", "pb-0")),
            stack_profile=str(data.get("stack_profile", "generic")),
            mutator_family=str(data.get("mutator_family", "GENERIC_PROBE")),
            domain=str(data.get("domain", "")),
            action=str(data.get("action", "prefer")),
            rationale=str(data.get("rationale", "")),
            confidence=float(data.get("confidence", 0.5)),
            evidence_count=int(data.get("evidence_count", 1)),
            eb_reward_estimate=float(data.get("eb_reward_estimate", 0.0)),
            source_tree_ids=list(data.get("source_tree_ids") or []),
        ).clamp_safe()


@dataclass
class ProtocolExperiencePlaybook:
    """
    Versioned, stack-scoped Experience-Handoff Playbook carried across Dream-RSI
    generations and promoted strictly on held-out `val_trees` reward improvement.
    """

    version: int = 0
    stack_profile: str = "generic"
    origin: str = "baseline_empty"
    val_fitness_score: float = 0.0
    rules: list[ProtocolPlaybookRule] = field(default_factory=list)
    arm_eb_estimates: dict[str, float] = field(default_factory=dict)

    def score_node_adjustment(
        self,
        *,
        mutator_family: str,
        domain: str = "",
        stack_profile: str = "generic",
    ) -> float:
        """Computes a bounded priority adjustment in `[-3.0, +3.0]` for a candidate node."""
        arm = str(mutator_family or "").strip()
        dom = str(domain or "").strip().lower()
        stk = str(stack_profile or "generic").strip().lower() or "generic"
        pb_stk = str(self.stack_profile or "generic").strip().lower() or "generic"
        if pb_stk in _PROFILE_NAMES and pb_stk != stk:
            return 0.0
        delta = 0.0

        for rule in self.rules:
            if rule.mutator_family != arm:
                continue
            stack_match = (rule.stack_profile == "generic") or (rule.stack_profile == stk)
            if not stack_match:
                continue
            dom_factor = 1.0 if (not rule.domain or rule.domain == dom) else 0.5
            mag = float(rule.confidence) * dom_factor
            if rule.action == "prefer":
                delta += 1.35 * mag
            else:
                delta -= 1.65 * mag

        if arm in self.arm_eb_estimates:
            eb = float(self.arm_eb_estimates[arm])
            if math.isfinite(eb):
                delta += max(-1.2, min(1.2, math.tanh(eb / 8.0) * 1.2))

        return round(max(-3.0, min(3.0, delta)), 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": int(self.version),
            "stack_profile": str(self.stack_profile or "generic"),
            "origin": str(self.origin or "baseline_empty"),
            "val_fitness_score": round(float(self.val_fitness_score), 4),
            "rules": [r.to_dict() for r in self.rules],
            "arm_eb_estimates": {str(k): round(float(v), 6) for k, v in self.arm_eb_estimates.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProtocolExperiencePlaybook:
        return cls(
            version=int(data.get("version", 0)),
            stack_profile=str(data.get("stack_profile", "generic")),
            origin=str(data.get("origin", "baseline_empty")),
            val_fitness_score=float(data.get("val_fitness_score", 0.0)),
            rules=[
                ProtocolPlaybookRule.from_dict(r)
                for r in (data.get("rules") or [])
                if isinstance(r, dict)
            ],
            arm_eb_estimates={
                str(k): float(v)
                for k, v in (data.get("arm_eb_estimates") or {}).items()
                if isinstance(v, (int, float)) and math.isfinite(float(v))
            },
        )


class ProtocolTraceReflector:
    """
    ACE-RL Protocol Trace Reflector: analyzes recorded Cairn/ARTEX `DiscoveryTree`s
    (plus optional HackerOne Gmail RL priors) and distills Empirical-Bayes-calibrated
    `ProtocolPlaybookRule`s.
    """

    @staticmethod
    def reflect_from_trees(
        trees: Sequence[DiscoveryTree],
        *,
        stack_profile: str = "generic",
        prior_playbook: ProtocolExperiencePlaybook | None = None,
        h1_rl_priors: dict[str, Any] | None = None,
        prior_tau2: float = 2.0,
    ) -> ProtocolExperiencePlaybook:
        resolved_stack = str(stack_profile or "generic").strip().lower() or "generic"
        arm_signals: dict[str, list[float]] = {}
        arm_noise: dict[str, int] = {}
        arm_vulns: dict[str, int] = {}
        arm_domains: dict[str, dict[str, int]] = {}
        arm_trees: dict[str, set[str]] = {}

        for tree in trees:
            for nd in tree.nodes.values():
                if nd.step_cost <= 0 and not (nd.is_confirmed_vuln or nd.is_attack_chain or nd.is_noise_discard):
                    continue
                arm = str(nd.mutator_family or "GENERIC_PROBE").strip()
                sig = _node_step_signal(nd)
                arm_signals.setdefault(arm, []).append(sig)
                arm_trees.setdefault(arm, set()).add(tree.tree_id)
                if nd.domain:
                    d_norm = str(nd.domain).strip().lower()
                    arm_domains.setdefault(arm, {})
                    arm_domains[arm][d_norm] = arm_domains[arm].get(d_norm, 0) + 1
                if nd.is_confirmed_vuln or nd.is_attack_chain:
                    arm_vulns[arm] = arm_vulns.get(arm, 0) + 1
                if nd.is_noise_discard and not nd.is_confirmed_vuln:
                    arm_noise[arm] = arm_noise.get(arm, 0) + 1

        # Incorporate optional live HackerOne Gmail RL triage priors if provided
        if isinstance(h1_rl_priors, dict):
            cat_stats = h1_rl_priors.get("category_stats") or h1_rl_priors.get("mutator_stats") or {}
            if isinstance(cat_stats, dict):
                for cat_key, stats in cat_stats.items():
                    if not isinstance(stats, dict):
                        continue
                    arm = str(cat_key).strip()
                    triaged = int(stats.get("triaged", 0) or 0) + int(stats.get("bounty", 0) or 0)
                    rejected = int(stats.get("informative", 0) or 0) + int(stats.get("not_applicable", 0) or 0)
                    for _ in range(min(5, triaged)):
                        arm_signals.setdefault(arm, []).append(8.0)
                    for _ in range(min(5, rejected)):
                        arm_signals.setdefault(arm, []).append(-5.0)
                        arm_noise[arm] = arm_noise.get(arm, 0) + 1

        all_sigs = [s for vals in arm_signals.values() for s in vals]
        global_mean, _ = compute_sample_mean_var(all_sigs) if all_sigs else (0.0, 4.0)

        eb_estimates: dict[str, float] = {}
        rules: list[ProtocolPlaybookRule] = []
        rule_idx = 0

        for arm, sigs in sorted(arm_signals.items()):
            s_mean, s_var = compute_sample_mean_var(sigs)
            eb_val, eb_w = empirical_bayes_shrinkage(
                sample_mean=s_mean,
                sample_var=s_var,
                n=len(sigs),
                prior_mean=global_mean,
                prior_tau2=prior_tau2,
            )
            eb_estimates[arm] = eb_val
            n_obs = len(sigs)
            v_cnt = arm_vulns.get(arm, 0)
            n_cnt = arm_noise.get(arm, 0)
            noise_ratio = n_cnt / float(max(1, n_obs))
            dom_counts = arm_domains.get(arm, {})
            top_dom = max(dom_counts.items(), key=lambda kv: kv[1])[0] if dom_counts else ""

            if v_cnt > 0 and eb_val > max(0.5, global_mean + 0.25):
                rule_idx += 1
                rules.append(
                    ProtocolPlaybookRule(
                        rule_id=f"ace-pref-{resolved_stack}-{rule_idx}",
                        stack_profile=resolved_stack,
                        mutator_family=arm,
                        domain=top_dom,
                        action="prefer",
                        rationale=(
                            f"Arm `{arm}` produced {v_cnt} verified vuln/chain hit(s) over {n_obs} probe(s) "
                            f"(EB reward={eb_val:+.2f}, weight={eb_w:.2f})."
                        ),
                        confidence=min(0.95, 0.45 + 0.35 * eb_w + 0.05 * min(4, v_cnt)),
                        evidence_count=n_obs,
                        eb_reward_estimate=eb_val,
                        source_tree_ids=sorted(arm_trees.get(arm, set())),
                    ).clamp_safe()
                )
            elif (noise_ratio >= 0.5 and v_cnt == 0) or eb_val < min(-1.5, global_mean - 1.0):
                rule_idx += 1
                rules.append(
                    ProtocolPlaybookRule(
                        rule_id=f"ace-avoid-{resolved_stack}-{rule_idx}",
                        stack_profile=resolved_stack,
                        mutator_family=arm,
                        domain=top_dom,
                        action="avoid",
                        rationale=(
                            f"Arm `{arm}` yielded {n_cnt}/{n_obs} noise discards with {v_cnt} verified hits "
                            f"(EB reward={eb_val:+.2f}); deprioritize on stack `{resolved_stack}`."
                        ),
                        confidence=min(0.95, 0.50 + 0.30 * eb_w + 0.05 * min(4, n_cnt)),
                        evidence_count=n_obs,
                        eb_reward_estimate=eb_val,
                        source_tree_ids=sorted(arm_trees.get(arm, set())),
                    ).clamp_safe()
                )

        next_ver = (prior_playbook.version + 1) if prior_playbook is not None else 1
        return ProtocolExperiencePlaybook(
            version=next_ver,
            stack_profile=resolved_stack,
            origin="deterministic_protocol_reflector",
            val_fitness_score=0.0,
            rules=rules,
            arm_eb_estimates=eb_estimates,
        )


class ProtocolPlaybookCurator:
    """
    Strictly non-degrading held-out curation gate for `ProtocolExperiencePlaybook`.
    Mirrors `experience_handoff_gate_strictly_non_degrading` in `NextGenRLInvariants.lean`.
    """

    @staticmethod
    def curate_and_promote(
        incumbent: ProtocolExperiencePlaybook,
        candidates: Sequence[ProtocolExperiencePlaybook],
        eval_fn: Callable[[ProtocolExperiencePlaybook], float],
        min_gain: float = 1e-6,
    ) -> tuple[ProtocolExperiencePlaybook, dict[str, Any]]:
        inc_score = float(eval_fn(incumbent))
        best = incumbent
        best_score = inc_score
        promoted = False

        for cand in candidates:
            c_score = float(eval_fn(cand))
            if c_score > best_score + float(min_gain):
                best = cand
                best_score = c_score
                promoted = True

        out_pb = ProtocolExperiencePlaybook(
            version=best.version,
            stack_profile=best.stack_profile,
            origin=best.origin,
            val_fitness_score=round(best_score, 4),
            rules=list(best.rules),
            arm_eb_estimates=dict(best.arm_eb_estimates),
        )
        return out_pb, {
            "incumbent_version": incumbent.version,
            "incumbent_val_score": round(inc_score, 4),
            "promoted_version": out_pb.version,
            "promoted_val_score": round(best_score, 4),
            "val_gain": round(best_score - inc_score, 4),
            "playbook_promoted": promoted,
        }


# =============================================================================
# 3. R^2 Flow + RSIPO Protocol Skill Library (arXiv:2609.33867 / 2610.15772)
# =============================================================================


@dataclass
class ProtocolSkill:
    """
    A versioned, zero-noise verifier-gated multi-step protocol probe composition
    deduplicated by Flow-Share signature and calibrated by Empirical Bayes shrinkage.
    """

    skill_id: str
    version: int
    stack_profile: str
    mutator_sequence: list[str]
    domain: str
    flow_signature: str
    verified_vuln_hits: int = 0
    verified_chain_hits: int = 0
    noise_hits: int = 0
    sample_count: int = 1
    empirical_mean: float = 0.0
    sample_var: float = 4.0
    eb_shrunk_value: float = 0.0
    reward_history: list[float] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProtocolSkill:
        return cls(
            skill_id=str(data.get("skill_id", "pskill-0")),
            version=int(data.get("version", 1)),
            stack_profile=str(data.get("stack_profile", "generic")),
            mutator_sequence=[str(x) for x in (data.get("mutator_sequence") or [])],
            domain=str(data.get("domain", "")),
            flow_signature=str(data.get("flow_signature", "")),
            verified_vuln_hits=int(data.get("verified_vuln_hits", 0)),
            verified_chain_hits=int(data.get("verified_chain_hits", 0)),
            noise_hits=int(data.get("noise_hits", 0)),
            sample_count=int(data.get("sample_count", 1)),
            empirical_mean=float(data.get("empirical_mean", 0.0)),
            sample_var=float(data.get("sample_var", 4.0)),
            eb_shrunk_value=float(data.get("eb_shrunk_value", 0.0)),
            reward_history=[float(x) for x in (data.get("reward_history") or []) if isinstance(x, (int, float))],
        )


def admit_protocol_skill_gate(
    verified_vuln_hits: int,
    verified_chain_hits: int,
    noise_hits: int,
) -> bool:
    """
    Zero-noise verifier-gated admission predicate (machine-checked in
    `formal/lean4/NextGenRLInvariants.lean::protocol_skill_admission_forbids_noise`):
    a protocol skill is admitted iff `noise_hits == 0` AND `(vuln_hits > 0 or chain_hits > 0)`.
    """
    return int(noise_hits) == 0 and (int(verified_vuln_hits) > 0 or int(verified_chain_hits) > 0)


class ProtocolSkillLibrary:
    """
    Versioned R^2 Flow + RSIPO skill library for multi-step protocol discovery.
    """

    def __init__(self, skills: dict[str, ProtocolSkill] | None = None) -> None:
        self.skills: dict[str, ProtocolSkill] = dict(skills or {})
        self._flow_index: dict[str, str] = {
            sk.flow_signature: sid for sid, sk in self.skills.items() if sk.flow_signature
        }

    def __len__(self) -> int:
        return len(self.skills)

    @staticmethod
    def compute_flow_signature(
        stack_profile: str,
        mutator_sequence: Sequence[str],
        domain: str = "",
    ) -> str:
        """Canonical Flow-Share state signature merging duplicate multi-step lineages."""
        stk = str(stack_profile or "generic").strip().lower() or "generic"
        dom = str(domain or "").strip().lower()
        # Deduplicate consecutive identical arms to merge redundant retries into one flow
        collapsed: list[str] = []
        for arm in mutator_sequence:
            a = str(arm).strip()
            if a and (not collapsed or collapsed[-1] != a):
                collapsed.append(a)
        raw = f"{stk}|{dom}|{'->'.join(collapsed)}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def admit_or_merge_skill(
        self,
        *,
        stack_profile: str,
        mutator_sequence: Sequence[str],
        domain: str,
        verified_vuln_hits: int,
        verified_chain_hits: int,
        noise_hits: int,
        observed_reward: float,
        prior_tau2: float = 2.0,
    ) -> tuple[bool, str, ProtocolSkill | None]:
        if not admit_protocol_skill_gate(verified_vuln_hits, verified_chain_hits, noise_hits):
            return False, "rejected_noise_or_unverified", None
        seq = [str(s).strip() for s in mutator_sequence if str(s).strip()]
        if not seq:
            return False, "empty_sequence", None

        flow_sig = self.compute_flow_signature(stack_profile, seq, domain)
        if flow_sig in self._flow_index:
            sid = self._flow_index[flow_sig]
            sk = self.skills[sid]
            sk.version += 1
            sk.verified_vuln_hits += int(verified_vuln_hits)
            sk.verified_chain_hits += int(verified_chain_hits)
            sk.reward_history.append(float(observed_reward))
            sk.sample_count = len(sk.reward_history)
            self.recompute_empirical_bayes(prior_tau2=prior_tau2)
            return True, "merged_flow_share", sk

        sid = f"pskill-{flow_sig[:8]}"
        hist = [float(observed_reward)]
        s_mean, s_var = compute_sample_mean_var(hist)
        new_sk = ProtocolSkill(
            skill_id=sid,
            version=1,
            stack_profile=str(stack_profile or "generic").strip().lower() or "generic",
            mutator_sequence=seq,
            domain=str(domain or "").strip().lower(),
            flow_signature=flow_sig,
            verified_vuln_hits=int(verified_vuln_hits),
            verified_chain_hits=int(verified_chain_hits),
            noise_hits=0,
            sample_count=1,
            empirical_mean=round(s_mean, 4),
            sample_var=round(s_var, 4),
            eb_shrunk_value=round(s_mean, 4),
            reward_history=hist,
        )
        self.skills[sid] = new_sk
        self._flow_index[flow_sig] = sid
        self.recompute_empirical_bayes(prior_tau2=prior_tau2)
        return True, "admitted", new_sk

    def recompute_empirical_bayes(self, prior_tau2: float = 2.0) -> None:
        if not self.skills:
            return
        all_obs = [r for sk in self.skills.values() for r in (sk.reward_history or [sk.empirical_mean])]
        prior_mean, _ = compute_sample_mean_var(all_obs)
        for sk in self.skills.values():
            hist = sk.reward_history or [sk.empirical_mean]
            s_mean, s_var = compute_sample_mean_var(hist)
            eb_val, _ = empirical_bayes_shrinkage(
                sample_mean=s_mean,
                sample_var=s_var,
                n=len(hist),
                prior_mean=prior_mean,
                prior_tau2=prior_tau2,
            )
            sk.empirical_mean = round(s_mean, 4)
            sk.sample_var = round(s_var, 4)
            sk.eb_shrunk_value = eb_val

    def extract_from_trees(
        self,
        trees: Sequence[DiscoveryTree],
        *,
        prior_tau2: float = 2.0,
    ) -> dict[str, Any]:
        """
        Mines verified root->target protocol lineages from `DiscoveryTree` objects,
        strictly rejecting any lineage containing noise discards on its terminal
        or intermediate verified path.
        """
        admitted = 0
        merged = 0
        rejected = 0

        for tree in trees:
            stk = str(tree.stack_profile or "generic").strip().lower() or "generic"
            for nd in tree.nodes.values():
                if not (nd.is_confirmed_vuln or nd.is_attack_chain):
                    continue
                if nd.is_noise_discard and not nd.is_confirmed_vuln:
                    rejected += 1
                    continue

                # Reconstruct up to 3-step parent->child lineage
                lineage: list[ReplayNode] = []
                cur: ReplayNode | None = nd
                guard = 0
                while cur is not None and guard < 6:
                    lineage.append(cur)
                    pid = cur.parent_node_id
                    cur = tree.nodes.get(pid) if pid and pid in tree.nodes else None
                    guard += 1
                lineage.reverse()
                seq = [str(n.mutator_family or "GENERIC_PROBE") for n in lineage[-3:]]
                # Count any noise on the lineage path itself
                path_noise = sum(1 for n in lineage[-3:] if n.is_noise_discard and not n.is_confirmed_vuln)
                path_vulns = sum(1 for n in lineage[-3:] if n.is_confirmed_vuln)
                path_chains = sum(1 for n in lineage[-3:] if n.is_attack_chain)
                path_reward = sum(_node_step_signal(n) for n in lineage[-3:])

                ok, status, _ = self.admit_or_merge_skill(
                    stack_profile=stk,
                    mutator_sequence=seq,
                    domain=str(nd.domain or ""),
                    verified_vuln_hits=path_vulns,
                    verified_chain_hits=path_chains,
                    noise_hits=path_noise,
                    observed_reward=path_reward,
                    prior_tau2=prior_tau2,
                )
                if ok and status == "admitted":
                    admitted += 1
                elif ok and status == "merged_flow_share":
                    merged += 1
                else:
                    rejected += 1

        return {
            "skills_admitted": admitted,
            "skills_merged_flow_share": merged,
            "skills_rejected": rejected,
            "total_skills": len(self.skills),
        }

    def to_skill_weights(self) -> dict[str, float]:
        if not self.skills:
            return {}
        ranked = sorted(self.skills.values(), key=lambda s: s.eb_shrunk_value, reverse=True)
        max_v = max(s.eb_shrunk_value for s in ranked)
        exps = {
            s.skill_id: math.exp(max(-10.0, min(10.0, (s.eb_shrunk_value - max_v) / 4.0)))
            for s in ranked
        }
        tot = sum(exps.values()) or 1.0
        return {sid: round(v / tot, 6) for sid, v in exps.items()}

    def score_arm_skill_boost(
        self,
        *,
        mutator_family: str,
        stack_profile: str = "generic",
        domain: str = "",
        skill_weights: dict[str, float] | None = None,
    ) -> float:
        """Returns a bounded boost `[0.0, 2.0]` when `mutator_family` participates in verified high-EB skills."""
        if not self.skills:
            return 0.0
        arm = str(mutator_family or "").strip()
        stk = str(stack_profile or "generic").strip().lower() or "generic"
        dom = str(domain or "").strip().lower()
        weights = skill_weights or self.to_skill_weights()
        boost = 0.0
        for sid, sk in self.skills.items():
            if arm not in sk.mutator_sequence:
                continue
            if sk.stack_profile != "generic" and sk.stack_profile != stk:
                continue
            dom_scale = 1.0 if (not sk.domain or sk.domain == dom) else 0.5
            w = float(weights.get(sid, 0.0))
            eb_term = max(0.0, math.tanh(sk.eb_shrunk_value / 15.0))
            boost += (1.5 * w + 0.5 * eb_term) * dom_scale
        return round(min(2.0, boost), 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "rfchunt_r2flow_rsipo_protocol_skills_v1",
            "total_skills": len(self.skills),
            "skills": {sid: sk.to_dict() for sid, sk in self.skills.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProtocolSkillLibrary:
        raw = data.get("skills") or {}
        parsed = {
            str(sid): ProtocolSkill.from_dict(sdata)
            for sid, sdata in raw.items()
            if isinstance(sdata, dict)
        }
        return cls(skills=parsed)


# =============================================================================
# 4. Harness² Experience Bridge (Profile-Partitioned ACE-RL + c6 SKILL.md Export)
# =============================================================================

_PROFILE_NAMES = frozenset({SCAN_PROFILE_GENERAL, SCAN_PROFILE_HACKERONE})
_NEG_CUE_MARKERS = (
    "avoid",
    "abstain",
    "keep_base",
    "false positive",
    "false-positive",
    "suppress",
    "noise",
    "reject",
)


def _sanitize_single_line(text: str, *, max_len: int = 200) -> str:
    cleaned = re.sub(r"[\r\n\t\x00-\x1f]+", " ", str(text or ""))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


def _derive_harness2_arm(item: Mapping[str, Any]) -> str:
    for key in ("mutator_family", "arm", "rule_id", "category"):
        raw = str(item.get(key) or "").strip()
        if raw:
            return raw[:80]
    dom = str(item.get("domain") or "").strip()
    cue = str(item.get("cue") or "").strip()
    if dom:
        slug_dom = re.sub(r"[^A-Za-z0-9_]+", "_", dom.upper()).strip("_")
        if slug_dom:
            return f"H2_{slug_dom}"[:80]
    if cue:
        digest = hashlib.sha256(cue.encode("utf-8")).hexdigest()[:8].upper()
        return f"H2_CUE_{digest}"
    return "HARNESS2_AUDIT"


def _normalize_skill_slug(raw_id: str, domain: str, fallback_idx: int) -> str:
    base = f"{raw_id}_{domain}" if domain else raw_id
    cleaned = re.sub(r"[^a-z0-9_\-]+", "_", str(base).lower()).strip("_-")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = f"rl_{fallback_idx}_{cleaned}".strip("_")
    return cleaned[:48]


class Harness2ExperienceBridge:
    """
    Bidirectional bridge between Harness² Experience Libraries (`cue`/`lesson`/`evidence`)
    and Dream-RSI Next-Gen RL (`ProtocolExperiencePlaybook` + `ProtocolSkillLibrary`),
    strictly partitioned by `scan_profile` (`general` vs `hackerone`) and guarded by
    `LeakFirewall` and the Lean-4-checked zero-noise / Empirical-Bayes invariants.
    """

    @staticmethod
    def ingest_harness2_lessons(
        lessons: Sequence[Mapping[str, Any]],
        *,
        scan_profile: str = SCAN_PROFILE_GENERAL,
        prior_playbook: ProtocolExperiencePlaybook | None = None,
        prior_tau2: float = 2.0,
    ) -> ProtocolExperiencePlaybook:
        eff_profile = resolve_scan_profile(scan_profile)

        # Fail-closed LeakFirewall inspection across all raw input records before ingestion
        leak_tree: dict[str, str] = {}
        for idx, rec in enumerate(lessons):
            if not isinstance(rec, Mapping):
                raise TypeError(f"Harness² lesson at index {idx} must be a mapping")
            for k, v in rec.items():
                leak_tree[f"lesson_{idx}/{k}"] = "" if v is None else str(v)
        if leak_tree:
            LeakFirewall.assert_tree_clean(leak_tree)

        arm_scores: dict[str, list[float]] = {}
        arm_domains: dict[str, dict[str, int]] = {}
        arm_actions: dict[str, list[str]] = {}
        arm_cues: dict[str, list[str]] = {}
        arm_lessons: dict[str, list[str]] = {}
        arm_evidences: dict[str, list[str]] = {}
        arm_tasks: dict[str, set[str]] = {}

        for idx, rec in enumerate(lessons):
            rec_prof_raw = rec.get("scan_profile")
            if rec_prof_raw is not None and str(rec_prof_raw).strip():
                rec_prof = resolve_scan_profile(str(rec_prof_raw))
                if rec_prof != eff_profile:
                    # Strictly partition profiles: never ingest cross-profile lessons
                    continue

            cue = str(rec.get("cue") or "").strip()
            lesson_txt = str(rec.get("lesson") or "").strip()
            evidence_txt = str(rec.get("evidence") or "").strip()
            if not cue and not lesson_txt:
                continue

            raw_score = rec.get("contrast_score", 0.0)
            try:
                c_score = float(raw_score)
            except (TypeError, ValueError):
                c_score = 0.0
            if not math.isfinite(c_score):
                c_score = 0.0

            arm = _derive_harness2_arm(rec)
            arm_scores.setdefault(arm, []).append(c_score)
            dom = str(rec.get("domain") or "").strip().lower()
            if dom:
                arm_domains.setdefault(arm, {})
                arm_domains[arm][dom] = arm_domains[arm].get(dom, 0) + 1

            explicit_act = str(rec.get("action") or "").strip().lower()
            if explicit_act in ("prefer", "avoid"):
                arm_actions.setdefault(arm, []).append(explicit_act)

            if cue:
                arm_cues.setdefault(arm, []).append(cue)
            if lesson_txt:
                arm_lessons.setdefault(arm, []).append(lesson_txt)
            if evidence_txt:
                arm_evidences.setdefault(arm, []).append(evidence_txt)
            tid = str(rec.get("task") or rec.get("task_id") or f"h2-{idx + 1}").strip()
            if tid:
                arm_tasks.setdefault(arm, set()).add(tid)

        all_scores = [s for vals in arm_scores.values() for s in vals]
        prior_same_profile = (
            prior_playbook is not None
            and str(prior_playbook.stack_profile or "").strip().lower() == eff_profile
        )
        if all_scores:
            global_mean, _ = compute_sample_mean_var(all_scores)
        elif prior_same_profile and prior_playbook and prior_playbook.arm_eb_estimates:
            prior_vals = [float(v) for v in prior_playbook.arm_eb_estimates.values() if math.isfinite(float(v))]
            global_mean, _ = compute_sample_mean_var(prior_vals) if prior_vals else (0.0, 4.0)
        else:
            global_mean = 0.0

        eb_estimates: dict[str, float] = {}
        rules: list[ProtocolPlaybookRule] = []
        seen_arms: set[str] = set()

        for rule_idx, (arm, scores) in enumerate(sorted(arm_scores.items()), start=1):
            seen_arms.add(arm)
            s_mean, s_var = compute_sample_mean_var(scores)
            eb_val, eb_w = empirical_bayes_shrinkage(
                sample_mean=s_mean,
                sample_var=s_var,
                n=len(scores),
                prior_mean=global_mean,
                prior_tau2=prior_tau2,
            )
            eb_estimates[arm] = eb_val
            dom_counts = arm_domains.get(arm, {})
            top_dom = max(dom_counts.items(), key=lambda kv: kv[1])[0] if dom_counts else ""

            explicit_acts = arm_actions.get(arm, [])
            joined_lessons = " ".join(arm_lessons.get(arm, [])).lower()
            if explicit_acts:
                avoid_cnt = sum(1 for a in explicit_acts if a == "avoid")
                action = "avoid" if avoid_cnt > len(explicit_acts) / 2.0 else "prefer"
            elif eb_val < 0.0 or (eb_val <= 0.0 and any(tok in joined_lessons for tok in _NEG_CUE_MARKERS)):
                action = "avoid"
            else:
                action = "prefer"

            cue_sample = (arm_cues.get(arm) or [""])[0]
            les_sample = (arm_lessons.get(arm) or [""])[0]
            evi_sample = (arm_evidences.get(arm) or [""])[0]
            rationale_parts = [p for p in (les_sample, cue_sample, evi_sample) if p]
            rationale = " | ".join(rationale_parts) if rationale_parts else f"Harness² EB={eb_val:+.2f}"

            conf = min(0.95, 0.45 + 0.35 * eb_w + 0.05 * min(4, len(scores)))
            rules.append(
                ProtocolPlaybookRule(
                    rule_id=f"h2-{eff_profile}-{rule_idx}",
                    stack_profile=eff_profile,
                    mutator_family=arm,
                    domain=top_dom,
                    action=action,
                    rationale=rationale,
                    confidence=conf,
                    evidence_count=len(scores),
                    eb_reward_estimate=eb_val,
                    source_tree_ids=sorted(arm_tasks.get(arm, set())),
                ).clamp_safe()
            )

        # Carry forward same-profile rules from prior_playbook without ever leaking opposite profile
        if prior_playbook is not None:
            for prev_rule in prior_playbook.rules:
                prev_stk = str(prev_rule.stack_profile or "").strip().lower()
                if prev_stk in _PROFILE_NAMES and prev_stk != eff_profile:
                    continue
                if prev_stk != eff_profile and str(prior_playbook.stack_profile or "").strip().lower() != eff_profile:
                    continue
                if prev_rule.mutator_family not in seen_arms:
                    rules.append(
                        ProtocolPlaybookRule(
                            rule_id=prev_rule.rule_id,
                            stack_profile=eff_profile,
                            mutator_family=prev_rule.mutator_family,
                            domain=prev_rule.domain,
                            action=prev_rule.action,
                            rationale=prev_rule.rationale,
                            confidence=prev_rule.confidence,
                            evidence_count=prev_rule.evidence_count,
                            eb_reward_estimate=prev_rule.eb_reward_estimate,
                            source_tree_ids=list(prev_rule.source_tree_ids),
                        ).clamp_safe()
                    )
                    if prev_rule.mutator_family not in eb_estimates:
                        eb_estimates[prev_rule.mutator_family] = float(prev_rule.eb_reward_estimate)

        next_ver = (prior_playbook.version + 1) if prior_same_profile and prior_playbook is not None else 1
        return ProtocolExperiencePlaybook(
            version=next_ver,
            stack_profile=eff_profile,
            origin=f"harness2_experience_bridge:{eff_profile}",
            val_fitness_score=0.0,
            rules=rules,
            arm_eb_estimates=eb_estimates,
        )

    @staticmethod
    def export_playbook_to_harness2_skills(
        playbook: ProtocolExperiencePlaybook,
        skill_lib: ProtocolSkillLibrary,
        *,
        scan_profile: str = SCAN_PROFILE_GENERAL,
    ) -> dict[str, str]:
        eff_profile = resolve_scan_profile(scan_profile)

        # Strictly isolate playbook rules to the requested scan_profile
        pb_profile_raw = str(playbook.stack_profile or "").strip().lower()
        pb_compatible = pb_profile_raw not in _PROFILE_NAMES or pb_profile_raw == eff_profile
        matching_rules: list[ProtocolPlaybookRule] = []
        if pb_compatible:
            for r in playbook.rules:
                r_stk = str(r.stack_profile or "").strip().lower()
                if r_stk in _PROFILE_NAMES and r_stk != eff_profile:
                    continue
                matching_rules.append(r)

        exported: dict[str, str] = {}
        used_names: set[str] = set()
        sorted_skills = sorted(
            skill_lib.skills.values(),
            key=lambda s: (-float(s.eb_shrunk_value), str(s.skill_id)),
        )

        for idx, sk in enumerate(sorted_skills, start=1):
            if not admit_protocol_skill_gate(
                sk.verified_vuln_hits,
                sk.verified_chain_hits,
                sk.noise_hits,
            ):
                continue

            sk_stk = str(sk.stack_profile or "").strip().lower()
            if sk_stk in _PROFILE_NAMES and sk_stk != eff_profile:
                continue

            sname = _normalize_skill_slug(sk.skill_id, sk.domain, idx)
            if sname in used_names:
                sname = f"{sname[:40]}_{idx}"
            used_names.add(sname)

            seq_text = " -> ".join(sk.mutator_sequence) if sk.mutator_sequence else "GENERIC_PROBE"
            dom_label = sk.domain or "general_security"
            desc = _sanitize_single_line(
                f"executing verified {eff_profile} {dom_label} chain ({seq_text})",
                max_len=160,
            )

            rel_rules = [
                r
                for r in matching_rules
                if r.mutator_family in sk.mutator_sequence
                or (not r.domain or r.domain == sk.domain.lower())
            ]

            body_lines = [
                "---",
                f"name: {sname}",
                f"description: {desc}",
                "---",
                f"# Protocol Skill: {sname}",
                "",
                f"- **Scan Profile**: `{eff_profile}`",
                f"- **Domain**: `{dom_label}`",
                f"- **Mutator Sequence**: `{seq_text}`",
                f"- **Verified Hits**: vuln={int(sk.verified_vuln_hits)}, chain={int(sk.verified_chain_hits)}, noise=0",
                f"- **Empirical Bayes Score**: `{float(sk.eb_shrunk_value):.4f}` (n={int(sk.sample_count)})",
                "",
                "## Operational Guidance",
                f"- Execute verified sequence `{seq_text}` under strict `{eff_profile}` profile boundaries.",
                "- Maintain lossless accounting (`dropped_count == 0`) and zero-noise admission.",
            ]
            if rel_rules:
                body_lines.append("")
                body_lines.append("## Playbook Rules")
                for r in rel_rules[:6]:
                    body_lines.append(
                        f"- [{r.action.upper()}] `{r.mutator_family}` (EB={float(r.eb_reward_estimate):+.2f}, "
                        f"conf={float(r.confidence):.2f}): {_sanitize_single_line(r.rationale, max_len=200)}"
                    )

            exported[f"skills/{sname}/SKILL.md"] = "\n".join(body_lines) + "\n"

        if exported:
            LeakFirewall.assert_tree_clean(exported)
        return exported


__all__ = [
    "Harness2ExperienceBridge",
    "ProtocolExperiencePlaybook",
    "ProtocolPlaybookCurator",
    "ProtocolPlaybookRule",
    "ProtocolSkill",
    "ProtocolSkillLibrary",
    "ProtocolTraceReflector",
    "admit_protocol_skill_gate",
    "compute_sample_mean_var",
    "empirical_bayes_shrinkage",
]
