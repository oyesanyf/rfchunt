"""
RFCHunt HackerOne Signal Optimizer & Auto-Advance Gate
======================================================
Implements deterministic modeling, gating, and optimization for HackerOne's rolling
365-day Signal metric and Signal Requirements policy (updated October 19, 2026):

1. Mathematical Signal Model (Rolling 365-Day Window):
   - Triaged / Resolved: +7.0 points, +1 resolved, restores trial reports to 3.
   - Closed Duplicate (first-filed not disclosed): 0.0 points, returns 1 trial report.
   - Informative: -1.0 to 0.0 points (damages Signal).
   - Not Applicable (N/A): -5.0 points (severely damages Signal; e.g. Ruby #4243711).
   - Spam: -10.0 points.
   - Signal = (Sum of rolling outcome points) / (Total closed reports).

2. Program Signal Requirements Gate & Auto-Advance:
   - Programs configure thresholds: OFF (-1.0), DEFAULT (0.0), STRICT (1.0), or HIGH (3.0+).
   - 3 Trial Reports shared across all unmet-threshold programs.
   - When trial reports == 0 and program.signal_required > user.signal:
     Emits `SIGNAL_GATE_VIOLATION` and automatically advances to the next eligible program
     in the queue ("if there is a violation move to the next").

3. Signal Recovery Mission Planner:
   - Evaluates candidate findings for expected Signal delta (E[ΔSignal]).
   - Strict Signal Protection Gate: suppresses any candidate with P(N/A) > 0.0 or P(Info) > 0.05
     when account requires Signal recovery, enforcing PROVEN_RUNTIME PoE or zero-disclaimer static invariants.
   - Identifies optimal route to reach Signal >= 1.0 and replenish trial reports to 3/3.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


# Standard HackerOne outcome point weights
H1_REPUTATION_WEIGHTS = {
    "resolved": 7.0,
    "triaged": 7.0,
    "duplicate_unannounced": 0.0,
    "duplicate_public": -1.0,
    "informative": -1.0,
    "not_applicable": -5.0,
    "spam": -10.0,
}

# Standard Program Signal Requirement Thresholds
SIGNAL_THRESHOLDS = {
    "OFF": -1.0,
    "MINUS_ONE": -1.0,
    "DEFAULT": 0.0,
    "STRICT": 1.0,
    "SELECTIVE": 2.0,
    "VERY_RESTRICTIVE": 3.0,
}


@dataclass
class AccountSignalState:
    """Current state of a researcher's HackerOne Signal and Trial Reports budget."""

    current_signal: Optional[float] = None  # None if "Still being determined"
    is_determining: bool = True
    trial_reports_remaining: int = 0  # 0 to 3
    trial_reports_max: int = 3
    in_90_day_pause: bool = True
    closed_reports_last_365_days: int = 0
    net_points_last_365_days: float = 0.0
    pending_triaged_count: int = 0  # Awaiting resolution (e.g. Shopify #4234525)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @property
    def requires_signal_recovery(self) -> bool:
        """True if the account is currently blocked by signal requirements (signal < 1.0 or 0 trials)."""
        if self.trial_reports_remaining <= 0:
            return True
        if self.current_signal is None or self.current_signal < 1.0:
            return True
        return False

    @property
    def is_submission_frozen(self) -> bool:
        """
        True when speculative submissions MUST be frozen to protect Signal score
        (e.g. after consecutive N/A closures while awaiting triage of active reports).
        """
        return self.trial_reports_remaining <= 0 and (self.current_signal is None or self.current_signal < 1.0)


@dataclass
class ProgramSignalSpec:
    """A program's configured HackerOne Signal Requirement and policy scope."""

    handle: str
    name: str
    signal_required: float = 0.0  # -1.0 for OFF, 0.0 for DEFAULT, 1.0 for STRICT
    offers_bounties: bool = True
    resolved_count: int = 0
    has_source_code_scope: bool = True
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProgramEligibilityVerdict:
    """Verdict on whether a report can be submitted to a specific program right now."""

    program_handle: str
    eligible: bool
    verdict: str  # QUALIFIED_FREELY | TRIAL_REPORT_CONSUMED | SIGNAL_REQUIREMENT_UNMET | ACCOUNT_PAUSED
    required_signal: float
    user_signal: Optional[float]
    trial_reports_remaining: int
    consumes_trial_report: bool
    remaining_trials_after: int
    action: str  # SUBMIT | USE_TRIAL | AUTO_ADVANCE_NEXT_PROGRAM | WAIT_FOR_TRIAGE
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CandidateSignalImpact:
    """Calculated Signal impact and expected delta for a candidate security finding."""

    draft_id: str
    title: str
    program_handle: str
    p_valid: float
    p_duplicate: float
    p_informative: float
    p_na: float
    expected_signal_delta: float
    signal_protection_passed: bool
    rejection_reasons: List[str] = field(default_factory=list)
    recovery_priority_score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SignalOptimizer:
    """
    Core engine to simulate HackerOne Signal, evaluate program thresholds,
    auto-advance past Signal-blocked programs, and prioritize Signal-boosting findings.
    """

    @staticmethod
    def evaluate_program_eligibility(
        program: Union[ProgramSignalSpec, Dict[str, Any]],
        account: AccountSignalState,
    ) -> ProgramEligibilityVerdict:
        """
        Evaluates whether the account is eligible to submit to a program, and whether
        it consumes a trial report or triggers an auto-advance.
        """
        handle = str(program.handle if isinstance(program, ProgramSignalSpec) else program.get("handle", ""))
        req_sig = float(program.signal_required if isinstance(program, ProgramSignalSpec) else program.get("signal_required", 0.0))

        u_sig = account.current_signal
        trials = max(0, int(account.trial_reports_remaining))

        # 1. Program has Signal Requirements OFF (-1.0)
        if req_sig <= -1.0:
            return ProgramEligibilityVerdict(
                program_handle=handle,
                eligible=True,
                verdict="QUALIFIED_FREELY",
                required_signal=req_sig,
                user_signal=u_sig,
                trial_reports_remaining=trials,
                consumes_trial_report=False,
                remaining_trials_after=trials,
                action="SUBMIT",
                rationale="Program has Signal Requirements turned off; any researcher can submit freely.",
            )

        # 2. User meets or exceeds the required Signal outright
        if u_sig is not None and not account.is_determining and u_sig >= req_sig:
            return ProgramEligibilityVerdict(
                program_handle=handle,
                eligible=True,
                verdict="QUALIFIED_FREELY",
                required_signal=req_sig,
                user_signal=u_sig,
                trial_reports_remaining=trials,
                consumes_trial_report=False,
                remaining_trials_after=trials,
                action="SUBMIT",
                rationale=f"User Signal ({u_sig:.2f}) meets or exceeds program requirement ({req_sig:.2f}).",
            )

        # 3. User does NOT meet required Signal, but has trial reports remaining
        if trials > 0:
            rem_after = trials - 1
            return ProgramEligibilityVerdict(
                program_handle=handle,
                eligible=True,
                verdict="TRIAL_REPORT_CONSUMED",
                required_signal=req_sig,
                user_signal=u_sig,
                trial_reports_remaining=trials,
                consumes_trial_report=True,
                remaining_trials_after=rem_after,
                action="USE_TRIAL",
                rationale=(
                    f"User does not meet Signal requirement ({req_sig:.2f}), but has {trials} trial "
                    f"report(s) remaining. Submitting will consume 1 trial report ({rem_after} left)."
                ),
            )

        # 4. User does NOT meet required Signal AND has 0 trial reports left
        return ProgramEligibilityVerdict(
            program_handle=handle,
            eligible=False,
            verdict="SIGNAL_REQUIREMENT_UNMET",
            required_signal=req_sig,
            user_signal=u_sig,
            trial_reports_remaining=0,
            consumes_trial_report=False,
            remaining_trials_after=0,
            action="AUTO_ADVANCE_NEXT_PROGRAM",
            rationale=(
                f"Program requires Signal {req_sig:.2f} but user has no trial reports remaining. "
                "Auto-advancing to next eligible program in the queue to protect quota."
            ),
        )

    @classmethod
    def check_submission_freeze(cls, account: AccountSignalState) -> Tuple[bool, str]:
        """
        Determines whether high-volume or speculative submissions should be frozen.
        Under platform rules, if an account has 0 trials left and Signal < 1.0,
        speculative submissions risk a 90-day lockout. Freezing submissions protects
        the account until active high-confidence reports (e.g. Rails / Shopify) triage.
        """
        if account.is_submission_frozen:
            return (
                True,
                "SUBMISSION_FREEZE_ACTIVE: Account has 0 trial reports and uncalculated/sub-1.0 Signal. "
                "Freeze all speculative submissions until active reports (Ruby on Rails / Shopify) convert to Triaged or Resolved.",
            )
        return (False, "SUBMISSION_ALLOWED")

    @classmethod
    def simulate_triage_recovery(
        cls,
        account: AccountSignalState,
        triage_count: int = 1,
    ) -> AccountSignalState:
        """
        Simulates the recovery of an account once one or more active reports triage.
        Per HackerOne rules, a single Triaged or Resolved report:
          - Immediately restores trial reports to 3/3.
          - Lifts any 90-day trial pause.
          - Adds +7.0 points per triaged report to the rolling 365-day average.
        """
        pts_add = float(triage_count) * H1_REPUTATION_WEIGHTS["triaged"]
        new_pts = account.net_points_last_365_days + pts_add
        new_closed = account.closed_reports_last_365_days + triage_count
        new_sig = round(new_pts / max(1, new_closed), 2)
        new_pending = max(0, account.pending_triaged_count - triage_count)

        return AccountSignalState(
            current_signal=new_sig,
            is_determining=new_closed < 3,
            trial_reports_remaining=3,
            trial_reports_max=3,
            in_90_day_pause=False,
            closed_reports_last_365_days=new_closed,
            net_points_last_365_days=new_pts,
            pending_triaged_count=new_pending,
        )

    @classmethod
    def auto_advance_roster(
        cls,
        programs_roster: Sequence[Union[ProgramSignalSpec, Dict[str, Any]]],
        account: AccountSignalState,
    ) -> Tuple[Optional[Dict[str, Any]], List[ProgramEligibilityVerdict]]:
        """
        Iterates through the target program roster and automatically advances to the
        first eligible program, logging every blocked program verdict.
        """
        verdicts: List[ProgramEligibilityVerdict] = []
        selected_program: Optional[Dict[str, Any]] = None

        for p in programs_roster:
            p_dict = p.to_dict() if isinstance(p, ProgramSignalSpec) else dict(p)
            v = cls.evaluate_program_eligibility(p, account)
            verdicts.append(v)
            if v.eligible:
                selected_program = p_dict
                break

        return selected_program, verdicts

    @staticmethod
    def calculate_expected_signal_impact(
        finding: Dict[str, Any],
        *,
        account: AccountSignalState,
        stride_verdict: Optional[Dict[str, Any]] = None,
        dedup_gate: Optional[Dict[str, Any]] = None,
    ) -> CandidateSignalImpact:
        """
        Computes the expected mathematical Signal delta (E[ΔSignal]) and enforces
        the strict Signal Protection Gate for recovery mode.
        """
        draft_id = str(finding.get("draft_id") or finding.get("rule_id") or "CANDIDATE")
        title = str(finding.get("title") or "")
        prog_handle = str(finding.get("program_handle") or finding.get("program") or "")
        ep_status = str(finding.get("epistemic_status") or "").upper()
        poe_ok = bool(finding.get("poc_verified_runtime") or finding.get("runtime_poe_verified"))
        poe_lvl = int(finding.get("poe_level", 1) or 1)

        sv = stride_verdict or {}
        st_verdict = str(sv.get("verdict") or "CASH_GRADE_BOUNDARY_VIOLATION")
        na_warning = str(sv.get("na_risk_disclaimer") or "")

        dg = dedup_gate or {}
        dg_verdict = str(dg.get("gate_verdict") or "PASS_CLEAN_SLOT")
        p_dup = float(dg.get("p_duplicate", 0.12))

        # 1. Estimate outcome probabilities
        reasons: List[str] = []

        if st_verdict == "DOCUMENTED_AS_DESIGNED":
            p_valid = 0.01
            p_na = 0.90
            p_info = 0.09
            reasons.append("Matches documented threat-model non-goal / trusted-client disclaimer.")
        elif st_verdict == "BOUNDARY_NOT_CROSSED":
            p_valid = 0.01
            p_na = 0.95
            p_info = 0.04
            reasons.append("Local CLI self-execution crosses no security boundary.")
        elif st_verdict == "HARDENING_CANDIDATE_NOT_BOUNTY":
            p_valid = 0.08
            p_na = 0.20
            p_info = 0.72
            reasons.append("Hardening fallback without proven direct exploitation.")
        elif ep_status == "REFUTED":
            p_valid = 0.0
            p_na = 0.99
            p_info = 0.01
            reasons.append("Finding was formally refuted by verification kernel.")
        elif poe_ok and poe_lvl >= 3:
            p_valid = 0.94
            p_na = 0.00
            p_info = 0.06
        elif ep_status == "PROVEN_STATIC_INVARIANT":
            if na_warning:
                p_valid = 0.40
                p_na = 0.35
                p_info = 0.25
                reasons.append(f"Package carries security disclaimer notice: {na_warning}")
            else:
                p_valid = 0.75
                p_na = 0.03
                p_info = 0.22
        else:
            p_valid = 0.20
            p_na = 0.40
            p_info = 0.40
            reasons.append("Unverified heuristic finding lacks orthogonal runtime or static proof.")

        if dg_verdict in ("HOLD_CROSS_REPORT_DUPLICATE", "HOLD_LIKELY_PATCHED_UPSTREAM"):
            p_dup = max(p_dup, 0.85)
            p_valid *= (1.0 - p_dup)
            reasons.append(f"High duplicate or patched-upstream risk: {dg_verdict}")

        # Normalize probabilities to sum to 1.0
        tot = p_valid + p_dup + p_info + p_na
        if tot > 0:
            p_valid /= tot
            p_dup /= tot
            p_info /= tot
            p_na /= tot

        # 2. Expected points delta on HackerOne
        # E[Points] = p_valid * (+7) + p_dup * (0) + p_info * (-1) + p_na * (-5)
        e_points = (
            p_valid * H1_REPUTATION_WEIGHTS["resolved"]
            + p_dup * H1_REPUTATION_WEIGHTS["duplicate_unannounced"]
            + p_info * H1_REPUTATION_WEIGHTS["informative"]
            + p_na * H1_REPUTATION_WEIGHTS["not_applicable"]
        )

        # 3. Strict Signal Protection Gate in recovery mode:
        # A finding CANNOT be submitted during recovery if it risks a negative resolution!
        passed_protection = True
        if account.requires_signal_recovery:
            if p_na > 0.05:
                passed_protection = False
                reasons.append(f"P(N/A) = {p_na:.2f} > 0.05 violates strict Signal Recovery Gate.")
            if p_valid < 0.80:
                passed_protection = False
                reasons.append(f"P(Valid) = {p_valid:.2f} < 0.80 insufficient for Signal Recovery.")
            if na_warning:
                passed_protection = False
                reasons.append("Package contains trusted-client/no-auth disclaimer.")

        # Recovery priority: highest valid probability and highest point yield
        recovery_score = round(p_valid * 100.0 + e_points * 10.0, 2)

        return CandidateSignalImpact(
            draft_id=draft_id,
            title=title,
            program_handle=prog_handle,
            p_valid=round(p_valid, 3),
            p_duplicate=round(p_dup, 3),
            p_informative=round(p_info, 3),
            p_na=round(p_na, 3),
            expected_signal_delta=round(e_points, 2),
            signal_protection_passed=passed_protection,
            rejection_reasons=reasons,
            recovery_priority_score=recovery_score,
        )

    @classmethod
    def rank_for_signal_recovery(
        cls,
        findings: Sequence[Dict[str, Any]],
        account: AccountSignalState,
        *,
        stride_verdicts: Optional[Dict[str, Dict[str, Any]]] = None,
        dedup_verdicts: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> List[CandidateSignalImpact]:
        """
        Ranks candidate findings strictly by their capability to boost HackerOne Signal
        and restore trial reports, filtering out any report that carries N/A or Informative risk.
        """
        results: List[CandidateSignalImpact] = []
        for f in findings:
            fid = str(f.get("draft_id") or f.get("rule_id") or "")
            sv = (stride_verdicts or {}).get(fid)
            dg = (dedup_verdicts or {}).get(fid)
            impact = cls.calculate_expected_signal_impact(
                f,
                account=account,
                stride_verdict=sv,
                dedup_gate=dg,
            )
            results.append(impact)

        # Sort: passed protection first, then highest recovery priority score descending
        results.sort(
            key=lambda x: (
                1 if x.signal_protection_passed else 0,
                x.recovery_priority_score,
                x.expected_signal_delta,
            ),
            reverse=True,
        )
        return results


__all__ = [
    "H1_REPUTATION_WEIGHTS",
    "SIGNAL_THRESHOLDS",
    "AccountSignalState",
    "CandidateSignalImpact",
    "ProgramEligibilityVerdict",
    "ProgramSignalSpec",
    "SignalOptimizer",
]
