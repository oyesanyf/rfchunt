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
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union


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
    previous_signal: Optional[float] = None
    peak_signal: Optional[float] = None
    recovery_threshold: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["signal_delta"] = self.signal_delta
        d["signal_dropped"] = self.signal_dropped
        d["requires_signal_recovery"] = self.requires_signal_recovery
        d["needs_signal_lift"] = self.needs_signal_lift
        return d

    @property
    def signal_delta(self) -> Optional[float]:
        if self.current_signal is None or self.previous_signal is None:
            return None
        return round(float(self.current_signal) - float(self.previous_signal), 4)

    @property
    def signal_dropped(self) -> bool:
        """True when Signal fell below the previous reading or below its recent peak."""
        delta = self.signal_delta
        if delta is not None and delta < -1e-6:
            return True
        if (
            self.current_signal is not None
            and self.peak_signal is not None
            and float(self.current_signal) < float(self.peak_signal) - 0.05
        ):
            return True
        return False

    @property
    def requires_signal_recovery(self) -> bool:
        """True if the account is currently blocked by signal requirements (signal < threshold or 0 trials)."""
        if self.trial_reports_remaining <= 0:
            return True
        if self.current_signal is None or self.current_signal < float(self.recovery_threshold):
            return True
        return False

    @property
    def needs_signal_lift(self) -> bool:
        """True whenever Signal dropped OR is below recovery threshold / has 0 trials."""
        return bool(self.requires_signal_recovery or self.signal_dropped)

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

    # ------------------------------------------------------------------
    # Adaptive Signal-Drop Recovery Ticket Picker
    # ------------------------------------------------------------------

    @staticmethod
    def build_account_state_from_sources(
        *,
        signal_score: Optional[float] = None,
        previous_signal: Optional[float] = None,
        peak_signal: Optional[float] = None,
        trial_reports_remaining: Optional[int] = None,
        eligibility_db: Optional[Any] = None,
        rl_state: Optional[Mapping[str, Any]] = None,
        recovery_threshold: float = 1.0,
    ) -> AccountSignalState:
        """
        Hydrates a live `AccountSignalState` by merging explicit overrides,
        `ProgramEligibilityDB` account_state (including previous/peak Signal drop tracking),
        and `gmail_h1_rl_state.json` outcome counts.
        """
        cur_sig = float(signal_score) if signal_score is not None else None
        prev_sig = float(previous_signal) if previous_signal is not None else None
        pk_sig = float(peak_signal) if peak_signal is not None else None
        trials = int(trial_reports_remaining) if trial_reports_remaining is not None else None
        sig_est = cur_sig is not None

        if eligibility_db is not None:
            try:
                db_acct = eligibility_db.get_account_state()
                if cur_sig is None and getattr(db_acct, "signal_score", None) is not None:
                    cur_sig = float(db_acct.signal_score)
                if prev_sig is None and getattr(db_acct, "previous_signal_score", None) is not None:
                    prev_sig = float(db_acct.previous_signal_score)
                if pk_sig is None and getattr(db_acct, "signal_peak_score", None) is not None:
                    pk_sig = float(db_acct.signal_peak_score)
                if trials is None:
                    trials = int(getattr(db_acct, "trial_reports_remaining", 0) or 0)
                if getattr(db_acct, "signal_established", False):
                    sig_est = True
            except Exception:  # noqa: BLE001
                pass

        closed_365 = 0
        net_pts = 0.0
        pending_triaged = 0
        if isinstance(rl_state, Mapping):
            oc = rl_state.get("outcome_counts")
            if isinstance(oc, Mapping):
                n_tri = int(oc.get("triaged", 0) or 0)
                n_res = int(oc.get("resolved", 0) or 0) + int(oc.get("bounty_awarded", 0) or 0)
                n_dup = int(oc.get("duplicate", 0) or 0)
                n_inf = int(oc.get("informative", 0) or 0)
                n_na = int(oc.get("not_applicable", 0) or 0)
                closed_365 = n_tri + n_res + n_dup + n_inf + n_na
                pending_triaged = n_tri
                net_pts = (
                    (n_tri + n_res) * H1_REPUTATION_WEIGHTS["triaged"]
                    + n_dup * H1_REPUTATION_WEIGHTS["duplicate_unannounced"]
                    + n_inf * H1_REPUTATION_WEIGHTS["informative"]
                    + n_na * H1_REPUTATION_WEIGHTS["not_applicable"]
                )
            acct_block = rl_state.get("account_state")
            if isinstance(acct_block, Mapping):
                if cur_sig is None and acct_block.get("signal_score") is not None:
                    try:
                        cur_sig = float(acct_block["signal_score"])
                    except (TypeError, ValueError):
                        pass
                if trials is None and acct_block.get("trial_reports_remaining") is not None:
                    try:
                        trials = max(0, int(acct_block["trial_reports_remaining"]))
                    except (TypeError, ValueError):
                        pass

        # If caller supplied a fresh lower signal_score than the DB's stored score, capture the drop!
        if cur_sig is not None and eligibility_db is not None:
            try:
                db_acct = eligibility_db.get_account_state()
                db_sig = getattr(db_acct, "signal_score", None)
                if db_sig is not None and prev_sig is None and abs(cur_sig - float(db_sig)) > 1e-6:
                    prev_sig = float(db_sig)
                if db_sig is not None and (pk_sig is None or float(db_sig) > pk_sig):
                    pk_sig = float(db_sig)
            except Exception:  # noqa: BLE001
                pass

        if cur_sig is not None and (pk_sig is None or cur_sig > pk_sig):
            pk_sig = cur_sig

        eff_closed = max(closed_365, 10 if cur_sig is not None else 0)
        if cur_sig is not None and closed_365 > 0:
            net_pts = round(cur_sig * float(closed_365), 2)
        elif cur_sig is not None:
            net_pts = round(cur_sig * float(eff_closed), 2)

        eff_trials = 3 if (trials is None and cur_sig is not None and cur_sig >= 0.0) else max(0, int(trials or 0))
        return AccountSignalState(
            current_signal=cur_sig,
            is_determining=not sig_est and cur_sig is None,
            trial_reports_remaining=eff_trials,
            in_90_day_pause=bool(eff_trials <= 0 and (cur_sig is None or cur_sig < 0.0)),
            closed_reports_last_365_days=eff_closed,
            net_points_last_365_days=net_pts,
            pending_triaged_count=pending_triaged,
            previous_signal=prev_sig,
            peak_signal=pk_sig,
            recovery_threshold=float(recovery_threshold),
        )

    @classmethod
    def pick_tickets_for_signal_recovery(
        cls,
        tickets: Sequence[Mapping[str, Any]],
        account: AccountSignalState,
        *,
        program_stats: Optional[Mapping[str, Mapping[str, Any]]] = None,
        program_eligibility: Optional[Union[Mapping[str, Any], Sequence[Mapping[str, Any]]]] = None,
        private_program_handles: Optional[Iterable[str]] = None,
        stride_verdicts: Optional[Mapping[str, Mapping[str, Any]]] = None,
        dedup_verdicts: Optional[Mapping[str, Mapping[str, Any]]] = None,
        max_picks: Optional[int] = None,
        target_signal: Optional[float] = None,
    ) -> "SignalRecoveryPlan":
        """
        Intelligently picks and prioritizes tickets that are mathematically most likely
        to raise HackerOne Signal (+7 Triaged/Resolved) while holding back risky,
        duplicate-prone, local-config, or Signal-blocked tickets whenever Signal drops
        or sits below recovery threshold.

        Lossless invariant: `len(picked_tickets) + len(held_tickets) == len(tickets)`
        and `dropped_count == 0`.
        """
        priv_set = {str(h or "").strip().lower() for h in (private_program_handles or ()) if str(h or "").strip()}

        elig_map: Dict[str, Dict[str, Any]] = {}
        if isinstance(program_eligibility, Mapping):
            for k, v in program_eligibility.items():
                if isinstance(v, Mapping):
                    elig_map[str(k).strip().lower()] = dict(v)
                elif hasattr(v, "to_dict"):
                    elig_map[str(k).strip().lower()] = dict(v.to_dict())
        elif isinstance(program_eligibility, Sequence):
            for row in program_eligibility:
                d_row = row.to_dict() if hasattr(row, "to_dict") else (dict(row) if isinstance(row, Mapping) else {})
                h = str(d_row.get("handle") or d_row.get("program_handle") or "").strip().lower()
                if h:
                    elig_map[h] = d_row

        stats_map: Dict[str, Dict[str, Any]] = {
            str(k).strip().lower(): dict(v)
            for k, v in (program_stats or {}).items()
            if isinstance(v, Mapping)
        }

        trigger_reasons: List[str] = []
        if account.signal_delta is not None and account.signal_delta < -1e-6:
            trigger_reasons.append(
                f"signal_dropped:{account.previous_signal:.2f}->{account.current_signal:.2f} ({account.signal_delta:+.2f})"
            )
        elif (
            account.current_signal is not None
            and account.peak_signal is not None
            and account.current_signal < account.peak_signal - 0.05
        ):
            trigger_reasons.append(
                f"signal_below_peak:{account.current_signal:.2f}<peak({account.peak_signal:.2f})"
            )
        if account.current_signal is None:
            trigger_reasons.append("signal_undetermined")
        elif account.current_signal < float(account.recovery_threshold):
            trigger_reasons.append(
                f"signal_below_threshold:{account.current_signal:.2f}<{float(account.recovery_threshold):.2f}"
            )
        if account.trial_reports_remaining <= 0:
            trigger_reasons.append("zero_trial_reports_remaining")

        recovery_active = bool(account.needs_signal_lift)
        cur_sig = float(account.current_signal) if account.current_signal is not None else 0.0
        eff_target = (
            float(target_signal)
            if target_signal is not None
            else max(float(account.recovery_threshold), float(account.peak_signal or 1.0), 1.0)
        )
        n_closed = max(1, int(account.closed_reports_last_365_days or 10))
        if cur_sig >= eff_target:
            reports_needed = 0
        else:
            # Solve (cur_sig * n_closed + 7 * k) / (n_closed + k) >= eff_target
            denom = max(0.01, H1_REPUTATION_WEIGHTS["resolved"] - eff_target)
            reports_needed = max(1, int(math.ceil((eff_target - cur_sig) * n_closed / denom)))

        evaluated: List[SignalRecoveryPick] = []
        for idx, raw_t in enumerate(tickets):
            t = dict(raw_t)
            draft_id = str(t.get("draft_id") or t.get("id") or t.get("rule_id") or f"TICKET-{idx + 1}")
            title = str(t.get("title") or "")
            prog = str(t.get("program_handle") or t.get("program") or "generic").strip().lower()
            sev = str(t.get("severity_rating") or t.get("severity") or "").strip().lower()
            state = str(t.get("state") or "draft_local").strip().lower()
            ep_status = str(t.get("epistemic_status") or "").strip().upper()
            ev_lane = str(t.get("evidence_lane") or "").strip().upper()
            poe_lvl = int(t.get("poe_level") or (3 if t.get("poc_verified_runtime") or t.get("runtime_poe_verified") else 2))
            poe_ok = bool(t.get("poc_verified_runtime") or t.get("runtime_poe_verified") or poe_lvl >= 3 or ep_status == "PROVEN_RUNTIME")
            viol_count = int(t.get("submission_violation_count") or 0)
            qa_status = str(t.get("qa_status") or "PASS").strip().upper()
            cash_ev = float(t.get("cash_ev_usd") or 0.0)

            sv = dict((stride_verdicts or {}).get(draft_id) or {})
            if not sv and t.get("stride_verdict"):
                sv = {"verdict": str(t.get("stride_verdict"))}
            dg = dict((dedup_verdicts or {}).get(draft_id) or {})
            if not dg and t.get("dedup_gate_verdict"):
                dg = {
                    "gate_verdict": str(t.get("dedup_gate_verdict")),
                    "p_duplicate": float(t.get("adjusted_p_duplicate") or t.get("p_duplicate") or 0.15),
                }

            hold_reasons: List[str] = []
            boost_reasons: List[str] = []

            # 1. Hard eligibility, state, severity, QA & violation checks
            if state in _NON_ACTIONABLE_TICKET_STATES:
                hold_reasons.append(f"non_actionable_state:{state}")
            if sev not in ("high", "critical"):
                hold_reasons.append(f"below_hackerone_high_critical_floor:{sev or 'unknown'}")
            if viol_count > 0:
                hold_reasons.append(f"submission_violations:{viol_count}")
            if qa_status == "FAIL":
                hold_reasons.append("qa_check_failed")
            if ep_status == "REFUTED":
                hold_reasons.append("epistemic_status_refuted")
            if ev_lane == "SPECULATIVE_HYPOTHESIS":
                hold_reasons.append("speculative_lane_3_hypothesis")

            # 2. Program Signal-threshold eligibility check
            p_elig = elig_map.get(prog) or {}
            p_status = str(p_elig.get("status") or "").strip().upper()
            p_sig_req_raw = p_elig.get("signal_required")
            p_sig_req = float(p_sig_req_raw) if p_sig_req_raw is not None else -1.0
            if p_status in ("BLOCKED_SIGNAL", "PAUSED", "NOT_FOUND"):
                hold_reasons.append(f"program_status_{p_status.lower()}")
            elif p_sig_req_raw is not None:
                prog_verdict = cls.evaluate_program_eligibility(
                    ProgramSignalSpec(handle=prog, name=prog, signal_required=p_sig_req),
                    account,
                )
                if not prog_verdict.eligible:
                    hold_reasons.append(f"program_signal_requirement_unmet:{p_sig_req:.2f}")
                elif prog_verdict.consumes_trial_report and recovery_active:
                    hold_reasons.append("would_consume_scarce_trial_report_during_recovery")

            # 3. Textual / threat-model Signal-risk flag scan
            risk_flags = _detect_signal_risk_flags(t, prog_handle=prog)
            for rf in risk_flags:
                hold_reasons.append(f"signal_risk_flag:{rf}")

            # 4. Base outcome probabilities from existing SignalOptimizer kernel
            base = cls.calculate_expected_signal_impact(
                {
                    **t,
                    "draft_id": draft_id,
                    "title": title,
                    "program_handle": prog,
                    "epistemic_status": ep_status or ("PROVEN_RUNTIME" if poe_ok else "PROVEN_STATIC_INVARIANT"),
                    "poe_level": poe_lvl,
                    "poc_verified_runtime": poe_ok,
                },
                account=account,
                stride_verdict=sv or None,
                dedup_gate=dg or None,
            )
            p_valid = float(base.p_valid)
            p_dup = float(base.p_duplicate)
            p_info = float(base.p_informative)
            p_na = float(base.p_na)

            # Apply risk-flag penalty into outcome probabilities
            if risk_flags:
                p_na = min(0.95, p_na + 0.30 * len(risk_flags))
                p_info = min(0.95, p_info + 0.25 * len(risk_flags))
                p_valid = max(0.01, p_valid * (0.25 ** len(risk_flags)))

            # 5. Empirical program RL posterior (Gmail/H1 history)
            p_stat = stats_map.get(prog) or {}
            hist_pos = int(p_stat.get("positive", 0) or 0)
            hist_inf = int(p_stat.get("informative", 0) or 0)
            hist_na = int(p_stat.get("not_applicable", 0) or 0)
            hist_dup = int(p_stat.get("duplicate", 0) or 0)
            hist_tot = max(int(p_stat.get("total", 0) or 0), hist_pos + hist_inf + hist_na + hist_dup)
            program_bonus = 0.0
            if hist_tot > 0:
                triage_rate = hist_pos / float(hist_tot)
                bad_rate = (hist_inf + 2.0 * hist_na) / float(hist_tot)
                dup_rate = hist_dup / float(hist_tot)
                if hist_pos >= 1 and hist_na == 0:
                    lift = min(0.12, 0.04 * hist_pos + 0.06 * triage_rate)
                    p_valid = min(0.98, p_valid + lift)
                    p_info = max(0.01, p_info * 0.6)
                    program_bonus += round(min(20.0, 6.0 * hist_pos + 10.0 * triage_rate), 2)
                    boost_reasons.append(f"proven_program_triage_history:{prog}({hist_pos}/{hist_tot}_triaged)")
                if hist_na >= 2 or (bad_rate >= 0.45 and hist_pos == 0):
                    p_na = min(0.90, p_na + min(0.35, 0.08 * hist_na + 0.15 * bad_rate))
                    p_info = min(0.90, p_info + 0.20 * bad_rate)
                    p_valid = max(0.02, p_valid * 0.55)
                    program_bonus -= 20.0
                    if recovery_active:
                        hold_reasons.append(
                            f"high_historical_rejection_program:{prog}(na={hist_na},info={hist_inf},pos={hist_pos})"
                        )
                elif dup_rate >= 0.50 and hist_tot >= 3:
                    p_dup = max(p_dup, min(0.70, dup_rate))
                    program_bonus -= 8.0

            # 6. Competition, Private Scope, VDP & Triage SLA multipliers
            is_private = bool(
                t.get("is_private")
                or p_elig.get("is_private")
                or prog in priv_set
                or "private" in str(p_elig.get("notes") or "").lower()
            )
            is_vdp = bool(t.get("is_vdp") or p_elig.get("is_vdp"))
            resolved_cnt = int(p_elig.get("resolved_count") or t.get("resolved_count") or 0)
            first_resp_h = p_elig.get("first_response_hours")
            resp_eff = p_elig.get("response_efficiency_pct")

            if is_private:
                p_dup *= 0.35
                p_valid = min(0.98, p_valid + 0.08)
                program_bonus += 18.0
                boost_reasons.append("private_program_low_competition")
            elif 0 < resolved_cnt < 100:
                p_dup *= 0.65
                program_bonus += 10.0
                boost_reasons.append(f"low_competition_scope(resolved={resolved_cnt})")
            elif resolved_cnt >= 1000:
                p_dup = max(p_dup, 0.42)
                program_bonus -= 8.0

            if is_vdp and cur_sig < 1.0:
                p_dup *= 0.70
                program_bonus += 8.0
                boost_reasons.append("vdp_fast_signal_builder")

            if first_resp_h is not None and float(first_resp_h) <= 48.0:
                program_bonus += 5.0
                boost_reasons.append(f"fast_first_response({float(first_resp_h):.0f}h)")
            elif resp_eff is not None and float(resp_eff) >= 85.0:
                program_bonus += 4.0
                boost_reasons.append(f"high_response_efficiency({float(resp_eff):.0f}%)")

            if poe_ok:
                boost_reasons.append("runtime_poe_verified")
            if sev == "critical":
                program_bonus += 5.0
                boost_reasons.append("critical_severity")

            # Re-normalize probabilities
            tot = p_valid + p_dup + p_info + p_na
            if tot > 0:
                p_valid /= tot
                p_dup /= tot
                p_info /= tot
                p_na /= tot

            # 7. Expected points & true rolling-mean Signal lift
            e_points = (
                p_valid * H1_REPUTATION_WEIGHTS["resolved"]
                + p_dup * H1_REPUTATION_WEIGHTS["duplicate_unannounced"]
                + p_info * H1_REPUTATION_WEIGHTS["informative"]
                + p_na * H1_REPUTATION_WEIGHTS["not_applicable"]
            )
            projected_new_signal = (cur_sig * n_closed + e_points) / float(n_closed + 1)
            projected_lift = projected_new_signal - cur_sig
            triage_best_lift = ((cur_sig * n_closed + H1_REPUTATION_WEIGHTS["resolved"]) / float(n_closed + 1)) - cur_sig
            worst_na_drop = ((cur_sig * n_closed + H1_REPUTATION_WEIGHTS["not_applicable"]) / float(n_closed + 1)) - cur_sig

            # 8. Recovery-mode strict Signal Protection Gate
            if recovery_active:
                if not poe_ok and ep_status != "PROVEN_RUNTIME":
                    hold_reasons.append("requires_runtime_poe_in_signal_recovery_mode")
                if p_na > 0.05:
                    hold_reasons.append(f"na_risk_too_high:{p_na:.2f}>0.05")
                if p_info > 0.15:
                    hold_reasons.append(f"informative_risk_too_high:{p_info:.2f}>0.15")
                if p_valid < 0.55:
                    hold_reasons.append(f"triage_probability_too_low:{p_valid:.2f}<0.55")
                if e_points < 1.5 or projected_lift <= 0.0:
                    hold_reasons.append(f"insufficient_expected_signal_lift:{projected_lift:+.3f}")
            else:
                if p_na > 0.25:
                    hold_reasons.append(f"elevated_na_risk:{p_na:.2f}>0.25")
                if e_points <= 0.0:
                    hold_reasons.append(f"negative_expected_signal_points:{e_points:+.2f}")

            # Deduplicate reasons cleanly preserving order
            hold_reasons = list(dict.fromkeys(hold_reasons))
            boost_reasons = list(dict.fromkeys(boost_reasons))
            passed = len(hold_reasons) == 0

            # Composite recovery priority score: dominates with valid prob + expected Signal lift + low-competition bonus
            recovery_score = round(
                p_valid * 60.0
                + e_points * 8.0
                + projected_lift * 40.0
                + program_bonus
                + (min(cash_ev, 5000.0) / 1000.0 if not recovery_active else 0.0),
                2,
            )

            decision = (
                "PICK_TO_RAISE_SIGNAL"
                if (passed and recovery_active)
                else ("PICK_STANDARD" if passed else "HOLD_PROTECT_SIGNAL")
            )

            evaluated.append(
                SignalRecoveryPick(
                    draft_id=draft_id,
                    title=title,
                    program_handle=prog,
                    severity_rating=sev or "unknown",
                    state=state,
                    decision=decision,
                    signal_protection_passed=passed,
                    p_valid=round(p_valid, 3),
                    p_duplicate=round(p_dup, 3),
                    p_informative=round(p_info, 3),
                    p_na=round(p_na, 3),
                    expected_signal_delta=round(e_points, 2),
                    projected_new_signal=round(projected_new_signal, 3),
                    projected_signal_lift=round(projected_lift, 3),
                    triage_best_lift=round(triage_best_lift, 3),
                    worst_case_na_drop=round(worst_na_drop, 3),
                    recovery_priority_score=recovery_score,
                    is_private_program=is_private,
                    runtime_poe_verified=poe_ok,
                    boost_reasons=boost_reasons,
                    hold_reasons=hold_reasons,
                )
            )

        evaluated.sort(
            key=lambda x: (
                1 if x.signal_protection_passed else 0,
                x.recovery_priority_score,
                x.projected_signal_lift,
                x.p_valid,
                x.draft_id,
            ),
            reverse=True,
        )
        for rank_idx, item in enumerate(evaluated, start=1):
            item.recovery_rank = rank_idx

        picked_all = [x for x in evaluated if x.signal_protection_passed]
        held = [x for x in evaluated if not x.signal_protection_passed]
        if max_picks is not None and max_picks >= 0 and len(picked_all) > max_picks:
            overflow = picked_all[max_picks:]
            picked = picked_all[:max_picks]
            for ov in overflow:
                ov.decision = "HOLD_SLOT_CAP"
                ov.hold_reasons.append(f"deferred_by_max_picks_cap:{max_picks}")
                held.append(ov)
        else:
            picked = picked_all

        # Also recommend best unlocked programs to hunt next to raise Signal fastest
        rec_programs = cls._recommend_signal_recovery_programs(
            account=account,
            elig_map=elig_map,
            stats_map=stats_map,
            priv_set=priv_set,
        )

        return SignalRecoveryPlan(
            recovery_active=recovery_active,
            trigger_reasons=trigger_reasons,
            account_state=account.to_dict(),
            current_signal=account.current_signal,
            previous_signal=account.previous_signal,
            peak_signal=account.peak_signal,
            target_signal=round(eff_target, 2),
            reports_needed_for_target=reports_needed,
            picked_tickets=picked,
            held_tickets=held,
            all_evaluated=evaluated,
            recommended_next_programs=rec_programs,
            dropped_count=0,
        )

    @classmethod
    def _recommend_signal_recovery_programs(
        cls,
        *,
        account: AccountSignalState,
        elig_map: Mapping[str, Mapping[str, Any]],
        stats_map: Mapping[str, Mapping[str, Any]],
        priv_set: Iterable[str],
        limit: int = 8,
    ) -> List[Dict[str, Any]]:
        """Ranks unlocked programs most likely to yield a fast +7 Triaged report to raise Signal."""
        priv = set(priv_set)
        candidates = set(elig_map.keys()) | priv | {
            k for k, v in stats_map.items() if int(v.get("positive", 0) or 0) > 0 and int(v.get("not_applicable", 0) or 0) == 0
        }
        ranked: List[Dict[str, Any]] = []
        for h in sorted(candidates):
            row = elig_map.get(h) or {}
            st = str(row.get("status") or "UNLOCKED").strip().upper()
            if st in ("BLOCKED_SIGNAL", "PAUSED", "NOT_FOUND"):
                continue
            sig_req_raw = row.get("signal_required")
            sig_req = float(sig_req_raw) if sig_req_raw is not None else -1.0
            verdict = cls.evaluate_program_eligibility(
                ProgramSignalSpec(handle=h, name=h, signal_required=sig_req),
                account,
            )
            if not verdict.eligible or (verdict.consumes_trial_report and account.needs_signal_lift):
                continue

            p_stat = stats_map.get(h) or {}
            pos = int(p_stat.get("positive", 0) or 0)
            na = int(p_stat.get("not_applicable", 0) or 0)
            inf = int(p_stat.get("informative", 0) or 0)
            tot = int(p_stat.get("total", 0) or 0)
            if na >= 2 and pos == 0:
                continue

            score = 50.0
            reasons: List[str] = []
            if h in priv or bool(row.get("is_private")):
                score += 25.0
                reasons.append("private_program")
            if pos >= 1 and na == 0:
                score += min(25.0, 8.0 * pos)
                reasons.append(f"proven_triage_history({pos})")
            if bool(row.get("is_vdp")) and (account.current_signal is None or account.current_signal < 1.0):
                score += 12.0
                reasons.append("vdp_low_competition")
            res_cnt = int(row.get("resolved_count") or 0)
            if 0 < res_cnt < 100:
                score += 10.0
                reasons.append(f"low_congestion(resolved={res_cnt})")
            elif res_cnt >= 1000:
                score -= 10.0
            if row.get("first_response_hours") is not None and float(row["first_response_hours"]) <= 48.0:
                score += 6.0
                reasons.append("fast_triage_sla")
            if tot > 0 and inf > 0 and pos == 0:
                score -= min(25.0, 5.0 * inf)

            ranked.append(
                {
                    "program_handle": h,
                    "recovery_program_score": round(score, 2),
                    "is_private": h in priv or bool(row.get("is_private")),
                    "is_vdp": bool(row.get("is_vdp")),
                    "offers_bounties": bool(row.get("offers_bounties", True)),
                    "signal_required": sig_req_raw,
                    "historical_positive": pos,
                    "historical_na": na,
                    "reasons": reasons,
                }
            )
        ranked.sort(key=lambda r: (r["recovery_program_score"], r["historical_positive"], r["program_handle"]), reverse=True)
        return ranked[: max(1, int(limit))]


_NON_ACTIONABLE_TICKET_STATES = frozenset(
    {
        "submitted",
        "triaged",
        "needs_more_info",
        "retesting",
        "resolved",
        "bounty_awarded",
        "duplicate",
        "informative",
        "not_applicable",
        "do_not_submit",
        "hardening_pr_only",
        "informative_prevented",
        "duplicate_risk_hold",
        "closed",
    }
)

_SIGNAL_RISK_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "local_config_or_env_trust_boundary",
        re.compile(
            r"\b(?:anthropic_base_url|local\s+user\s+setting|local\s+config\s+file|"
            r"localhost[- ]only|127\.0\.0\.1[- ]only|dev[- ]server\s+only|requires\s+local\s+user\s+access)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "trusted_client_or_as_designed",
        re.compile(
            r"\b(?:trusted\s+client|trusted\s+data\s*store|working\s+as\s+designed|documented\s+as\s+designed|druby)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "dos_or_resource_exhaustion",
        re.compile(
            r"\b(?:ddos|denial[- ]of[- ]service|redos|unamplified\s+dos|slowloris|"
            r"cpu\s+exhaustion|memory\s+exhaustion|application[- ]layer\s+dos)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "bundled_gem_or_deprecated_asset",
        re.compile(
            r"\b(?:bundled\s+gem|default\s+gem|deprecated\s+asset|end[- ]of[- ]life)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "non_qualifying_low_signal",
        re.compile(
            r"\b(?:missing\s+(?:http\s+)?security\s+headers?|clickjacking|self[- ]xss|"
            r"login\s+csrf|logout\s+csrf|missing\s+(?:spf|dkim|dmarc)|banner\s+disclosure|best[- ]practice\s+only)\b",
            re.IGNORECASE,
        ),
    ),
)

_OEM_HARDWARE_PROGRAMS = frozenset({"oppo_bbp", "oppo", "qualcomm", "mediatek", "samsung_mobile", "xiaomi", "oneplus", "vivo", "realme"})
_OEM_DEVICE_LOG_RX = re.compile(r"\b(?:dmesg|kmsg|tombstone|kasan|adb\s+shell|adb\s+logcat|physical\s+device)\b", re.IGNORECASE)


def _detect_signal_risk_flags(ticket: Mapping[str, Any], *, prog_handle: str = "") -> List[str]:
    """Detects high-Informative / high-N/A risk signatures learned from HackerOne closures."""
    blob = " ".join(
        str(ticket.get(k) or "")
        for k in ("title", "vulnerability_information", "impact", "notes", "asset_identifier", "file_path")
    )
    flags: List[str] = []
    for code, rx in _SIGNAL_RISK_PATTERNS:
        if rx.search(blob):
            flags.append(code)
    p_norm = (prog_handle or str(ticket.get("program_handle") or ticket.get("program") or "")).strip().lower()
    if p_norm in _OEM_HARDWARE_PROGRAMS and not _OEM_DEVICE_LOG_RX.search(blob):
        flags.append("oem_hardware_missing_device_logs")
    return flags


@dataclass
class SignalRecoveryPick:
    """Single evaluated ticket in a Signal-recovery plan (either picked or held with reasons)."""

    draft_id: str
    title: str
    program_handle: str
    severity_rating: str
    state: str
    decision: str  # PICK_TO_RAISE_SIGNAL | PICK_STANDARD | HOLD_PROTECT_SIGNAL | HOLD_SLOT_CAP
    signal_protection_passed: bool
    p_valid: float
    p_duplicate: float
    p_informative: float
    p_na: float
    expected_signal_delta: float
    projected_new_signal: float
    projected_signal_lift: float
    triage_best_lift: float
    worst_case_na_drop: float
    recovery_priority_score: float
    is_private_program: bool = False
    runtime_poe_verified: bool = False
    recovery_rank: int = 0
    boost_reasons: List[str] = field(default_factory=list)
    hold_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SignalRecoveryPlan:
    """Complete lossless ticket-picking plan for Signal recovery or normal Signal-aware operation."""

    recovery_active: bool
    trigger_reasons: List[str]
    account_state: Dict[str, Any]
    current_signal: Optional[float]
    previous_signal: Optional[float]
    peak_signal: Optional[float]
    target_signal: float
    reports_needed_for_target: int
    picked_tickets: List[SignalRecoveryPick] = field(default_factory=list)
    held_tickets: List[SignalRecoveryPick] = field(default_factory=list)
    all_evaluated: List[SignalRecoveryPick] = field(default_factory=list)
    recommended_next_programs: List[Dict[str, Any]] = field(default_factory=list)
    dropped_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "recovery_active": self.recovery_active,
            "trigger_reasons": list(self.trigger_reasons),
            "account_state": dict(self.account_state),
            "current_signal": self.current_signal,
            "previous_signal": self.previous_signal,
            "peak_signal": self.peak_signal,
            "target_signal": self.target_signal,
            "reports_needed_for_target": self.reports_needed_for_target,
            "picked_count": len(self.picked_tickets),
            "held_count": len(self.held_tickets),
            "total_evaluated": len(self.all_evaluated),
            "dropped_count": self.dropped_count,
            "picked_tickets": [p.to_dict() for p in self.picked_tickets],
            "held_tickets": [h.to_dict() for h in self.held_tickets],
            "recommended_next_programs": list(self.recommended_next_programs),
        }


__all__ = [
    "H1_REPUTATION_WEIGHTS",
    "SIGNAL_THRESHOLDS",
    "AccountSignalState",
    "CandidateSignalImpact",
    "ProgramEligibilityVerdict",
    "ProgramSignalSpec",
    "SignalOptimizer",
    "SignalRecoveryPick",
    "SignalRecoveryPlan",
]
