"""
RFCHunt Stochastic Control, Bayesian Bounty Economics & Passive HAR Information-Theory
(`engine/quant_bounty_economics.py`).
======================================================================================

Pure-Python quantitative optimization and passive information-theoretic discovery module
designed to maximize legitimate HackerOne cash payout E[$] while protecting rolling Signal
strictly within platform Rules of Engagement (zero auto-submission, zero active remote
scanning, lossless accounting).

Core Mathematical Components:
  1. **Hierarchical Bayesian Dirichlet-Multinomial Outcome Model (`BayesianOutcomeModel`)**:
     Combines evidence-tier priors (PoE 1..4, Z3 witness, Physics corroboration, private
     vs. public scope) with empirical per-program observations from `gmail_h1_rl_state.json`.
  2. **Bellman / Constrained-Kelly Signal-Barrier Controller (`evaluate_submission_control`)**:
     Computes exact HackerOne rolling Signal transitions (+7 Triaged, 0 neutral Duplicate,
     0/+1 denom Informative, -5/+1 denom N/A), exact tail Conditional Value-at-Risk
     CVaR_0.95(Delta Signal), Kelly-bounded stake, and Bellman Value of Information
     VoI(PoE L -> L+1) advising `UPGRADE_POC_BEFORE_SUBMIT` vs `SUBMIT_PRIORITY` vs
     `HOLD_SIGNAL_BARRIER`.
  3. **Passive HAR Information-Theoretic Analyzer (`analyze_har_information_theory`)**:
     100% offline analysis over HAR 1.2 captures (compliant even with strict anti-scanner
     private programs like `kucoin_bbp`):
       - Shannon & Renyi min-entropy token predictability (`HAR-INFO-WEAK-TOKEN-ENTROPY`)
       - Sibling API auth-header Dirichlet dislocation (`HAR-INFO-SIBLING-UNAUTH-ENDPOINT`)
       - Cross-entity PII / object-ID exposure anomaly (`HAR-INFO-CROSS-OBJECT-EXPOSURE`)
  4. **Daily Quant Opportunity Brief (`build_quant_opportunity_brief`)**:
     Produces ranked dual-track priorities (24/7 Automated OSS Code + High-EV Manual Private
     HAR captures) written to `QUANT_OPPORTUNITY_BRIEF.md` and `quant_opportunity_brief.json`.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
import json
import math
from pathlib import Path
import re
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qsl, urlparse

from engine.program_eligibility_db import (
    ProgramEligibilityDB,
    load_gmail_h1_rl_state,
    resolve_eligibility_db_path,
)
from engine.queue_replenisher import (
    compute_hawkes_competing_risks_win_prob,
    rank_programs_for_replenishment,
)

# Exact HackerOne rolling Signal point weights and denominator increments
H1_OUTCOME_POINTS: dict[str, float] = {
    "triaged": 7.0,
    "duplicate": 0.0,
    "informative": 0.0,
    "not_applicable": -5.0,
}
H1_OUTCOME_DENOM_DELTA: dict[str, float] = {
    "triaged": 1.0,
    "duplicate": 0.0,  # Duplicates are Signal-neutral on HackerOne
    "informative": 1.0,
    "not_applicable": 1.0,
}

_SEV_BOUNTY_FRACTION: dict[str, float] = {
    "critical": 0.85,
    "high": 0.35,
    "medium": 0.12,
    "low": 0.03,
    "info": 0.0,
    "none": 0.0,
}

_SECURITY_TOKEN_NAME_RE = re.compile(
    r"(?:session|sess|sid|csrf|xsrf|nonce|state|reset|invite|verify|verification|auth|token|jwt|apikey|api_key|otp|recovery)",
    re.IGNORECASE,
)
_PUBLIC_API_PATH_RE = re.compile(
    r"/(?:health|healthz|ready|ping|status|version|public|login|signin|signup|register|logout|oauth|jwks|well-known|metrics|docs|openapi|swagger|config|locale|i18n|ping)(?:/|$)",
    re.IGNORECASE,
)
_SENSITIVE_PII_FIELDS: frozenset[str] = frozenset(
    {
        "email", "phone", "phone_number", "mobile", "ssn", "social_security",
        "tax_id", "tin", "iban", "bank_account", "routing_number", "credit_card",
        "card_number", "api_key", "apikey", "secret", "secret_key", "private_key",
        "password_hash", "balance", "wallet_balance", "access_token", "refresh_token",
    }
)
_ENTITY_ID_FIELDS: frozenset[str] = frozenset(
    {"user_id", "userid", "account_id", "accountid", "customer_id", "member_id", "uid", "owner_id"}
)
_PLACEHOLDER_TOKEN_RE = re.compile(
    r"^(?:true|false|null|none|undefined|test|dummy|example|placeholder|default|anonymous|guest|0+|1+)$",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _redact_preview(val: str) -> str:
    s = str(val or "")
    if len(s) <= 6:
        return "[REDACTED]"
    return f"{s[:3]}...[REDACTED:len={len(s)}]"


@dataclass(frozen=True)
class BayesianOutcomePosterior:
    """Dirichlet-Multinomial posterior over HackerOne triage outcomes."""

    p_triaged: float
    p_duplicate: float
    p_informative: float
    p_not_applicable: float
    effective_sample_size: float
    triage_ci90_low: float
    triage_ci90_high: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BayesianOutcomeModel:
    """
    Hierarchical Empirical-Bayes Dirichlet-Multinomial predictor for HackerOne report
    outcomes `(triaged, duplicate, informative, not_applicable)`.
    """

    @staticmethod
    def estimate_posterior(
        *,
        poe_level: int = 2,
        is_private: bool = False,
        is_vdp: bool = False,
        physics_corroborated: bool = False,
        z3_verified: bool = False,
        stride_boundary_crossed: bool = True,
        program_stats: Mapping[str, Any] | None = None,
        prior_strength: float = 10.0,
    ) -> BayesianOutcomePosterior:
        lvl = max(1, min(4, int(poe_level or 1)))
        # Base outcome probability template by PoE level
        if not stride_boundary_crossed:
            base = (0.04, 0.06, 0.40, 0.50)
        elif lvl >= 3:
            base = (0.76, 0.14, 0.08, 0.02)
        elif lvl == 2:
            base = (0.50, 0.22, 0.22, 0.06)
        else:
            base = (0.14, 0.24, 0.44, 0.18)

        p_t, p_d, p_i, p_na = base
        if is_private:
            # Private scopes exhibit dramatically lower duplicate collision rates
            moved = p_d * 0.65
            p_d -= moved
            p_t += moved * 0.85
            p_i += moved * 0.15
        elif is_vdp:
            moved = p_d * 0.35
            p_d -= moved
            p_t += moved * 0.80
            p_i += moved * 0.20

        if physics_corroborated:
            # Non-signature topological/Ising bugs collide far less often than regex alerts
            moved_d = p_d * 0.25
            p_d -= moved_d
            p_t += moved_d * 0.85
            p_i += moved_d * 0.15

        if z3_verified:
            moved_i = p_i * 0.25
            p_i -= moved_i
            p_t += moved_i * 0.80
            p_na = max(0.005, p_na * 0.75)

        tot_b = p_t + p_d + p_i + p_na
        alpha_0 = [prior_strength * (x / tot_b) for x in (p_t, p_d, p_i, p_na)]

        # Update with empirical per-program counts from Gmail/H1 RL ledger (capped weight to prevent overfit)
        obs = [0.0, 0.0, 0.0, 0.0]
        if isinstance(program_stats, Mapping):
            raw_tot = max(
                0,
                int(program_stats.get("positive", 0) or 0)
                + int(program_stats.get("duplicate", 0) or 0)
                + int(program_stats.get("informative", 0) or 0)
                + int(program_stats.get("not_applicable", 0) or 0),
            )
            scale = min(1.0, 12.0 / max(1.0, float(raw_tot)))
            obs = [
                float(program_stats.get("positive", 0) or 0) * scale,
                float(program_stats.get("duplicate", 0) or 0) * scale,
                float(program_stats.get("informative", 0) or 0) * scale,
                float(program_stats.get("not_applicable", 0) or 0) * scale,
            ]

        post = [alpha_0[k] + obs[k] for k in range(4)]
        n_eff = sum(post)
        probs = [x / max(1e-9, n_eff) for x in post]

        # Normal approximation to Beta(post[0], n_eff - post[0]) 90% credible interval
        mean_t = probs[0]
        var_t = (mean_t * (1.0 - mean_t)) / (n_eff + 1.0)
        half_w = 1.645 * math.sqrt(max(0.0, var_t))

        return BayesianOutcomePosterior(
            p_triaged=round(probs[0], 4),
            p_duplicate=round(probs[1], 4),
            p_informative=round(probs[2], 4),
            p_not_applicable=round(probs[3], 4),
            effective_sample_size=round(n_eff, 2),
            triage_ci90_low=round(max(0.0, mean_t - half_w), 4),
            triage_ci90_high=round(min(1.0, mean_t + half_w), 4),
        )


def compute_exact_signal_cvar(
    posterior: BayesianOutcomePosterior,
    *,
    current_signal: float,
    closed_reports_count: int,
    alpha_tail: float = 0.05,
) -> tuple[float, float, dict[str, float]]:
    """
    Computes exact expected Signal change E[Delta S] and exact tail Conditional Value-at-Risk
    CVaR_{1 - alpha_tail}(Delta S) over the 4-outcome discrete HackerOne distribution.
    """
    d_t = max(3.0, float(closed_reports_count or 10))
    s_t = float(current_signal)
    n_t = s_t * d_t

    outcomes: list[tuple[str, float, float]] = []
    prob_map = {
        "triaged": posterior.p_triaged,
        "duplicate": posterior.p_duplicate,
        "informative": posterior.p_informative,
        "not_applicable": posterior.p_not_applicable,
    }
    deltas: dict[str, float] = {}
    for name, prob in prob_map.items():
        dd = H1_OUTCOME_DENOM_DELTA[name]
        dp = H1_OUTCOME_POINTS[name]
        new_sig = (n_t + dp) / (d_t + dd) if dd > 0 else s_t
        delta_s = new_sig - s_t
        deltas[name] = round(delta_s, 5)
        outcomes.append((name, max(0.0, float(prob)), delta_s))

    expected_delta = sum(p * ds for _, p, ds in outcomes)

    # Exact discrete CVaR at worst alpha_tail mass (sorted ascending by delta_s)
    outcomes.sort(key=lambda item: item[2])
    rem = max(1e-6, min(1.0, float(alpha_tail)))
    tail_weighted = 0.0
    mass_accum = 0.0
    for _name, p, ds in outcomes:
        take = min(p, rem)
        if take > 0:
            tail_weighted += take * ds
            mass_accum += take
            rem -= take
        if rem <= 1e-12:
            break
    cvar = tail_weighted / max(1e-9, mass_accum)
    return round(expected_delta, 5), round(cvar, 5), deltas


@dataclass(frozen=True)
class SubmissionControlDecision:
    """Bellman/Kelly Signal-Barrier control verdict for a candidate draft."""

    draft_id: str
    program_handle: str
    action: str  # SUBMIT_PRIORITY | UPGRADE_POC_BEFORE_SUBMIT | HOLD_SIGNAL_BARRIER | ROUTE_HARDENING_PR
    recovery_mode_active: bool
    signal_barrier_passed: bool
    expected_cash_usd: float
    expected_signal_delta: float
    cvar_95_signal_delta: float
    cvar_floor: float
    voi_upgrade_poe_utility: float
    kelly_fraction: float
    posterior: dict[str, Any]
    outcome_signal_deltas: dict[str, float]
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_submission_control(
    *,
    draft_id: str,
    program_handle: str,
    severity_rating: str = "high",
    poe_level: int = 2,
    bounty_max_usd: float = 0.0,
    is_private: bool = False,
    is_vdp: bool = False,
    physics_corroborated: bool = False,
    z3_verified: bool = False,
    stride_boundary_crossed: bool = True,
    current_signal: float = 0.33,
    closed_reports_count: int = 58,
    signal_dropped: bool = False,
    program_stats: Mapping[str, Any] | None = None,
    cvar_floor_recovery: float = 0.06,
) -> SubmissionControlDecision:
    """
    Evaluates a candidate draft using Bellman Value-of-Information (VoI) + Kelly sizing
    + hard CVaR_0.95 Signal-Barrier protection.

    Invariant (mirrored in `formal/lean4/QuantEconomicsInvariants.lean`):
      When `recovery_mode_active` is True and `signal_barrier_passed` is False,
      the returned action is NEVER `SUBMIT_PRIORITY`.
    """
    recovery_active = (float(current_signal) < 1.0) or bool(signal_dropped)
    sev_low = str(severity_rating or "medium").strip().lower()
    expected_payout_if_valid = (
        0.0
        if is_vdp or float(bounty_max_usd or 0.0) <= 0.0
        else float(bounty_max_usd) * _SEV_BOUNTY_FRACTION.get(sev_low, 0.12)
    )

    post_now = BayesianOutcomeModel.estimate_posterior(
        poe_level=poe_level,
        is_private=is_private,
        is_vdp=is_vdp,
        physics_corroborated=physics_corroborated,
        z3_verified=z3_verified,
        stride_boundary_crossed=stride_boundary_crossed,
        program_stats=program_stats,
    )
    e_sig_now, cvar_now, deltas_now = compute_exact_signal_cvar(
        post_now,
        current_signal=current_signal,
        closed_reports_count=closed_reports_count,
    )
    e_cash_now = round(post_now.p_triaged * expected_payout_if_valid, 2)

    # Risk-adjusted utility function (Signal shadow price jumps sharply when Signal < 1.0)
    sig_shadow_usd = 4500.0 if recovery_active else 1200.0
    cvar_penalty_usd = 6000.0 if recovery_active else 1500.0

    def _utility(e_cash: float, e_sig: float, cvar_s: float) -> float:
        return e_cash + sig_shadow_usd * e_sig + cvar_penalty_usd * min(0.0, cvar_s)

    u_now = _utility(e_cash_now, e_sig_now, cvar_now)

    # Bellman Value of Information for upgrading PoE Level L -> min(3, L + 1)
    voi_upgrade = 0.0
    if int(poe_level or 1) < 3 and stride_boundary_crossed:
        post_up = BayesianOutcomeModel.estimate_posterior(
            poe_level=min(3, int(poe_level or 1) + 1),
            is_private=is_private,
            is_vdp=is_vdp,
            physics_corroborated=physics_corroborated,
            z3_verified=z3_verified,
            stride_boundary_crossed=stride_boundary_crossed,
            program_stats=program_stats,
        )
        e_sig_up, cvar_up, _ = compute_exact_signal_cvar(
            post_up,
            current_signal=current_signal,
            closed_reports_count=closed_reports_count,
        )
        e_cash_up = post_up.p_triaged * expected_payout_if_valid
        upgrade_effort_cost = 65.0  # ~20 min researcher PoC verification opportunity cost
        voi_upgrade = round(_utility(e_cash_up, e_sig_up, cvar_up) - u_now - upgrade_effort_cost, 2)

    # Kelly-bounded slot allocation fraction (f* = edge / variance proxy, clamped [0, 0.5])
    upside = max(0.01, deltas_now["triaged"])
    downside = max(0.01, abs(deltas_now["not_applicable"]))
    odds_b = upside / downside
    p_loss = post_now.p_informative + post_now.p_not_applicable
    raw_kelly = (post_now.p_triaged * odds_b - p_loss) / max(1e-6, odds_b)
    kelly_f = round(max(0.0, min(0.5, 0.5 * raw_kelly)), 4)  # Half-Kelly for tail safety

    eff_cvar_floor = float(cvar_floor_recovery) if recovery_active else 0.14
    barrier_passed = (
        bool(stride_boundary_crossed)
        and (cvar_now >= -eff_cvar_floor)
        and (post_now.p_not_applicable <= (0.10 if recovery_active else 0.18))
        and (e_sig_now > (0.0 if recovery_active else -0.02))
    )

    if not stride_boundary_crossed:
        action = "ROUTE_HARDENING_PR"
        rationale = "No trust boundary crossed; route to public GitHub hardening PR instead of HackerOne."
    elif recovery_active and not barrier_passed:
        if int(poe_level or 1) < 3 and voi_upgrade > 0.0:
            action = "UPGRADE_POC_BEFORE_SUBMIT"
            rationale = (
                f"Signal Recovery barrier triggered (CVaR_95={cvar_now:+.4f} < -{eff_cvar_floor:.2f} or "
                f"p_NA={post_now.p_not_applicable:.2f}); upgrading PoE {poe_level}->3 adds VoI=+${voi_upgrade:.2f}."
            )
        else:
            action = "HOLD_SIGNAL_BARRIER"
            rationale = (
                f"Held by Signal CVaR barrier (CVaR_95={cvar_now:+.4f}, E[dS]={e_sig_now:+.4f}, "
                f"p_NA={post_now.p_not_applicable:.2f}) to protect Signal={current_signal:.2f}."
            )
    elif int(poe_level or 1) < 3 and voi_upgrade > 120.0:
        action = "UPGRADE_POC_BEFORE_SUBMIT"
        rationale = f"Upgrading PoE {poe_level}->3 yields strong positive Bellman VoI (+${voi_upgrade:.2f})."
    elif barrier_passed:
        action = "SUBMIT_PRIORITY"
        rationale = (
            f"Passes Signal CVaR barrier (CVaR_95={cvar_now:+.4f}, E[dS]={e_sig_now:+.4f}, "
            f"E[$]=${e_cash_now:.2f}, half-Kelly={kelly_f:.2f}). Ready for manual HITL review."
        )
    else:
        action = "HOLD_SIGNAL_BARRIER"
        rationale = f"Negative risk-adjusted utility (CVaR_95={cvar_now:+.4f}, E[dS]={e_sig_now:+.4f})."

    return SubmissionControlDecision(
        draft_id=draft_id,
        program_handle=program_handle,
        action=action,
        recovery_mode_active=recovery_active,
        signal_barrier_passed=barrier_passed,
        expected_cash_usd=e_cash_now,
        expected_signal_delta=e_sig_now,
        cvar_95_signal_delta=cvar_now,
        cvar_floor=eff_cvar_floor,
        voi_upgrade_poe_utility=voi_upgrade,
        kelly_fraction=kelly_f,
        posterior=post_now.to_dict(),
        outcome_signal_deltas=deltas_now,
        rationale=rationale,
    )


# ---------------------------------------------------------------------------
# Passive HAR Information-Theoretic Analyzer (100% Offline, RoE-Compliant)
# ---------------------------------------------------------------------------

def compute_string_entropy_metrics(token: str) -> dict[str, float]:
    """Computes Shannon entropy (bits/char, total bits) and Renyi min-entropy."""
    s = str(token or "")
    n = len(s)
    if n == 0:
        return {"length": 0, "shannon_bpc": 0.0, "shannon_total_bits": 0.0, "min_entropy_bits": 0.0}
    counts = Counter(s)
    h_bpc = -sum((c / n) * math.log2(c / n) for c in counts.values())
    max_p = max(counts.values()) / n
    h_min_bpc = -math.log2(max(1e-12, max_p))
    return {
        "length": float(n),
        "shannon_bpc": round(h_bpc, 4),
        "shannon_total_bits": round(h_bpc * n, 2),
        "min_entropy_bits": round(h_min_bpc * n, 2),
    }


def _header_map(headers: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    if not isinstance(headers, list):
        return out
    for h in headers:
        if not isinstance(h, Mapping):
            continue
        k = str(h.get("name") or "").strip().lower()
        v = str(h.get("value") or "")
        if k:
            out.setdefault(k, []).append(v)
    return out


def _api_prefix(path: str) -> str:
    segs = [s for s in str(path or "/").split("/") if s]
    if len(segs) >= 2 and segs[0].lower() in ("api", "v1", "v2", "v3", "rest", "graphql"):
        return "/" + "/".join(segs[:2]).lower()
    if segs:
        return "/" + segs[0].lower()
    return "/"


def _collect_json_pii_and_ids(obj: Any, *, max_nodes: int = 300) -> tuple[set[str], set[str], list[tuple[str, str]]]:
    """Walks a parsed JSON response safely collecting sensitive PII keys, entity IDs, and security tokens."""
    pii_keys: set[str] = set()
    entity_ids: set[str] = set()
    tokens: list[tuple[str, str]] = []
    stack: list[Any] = [obj]
    visited = 0

    while stack and visited < max_nodes:
        cur = stack.pop()
        visited += 1
        if isinstance(cur, Mapping):
            for k, v in cur.items():
                kl = str(k).strip().lower()
                if isinstance(v, (dict, list)):
                    stack.append(v)
                elif v is not None:
                    sv = str(v).strip()
                    if not sv or _PLACEHOLDER_TOKEN_RE.match(sv):
                        continue
                    if kl in _SENSITIVE_PII_FIELDS:
                        pii_keys.add(kl)
                    if kl in _ENTITY_ID_FIELDS and len(sv) <= 64:
                        entity_ids.add(f"{kl}={sv}")
                    if _SECURITY_TOKEN_NAME_RE.search(kl) and len(sv) >= 6:
                        tokens.append((kl, sv))
        elif isinstance(cur, list):
            for item in cur[:25]:
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return pii_keys, entity_ids, tokens


def analyze_har_information_theory(
    entries: Sequence[Mapping[str, Any]],
    *,
    source_label: str = "capture.har",
) -> list[dict[str, Any]]:
    """
    100% passive offline information-theoretic security analyzer for HAR 1.2 entries:
      1. `HAR-INFO-WEAK-TOKEN-ENTROPY`: detects predictable / low-entropy session, CSRF,
         reset, invite, or nonce tokens in cookies, URLs, or JSON payloads.
      2. `HAR-INFO-SIBLING-UNAUTH-ENDPOINT`: Graph Laplacian Dirichlet auth-dislocation
         across sibling JSON API endpoints under the same `(host, prefix)`.
      3. `HAR-INFO-CROSS-OBJECT-EXPOSURE`: detects responses returning multiple distinct
         user/account entity IDs alongside sensitive PII/financial fields (BOLA/IDOR lead).
    """
    findings: list[dict[str, Any]] = []
    seen_dedup: set[tuple[str, str, str]] = set()
    endpoint_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for idx, entry in enumerate(entries[:500]):
        if not isinstance(entry, Mapping):
            continue
        req = entry.get("request") if isinstance(entry.get("request"), Mapping) else {}
        resp = entry.get("response") if isinstance(entry.get("response"), Mapping) else {}
        url = str(req.get("url") or "").strip()
        method = str(req.get("method") or "GET").upper()
        status = int(resp.get("status") or 0)
        if not url:
            continue

        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        req_h = _header_map(req.get("headers"))
        resp_h = _header_map(resp.get("headers"))

        has_auth = bool(
            req_h.get("authorization")
            or req_h.get("cookie")
            or req_h.get("x-api-key")
            or req_h.get("x-auth-token")
            or req_h.get("x-csrf-token")
        )

        # 1. Inspect tokens in query params & Set-Cookie headers
        candidate_tokens: list[tuple[str, str, str]] = []  # (origin, name, value)
        for qk, qv in parse_qsl(parsed.query, keep_blank_values=False):
            if _SECURITY_TOKEN_NAME_RE.search(qk) and len(qv) >= 4 and not _PLACEHOLDER_TOKEN_RE.match(qv):
                candidate_tokens.append(("query", qk, qv))
        for sc in resp_h.get("set-cookie") or []:
            first_pair = sc.split(";", 1)[0]
            if "=" in first_pair:
                ck, cv = first_pair.split("=", 1)
                ck_s, cv_s = ck.strip(), cv.strip().strip('"')
                if _SECURITY_TOKEN_NAME_RE.search(ck_s) and len(cv_s) >= 4 and not _PLACEHOLDER_TOKEN_RE.match(cv_s):
                    candidate_tokens.append(("set_cookie", ck_s, cv_s))

        # Parse JSON response body if present (bounded size for 8 GB RAM safety)
        content = resp.get("content") if isinstance(resp.get("content"), Mapping) else {}
        mime = str(content.get("mimeType") or "").lower()
        body_text = str(content.get("text") or "")
        is_json_ok = status == 200 and len(body_text) >= 20 and ("json" in mime or body_text.lstrip().startswith(("{", "[")))
        if is_json_ok and len(body_text) <= 250_000:
            try:
                parsed_json = json.loads(body_text)
            except (json.JSONDecodeError, ValueError):
                parsed_json = None
            if parsed_json is not None:
                pii_keys, entity_ids, body_tokens = _collect_json_pii_and_ids(parsed_json)
                for bk, bv in body_tokens[:10]:
                    candidate_tokens.append(("json_body", bk, bv))

                # 3. Cross-entity PII / Object-ID exposure anomaly (multiple distinct user/account IDs + PII)
                if len(entity_ids) >= 2 and len(pii_keys) >= 1 and not _PUBLIC_API_PATH_RE.search(path):
                    dk = ("HAR-INFO-CROSS-OBJECT-EXPOSURE", host, path)
                    if dk not in seen_dedup:
                        seen_dedup.add(dk)
                        findings.append(
                            {
                                "rule_id": "HAR-INFO-CROSS-OBJECT-EXPOSURE",
                                "scanner": "HarInfoTheoryAnalyzer",
                                "title": f"Multi-entity PII/sensitive fields exposed on `{method} {path}` ({len(entity_ids)} distinct IDs)",
                                "severity": "HIGH" if any(k in pii_keys for k in ("ssn", "tax_id", "api_key", "secret", "private_key", "balance", "iban")) else "MEDIUM",
                                "cwe": "CWE-639",
                                "url": f"{parsed.scheme}://{host}{path}",
                                "file_path": f"{source_label}#entry-{idx + 1}",
                                "line": idx + 1,
                                "method": method,
                                "description": (
                                    f"Passive HAR response analysis observed {len(entity_ids)} distinct entity identifiers "
                                    f"paired with sensitive fields {sorted(pii_keys)[:6]} on `{method} {host}{path}` "
                                    f"(auth_present={has_auth}). Review for BOLA/IDOR or excessive data exposure."
                                ),
                                "remediation": "Enforce object-level authorization scoped strictly to the authenticated subject and minimize returned PII fields.",
                                "evidence_lane": "DETERMINISTIC_STATIC",
                                "independent_oracles": ["har_info_theory"],
                                "poe_level": 2,
                                "metadata": {
                                    "info_theory_detector": "cross_object_exposure",
                                    "distinct_entity_id_count": len(entity_ids),
                                    "sensitive_field_names": sorted(pii_keys)[:10],
                                    "auth_header_present": has_auth,
                                },
                            }
                        )

        # Evaluate token entropy
        for origin, tname, tval in candidate_tokens:
            # Skip well-formed 3-part JWTs (check opaque session/csrf/reset/nonce tokens)
            if tval.count(".") == 2 and len(tval) >= 60:
                continue
            em = compute_string_entropy_metrics(tval)
            is_numeric_only = tval.isdigit()
            # High-precision predictability criteria: purely numeric/sequential tokens,
            # ultra-low per-char entropy (< 2.2 bits/char), or degenerate min-entropy (< 16 bits)
            weak_bits = em["shannon_bpc"] < 2.2 or em["min_entropy_bits"] < 16.0
            if is_numeric_only or weak_bits:
                dk = ("HAR-INFO-WEAK-TOKEN-ENTROPY", host, f"{origin}:{tname.lower()}")
                if dk not in seen_dedup:
                    seen_dedup.add(dk)
                    findings.append(
                        {
                            "rule_id": "HAR-INFO-WEAK-TOKEN-ENTROPY",
                            "scanner": "HarInfoTheoryAnalyzer",
                            "title": f"Low-entropy security token `{tname}` ({em['shannon_total_bits']} Shannon bits) in {origin}",
                            "severity": "HIGH" if (is_numeric_only or em["shannon_total_bits"] < 32.0) else "MEDIUM",
                            "cwe": "CWE-330",
                            "url": f"{parsed.scheme}://{host}{path}",
                            "file_path": f"{source_label}#entry-{idx + 1}",
                            "line": idx + 1,
                            "method": method,
                            "description": (
                                f"Security token `{tname}` observed in `{origin}` on `{host}{path}` "
                                f"(preview `{_redact_preview(tval)}`) exhibits low entropy: "
                                f"Shannon={em['shannon_total_bits']} bits ({em['shannon_bpc']} bits/char), "
                                f"Renyi min-entropy={em['min_entropy_bits']} bits, numeric_only={is_numeric_only}."
                            ),
                            "remediation": "Generate session, CSRF, reset, and invite tokens using a CSPRNG with at least 128 bits of entropy.",
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "independent_oracles": ["har_info_theory"],
                            "poe_level": 2,
                            "metadata": {
                                "info_theory_detector": "token_shannon_min_entropy",
                                "token_name": tname,
                                "token_origin": origin,
                                "numeric_only": is_numeric_only,
                                **em,
                            },
                        }
                    )

        # Record JSON API endpoint for sibling auth-header Dirichlet dislocation analysis
        if host and is_json_ok and not _PUBLIC_API_PATH_RE.search(path):
            pref = _api_prefix(path)
            endpoint_groups.setdefault((host, pref), []).append(
                {
                    "idx": idx + 1,
                    "method": method,
                    "scheme": parsed.scheme or "https",
                    "host": host,
                    "path": path,
                    "has_auth": has_auth,
                }
            )

    # 2. Cross-Endpoint Auth-Header Dirichlet Dislocation
    for (host, pref), eps in endpoint_groups.items():
        # Deduplicate by (method, path), preferring has_auth=True if observed authenticated elsewhere
        by_route: dict[tuple[str, str], dict[str, Any]] = {}
        for ep in eps:
            rk = (ep["method"], ep["path"])
            prev = by_route.get(rk)
            if prev is None or (ep["has_auth"] and not prev["has_auth"]):
                by_route[rk] = ep
        routes = list(by_route.values())
        if len(routes) < 3:
            continue
        f_vals = [1.0 if r["has_auth"] else 0.0 for r in routes]
        auth_cnt = int(sum(f_vals))
        if auth_cnt < 2 or (auth_cnt / len(routes)) < 0.70:
            continue
        for i, r in enumerate(routes):
            if f_vals[i] > 0.0:
                continue
            e_loc = sum((f_vals[j] - f_vals[i]) ** 2 for j in range(len(routes)) if j != i) / (len(routes) - 1)
            if e_loc >= 0.70:
                dk = ("HAR-INFO-SIBLING-UNAUTH-ENDPOINT", host, f"{r['method']}:{r['path']}")
                if dk not in seen_dedup:
                    seen_dedup.add(dk)
                    findings.append(
                        {
                            "rule_id": "HAR-INFO-SIBLING-UNAUTH-ENDPOINT",
                            "scanner": "HarInfoTheoryAnalyzer",
                            "title": f"Unauthenticated sibling JSON API `{r['method']} {r['path']}` (Dirichlet E_loc={e_loc:.2f})",
                            "severity": "HIGH" if r["method"] in ("POST", "PUT", "DELETE", "PATCH") else "MEDIUM",
                            "cwe": "CWE-306",
                            "url": f"{r['scheme']}://{host}{r['path']}",
                            "file_path": f"{source_label}#entry-{r['idx']}",
                            "line": r["idx"],
                            "method": r["method"],
                            "description": (
                                f"API route `{r['method']} {host}{r['path']}` returned `200 OK` JSON without "
                                f"Authorization/Cookie/API-Key headers while {auth_cnt}/{len(routes)} sibling endpoints "
                                f"under `{pref}` required authentication (Dirichlet dislocation E_loc={e_loc:.3f})."
                            ),
                            "remediation": "Verify whether this endpoint requires authentication middleware consistent with sibling API routes.",
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "independent_oracles": ["har_info_theory"],
                            "poe_level": 2,
                            "metadata": {
                                "info_theory_detector": "sibling_auth_dirichlet_dislocation",
                                "api_prefix": pref,
                                "dirichlet_local_energy": round(e_loc, 4),
                                "authenticated_siblings": auth_cnt,
                                "cluster_size": len(routes),
                            },
                        }
                    )

    return findings


# ---------------------------------------------------------------------------
# Daily Quant Opportunity Brief (Automated OSS + Private Manual HAR Tracks)
# ---------------------------------------------------------------------------

def build_quant_opportunity_brief(
    *,
    eligibility_db: ProgramEligibilityDB | None = None,
    db_path: str | Path | None = None,
    rl_state: Mapping[str, Any] | None = None,
    current_signal: float = 0.33,
    closed_reports_count: int = 58,
    signal_dropped: bool = False,
    private_program_handles: Sequence[str] = (),
    draft_controls: Sequence[SubmissionControlDecision | Mapping[str, Any]] = (),
    har_watch_dirs: Sequence[str] = (),
) -> dict[str, Any]:
    """
    Synthesizes the dual-track quantitative hunting brief combining:
      - Track A: Automated 24/7 OSS code programs ranked by Gittins/Hawkes Signal & EV.
      - Track B: High-EV Private Web/API manual `.har` capture targets (100% passive/RoE-safe).
      - Track C: Bellman/Kelly Signal-Barrier verdicts for active draft candidates.
    """
    db = eligibility_db if eligibility_db is not None else ProgramEligibilityDB(db_path=resolve_eligibility_db_path(db_path))
    eff_rl = rl_state if rl_state is not None else load_gmail_h1_rl_state()
    priv_set = {str(h).strip().lower() for h in private_program_handles if str(h).strip()}
    recovery_active = (float(current_signal) < 1.0) or bool(signal_dropped)

    # Exact reports needed to cross Signal = 1.0 assuming +7 Triaged per report
    d_t = max(3.0, float(closed_reports_count or 10))
    n_t = float(current_signal) * d_t
    if current_signal >= 1.0:
        reports_to_1 = 0
    else:
        # (n_t + 7k) / (d_t + k) >= 1.0  =>  6k >= d_t - n_t
        reports_to_1 = max(1, math.ceil((d_t - n_t) / 6.0))

    # Track A: Automated OSS Code Scopes
    oss_alloc = rank_programs_for_replenishment(
        eligibility_db=db,
        signal_score=current_signal,
        signal_dropped=signal_dropped,
        rl_state=eff_rl,
    )
    track_a = [p.to_dict() for p in oss_alloc[:8]]

    # Track B: Unlocked Private / Web-Only Programs (Passive HAR Capture Track)
    track_b: list[dict[str, Any]] = []
    for rec in db.list_all():
        h = str(rec.handle or "").strip().lower()
        if str(rec.status or "").upper() != "UNLOCKED":
            continue
        is_priv = h in priv_set or "private" in str(rec.notes or "").lower()
        has_oss = bool(rec.in_scope_repos)
        if not is_priv and has_oss:
            continue
        if not is_priv and not rec.offers_bounties:
            continue

        b_max = max(0, int(rec.bounty_max_usd or 0))
        hw = compute_hawkes_competing_risks_win_prob(
            stars=0,
            watchers=0,
            age_hours=12.0,
            is_private=is_priv,
            is_vdp=bool(rec.is_vdp),
        )
        # Expected hourly return proxy for a 20-minute manual authenticated browser HAR capture
        eff_bounty = (b_max * 0.22) if b_max > 0 else (350.0 if recovery_active else 100.0)
        ev_per_session = round(hw["p_win"] * 0.25 * eff_bounty, 2)
        track_b.append(
            {
                "program_handle": h,
                "is_private": is_priv,
                "offers_bounties": bool(rec.offers_bounties),
                "bounty_max_usd": b_max,
                "automated_scanning_prohibited": bool(getattr(rec, "roe_automated_prohibited", False)),
                "p_win_low_competition": hw["p_win"],
                "expected_value_per_har_session_usd": ev_per_session,
                "compliant_workflow": (
                    "Manual browser navigation ONLY -> Save HAR -> drop in reports/har/ "
                    "(passive Stage 3B HarInfoTheory + REA analysis, zero automated web probes)."
                ),
            }
        )
    track_b.sort(
        key=lambda r: (r["is_private"], r["expected_value_per_har_session_usd"], r["bounty_max_usd"], r["program_handle"]),
        reverse=True,
    )

    controls_list = [
        c.to_dict() if isinstance(c, SubmissionControlDecision) else dict(c)
        for c in draft_controls
    ]

    return {
        "schema": "rfchunt.quant_opportunity_brief.v1",
        "generated_utc": _utc_now_iso(),
        "signal_state": {
            "current_signal": round(float(current_signal), 3),
            "closed_reports_count": int(closed_reports_count),
            "recovery_mode_active": recovery_active,
            "triaged_reports_to_unlock_signal_1": reports_to_1,
        },
        "track_a_automated_oss": track_a,
        "track_b_private_har_manual": track_b[:10],
        "track_c_draft_controls": controls_list,
        "har_watch_dirs": list(har_watch_dirs),
    }


def render_quant_opportunity_brief_markdown(brief: Mapping[str, Any]) -> str:
    """Renders `QUANT_OPPORTUNITY_BRIEF.md` for rapid human decision-making."""
    sig = brief.get("signal_state") or {}
    lines = [
        f"# RFCHunt Quant Opportunity Brief ({brief.get('generated_utc', '')})",
        "",
        f"- **Current Signal**: `{sig.get('current_signal')}` (Recovery Mode: `{'ACTIVE' if sig.get('recovery_mode_active') else 'NORMAL'}`)",
        f"- **Exact Triaged Reports to Unlock Signal >= 1.0**: `{sig.get('triaged_reports_to_unlock_signal_1')}`",
        "- **RoE Guarantee**: `zero_auto_submit=True`, `passive_har_only_for_private_web=True`",
        "",
        "## Track A — Automated 24/7 OSS Code Priorities (Hawkes + Gittins)",
    ]
    track_a = list(brief.get("track_a_automated_oss") or [])
    if track_a:
        for p in track_a:
            tier = f"Paid max \\${p.get('bounty_max_usd', 0)}" if p.get("offers_bounties") else "VDP (+7 Signal)"
            lines.append(
                f"- **`{p['handle']}`** | Gittins=`{p['gittins_score']}` | {tier} "
                f"| hist_triaged=`{p.get('historical_positive', 0)}` | reasons=`{', '.join(p.get('reasons') or ()) or 'baseline'}`"
            )
    else:
        lines.append("- *(No unlocked OSS source programs indexed yet.)*")

    lines.extend(["", "## Track B — High-EV Private / Web Programs (100% Passive Manual HAR Track)"])
    har_dirs = list(brief.get("har_watch_dirs") or [])
    if har_dirs:
        lines.append(f"> Drop browser-exported `.har` files into: `{', '.join(har_dirs)}`")
        lines.append("")
    track_b = list(brief.get("track_b_private_har_manual") or [])
    if track_b:
        for b in track_b:
            priv_tag = "PRIVATE" if b.get("is_private") else "PUBLIC"
            bmax = b.get("bounty_max_usd", 0)
            lines.append(
                f"- **[{priv_tag}] `{b['program_handle']}`** | max=\\${bmax} "
                f"| P_win=`{b['p_win_low_competition']}` | EV/HAR-session=\\${b['expected_value_per_har_session_usd']}"
            )
    else:
        lines.append("- *(No private/web HAR programs indexed yet.)*")

    lines.extend(["", "## Track C — Bellman / Kelly Signal-Barrier Draft Verdicts"])
    ctrls = list(brief.get("track_c_draft_controls") or [])
    if ctrls:
        for c in ctrls:
            lines.append(
                f"- **`{c.get('draft_id')}` (`{c.get('program_handle')}`)** -> **`{c.get('action')}`** "
                f"| E[\\$]=\\${c.get('expected_cash_usd', 0)} | E[dS]=`{c.get('expected_signal_delta', 0):+.4f}` "
                f"| CVaR_95=`{c.get('cvar_95_signal_delta', 0):+.4f}` | VoI_PoE=`{c.get('voi_upgrade_poe_utility', 0):+.2f}`"
            )
    else:
        lines.append("- *(No candidate drafts evaluated in this cycle.)*")

    return "\n".join(lines) + "\n"


__all__ = [
    "BayesianOutcomeModel",
    "BayesianOutcomePosterior",
    "H1_OUTCOME_DENOM_DELTA",
    "H1_OUTCOME_POINTS",
    "SubmissionControlDecision",
    "analyze_har_information_theory",
    "build_quant_opportunity_brief",
    "compute_exact_signal_cvar",
    "compute_string_entropy_metrics",
    "evaluate_submission_control",
    "render_quant_opportunity_brief_markdown",
]
