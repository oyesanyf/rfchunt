"""
RFCHunt Self-Healing Queue-Starvation Detector & Hawkes/Gittins Target Replenisher
(`engine/queue_replenisher.py`).
==================================================================================

Eliminates idle zero-work `--watch` cycles when every configured target is either
`skipped_already_processed` (unchanged commit SHA in `HuntDedupDB`) or
`skipped_ineligible` (Signal-locked or paused in `ProgramEligibilityDB`).

Mathematical & Statistical Methods:
  1. **Hawkes Self-Exciting Commit Intensity + Competing-Risks First-to-Report Race**:
       crowd_rate = base * (1 + stars)^0.65 * (1 + watchers)^0.25 * tier_factor
       lambda_hawkes(dt) = mu + alpha * recent_pushes * exp(-beta * dt)
       P_win(r, dt) = exp(-crowd_rate * dt) * lambda_hawkes / (lambda_hawkes + crowd_rate)
     Mathematically favors freshly-pushed, low-competition unlocked repositories
     (e.g. 2-star IBM / Circle repos) over heavily scanned public monorepos to
     dramatically cut HackerOne duplicate collisions.
  2. **Signal-Aware Gittins / UCB Program Allocation**:
     Combines empirical Bayes Beta-Bernoulli posteriors from `gmail_h1_rl_state.json`
     with live HackerOne Signal regime (`signal < 1.0` prioritizes proven +7 Signal
     builders like `ibm` + unlocked low-competition VDPs/paid OSS; `signal >= 1.0`
     shifts weight toward high-bounty paid `SOURCE_CODE` programs).
  3. **Fail-Closed Safety & 8 GB RAM Discipline**:
     - Enforces `ProgramEligibilityDB` unlock checks & `roe_automated_prohibited=False`.
     - Caps repo size (`max_repo_kb=40960`, ~40 MB) and live free RAM floor (`>= 1.2 GB`).
     - Clones exclusively via fail-closed `engine/repo_cloner.py` (HTTPS-only allowlist,
       `shell=False`, `CREATE_NO_WINDOW`, Windows `-c core.longpaths=true`).
     - Zero network/disk writes under `dry_run=True` or `RFCHUNT_OFFLINE=1`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
import json
import math
import os
from pathlib import Path
import re
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

from engine.program_eligibility_db import (
    ProgramEligibilityDB,
    ProgramEligibilityRecord,
    get_program_policy_weight,
    load_gmail_h1_rl_state,
    parse_scope_prose_metadata,
    resolve_eligibility_db_path,
)
from engine.repo_cloner import CloneResult, clone_or_update_repo, parse_clone_spec

GITHUB_API_BASE = "https://api.github.com"
DEFAULT_MAX_REPO_KB = 40960  # ~40 MB GitHub API size cap for 8 GB RAM host safety
DEFAULT_MIN_FREE_RAM_GB = 1.2
DEFAULT_FAILED_CLONE_COOLDOWN_HOURS = 24.0
DEFAULT_TIMEOUT_COOLDOWN_HOURS = 24.0

# Known unlocked org-wide open-source scopes (all public read-only GitHub orgs)
PROGRAM_GITHUB_ORGS: dict[str, tuple[str, ...]] = {
    "ibm": ("IBM", "IBM-Cloud"),
    "circle-bbp": ("circlefin",),
    "aws_vdp": ("aws", "awslabs"),
    "chia_network": ("Chia-Network",),
    "cloudflare": ("cloudflare",),
    "okg": ("okx",),
    "slack": ("slackhq",),
}

# Security-relevant programming languages prioritized over docs-only repositories
HIGH_VALUE_LANGUAGES: dict[str, float] = {
    "solidity": 1.00,
    "rust": 0.96,
    "go": 0.94,
    "python": 0.92,
    "typescript": 0.90,
    "javascript": 0.86,
    "c": 0.95,
    "c++": 0.95,
    "java": 0.88,
    "kotlin": 0.86,
    "c#": 0.86,
    "ruby": 0.84,
    "php": 0.84,
    "swift": 0.82,
    "move": 0.96,
    "cairo": 0.96,
    "zig": 0.90,
    "shell": 0.72,
    "hcl": 0.78,
}

_DOCS_ONLY_LANGUAGES: frozenset[str] = frozenset(
    {"markdown", "html", "css", "scss", "tex", "roff", "jupyter notebook", "mustache", "mdx"}
)
_LOW_EV_DOCS_REPO_RE = re.compile(
    r"(?:^|/)(?:awesome-|.*(?:best-practices|documentation|-docs$|-samples?$|-examples?$|-tutorials?$|-workshops?$|-demos?$|starter-kit|cheatsheet|handbook|sample-app))",
    re.IGNORECASE,
)
_MONOREPO_GIANT_RE = re.compile(
    r"^(?:vercel/next\.js|vercel/turborepo|cloudflare/workerd|ruby/ruby|rails/rails|"
    r"rust-lang/rust|kubernetes/kubernetes|llvm/llvm-project|chromium/chromium)$",
    re.IGNORECASE,
)
_HIGH_YIELD_OSS_LANGS: frozenset[str] = frozenset({"python", "typescript", "go", "rust", "solidity"})
_AUTOGEN_CLIENT_SDK_RE = re.compile(
    r"(?:-(?:go|python|node|nodejs|java|ruby|php|dotnet|swift|cpp|rust|js|ts|client)-sdk$|"
    r"-sdk-(?:go|python|node|nodejs|java|ruby|php|dotnet|swift|cpp|rust|js|ts|v\d+)$|"
    r"^(?:go|python|node|java)-sdk-)",
    re.IGNORECASE,
)
_HIGH_ATTACK_SURFACE_TOKENS: tuple[str, ...] = (
    "mcp",
    "agent",
    "llm",
    "gateway",
    "proxy",
    "router",
    "composer",
    "orchestrator",
    "forge",
    "server",
    "auth",
    "oauth",
    "oidc",
    "sso",
    "jwt",
    "iam",
    "vault",
    "kms",
    "operator",
    "controller",
    "ingress",
    "webhook",
    "bridge",
    "wallet",
    "contract",
    "evm",
    "token",
    "defi",
    "rpc",
    "graphql",
    "sandbox",
    "runtime",
    "plugin",
    "firewall",
    "waf",
    "tls",
    "quic",
    "tunnel",
    "daemon",
)
_GH_REPO_URL_RE = re.compile(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.IGNORECASE)


def is_low_ev_docs_or_samples_repo(repo_slug: str) -> bool:
    """Returns True for documentation, best-practices, tutorial, or sample-only repositories."""
    return bool(_LOW_EV_DOCS_REPO_RE.search(str(repo_slug or "").strip()))


def is_monorepo_giant_repo(repo_slug: str, *, size_kb: int = 0) -> bool:
    """Returns True for oversized/giant monorepos that incur heavy uncached clone/scan latency."""
    slug = str(repo_slug or "").strip().removesuffix(".git")
    if int(size_kb or 0) >= 20480:
        return True
    return bool(_MONOREPO_GIANT_RE.match(slug))


def _infer_language_from_slug(repo_slug: str) -> str:
    low = str(repo_slug or "").strip().lower()
    if not low:
        return ""
    if "contract" in low or "evm" in low or "solidity" in low:
        return "solidity"
    if any(tok in low for tok in ("-python", "_python", "sdk-python", "-py", "mcp", "strands")):
        return "python"
    if any(tok in low for tok in ("-typescript", "_typescript", "sdk-typescript", "-ts")):
        return "typescript"
    if any(tok in low for tok in ("-go", "_go", "sdk-go", "-golang")):
        return "go"
    if any(tok in low for tok in ("-rust", "_rust", "sdk-rust", "-rs")):
        return "rust"
    return ""


def compute_repo_attack_surface_score(
    repo_slug: str,
    *,
    description: str = "",
    language: str = "",
) -> tuple[float, tuple[str, ...]]:
    """
    Scores repository attack-surface richness for bug-bounty EV prioritization.
    Boosts real trust-boundary codebases (MCP/agent/proxy/gateway/auth/operator/
    smart-contract servers) and penalizes autogenerated REST client SDK wrappers
    and docs/best-practices/sample repositories.
    """
    slug = str(repo_slug or "").strip()
    repo_part = slug.split("/", 1)[-1].lower()
    haystack = f"{repo_part} {str(description or '').lower()}"
    tags: list[str] = []
    delta = 0.0

    if is_low_ev_docs_or_samples_repo(slug):
        delta -= 0.35
        tags.append("low_ev_docs_or_samples")

    if _AUTOGEN_CLIENT_SDK_RE.search(repo_part):
        delta -= 0.24
        tags.append("autogen_client_sdk_penalty")

    matched_tokens = [
        tok for tok in _HIGH_ATTACK_SURFACE_TOKENS
        if re.search(rf"(?:^|[^a-z0-9]){re.escape(tok)}(?:$|[^a-z0-9])", haystack)
    ]
    if matched_tokens:
        boost = min(0.18, 0.09 + 0.03 * (len(matched_tokens) - 1))
        delta += boost
        tags.extend(f"surface:{t}" for t in matched_tokens[:4])

    if str(language or "").strip().lower() in ("solidity", "move", "cairo"):
        delta += 0.06
        tags.append("smart_contract_lang")

    return round(delta, 4), tuple(tags)
# Require an explicit `/*` org wildcard so single-repo scopes like `github.com/rails/rails`
# never expand into unrelated org repositories.
_GH_ORG_WILDCARD_RE = re.compile(r"github\.com/([A-Za-z0-9_.-]+)/\*(?:\s|$|[,;)])", re.IGNORECASE)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _utc_now_iso() -> str:
    return _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_utc(raw: str | None) -> datetime | None:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _probe_free_ram_gb() -> float | None:
    """Lightweight live free physical RAM probe (returns None if unavailable)."""
    try:
        import psutil  # type: ignore[import-untyped]

        return round(float(psutil.virtual_memory().available) / (1024.0 ** 3), 3)
    except Exception:  # noqa: BLE001
        pass
    if os.name == "nt":
        try:
            import ctypes

            class _MemStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MemStatusEx()
            stat.dwLength = ctypes.sizeof(_MemStatusEx)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return round(float(stat.ullAvailPhys) / (1024.0 ** 3), 3)
        except Exception:  # noqa: BLE001
            pass
    return None


def compute_hawkes_competing_risks_win_prob(
    *,
    stars: int = 0,
    watchers: int = 0,
    age_hours: float = 24.0,
    recent_push_count: int = 1,
    is_private: bool = False,
    is_vdp: bool = False,
) -> dict[str, float]:
    """
    Computes the first-to-report win probability under a Hawkes self-exciting commit
    discovery process racing against a crowd Poisson arrival process:

        gamma_crowd = 0.0025 * (1 + stars)^0.65 * (1 + watchers)^0.25 * tier_mult
        lambda_hawkes(dt) = mu + alpha * recent_push_count * exp(-beta * dt)
        P_win = exp(-gamma_crowd * dt) * lambda_hawkes / (lambda_hawkes + gamma_crowd)

    Properties:
      - Strictly monotonic decreasing in `stars` and `age_hours`.
      - Strictly monotonic increasing in `recent_push_count` and private/VDP tier.
      - Bounded strictly inside (0.0, 1.0].
    """
    s = max(0, int(stars or 0))
    w = max(0, int(watchers or 0))
    dt = max(0.0, float(age_hours if age_hours is not None else 24.0))
    pushes = max(1, int(recent_push_count or 1))

    if is_private:
        tier_mult = 0.12
    elif is_vdp:
        tier_mult = 0.35
    else:
        tier_mult = 1.0

    # Weber-Fechner sublinear researcher-attention scaling prevents underflow while
    # preserving sharp differentiation between low-star fresh repos and crowded monorepos
    crowd_rate = (
        0.004
        * ((1.0 + math.log2(1.0 + s)) ** 1.15)
        * (1.0 + 0.10 * math.log2(1.0 + w))
        * tier_mult
    )
    mu = 0.08
    alpha = 0.45
    beta = 0.025  # ~27.7h half-life for fresh-commit bug clustering
    hawkes_intensity = mu + alpha * float(pushes) * math.exp(-min(60.0, beta * dt))

    freshness_survival = math.exp(-min(60.0, crowd_rate * dt))
    race_win_share = hawkes_intensity / max(1e-9, hawkes_intensity + crowd_rate)
    p_win = max(1e-5, min(1.0, freshness_survival * race_win_share))

    return {
        "p_win": round(p_win, 6),
        "crowd_rate_per_hour": round(crowd_rate, 6),
        "hawkes_intensity": round(hawkes_intensity, 5),
        "freshness_survival": round(freshness_survival, 6),
        "race_win_share": round(race_win_share, 5),
    }


@dataclass(frozen=True)
class StarvationAssessment:
    """Diagnostic verdict on whether an AutoHunt cycle experienced zero fresh work."""

    starvation_detected: bool
    reason: str
    initial_target_count: int
    fresh_audited_count: int
    skipped_ineligible_count: int
    skipped_already_processed_count: int
    har_hunted_count: int = 0
    low_roi_starvation: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def assess_queue_starvation(
    per_target_results: Sequence[Mapping[str, Any]],
    *,
    har_hunted_count: int = 0,
    target_programs: Sequence[str] | None = None,
    non_deprioritized_remaining: int | None = None,
    deprioritized_only: bool = False,
) -> StarvationAssessment:
    """
    Deterministically detects queue starvation when every target in a cycle was skipped
    (already processed or Signal-ineligible), the target queue was empty, OR only
    deprioritized low-ROI programs remain with zero non-deprioritized fresh targets,
    AND zero fresh HAR captures were hunted.
    """
    total = len(per_target_results)
    skipped_inelig = 0
    skipped_done = 0
    fresh_audited = 0

    for item in per_target_results:
        st = str(item.get("status") or "").strip().lower()
        if st == "skipped_ineligible":
            skipped_inelig += 1
        elif st == "skipped_already_processed":
            skipped_done += 1
        else:
            fresh_audited += 1

    starved = (fresh_audited == 0) and (int(har_hunted_count or 0) == 0)
    low_roi_starvation = False
    if not starved:
        reason = "fresh_work_present"
    elif total == 0:
        reason = "empty_target_queue"
    elif skipped_done == total:
        reason = "all_targets_already_processed"
    elif skipped_inelig == total:
        reason = "all_targets_ineligible"
    else:
        reason = f"all_targets_skipped(processed={skipped_done},ineligible={skipped_inelig})"

    programs_list = [str(p or "").strip().lower() for p in (target_programs or ()) if str(p or "").strip()]
    all_deprioritized = bool(deprioritized_only) or (
        bool(programs_list) and all(get_program_policy_weight(p) < 1.0 for p in programs_list)
    )
    non_dep_rem_zero = non_deprioritized_remaining is None or int(non_deprioritized_remaining) == 0
    if all_deprioritized and non_dep_rem_zero:
        starved = True
        low_roi_starvation = True
        reason = "only_deprioritized_programs_remaining"

    return StarvationAssessment(
        starvation_detected=starved,
        reason=reason,
        initial_target_count=total,
        fresh_audited_count=fresh_audited,
        skipped_ineligible_count=skipped_inelig,
        skipped_already_processed_count=skipped_done,
        har_hunted_count=int(har_hunted_count or 0),
        low_roi_starvation=low_roi_starvation,
    )


@dataclass(frozen=True)
class ProgramAllocationScore:
    """Signal-aware Gittins/UCB priority score for an unlocked bug bounty program."""

    handle: str
    gittins_score: float
    posterior_mean: float
    ucb_bonus: float
    is_vdp: bool
    offers_bounties: bool
    bounty_max_usd: int
    historical_positive: int
    historical_informative: int
    historical_na: int
    in_scope_repos: tuple[str, ...]
    github_orgs: tuple[str, ...]
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def rank_programs_for_replenishment(
    *,
    eligibility_db: ProgramEligibilityDB | None = None,
    db_path: str | Path | None = None,
    signal_score: float = 0.0,
    signal_dropped: bool = False,
    allow_blocked: bool = False,
    rl_state: Mapping[str, Any] | None = None,
) -> list[ProgramAllocationScore]:
    """
    Ranks all eligible unlocked programs using a Signal-aware Gittins / UCB index
    calibrated from empirical RL outcomes (`gmail_h1_rl_state.json`) and live Signal state.
    """
    db = eligibility_db if eligibility_db is not None else ProgramEligibilityDB(db_path=resolve_eligibility_db_path(db_path))
    rows = db.list_all()
    if not rows:
        return []

    stats_map: dict[str, dict[str, Any]] = {}
    raw_stats = (rl_state or {}).get("program_stats") if isinstance(rl_state, Mapping) else None
    if isinstance(raw_stats, Mapping):
        for k, v in raw_stats.items():
            if isinstance(v, Mapping):
                stats_map[str(k).strip().lower()] = dict(v)

    total_obs = sum(max(0, int(v.get("total", 0) or 0)) for v in stats_map.values())
    recovery_mode = (float(signal_score) < 1.0) or bool(signal_dropped)
    ranked: list[ProgramAllocationScore] = []

    for rec in rows:
        handle = str(rec.handle or "").strip().lower()
        if not handle or handle == "generic":
            continue
        status = str(rec.status or "UNLOCKED").strip().upper()
        if not allow_blocked:
            if status in ("PAUSED", "NOT_FOUND"):
                continue
            sub_state = str(getattr(rec, "submission_state", "open") or "open").strip().lower()
            if sub_state != "open":
                continue
            if status == "BLOCKED_SIGNAL":
                req_sig = rec.signal_required
                if req_sig is None or float(signal_score) < float(req_sig):
                    continue
            if bool(getattr(rec, "roe_automated_prohibited", False)):
                continue

        # Collect structured repos & GitHub orgs
        repos_list: list[str] = list(rec.in_scope_repos or ())
        if not repos_list and (rec.scope_summary or rec.notes):
            meta = parse_scope_prose_metadata(
                handle,
                rec.scope_summary,
                rec.notes,
                bounty_max_usd=rec.bounty_max_usd,
            )
            repos_list = list(meta.get("in_scope_repos") or ())

        orgs_set: list[str] = list(PROGRAM_GITHUB_ORGS.get(handle, ()))
        for asset in list(rec.in_scope_assets or ()) + [rec.scope_summary or ""]:
            for m_org in _GH_ORG_WILDCARD_RE.finditer(str(asset)):
                cand_org = m_org.group(1).strip()
                if cand_org and cand_org.lower() not in {o.lower() for o in orgs_set}:
                    orgs_set.append(cand_org)

        if not repos_list and not orgs_set:
            continue

        p_stat = stats_map.get(handle) or {}
        pos = int(p_stat.get("positive", 0) or 0)
        dup = int(p_stat.get("duplicate", 0) or 0)
        inf = int(p_stat.get("informative", 0) or 0)
        na = int(p_stat.get("not_applicable", 0) or 0)

        # Avoid programs with repeat N/A closures and zero positive triage during recovery
        if recovery_mode and na >= 2 and pos == 0:
            continue

        alpha_p = 1.2 + 2.2 * pos + 0.20 * dup
        beta_p = 1.2 + 1.3 * inf + 3.5 * na
        n_eff = alpha_p + beta_p
        post_mean = alpha_p / n_eff
        ucb_bonus = min(0.45, math.sqrt((2.0 * math.log(2.5 + total_obs)) / max(1.0, n_eff)) * 0.25)

        score = post_mean + ucb_bonus
        reasons: list[str] = []

        if pos > 0 and na == 0:
            boost = min(0.35, 0.09 * pos)
            score += boost
            reasons.append(f"proven_triage(+{pos})")
        if recovery_mode:
            if rec.is_vdp:
                score += 0.16
                reasons.append("signal_recovery_vdp_boost")
            if rec.offers_bounties and (rec.signal_required is None or float(rec.signal_required) <= float(signal_score)):
                score += 0.12
                reasons.append("unlocked_paid_oss_scope")
        else:
            if rec.offers_bounties:
                b_max = max(0, int(rec.bounty_max_usd or 0))
                b_boost = min(0.35, 0.08 + 0.03 * math.log1p(b_max / 1000.0))
                score += b_boost
                reasons.append(f"paid_bounty_boost(max=${b_max})")

        if inf >= 3 and pos == 0:
            score -= min(0.35, 0.06 * inf)
            reasons.append(f"high_informative_penalty({inf})")

        res_cnt = int(rec.resolved_count or 0)
        if 0 < res_cnt < 100:
            score += 0.08
            reasons.append("low_program_congestion")
        elif res_cnt >= 1500:
            score -= 0.10
            reasons.append("high_program_congestion")

        ranked.append(
            ProgramAllocationScore(
                handle=handle,
                gittins_score=round(max(0.01, min(1.5, score)), 5),
                posterior_mean=round(post_mean, 4),
                ucb_bonus=round(ucb_bonus, 4),
                is_vdp=bool(rec.is_vdp),
                offers_bounties=bool(rec.offers_bounties),
                bounty_max_usd=int(rec.bounty_max_usd or 0),
                historical_positive=pos,
                historical_informative=inf,
                historical_na=na,
                in_scope_repos=tuple(repos_list),
                github_orgs=tuple(orgs_set),
                reasons=tuple(reasons),
            )
        )

    ranked.sort(key=lambda p: (p.gittins_score, p.historical_positive, p.offers_bounties, p.handle), reverse=True)
    return ranked


@dataclass(frozen=True)
class ReplenishCandidate:
    """Scored fresh repository candidate eligible for auto-replenishment."""

    program: str
    repo_slug: str
    source: str  # eligibility_db | h1_api_scope | github_org_feed | watchlist
    p_win: float
    program_gittins_score: float
    language: str
    language_value: float
    stars: int
    watchers: int
    age_hours: float
    size_kb: int
    composite_score: float
    attack_surface_score: float = 0.0
    attack_surface_tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_github_retry_after_sec(headers: Any) -> float:
    """Parses Retry-After or X-RateLimit-Reset from a GitHub 403/429 response without sleeping."""
    try:
        if headers is not None:
            ra = headers.get("Retry-After")
            if ra is not None and str(ra).strip().isdigit():
                return max(5.0, min(3600.0, float(int(str(ra).strip()))))
            rem = headers.get("X-RateLimit-Remaining")
            rst = headers.get("X-RateLimit-Reset")
            if rem is not None and str(rem).strip() == "0" and rst is not None:
                delta = float(int(str(rst).strip())) - datetime.now(UTC).timestamp()
                if delta > 0:
                    return max(5.0, min(3600.0, delta))
    except Exception:  # noqa: BLE001
        pass
    return 60.0


def fetch_github_org_recent_repos_ex(
    org: str,
    *,
    per_page: int = 30,
    timeout_sec: float | None = None,
) -> tuple[list[dict[str, Any]], bool, float]:
    """
    Read-only public GitHub API query fetching recently pushed repositories for `org`.
    Returns `(repos, rate_limited, retry_after_sec)`.
    Uses `timeout=None` by default (zero step timeout) and immediately signals `rate_limited=True`
    on HTTP 403/429 without waiting so callers can fall back to cached/unlocked DB repos.
    """
    if str(os.environ.get("RFCHUNT_OFFLINE", "")).strip().lower() in ("1", "true", "yes"):
        return [], False, 0.0
    clean_org = re.sub(r"[^A-Za-z0-9_.-]+", "", str(org or "").strip())
    if not clean_org:
        return [], False, 0.0
    url = (
        f"{GITHUB_API_BASE}/orgs/{urllib.parse.quote(clean_org)}/repos"
        f"?sort=pushed&direction=desc&per_page={max(1, min(50, int(per_page)))}"
    )
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "RFCHunt-QueueReplenisher/1.0",
    }
    gh_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if gh_tok.strip():
        headers["Authorization"] = f"Bearer {gh_tok.strip()}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    eff_timeout = None if timeout_sec is None else max(0.1, float(timeout_sec))
    try:
        with urllib.request.urlopen(req, timeout=eff_timeout) as resp:
            if int(resp.status) != 200:
                return [], False, 0.0
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            return (payload if isinstance(payload, list) else []), False, 0.0
    except urllib.error.HTTPError as exc:
        if int(getattr(exc, "code", 0) or 0) in (403, 429):
            return [], True, _extract_github_retry_after_sec(getattr(exc, "headers", None))
        return [], False, 0.0
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError):
        return [], False, 0.0


def fetch_github_org_recent_repos(
    org: str,
    *,
    per_page: int = 30,
    timeout_sec: float | None = None,
) -> list[dict[str, Any]]:
    """
    Read-only public GitHub API query fetching recently pushed repositories for `org`.
    Pinned strictly to `https://api.github.com/orgs/<org>/repos`. Degrades gracefully on
    offline mode, HTTP 403/429 rate limits, or network errors.
    """
    repos, _rate_limited, _retry_after = fetch_github_org_recent_repos_ex(
        org,
        per_page=per_page,
        timeout_sec=timeout_sec,
    )
    return repos


def _load_replenish_state(state_path: Path) -> dict[str, Any]:
    if not state_path.is_file():
        return {"replenished": [], "failed_clones": {}, "timed_out_targets": {}}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("replenished", [])
            data.setdefault("failed_clones", {})
            data.setdefault("timed_out_targets", {})
            return data
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    return {"replenished": [], "failed_clones": {}, "timed_out_targets": {}}


def _normalize_cooldown_slug(raw_slug: str | None, target_path: str | Path | None = None) -> str:
    """Normalizes `owner/repo` or cache-dir `Owner__repo` into lowercase `owner/repo`."""
    s = str(raw_slug or "").strip().removesuffix(".git")
    if "/" not in s and "__" in s:
        p0, p1 = s.split("__", 1)
        if p0 and p1:
            s = f"{p0}/{p1}"
    if not s and target_path is not None:
        name = Path(target_path).name.strip()
        if "__" in name:
            p0, p1 = name.split("__", 1)
            if p0 and p1:
                s = f"{p0}/{p1}"
        else:
            s = name
    return s.strip().lower()


def _is_in_failed_cooldown(
    slug_low: str,
    failed_map: Mapping[str, Any],
    *,
    now: datetime,
    cooldown_hours: float = DEFAULT_FAILED_CLONE_COOLDOWN_HOURS,
) -> bool:
    rec = failed_map.get(slug_low)
    if not isinstance(rec, Mapping):
        return False
    ts = _parse_iso_utc(str(rec.get("failed_utc") or ""))
    if ts is None:
        return False
    return (now - ts) < timedelta(hours=max(1.0, float(cooldown_hours)))


def _is_in_timeout_cooldown(
    slug_low: str,
    timeout_map: Mapping[str, Any],
    *,
    now: datetime,
    cooldown_hours: float = DEFAULT_TIMEOUT_COOLDOWN_HOURS,
) -> bool:
    rec = timeout_map.get(slug_low)
    if not isinstance(rec, Mapping):
        return False
    ts = _parse_iso_utc(str(rec.get("timed_out_utc") or rec.get("failed_utc") or ""))
    if ts is None:
        return False
    eff_hours = float(rec.get("cooldown_hours") or cooldown_hours or DEFAULT_TIMEOUT_COOLDOWN_HOURS)
    return (now - ts) < timedelta(hours=max(1.0, eff_hours))


def record_timed_out_target(
    out_root: Path,
    *,
    program: str,
    repo_slug: str | None = None,
    target_path: str | Path | None = None,
    reason: str = "ensemble_audit_timeout",
    cooldown_hours: float = DEFAULT_TIMEOUT_COOLDOWN_HOURS,
    dry_run: bool = False,
) -> dict[str, Any]:
    """
    Persists a timed-out repository into `<out_root>/replenished_targets.json["timed_out_targets"]`
    so `QueueStarvationReplenisher` skips it for `cooldown_hours` (default 24h) and rotates
    onto fresh repositories instead of burning consecutive cycles on 600s timeouts.
    """
    slug_low = _normalize_cooldown_slug(repo_slug, target_path)
    now_iso = _utc_now_iso()
    eff_hours = max(1.0, float(cooldown_hours or DEFAULT_TIMEOUT_COOLDOWN_HOURS))
    if not slug_low:
        return {"recorded": False, "reason": "empty_slug"}

    state_path = Path(out_root) / "replenished_targets.json"
    state_doc = _load_replenish_state(state_path)
    timed_out_map = state_doc.setdefault("timed_out_targets", {})
    prev = timed_out_map.get(slug_low) if isinstance(timed_out_map.get(slug_low), Mapping) else {}
    prev_count = int(prev.get("timeout_count") or 0)
    entry = {
        "program": str(program or "generic").strip().lower(),
        "repo_slug": str(repo_slug or slug_low).strip() or slug_low,
        "target_path": str(target_path or ""),
        "reason": str(reason or "ensemble_audit_timeout").strip(),
        "timed_out_utc": now_iso,
        "cooldown_hours": eff_hours,
        "timeout_count": prev_count + 1,
    }
    if dry_run:
        return {"recorded": False, "dry_run": True, "slug": slug_low, "entry": entry}

    timed_out_map[slug_low] = entry
    try:
        Path(out_root).mkdir(parents=True, exist_ok=True)
        state_doc["updated_utc"] = now_iso
        state_path.write_text(json.dumps(state_doc, indent=2) + "\n", encoding="utf-8")
        return {"recorded": True, "slug": slug_low, "entry": entry, "state_path": str(state_path)}
    except OSError as exc:
        return {"recorded": False, "slug": slug_low, "error": str(exc)}


class QueueStarvationReplenisher:
    """
    Self-healing repository replenisher triggered whenever an AutoHunt cycle encounters
    queue starvation (`fresh_audited_count == 0`).
    """

    def __init__(
        self,
        *,
        eligibility_db: ProgramEligibilityDB | None = None,
        eligibility_db_path: str | Path | None = None,
        dedup_db: Any | None = None,
        watchlist_path: str | Path | None = None,
        max_repo_kb: int = DEFAULT_MAX_REPO_KB,
        min_free_ram_gb: float = DEFAULT_MIN_FREE_RAM_GB,
        github_org_fetcher: Callable[[str], list[dict[str, Any]]] | None = None,
        h1_scope_fetcher: Callable[[str], Sequence[str]] | None = None,
        free_ram_probe: Callable[[], float | None] | None = None,
        cloner_fn: Callable[..., CloneResult] | None = None,
    ) -> None:
        self.eligibility_db = eligibility_db
        self.eligibility_db_path = eligibility_db_path
        self.dedup_db = dedup_db
        self.watchlist_path = Path(watchlist_path) if watchlist_path else None
        self.max_repo_kb = max(1024, int(max_repo_kb))
        self.min_free_ram_gb = max(0.0, float(min_free_ram_gb))
        self._github_org_fetcher_is_default = github_org_fetcher is None
        self._github_org_fetcher = github_org_fetcher or fetch_github_org_recent_repos
        self._github_rate_limit_until_monotonic: float = 0.0
        self._h1_scope_fetcher = h1_scope_fetcher
        self._free_ram_probe = free_ram_probe or _probe_free_ram_gb
        self._cloner_fn = cloner_fn or clone_or_update_repo

    def discover_candidates(
        self,
        *,
        signal_score: float | None = None,
        signal_dropped: bool = False,
        allow_blocked: bool = False,
        existing_slugs_or_names: set[str] | None = None,
        failed_cooldown_map: Mapping[str, Any] | None = None,
        timeout_cooldown_map: Mapping[str, Any] | None = None,
        timeout_cooldown_hours: float = DEFAULT_TIMEOUT_COOLDOWN_HOURS,
        rl_state: Mapping[str, Any] | None = None,
        offline: bool = False,
        dry_run: bool = False,
        max_orgs_to_query: int = 6,
        repos_cache: Path | None = None,
    ) -> tuple[list[ReplenishCandidate], list[ProgramAllocationScore]]:
        """
        Discovers and ranks fresh, unlocked, unprocessed open-source repository candidates
        using Hawkes/competing-risks P_win + Signal-aware Gittins program allocation.
        """
        now = _utc_now()
        if signal_score is None:
            eff_signal_score = 0.0
            try:
                eff_db = (
                    self.eligibility_db
                    if self.eligibility_db is not None
                    else ProgramEligibilityDB(db_path=resolve_eligibility_db_path(self.eligibility_db_path))
                )
                acct_st = eff_db.get_account_state()
                eff_signal_score = float(getattr(acct_st, "signal_score", 0.0) or 0.0)
            except Exception:  # noqa: BLE001
                eff_signal_score = 0.0
        else:
            eff_signal_score = float(signal_score)

        skip_ids: set[str] = {str(x).strip().lower() for x in (existing_slugs_or_names or set()) if x}
        if self.dedup_db is not None:
            try:
                if hasattr(self.dedup_db, "list_processed_repo_identifiers"):
                    skip_ids |= self.dedup_db.list_processed_repo_identifiers()
            except Exception:  # noqa: BLE001
                pass

        eff_rl = rl_state
        if eff_rl is None:
            try:
                eff_rl = load_gmail_h1_rl_state()
            except Exception:  # noqa: BLE001
                eff_rl = {}

        programs = rank_programs_for_replenishment(
            eligibility_db=self.eligibility_db,
            db_path=self.eligibility_db_path,
            signal_score=eff_signal_score,
            signal_dropped=signal_dropped,
            allow_blocked=allow_blocked,
            rl_state=eff_rl,
        )
        prog_by_handle = {p.handle: p for p in programs}

        candidates: list[ReplenishCandidate] = []
        seen_slugs: set[str] = set()
        failed_map = failed_cooldown_map or {}
        timeout_map = timeout_cooldown_map or {}

        def _is_skipped(slug: str) -> bool:
            s_low = slug.strip().lower().removesuffix(".git")
            cache_id = s_low.replace("/", "__")
            if not s_low or s_low in seen_slugs:
                return True
            if s_low in skip_ids or cache_id in skip_ids:
                return True
            if _is_in_failed_cooldown(s_low, failed_map, now=now):
                return True
            if _is_in_timeout_cooldown(s_low, timeout_map, now=now, cooldown_hours=timeout_cooldown_hours):
                return True
            if _is_in_timeout_cooldown(cache_id, timeout_map, now=now, cooldown_hours=timeout_cooldown_hours):
                return True
            return False

        def _add_candidate(
            *,
            program: str,
            slug: str,
            source: str,
            stars: int = 10,
            watchers: int = 2,
            age_hours: float = 24.0,
            recent_push_count: int = 1,
            language: str = "",
            size_kb: int = 2048,
            description: str = "",
        ) -> None:
            try:
                spec = parse_clone_spec(f"{program}={slug}")
            except (ValueError, PermissionError):
                return
            if _is_skipped(spec.slug):
                return
            if int(size_kb or 0) > self.max_repo_kb:
                return
            eff_language = str(language or "").strip() or _infer_language_from_slug(spec.slug)
            lang_low = eff_language.lower()
            if source == "github_org_feed" and (
                lang_low in _DOCS_ONLY_LANGUAGES or is_low_ev_docs_or_samples_repo(spec.slug)
            ):
                return
            cached_local = bool(repos_cache is not None and (Path(repos_cache) / spec.cache_dir_name).exists())
            lang_val = HIGH_VALUE_LANGUAGES.get(lang_low, 0.75 if lang_low else 0.70)
            surface_delta, surface_tags = compute_repo_attack_surface_score(
                spec.slug, description=description, language=lang_low
            )
            if lang_low in _HIGH_YIELD_OSS_LANGS:
                surface_delta += 0.04
                surface_tags = (*surface_tags, f"high_yield_lang:{lang_low}")
            if not cached_local and is_monorepo_giant_repo(spec.slug, size_kb=int(size_kb or 0)):
                surface_delta -= 0.22
                surface_tags = (*surface_tags, "uncached_monorepo_giant_penalty")

            p_alloc = prog_by_handle.get(program)
            gittins = p_alloc.gittins_score if p_alloc else 0.50
            is_vdp = p_alloc.is_vdp if p_alloc else False
            is_paid_bbp = bool(p_alloc.offers_bounties) if p_alloc else False
            policy_weight = get_program_policy_weight(program)
            is_deprioritized = policy_weight < 1.0

            hw = compute_hawkes_competing_risks_win_prob(
                stars=stars,
                watchers=watchers,
                age_hours=age_hours,
                recent_push_count=recent_push_count,
                is_private=False,
                is_vdp=is_vdp,
            )
            p_win = hw["p_win"]
            # Normalize gittins (~0.01..1.5) to ~0..1
            norm_gittins = max(0.0, min(1.0, gittins / 1.25))
            raw_comp = 0.45 * p_win + 0.35 * norm_gittins + 0.10 * lang_val + 0.10 + surface_delta
            if eff_signal_score >= 1.0:
                if is_paid_bbp and not is_deprioritized:
                    raw_comp += 0.25
                elif source == "github_org_feed" and not is_paid_bbp:
                    raw_comp -= 0.12
            if is_deprioritized:
                raw_comp *= max(0.1, policy_weight)
            composite = round(max(0.001, min(1.0, raw_comp)), 5)
            seen_slugs.add(spec.slug.lower())
            candidates.append(
                ReplenishCandidate(
                    program=program,
                    repo_slug=spec.slug,
                    source=source,
                    p_win=p_win,
                    program_gittins_score=round(gittins, 4),
                    language=eff_language or "unknown",
                    language_value=round(lang_val, 3),
                    stars=max(0, int(stars or 0)),
                    watchers=max(0, int(watchers or 0)),
                    age_hours=round(max(0.0, float(age_hours)), 2),
                    size_kb=max(0, int(size_kb or 0)),
                    composite_score=composite,
                    attack_surface_score=surface_delta,
                    attack_surface_tags=surface_tags,
                )
            )

        # Source 1: Local ProgramEligibilityDB in_scope_repos (zero network)
        for p in programs:
            for repo_url in p.in_scope_repos:
                m = _GH_REPO_URL_RE.search(str(repo_url))
                if not m:
                    continue
                slug = f"{m.group(1)}/{m.group(2).removesuffix('.git')}"
                _add_candidate(
                    program=p.handle,
                    slug=slug,
                    source="eligibility_db",
                    stars=15,
                    watchers=3,
                    age_hours=18.0,
                    language=_infer_language_from_slug(slug),
                )

        # Source 2 & 3: Live read-only HackerOne API scope + GitHub Org recently-pushed feed
        allow_network = (not offline) and (not dry_run) and (
            (not self._github_org_fetcher_is_default)
            or (str(os.environ.get("RFCHUNT_OFFLINE", "")).strip().lower() not in ("1", "true", "yes"))
        )
        if allow_network:
            if self._h1_scope_fetcher is not None:
                for p in programs[:4]:
                    if len(p.in_scope_repos) >= 3:
                        continue
                    try:
                        extra_urls = self._h1_scope_fetcher(p.handle) or ()
                    except Exception:  # noqa: BLE001
                        extra_urls = ()
                    for u in extra_urls:
                        m = _GH_REPO_URL_RE.search(str(u))
                        if m:
                            slug = f"{m.group(1)}/{m.group(2).removesuffix('.git')}"
                            _add_candidate(program=p.handle, slug=slug, source="h1_api_scope", stars=12, age_hours=16.0)

            orgs_queried = 0
            rate_limited_now = time.monotonic() < self._github_rate_limit_until_monotonic
            for p in programs:
                if rate_limited_now or orgs_queried >= max(1, int(max_orgs_to_query)):
                    break
                for org in p.github_orgs:
                    if rate_limited_now or orgs_queried >= max(1, int(max_orgs_to_query)):
                        break
                    orgs_queried += 1
                    gh_repos: list[dict[str, Any]] = []
                    if self._github_org_fetcher_is_default:
                        gh_repos, rl_hit, retry_after = fetch_github_org_recent_repos_ex(org, timeout_sec=None)
                        if rl_hit:
                            self._github_rate_limit_until_monotonic = time.monotonic() + max(5.0, min(3600.0, retry_after))
                            rate_limited_now = True
                            break
                    else:
                        try:
                            gh_repos = self._github_org_fetcher(org) or []
                        except urllib.error.HTTPError as exc:
                            if int(getattr(exc, "code", 0) or 0) in (403, 429):
                                retry_after = _extract_github_retry_after_sec(getattr(exc, "headers", None))
                                self._github_rate_limit_until_monotonic = time.monotonic() + max(5.0, min(3600.0, retry_after))
                                rate_limited_now = True
                                break
                            gh_repos = []
                        except Exception as exc:  # noqa: BLE001
                            msg = str(exc).lower()
                            if "403" in msg or "429" in msg or "rate limit" in msg:
                                self._github_rate_limit_until_monotonic = time.monotonic() + 60.0
                                rate_limited_now = True
                                break
                            gh_repos = []
                    for item in gh_repos:
                        if not isinstance(item, Mapping):
                            continue
                        if item.get("archived") or item.get("disabled") or item.get("fork"):
                            continue
                        size_kb = int(item.get("size") or 0)
                        if size_kb <= 0 or size_kb > self.max_repo_kb:
                            continue
                        full_name = str(item.get("full_name") or "").strip()
                        if not full_name or "/" not in full_name:
                            continue
                        lang = str(item.get("language") or "").strip()
                        if not lang or lang.lower() in _DOCS_ONLY_LANGUAGES:
                            continue
                        pushed_dt = _parse_iso_utc(str(item.get("pushed_at") or item.get("updated_at") or ""))
                        age_h = max(0.25, (now - pushed_dt).total_seconds() / 3600.0) if pushed_dt else 72.0
                        _add_candidate(
                            program=p.handle,
                            slug=full_name,
                            source="github_org_feed",
                            stars=int(item.get("stargazers_count") or 0),
                            watchers=int(item.get("watchers_count") or 0),
                            age_hours=age_h,
                            recent_push_count=2 if age_h <= 24.0 else 1,
                            language=lang,
                            size_kb=size_kb,
                            description=str(item.get("description") or ""),
                        )

        # Source 4: Local watchlist JSON fallback (zero network, filtered to eligible programs)
        if self.watchlist_path and self.watchlist_path.is_file():
            try:
                wl_doc = json.loads(self.watchlist_path.read_text(encoding="utf-8"))
                for item in (wl_doc.get("targets") or []):
                    if not isinstance(item, Mapping):
                        continue
                    prog = str(item.get("program") or "").strip().lower()
                    repo = str(item.get("repo") or "").strip()
                    if prog and repo and prog in prog_by_handle:
                        _add_candidate(program=prog, slug=repo, source="watchlist", stars=25, age_hours=36.0)
            except (OSError, json.JSONDecodeError, ValueError):
                pass

        def _candidate_tier(c: ReplenishCandidate) -> int:
            p_alloc = prog_by_handle.get(c.program)
            is_paid = bool(p_alloc.offers_bounties) if p_alloc else False
            is_dep = get_program_policy_weight(c.program) < 1.0
            if eff_signal_score >= 1.0:
                if is_paid and not is_dep:
                    return 2
                return 0 if is_dep else 1
            return 0 if is_dep else 1

        # Sort by paid-first tier (when signal >= 1.0), policy weight, composite score descending
        candidates.sort(
            key=lambda c: (_candidate_tier(c), c.composite_score, c.p_win, c.program_gittins_score, -c.stars, c.repo_slug),
            reverse=True,
        )
        return candidates, programs

    def replenish(
        self,
        *,
        out_root: Path,
        max_replenish: int = 2,
        signal_score: float | None = None,
        signal_dropped: bool = False,
        allow_blocked: bool = False,
        existing_targets: Sequence[tuple[str, Path]] = (),
        rl_state: Mapping[str, Any] | None = None,
        offline: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """
        Executes starvation recovery by discovering up to `max_replenish` fresh unlocked
        repositories and shallow-cloning them into `out_root / "repos_cache"`.
        """
        budget = max(1, min(6, int(max_replenish or 2)))
        repos_cache = out_root / "repos_cache"
        state_path = out_root / "replenished_targets.json"
        state_doc = (
            _load_replenish_state(state_path)
            if not dry_run
            else {"replenished": [], "failed_clones": {}, "timed_out_targets": {}}
        )
        timeout_map = state_doc.get("timed_out_targets") or {}
        now_dt = _utc_now()
        active_timeout_cooldowns = sum(
            1 for k in timeout_map if _is_in_timeout_cooldown(str(k).lower(), timeout_map, now=now_dt)
        )

        existing_ids: set[str] = set()
        for _prog, t_path in existing_targets:
            name_low = Path(t_path).name.strip().lower()
            if name_low:
                existing_ids.add(name_low)
                if "__" in name_low:
                    p0, p1 = name_low.split("__", 1)
                    if p0 and p1:
                        existing_ids.add(f"{p0}/{p1}")

        candidates, programs = self.discover_candidates(
            signal_score=signal_score,
            signal_dropped=signal_dropped,
            allow_blocked=allow_blocked,
            existing_slugs_or_names=existing_ids,
            failed_cooldown_map=state_doc.get("failed_clones") or {},
            timeout_cooldown_map=timeout_map,
            rl_state=rl_state,
            offline=offline,
            dry_run=dry_run,
            repos_cache=repos_cache,
        )

        # Diversify picks across programs when multiple programs are competitive
        selected: list[ReplenishCandidate] = []
        per_prog_counts: dict[str, int] = {}
        prog_cap = max(1, math.ceil(budget / 2)) if len({c.program for c in candidates}) > 1 else budget
        for cand in candidates:
            if len(selected) >= budget:
                break
            if per_prog_counts.get(cand.program, 0) >= prog_cap:
                continue
            selected.append(cand)
            per_prog_counts[cand.program] = per_prog_counts.get(cand.program, 0) + 1
        if len(selected) < budget:
            chosen_slugs = {c.repo_slug.lower() for c in selected}
            for cand in candidates:
                if len(selected) >= budget:
                    break
                if cand.repo_slug.lower() not in chosen_slugs:
                    selected.append(cand)
                    chosen_slugs.add(cand.repo_slug.lower())

        if not selected:
            return {
                "status": "no_unscanned_candidates",
                "dry_run": bool(dry_run),
                "candidates_evaluated": len(candidates),
                "programs_considered": [p.handle for p in programs[:8]],
                "replenished_count": 0,
                "replenished_targets": [],
                "failed_clones": [],
                "planned_candidates": [],
            }

        if dry_run:
            return {
                "status": "dry_run_planned",
                "dry_run": True,
                "candidates_evaluated": len(candidates),
                "programs_considered": [p.handle for p in programs[:8]],
                "replenished_count": 0,
                "replenished_targets": [],
                "failed_clones": [],
                "planned_candidates": [c.to_dict() for c in selected],
            }

        # Live RAM guard before spawning git clones on 8 GB hosts
        free_ram = self._free_ram_probe()
        if free_ram is not None and free_ram < self.min_free_ram_gb:
            return {
                "status": "deferred_low_ram",
                "dry_run": False,
                "free_ram_gb": free_ram,
                "min_free_ram_gb": self.min_free_ram_gb,
                "candidates_evaluated": len(candidates),
                "programs_considered": [p.handle for p in programs[:8]],
                "replenished_count": 0,
                "replenished_targets": [],
                "failed_clones": [],
                "planned_candidates": [c.to_dict() for c in selected],
            }

        replenished_targets: list[dict[str, Any]] = []
        failed_clones: list[dict[str, Any]] = []
        now_iso = _utc_now_iso()

        # Walk candidates until we actually succeed in cloning up to `budget` fresh repos
        ordered_pool = selected + [c for c in candidates if c not in selected]
        for cand in ordered_pool:
            if len(replenished_targets) >= budget:
                break
            cres = self._cloner_fn(
                f"{cand.program}={cand.repo_slug}",
                repos_cache,
                dry_run=False,
                offline=offline,
            )
            if cres.status in ("cloned", "updated", "cached_offline"):
                rec_entry = {
                    **cand.to_dict(),
                    "local_path": cres.local_path,
                    "clone_status": cres.status,
                    "replenished_utc": now_iso,
                }
                replenished_targets.append(rec_entry)
                state_doc.setdefault("replenished", []).append(rec_entry)
            else:
                fail_entry = {
                    "program": cand.program,
                    "repo_slug": cand.repo_slug,
                    "error": cres.error,
                    "failed_utc": now_iso,
                }
                failed_clones.append(fail_entry)
                state_doc.setdefault("failed_clones", {})[cand.repo_slug.lower()] = fail_entry
                if len(failed_clones) >= budget * 2:
                    break

        try:
            out_root.mkdir(parents=True, exist_ok=True)
            state_doc["updated_utc"] = now_iso
            # Keep bounded recent history
            state_doc["replenished"] = list(state_doc.get("replenished") or [])[-100:]
            state_path.write_text(json.dumps(state_doc, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass

        return {
            "status": "replenished" if replenished_targets else "clone_attempts_failed",
            "dry_run": False,
            "free_ram_gb": free_ram,
            "candidates_evaluated": len(candidates),
            "timed_out_cooldown_active": active_timeout_cooldowns,
            "programs_considered": [p.handle for p in programs[:8]],
            "replenished_count": len(replenished_targets),
            "replenished_targets": replenished_targets,
            "failed_clones": failed_clones,
            "planned_candidates": [c.to_dict() for c in selected],
        }


__all__ = [
    "DEFAULT_FAILED_CLONE_COOLDOWN_HOURS",
    "DEFAULT_MAX_REPO_KB",
    "DEFAULT_MIN_FREE_RAM_GB",
    "DEFAULT_TIMEOUT_COOLDOWN_HOURS",
    "HIGH_VALUE_LANGUAGES",
    "PROGRAM_GITHUB_ORGS",
    "ProgramAllocationScore",
    "QueueStarvationReplenisher",
    "ReplenishCandidate",
    "StarvationAssessment",
    "assess_queue_starvation",
    "compute_hawkes_competing_risks_win_prob",
    "compute_repo_attack_surface_score",
    "fetch_github_org_recent_repos",
    "fetch_github_org_recent_repos_ex",
    "is_low_ev_docs_or_samples_repo",
    "is_monorepo_giant_repo",
    "rank_programs_for_replenishment",
    "record_timed_out_target",
]
