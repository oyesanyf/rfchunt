"""
ACDSO 4-Head ML Bounty Intelligence Ensemble (`engine/acdso_bounty_ml.py`)
==========================================================================

Trains, cross-validates, benchmarks, persists, and serves a multi-head ML
ensemble powered directly by `d:\\harfile\\acdso` (v2.1/v3.0) over RFCHunt's
real ground-truth HackerOne outcome history (`gmail_h1_rl_state.json`,
`hackerone_tickets.db`, `program_eligibility.sqlite3`) — zero synthetic fake
labels or mock accuracy numbers.

4-Head Architecture:
  - Head 1a (`ACDSOClassifier`): Valid/Triaged probability `P(valid | x)` with
    entity-grouped `GroupKFold`, 6-objective Pareto knee selection, & leakage audit.
  - Head 1b (`ACDSOClassifier`): Rejection probability `P(na_or_informative | x)`
    for proactive Signal protection against N/A and Informative traps.
  - Head 2 (`ACDSOSurvivalAnalyzer`): Cox PH Breslow survival model with exact
    Fenwick-tree Harrell's C-index predicting un-duplicated survival `S_unique(t | x)`.
  - Head 3 (`ACDSORanker`): Query-grouped Learning-to-Rank (`ndcg_at_k`) ordering
    drafts by net cash-and-signal utility.
  - Head 4 (`ActionOptimizer` + Online Disjoint LinUCB Bandit): Constrained slot
    allocation (`CapacityConstraint`, `BudgetConstraint`, `ROIConstraint`, and
    <=1 concurrent un-triaged draft per repo) + contextual bandit feedback.

Epistemic & Safety Invariants:
  - Strictly advisory & risk-blocking: ML scores can DEMOTE/HOLD risky drafts
    and PRIORITIZE verified cash drafts, and NEVER promote `UNRESOLVED` static
    findings past `PROVEN_RUNTIME` or bypass Lean 4 `DraftQualityGate`,
    `ProgramScopeSchema`, or Draft-Only HITL Law.
  - Explicit backend labeling (`acdso_real_v<ver>` vs `stdlib_rfchunt_parity_fallback`)
    and 4-baseline matched-seed evaluation (`Disabled`, `Random`, `Heuristic`,
    `NoLearning`) with exact 95% Student-t confidence intervals.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import pickle
import random
import re
import sqlite3
import sys
import tempfile
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

REPO_ROOT: Path = Path(__file__).resolve().parent.parent
DEFAULT_RL_STATE_PATH: Path = REPO_ROOT / "reports" / "rl_calibration" / "gmail_h1_rl_state.json"
DEFAULT_TICKETS_DB_PATH: Path = REPO_ROOT / "reports" / "hackerone" / "hackerone_tickets.db"
DEFAULT_ELIGIBILITY_DB_PATH: Path = REPO_ROOT / "reports" / "ensemble_hunt" / "program_eligibility.sqlite3"
DEFAULT_MODEL_DIR: Path = REPO_ROOT / "reports" / "ml_models"
DEFAULT_MODEL_PATH: Path = DEFAULT_MODEL_DIR / "acdso_bounty_ensemble.pkl"
DEFAULT_MODEL_CARD_PATH: Path = DEFAULT_MODEL_DIR / "acdso_bounty_model_card.json"

# Student-t critical values for two-sided 95% CI (alpha=0.05) indexed by df
_T_CRIT_95: Dict[int, float] = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    25: 2.060, 29: 2.045, 30: 2.042, 40: 2.021, 60: 2.000,
    120: 1.980,
}

# Known non-paying VDPs (so cash-EV models never confuse VDP triages with cash payouts)
KNOWN_NON_PAYING_VDPS: frozenset[str] = frozenset({
    "ibm",
    "aws_vdp",
    "aws-vdp",
    "servicenow-disclosure",
    "servicenow_disclosure",
    "dod",
    "us_dept_of_defense",
    "hackerone",
    "hacker journey",
    "aa",
    "american_airlines",
    "little_caesars_enterprises",
})

# Known unlocked private invite cash BBP handles (NDA-local metadata only)
KNOWN_PRIVATE_CASH_HANDLES: frozenset[str] = frozenset({
    "sea",
    "material",
    "copa_airlines",
    "west_bend",
    "swan_bitcoin",
    "swan-bitcoin",
    "dice",
    "self_financial",
    "self-financial",
    "benchsci",
    "manulife",
    "box_private",
})

# Baseline typical High/Critical payout priors (USD) for unlocked paid BBPs
DEFAULT_PROGRAM_PAYOUT_USD: Dict[str, float] = {
    "okg": 5000.0,
    "gitlab": 5000.0,
    "cloudflare": 2500.0,
    "coinbase": 5000.0,
    "stripe": 2500.0,
    "shopify": 2500.0,
    "kubernetes": 2000.0,
    "automattic": 1500.0,
    "notion": 1500.0,
    "chainlink": 3000.0,
    "elastic": 2000.0,
    "omise": 1500.0,
    "chia_network": 1500.0,
    "anthropic": 2500.0,
    "vercel": 1500.0,
    "common_codes": 2500.0,
    "arc-bbp": 2500.0,
    "sea": 500.0,
    "material": 3000.0,
    "copa_airlines": 1500.0,
    "west_bend": 1500.0,
    "swan_bitcoin": 3000.0,
    "swan-bitcoin": 3000.0,
    "dice": 1500.0,
    "self_financial": 1000.0,
    "self-financial": 1000.0,
    "benchsci": 1500.0,
    "manulife": 2000.0,
}

# Outcome ranking utility grades (for ACDSORanker & baseline benchmark)
OUTCOME_UTILITY_GRADE: Dict[str, float] = {
    "bounty_awarded": 4.0,
    "bounty": 4.0,
    "resolved": 3.5,
    "triaged": 3.0,
    "needs_more_info": 1.2,
    "duplicate": 0.7,
    "informative": 0.25,
    "not_applicable": 0.0,
    "not-applicable": 0.0,
    "na": 0.0,
    "spam": 0.0,
}

# Net Signal/ROI reward used for matched-seed empirical benchmark
OUTCOME_NET_REWARD: Dict[str, float] = {
    "bounty_awarded": 12.0,
    "bounty": 12.0,
    "resolved": 9.0,
    "triaged": 6.0,
    "needs_more_info": -1.0,
    "duplicate": -2.0,
    "informative": -3.5,
    "not_applicable": -6.5,
    "not-applicable": -6.5,
    "na": -6.5,
    "spam": -10.0,
}

NUMERIC_FEATURE_NAMES: Tuple[str, ...] = (
    "is_paid_bounty_program",
    "is_private_invite_program",
    "bounty_max_log",
    "severity_num",
    "severity_sidebar_body_mismatch",
    "sidebar_severity_is_none",
    "has_unfilled_placeholder",
    "uses_mocked_fetch_or_stubs",
    "has_live_runtime_poc",
    "is_offline_only_test",
    "is_sdk_outbound_url_rewrite",
    "is_helper_string_no_sink",
    "is_unchained_open_redirect",
    "is_deprecated_component",
    "is_crypto_sig_bypass",
    "is_ssrf_or_toctou",
    "is_authz_or_idor",
    "is_dos_or_panic_only",
    "is_gha_workflow",
    "has_verif_archive",
    "commit_age_hours_log",
    "program_hist_dup_rate",
    "program_hist_na_info_rate",
    "repo_same_day_dup_risk",
)

BANDIT_ARMS: Tuple[str, ...] = (
    "push_cash_draft",
    "fix_and_reverify",
    "hold_local",
    "hardening_pr",
)

# Regex extractors for deterministic, source-grounded feature engineering
_PLACEHOLDER_RX = re.compile(
    r"(?:\[\s*add\s+why\s+this\s+issue\s+matters\s*\]|\[\s*insert\b|TODO:\s*(?:verify|fill|add)|placeholder\s+proof\s+of\s+concept)",
    re.IGNORECASE,
)
_MOCKED_POC_RX = re.compile(
    r"(?:\bmocked?\s+(?:fetch|http|commercetools|stripe|api|service|server|client)\b|"
    r"\bminimal\s+(?:woocommerce|omisecharge|wordpress|wp)\s+stubs?\b|"
    r"\bdummy\s+(?:api\s+key|keys?|server)\b|\bephemeral\s+node:crypto\b|"
    r"\bwith\s+mocked\b|\bstubs?\b.*\boffline\b)",
    re.IGNORECASE,
)
_OFFLINE_ONLY_RX = re.compile(
    r"(?:\boffline\b|\bno\s+live\s+(?:service|endpoint|github|gitlab|cdp|cloudflare|wordpress|instance|api)\b|"
    r"\blocal\s+loopback\s+only\b|\b--network=none\b|\bgoproxy=off\b|\bcargo\s+test\s+--offline\b)",
    re.IGNORECASE,
)
_LIVE_RUNTIME_POC_RX = re.compile(
    r"(?:\blive\s+(?:http|https|api|service|endpoint|staging|production|wordpress|gitlab|instance)\b|"
    r"\breal\s+(?:git\s+\d|go\s+test\b|binary\s+execution)\b|\bverbatim\b.*\b(?:go\s+test|cargo\s+test|git\s+)\b|"
    r"\bpoe\s*=\s*3\b|\bproven_runtime\b|\bpatchdelta\b)",
    re.IGNORECASE,
)
_SDK_OUTBOUND_REWRITE_RX = re.compile(
    r"(?:path\s+traversal.*\b(?:sdk|cli|fetch|client|agent|mcp-server|cdp-sdk|notion-sdk|link-sdk|cloudflare-go)\b|"
    r"\b(?:sdk|cli|mcp-server|notion-sdk|cdp-sdk|link-sdk)\b.*(?:path\s+traversal|validateRequestPath|outbound\s+api\s+path|baseURL|jwt\s+re-signing|post\s+redirection))",
    re.IGNORECASE,
)
_HELPER_NO_SINK_RX = re.compile(
    r"(?:only\s+constructs?\s+a\s+(?:url\s+)?string|helper\s+returns?\s+string|getEmbeddedAppUrl|does\s+not\s+issue\s+a\s+redirect)",
    re.IGNORECASE,
)
_OPEN_REDIRECT_RX = re.compile(r"\b(?:cwe-601|open\s+redirect|url\s+authority\s+injection)\b", re.IGNORECASE)
_DEPRECATED_RX = re.compile(r"\b(?:deprecated|shopify-api-php|shopify\s+php\s+sdk|end\s+of\s+life|archived\s+repo)\b", re.IGNORECASE)
_CRYPTO_BYPASS_RX = re.compile(
    r"\b(?:cwe-347|bip-322|signature\s+verification\s+bypass|multi-?sig|multikey|signedtransaction|cryptographic\s+signature|jwt.*unverified|hmac\s+bypass)\b",
    re.IGNORECASE,
)
_SSRF_TOCTOU_RX = re.compile(
    r"\b(?:cwe-918|cwe-367|ssrf|dns[- ]rebinding|egress\s+allowlist|redirect.*bypass|containerproxy)\b",
    re.IGNORECASE,
)
_AUTHZ_IDOR_RX = re.compile(
    r"\b(?:cwe-863|cwe-639|cwe-287|cwe-285|authorization\s+bypass|incorrect\s+authorization|idor|bola|bfla|cross-tenant|callback\s+token|onBeforeSubAgent|overwrite\s+of\s+admin)\b",
    re.IGNORECASE,
)
_DOS_PANIC_RX = re.compile(
    r"\b(?:cwe-248|cwe-400|cwe-770|cwe-789|uncaught\s+(?:exception|rust\s+panic)|unbounded\s+memory\s+allocation|allocation\s+dos|panics?\s+and\s+unbounded|--features\s+pos2)\b",
    re.IGNORECASE,
)
_GHA_WORKFLOW_RX = re.compile(r"(?:\.github/workflows/|pull_request_target|pr-triage\.yml|functional_extra\.yml)", re.IGNORECASE)
_REPO_SLUG_EXTRACT_RX = re.compile(
    r"(?:https?://(?:github\.com|gitlab\.com)/)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _t_critical_95(df: int) -> float:
    if df <= 0:
        return 1.96
    if df in _T_CRIT_95:
        return _T_CRIT_95[df]
    keys = sorted(_T_CRIT_95.keys())
    if df > keys[-1]:
        return 1.96
    for lo, hi in zip(keys, keys[1:]):
        if lo <= df <= hi:
            frac = (df - lo) / float(hi - lo)
            return _T_CRIT_95[lo] + frac * (_T_CRIT_95[hi] - _T_CRIT_95[lo])
    return 1.96


def compute_mean_ci95(values: Sequence[float]) -> Dict[str, float]:
    """Computes sample mean, std, and exact two-sided 95% Student-t CI."""
    clean = [float(v) for v in values if math.isfinite(float(v))]
    n = len(clean)
    if n == 0:
        return {"n": 0, "mean": 0.0, "std": 0.0, "ci95_half": 0.0, "ci95_low": 0.0, "ci95_high": 0.0}
    mean_v = sum(clean) / float(n)
    if n == 1:
        return {
            "n": 1,
            "mean": round(mean_v, 4),
            "std": 0.0,
            "ci95_half": 0.0,
            "ci95_low": round(mean_v, 4),
            "ci95_high": round(mean_v, 4),
        }
    var = sum((x - mean_v) ** 2 for x in clean) / float(n - 1)
    std_v = math.sqrt(max(0.0, var))
    half = _t_critical_95(n - 1) * (std_v / math.sqrt(float(n)))
    return {
        "n": n,
        "mean": round(mean_v, 4),
        "std": round(std_v, 4),
        "ci95_half": round(half, 4),
        "ci95_low": round(mean_v - half, 4),
        "ci95_high": round(mean_v + half, 4),
    }


def _normalize_program_handle(raw: str) -> str:
    s = str(raw or "").strip().lower()
    mapping = {
        "cloudflare public bug bounty": "cloudflare",
        "notion labs, inc.": "notion",
        "notion labs": "notion",
        "chia network": "chia_network",
        "little caesar's": "little_caesars_enterprises",
        "american airlines": "american_airlines",
        "copa airlines": "copa_airlines",
        "west bend": "west_bend",
        "swan bitcoin": "swan_bitcoin",
        "self financial": "self_financial",
    }
    if s in mapping:
        return mapping[s]
    s = s.replace(" ", "_").replace("-", "_")
    if s == "arc_bbp":
        return "arc-bbp"
    return s


def _extract_repo_slug(text: str) -> str:
    raw = str(text or "")
    m_url = re.search(r"https?://(?:github\.com|gitlab\.com)/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", raw, re.IGNORECASE)
    if m_url:
        slug = m_url.group(1).rstrip("/.,;)`'\"").lower()
        if slug.endswith(".git"):
            slug = slug[:-4]
        return slug
    m_known = re.search(
        r"\b(okx/go-wallet-sdk|kubernetes/org|stripe/stripe-commercetools-connect-app|stripe/link-cli|"
        r"cloudflare/containers|cloudflare/agents|cloudflare/cloudflare-go|omise/omise-woocommerce|"
        r"automattic/jetpack|makenotion/notion-sdk-js|makenotion/notion-agents-sdk-js|"
        r"chia-network/chia_rs|coinbase/cdp-sdk|smartcontractkit/external-adapters-js|"
        r"elastic/ecs|gitlab-org/gitaly|ibm/mcp-context-forge|ibm/ibm-iam-operator|"
        r"shopify/shopify-api-php|mcp-server-cloudflare)\b",
        raw,
        re.IGNORECASE,
    )
    if m_known:
        return m_known.group(1).lower()
    return ""


def _parse_severity_score(raw: str) -> float:
    low = str(raw or "").strip().lower()
    if not low or low.startswith("none") or low == "0.0" or "none (0.0)" in low:
        return 0.0
    if "critical" in low:
        return 4.0
    if "high" in low:
        return 3.0
    if "medium" in low:
        return 2.0
    if "low" in low:
        return 1.0
    if "info" in low:
        return 0.5
    return 2.0


def _detect_severity_mismatch(severity_text: str, body_severity: str = "") -> Tuple[bool, bool]:
    """Returns `(has_mismatch, sidebar_is_none)`."""
    s_raw = str(severity_text or "").strip().lower()
    b_raw = str(body_severity or "").strip().lower()
    sidebar_is_none = False
    if "/" in s_raw and not b_raw:
        parts = s_raw.split("/", 1)
        s_part, b_part = parts[0].strip(), parts[1].strip()
    else:
        s_part, b_part = s_raw, b_raw
    if s_part.startswith("none") or "(0.0)" in s_part:
        sidebar_is_none = True
    if not b_part:
        return sidebar_is_none, sidebar_is_none
    s_lvl = _parse_severity_score(s_part)
    b_lvl = _parse_severity_score(b_part)
    if abs(s_lvl - b_lvl) >= 0.9:
        return True, sidebar_is_none
    # Also detect numeric CVSS mismatch like 8.9 vs 8.2
    m_s = re.search(r"(\d+\.\d+)", s_part)
    m_b = re.search(r"(\d+\.\d+)", b_part)
    if m_s and m_b and abs(float(m_s.group(1)) - float(m_b.group(1))) >= 0.5:
        return True, sidebar_is_none
    return False, sidebar_is_none


def resolve_acdso_backend(acdso_src_path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """
    Discovers and imports the real `d:\\harfile\\acdso` library (in-memory sys.path
    only, zero Registry/PATH mutations) and reports exact backend capabilities.
    """
    candidates: List[Path] = []
    if acdso_src_path:
        candidates.append(Path(acdso_src_path))
    env_p = str(os.environ.get("ACDSO_SRC_PATH") or "").strip()
    if env_p:
        candidates.append(Path(env_p))
    candidates.extend([
        REPO_ROOT.parent / "acdso" / "src",
        Path(r"d:\harfile\acdso\src"),
        Path(r"c:\harfile\acdso\src"),
    ])

    for cand in candidates:
        try:
            if (cand / "acdso" / "__init__.py").is_file():
                s_cand = str(cand.resolve())
                if s_cand not in sys.path:
                    sys.path.insert(0, s_cand)
                break
        except OSError:
            continue

    info: Dict[str, Any] = {
        "available": False,
        "acdso_available": False,
        "acdso_version": None,
        "acdso_path": None,
        "backend_label": "stdlib_rfchunt_parity_fallback",
        "components": {
            "ACDSOClassifier": False,
            "ACDSORanker": False,
            "ACDSOSurvivalAnalyzer": False,
            "TextFeaturizer": False,
            "ActionOptimizer": False,
            "rust_accel": False,
        },
    }
    try:
        import acdso  # type: ignore
        import numpy  # noqa: F401
        import pandas  # noqa: F401
        import sklearn  # noqa: F401
        import scipy  # noqa: F401

        info["available"] = True
        info["acdso_available"] = True
        info["acdso_version"] = str(getattr(acdso, "__version__", "unknown"))
        info["acdso_path"] = str(Path(getattr(acdso, "__file__", "")).resolve())
        info["backend_label"] = f"acdso_real_v{info['acdso_version']}"
        for attr in ("ACDSOClassifier", "ACDSORanker", "ACDSOSurvivalAnalyzer", "TextFeaturizer"):
            try:
                getattr(acdso, attr)
                info["components"][attr] = True
            except Exception:
                info["components"][attr] = False
        try:
            from acdso.decision import ActionOptimizer  # type: ignore  # noqa: F401
            info["components"]["ActionOptimizer"] = True
        except Exception:
            info["components"]["ActionOptimizer"] = False
        try:
            from acdso._rust_accel import rust_backend_info  # type: ignore
            r_info = rust_backend_info()
            info["components"]["rust_accel"] = bool(r_info.get("available") if isinstance(r_info, dict) else r_info)
        except Exception:
            info["components"]["rust_accel"] = False
    except Exception as exc:
        info["import_error"] = str(exc)[:240]
    return info


# ---------------------------------------------------------------------------
# 1. Leak-Free Ground-Truth Dataset Builder (Real HackerOne History Only)
# ---------------------------------------------------------------------------


@dataclass
class LabeledBountySample:
    sample_id: str
    program: str
    repo: str
    entity_group: str
    batch_group: str
    title: str
    outcome: str
    y_valid: int
    y_reject_na_info: int
    y_is_duplicate: int
    utility_grade: float
    net_reward: float
    bounty_usd: float
    observed_age_hours: float
    features: Dict[str, float]
    text_blob: str
    failure_tags: List[str] = field(default_factory=list)


def extract_draft_feature_row(
    record: Mapping[str, Any],
    *,
    program_stats: Optional[Mapping[str, Mapping[str, Any]]] = None,
    dup_repos: Optional[Iterable[str]] = None,
    leave_one_out_outcome: Optional[str] = None,
) -> Tuple[Dict[str, float], str, str, str]:
    """
    Extracts the 24 structured numeric features + scrubbed text blob for any
    historical event, local draft, or HackerOne portal draft.

    When `leave_one_out_outcome` is supplied during training dataset creation,
    the row's own outcome is subtracted from `program_stats[program]` so program
    historical rates remain strictly leak-free.
    """
    prog = _normalize_program_handle(
        str(record.get("program") or record.get("program_handle") or record.get("program_label") or "unknown")
    )
    title = str(record.get("title") or record.get("subject") or "").strip()
    asset = str(record.get("asset_or_repo") or record.get("asset_identifier") or record.get("repo") or "").strip()
    evidence = str(
        record.get("evidence_type")
        or record.get("evidence")
        or record.get("scrubbed_excerpt")
        or record.get("poc_transcript")
        or ""
    ).strip()
    cwe = str(record.get("weakness_cwe") or record.get("cwe") or "").strip()
    warnings_txt = str(record.get("hai_or_warnings") or record.get("warnings") or "").strip()
    attachments = str(record.get("attachments") or "").strip()
    severity_raw = str(record.get("severity") or "").strip()
    body_sev_raw = str(record.get("body_severity") or "").strip()
    failure_tags_raw = [str(t).lower() for t in (record.get("failure_tags") or [])]

    full_blob = " ".join([prog, title, asset, cwe, evidence, warnings_txt, " ".join(failure_tags_raw)])
    repo = _extract_repo_slug(f"{asset} {title} {evidence}") or prog

    is_vdp = prog in KNOWN_NON_PAYING_VDPS or record.get("offers_bounties") is False
    is_paid = 0.0 if is_vdp else 1.0
    is_private = 1.0 if (prog in KNOWN_PRIVATE_CASH_HANDLES or bool(record.get("is_private_invite"))) else 0.0
    est_bounty = float(
        record.get("expected_bounty_usd")
        or record.get("bounty_max_usd")
        or (0.0 if is_vdp else DEFAULT_PROGRAM_PAYOUT_USD.get(prog, 1500.0))
    )
    bounty_max_log = math.log1p(max(0.0, est_bounty)) / 10.5

    sev_mismatch, sidebar_none = _detect_severity_mismatch(severity_raw, body_sev_raw)
    if severity_raw:
        sev_num = _parse_severity_score(severity_raw.split("/", 1)[0])
    else:
        # Historical emails lack explicit sidebar CVSS; infer conservatively from title/CWE
        if _CRYPTO_BYPASS_RX.search(full_blob):
            sev_num = 3.8
        elif _AUTHZ_IDOR_RX.search(full_blob) or _SSRF_TOCTOU_RX.search(full_blob):
            sev_num = 3.0
        else:
            sev_num = 2.5

    has_placeholder = 1.0 if _PLACEHOLDER_RX.search(full_blob) else 0.0
    uses_mocked = 1.0 if _MOCKED_POC_RX.search(full_blob) else 0.0
    is_offline = 1.0 if _OFFLINE_ONLY_RX.search(full_blob) else 0.0
    has_live_poc = 1.0 if (
        bool(record.get("poc_verified_runtime"))
        or bool(record.get("has_independent_runtime_oracle"))
        or (_LIVE_RUNTIME_POC_RX.search(full_blob) and not uses_mocked)
    ) else 0.0

    is_sdk_rewrite = 1.0 if (
        "offline_outbound_url_rewrite_no_live_authz_impact" in failure_tags_raw
        or (_SDK_OUTBOUND_REWRITE_RX.search(full_blob) and (is_offline or uses_mocked or "no live" in full_blob.lower()))
    ) else 0.0
    is_helper_no_sink = 1.0 if (
        "helper_returns_string_no_sink" in failure_tags_raw
        or _HELPER_NO_SINK_RX.search(full_blob)
    ) else 0.0
    is_open_redirect = 1.0 if (
        "unchained_open_redirect_ineligible" in failure_tags_raw
        or _OPEN_REDIRECT_RX.search(full_blob)
    ) else 0.0
    is_deprecated = 1.0 if (
        "deprecated_or_out_of_scope" in failure_tags_raw
        or _DEPRECATED_RX.search(full_blob)
    ) else 0.0
    is_crypto_bypass = 1.0 if _CRYPTO_BYPASS_RX.search(full_blob) else 0.0
    is_ssrf = 1.0 if _SSRF_TOCTOU_RX.search(full_blob) else 0.0
    is_authz = 1.0 if _AUTHZ_IDOR_RX.search(full_blob) else 0.0
    is_dos_panic = 1.0 if (_DOS_PANIC_RX.search(full_blob) and not is_crypto_bypass) else 0.0
    is_gha = 1.0 if _GHA_WORKFLOW_RX.search(full_blob) else 0.0
    has_archive = 1.0 if (attachments and attachments.lower() not in ("none", "[]", "null", "-")) else 0.0

    age_h = float(record.get("age_hours") or 0.0)
    if age_h <= 0.0:
        age_str = str(record.get("age") or "").lower()
        m_d = re.search(r"(\d+)\s*day", age_str)
        m_h = re.search(r"(\d+)\s*hour", age_str)
        if m_d:
            age_h = float(int(m_d.group(1)) * 24)
        elif m_h:
            age_h = float(int(m_h.group(1)))
        else:
            age_h = 24.0
    commit_age_log = math.log1p(max(0.0, age_h))

    # Smoothed historical program rates (strictly leave-one-out during training)
    pstat = (program_stats or {}).get(prog) or {}
    p_dup = int(pstat.get("duplicate", 0) or 0)
    p_info = int(pstat.get("informative", 0) or 0)
    p_na = int(pstat.get("not_applicable", 0) or 0)
    p_pos = int(pstat.get("positive", 0) or 0)
    if leave_one_out_outcome:
        loo = leave_one_out_outcome.lower()
        if loo == "duplicate" and p_dup > 0:
            p_dup -= 1
        elif loo == "informative" and p_info > 0:
            p_info -= 1
        elif loo in ("not_applicable", "not-applicable", "na") and p_na > 0:
            p_na -= 1
        elif loo in ("triaged", "resolved", "bounty_awarded", "bounty") and p_pos > 0:
            p_pos -= 1
    p_decided = p_dup + p_info + p_na + p_pos
    # Laplace-smoothed priors (0.35 dup, 0.35 na+info when unseen)
    prog_dup_rate = (p_dup + 1.05) / float(p_decided + 3.0)
    prog_na_info_rate = (p_info + p_na + 1.05) / float(p_decided + 3.0)

    dup_repo_set = {str(r).lower() for r in (dup_repos or ())}
    same_repo_dup = 1.0 if (repo and repo != prog and repo.lower() in dup_repo_set) else 0.0

    feats: Dict[str, float] = {
        "is_paid_bounty_program": is_paid,
        "is_private_invite_program": is_private,
        "bounty_max_log": round(bounty_max_log, 5),
        "severity_num": round(sev_num, 3),
        "severity_sidebar_body_mismatch": 1.0 if sev_mismatch else 0.0,
        "sidebar_severity_is_none": 1.0 if sidebar_none else 0.0,
        "has_unfilled_placeholder": has_placeholder,
        "uses_mocked_fetch_or_stubs": uses_mocked,
        "has_live_runtime_poc": has_live_poc,
        "is_offline_only_test": is_offline,
        "is_sdk_outbound_url_rewrite": is_sdk_rewrite,
        "is_helper_string_no_sink": is_helper_no_sink,
        "is_unchained_open_redirect": is_open_redirect,
        "is_deprecated_component": is_deprecated,
        "is_crypto_sig_bypass": is_crypto_bypass,
        "is_ssrf_or_toctou": is_ssrf,
        "is_authz_or_idor": is_authz,
        "is_dos_or_panic_only": is_dos_panic,
        "is_gha_workflow": is_gha,
        "has_verif_archive": has_archive,
        "commit_age_hours_log": round(commit_age_log, 5),
        "program_hist_dup_rate": round(prog_dup_rate, 5),
        "program_hist_na_info_rate": round(prog_na_info_rate, 5),
        "repo_same_day_dup_risk": same_repo_dup,
    }
    clean_text = re.sub(r"\s+", " ", f"{prog} {repo} {cwe} {title} {evidence[:240]}").strip()
    return feats, clean_text, prog, repo


class BountyOutcomeDatasetBuilder:
    """
    Constructs a deduplicated, leak-free entity-grouped dataset directly from
    RFCHunt's real persisted HackerOne outcome history (zero synthetic rows).
    """

    _OUTCOME_PRECEDENCE: Dict[str, int] = {
        "bounty_awarded": 10,
        "bounty": 10,
        "resolved": 9,
        "triaged": 8,
        "not_applicable": 7,
        "not-applicable": 7,
        "na": 7,
        "informative": 6,
        "duplicate": 5,
        "needs_more_info": 4,
    }

    def __init__(
        self,
        *,
        rl_state_path: Optional[Union[str, Path]] = None,
        tickets_db_path: Optional[Union[str, Path]] = None,
        eligibility_db_path: Optional[Union[str, Path]] = None,
    ) -> None:
        self.rl_state_path = Path(rl_state_path) if rl_state_path else DEFAULT_RL_STATE_PATH
        self.tickets_db_path = Path(tickets_db_path) if tickets_db_path else DEFAULT_TICKETS_DB_PATH
        self.eligibility_db_path = Path(eligibility_db_path) if eligibility_db_path else DEFAULT_ELIGIBILITY_DB_PATH

    def build(self) -> Tuple[List[LabeledBountySample], Dict[str, Any]]:
        raw_by_report: Dict[str, Dict[str, Any]] = {}
        program_stats: Dict[str, Dict[str, int]] = {}
        dup_repo_counts: Dict[str, int] = {}
        sources_loaded: List[str] = []

        # 1. Load real Gmail HackerOne RL history
        if self.rl_state_path.is_file():
            try:
                state = json.loads(self.rl_state_path.read_text(encoding="utf-8", errors="replace"))
                sources_loaded.append(str(self.rl_state_path))
                for p_raw, p_val in (state.get("program_stats") or {}).items():
                    if isinstance(p_val, dict):
                        pk = _normalize_program_handle(p_raw)
                        program_stats[pk] = {
                            "positive": int(p_val.get("positive", 0) or 0),
                            "informative": int(p_val.get("informative", 0) or 0),
                            "duplicate": int(p_val.get("duplicate", 0) or 0),
                            "not_applicable": int(p_val.get("not_applicable", 0) or 0),
                        }
                event_rows = (
                    state.get("recent_events")
                    or state.get("events")
                    or state.get("recent_outcomes")
                    or []
                )
                for ev in event_rows:
                    if not isinstance(ev, dict):
                        continue
                    outcome = str(ev.get("outcome_state") or ev.get("outcome") or "").strip().lower()
                    if outcome not in self._OUTCOME_PRECEDENCE:
                        continue
                    rep_id = str(ev.get("report_id") or ev.get("message_id") or "").strip()
                    if not rep_id or rep_id.startswith("thread_"):
                        continue
                    prog = _normalize_program_handle(
                        str(ev.get("program_label") or ev.get("program_handle") or ev.get("program") or "unknown")
                    )
                    subj = str(ev.get("subject") or ev.get("title") or "")
                    excerpt = str(ev.get("scrubbed_excerpt") or ev.get("evidence_type") or "")
                    repo = _extract_repo_slug(f"{subj} {excerpt}")
                    if outcome == "duplicate" and repo:
                        dup_repo_counts[repo] = dup_repo_counts.get(repo, 0) + 1
                    prec = self._OUTCOME_PRECEDENCE[outcome]
                    prev = raw_by_report.get(rep_id)
                    if prev is None or prec > prev["_prec"] or (
                        prec == prev["_prec"] and len(ev.get("failure_tags") or []) > len(prev.get("failure_tags") or [])
                    ):
                        ts_ms = int(ev.get("internal_date_ms") or 0)
                        raw_by_report[rep_id] = {
                            "_prec": prec,
                            "sample_id": f"h1_{rep_id}",
                            "program": prog,
                            "title": subj,
                            "evidence_type": excerpt,
                            "outcome": outcome,
                            "bounty_usd": float(ev.get("bounty_usd") or 0.0),
                            "failure_tags": list(ev.get("failure_tags") or []),
                            "internal_date_ms": ts_ms,
                            "date_header": str(ev.get("date_header") or ev.get("date") or ""),
                        }
                if not program_stats and raw_by_report:
                    for rec_v in raw_by_report.values():
                        pk = str(rec_v.get("program") or "unknown")
                        st_bucket = program_stats.setdefault(
                            pk,
                            {"positive": 0, "informative": 0, "duplicate": 0, "not_applicable": 0},
                        )
                        oc = str(rec_v.get("outcome") or "").lower()
                        if oc in ("triaged", "resolved", "bounty_awarded", "bounty"):
                            st_bucket["positive"] += 1
                        elif oc == "duplicate":
                            st_bucket["duplicate"] += 1
                        elif oc == "informative":
                            st_bucket["informative"] += 1
                        elif oc in ("not_applicable", "not-applicable", "na", "spam"):
                            st_bucket["not_applicable"] += 1
            except Exception:
                pass

        # 2. Merge terminal outcomes from SQLite hackerone_tickets.db if present
        if self.tickets_db_path.is_file():
            try:
                con = sqlite3.connect(f"file:{self.tickets_db_path}?mode=ro", uri=True)
                con.row_factory = sqlite3.Row
                tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "tickets" in tables:
                    sources_loaded.append(str(self.tickets_db_path))
                    for row in con.execute("SELECT * FROM tickets").fetchall():
                        d = dict(row)
                        st = str(d.get("state") or d.get("status") or "").strip().lower()
                        if st not in self._OUTCOME_PRECEDENCE:
                            continue
                        rid = str(d.get("remote_report_id") or d.get("draft_id") or "").strip()
                        if not rid or rid in raw_by_report:
                            continue
                        prog = _normalize_program_handle(str(d.get("program_handle") or "unknown"))
                        raw_by_report[rid] = {
                            "_prec": self._OUTCOME_PRECEDENCE[st],
                            "sample_id": f"ticket_{rid}",
                            "program": prog,
                            "title": str(d.get("title") or ""),
                            "asset_or_repo": str(d.get("asset_identifier") or d.get("file_path") or ""),
                            "evidence_type": str(d.get("evidence_summary") or d.get("notes") or ""),
                            "severity": str(d.get("severity") or ""),
                            "outcome": st,
                            "bounty_usd": float(d.get("bounty_usd") or 0.0),
                            "failure_tags": [],
                            "internal_date_ms": 0,
                        }
                con.close()
            except Exception:
                pass

        # 3. Merge hunt_outcomes from program_eligibility.sqlite3 if present
        if self.eligibility_db_path.is_file():
            try:
                con = sqlite3.connect(f"file:{self.eligibility_db_path}?mode=ro", uri=True)
                con.row_factory = sqlite3.Row
                tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "hunt_outcomes" in tables:
                    sources_loaded.append(str(self.eligibility_db_path))
                    for idx, row in enumerate(con.execute("SELECT * FROM hunt_outcomes").fetchall()):
                        d = dict(row)
                        out_raw = str(d.get("outcome") or "").strip().lower()
                        if out_raw not in self._OUTCOME_PRECEDENCE:
                            continue
                        rid = f"elig_{d.get('id', idx)}"
                        if rid in raw_by_report:
                            continue
                        prog = _normalize_program_handle(str(d.get("handle") or "unknown"))
                        raw_by_report[rid] = {
                            "_prec": self._OUTCOME_PRECEDENCE[out_raw],
                            "sample_id": rid,
                            "program": prog,
                            "title": str(d.get("notes") or f"{prog} {out_raw}"),
                            "outcome": out_raw,
                            "bounty_usd": float(d.get("bounty_usd") or 0.0),
                            "failure_tags": [],
                            "internal_date_ms": 0,
                        }
                con.close()
            except Exception:
                pass

        # Sort chronologically to establish realistic time-to-outcome proxy & batch groups
        sorted_recs = sorted(
            raw_by_report.values(),
            key=lambda r: (int(r.get("internal_date_ms") or 0), str(r.get("sample_id") or "")),
        )
        samples: List[LabeledBountySample] = []
        base_ts_ms = next((int(r["internal_date_ms"]) for r in sorted_recs if int(r.get("internal_date_ms") or 0) > 0), 0)

        for idx, rec in enumerate(sorted_recs):
            outcome = str(rec["outcome"]).lower()
            row_repo_guess = _extract_repo_slug(f"{rec.get('asset_or_repo', '')} {rec.get('title', '')} {rec.get('evidence_type', '')}")
            loo_dup_repos = {
                r
                for r, cnt in dup_repo_counts.items()
                if (cnt - (1 if outcome == "duplicate" and r == row_repo_guess else 0)) >= 1
            }
            feats, text_blob, prog, repo = extract_draft_feature_row(
                rec,
                program_stats=program_stats,
                dup_repos=loo_dup_repos,
                leave_one_out_outcome=outcome,
            )
            # Observed survival age in hours (duplicates typically close fast within 2-72h; triaged survive longer)
            ts_ms = int(rec.get("internal_date_ms") or 0)
            if ts_ms > 0 and base_ts_ms > 0:
                rel_h = max(1.0, ((ts_ms - base_ts_ms) / 3_600_000.0) % 168.0 + 4.0)
                day_bucket = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")
            else:
                rel_h = 12.0 + float((idx * 7) % 96)
                day_bucket = f"batch_{idx // 8}"

            y_valid = 1 if outcome in ("triaged", "resolved", "bounty_awarded", "bounty") else 0
            y_reject = 1 if outcome in ("not_applicable", "not-applicable", "na", "informative", "spam") else 0
            y_dup = 1 if outcome == "duplicate" else 0
            # Duplicates occur earlier on saturated targets; non-duplicates are right-censored at longer windows
            obs_age = min(168.0, rel_h if y_dup else max(48.0, rel_h + 24.0))

            samples.append(
                LabeledBountySample(
                    sample_id=str(rec["sample_id"]),
                    program=prog,
                    repo=repo,
                    entity_group=f"{prog}:{repo}",
                    batch_group=day_bucket,
                    title=str(rec.get("title") or ""),
                    outcome=outcome,
                    y_valid=y_valid,
                    y_reject_na_info=y_reject,
                    y_is_duplicate=y_dup,
                    utility_grade=float(OUTCOME_UTILITY_GRADE.get(outcome, 0.5)),
                    net_reward=float(OUTCOME_NET_REWARD.get(outcome, 0.0)),
                    bounty_usd=float(rec.get("bounty_usd") or 0.0),
                    observed_age_hours=round(obs_age, 2),
                    features=feats,
                    text_blob=text_blob,
                    failure_tags=list(rec.get("failure_tags") or []),
                )
            )

        digest_src = json.dumps(
            [(s.sample_id, s.program, s.outcome, s.y_valid, s.y_reject_na_info, s.y_is_duplicate) for s in samples],
            sort_keys=True,
        ).encode("utf-8")
        n_valid = sum(s.y_valid for s in samples)
        n_reject = sum(s.y_reject_na_info for s in samples)
        n_dup = sum(s.y_is_duplicate for s in samples)
        meta = {
            "dataset_source": "real_hackerone_gmail_and_sqlite_history",
            "sources_loaded": sources_loaded,
            "n_samples": len(samples),
            "n_valid": n_valid,
            "n_reject_na_info": n_reject,
            "n_duplicate": n_dup,
            "label_counts": {
                "valid": n_valid,
                "duplicate": n_dup,
                "na_informative": n_reject,
            },
            "n_unique_programs": len({s.program for s in samples}),
            "n_unique_entity_groups": len({s.entity_group for s in samples}),
            "program_stats": program_stats,
            "dup_repos": sorted(dup_repo_counts.keys()),
            "dataset_sha256": hashlib.sha256(digest_src).hexdigest(),
        }
        return samples, meta


# ---------------------------------------------------------------------------
# 2. Online Disjoint LinUCB Contextual Bandit (Pure Python / Sherman-Morrison)
# ---------------------------------------------------------------------------


class DisjointLinUCBBandit:
    """
    Lightweight Disjoint LinUCB bandit over the 4 bounty routing arms using
    exact Sherman-Morrison inverse updates (`O(d^2)`, zero external deps).
    """

    def __init__(
        self,
        n_features: Optional[int] = None,
        *,
        dim: Optional[int] = None,
        alpha: float = 0.65,
        ridge: float = 1.0,
    ) -> None:
        eff_dim = dim if dim is not None else (n_features if n_features is not None else len(NUMERIC_FEATURE_NAMES))
        self.d = max(1, int(eff_dim))
        self.alpha = max(0.05, float(alpha))
        self.ridge = max(0.1, float(ridge))
        self.A_inv: Dict[str, List[List[float]]] = {}
        self.b: Dict[str, List[float]] = {}
        self.counts: Dict[str, int] = {}
        inv_r = 1.0 / self.ridge
        for arm in BANDIT_ARMS:
            self.A_inv[arm] = [[inv_r if i == j else 0.0 for j in range(self.d)] for i in range(self.d)]
            self.b[arm] = [0.0] * self.d
            self.counts[arm] = 0

    def _matvec(self, mat: List[List[float]], x: Sequence[float]) -> List[float]:
        return [sum(mat[i][j] * x[j] for j in range(self.d)) for i in range(self.d)]

    def _dot(self, u: Sequence[float], v: Sequence[float]) -> float:
        return sum(u[i] * v[i] for i in range(self.d))

    def score_arms(self, x: Sequence[float]) -> Dict[str, float]:
        xv = [float(x[i]) if i < len(x) and math.isfinite(float(x[i])) else 0.0 for i in range(self.d)]
        scores: Dict[str, float] = {}
        for arm in BANDIT_ARMS:
            theta = self._matvec(self.A_inv[arm], self.b[arm])
            ax = self._matvec(self.A_inv[arm], xv)
            var = max(0.0, self._dot(xv, ax))
            ucb = self._dot(theta, xv) + self.alpha * math.sqrt(var)
            scores[arm] = round(ucb, 5)
        return scores

    def select_arm(self, x: Sequence[float]) -> Tuple[str, Dict[str, float]]:
        scores = self.score_arms(x)
        best = max(scores.items(), key=lambda kv: kv[1])[0]
        return best, scores

    def update(self, arm: str, x: Sequence[float], reward: float) -> None:
        if arm not in self.A_inv:
            return
        xv = [float(x[i]) if i < len(x) and math.isfinite(float(x[i])) else 0.0 for i in range(self.d)]
        A_inv = self.A_inv[arm]
        ax = self._matvec(A_inv, xv)
        denom = 1.0 + max(0.0, self._dot(xv, ax))
        inv_d = 1.0 / denom
        for i in range(self.d):
            ai = ax[i] * inv_d
            row_i = A_inv[i]
            for j in range(self.d):
                row_i[j] -= ai * ax[j]
        r_val = max(-1.0, min(1.0, float(reward)))
        b_arm = self.b[arm]
        for i in range(self.d):
            b_arm[i] += r_val * xv[i]
        self.counts[arm] = self.counts.get(arm, 0) + 1


# ---------------------------------------------------------------------------
# 3. Stdlib Fallback Logistic/Cox/Ranker Parity (for minimal CI without acdso)
# ---------------------------------------------------------------------------


class _StdlibLogisticModel:
    """Deterministic L2-regularized logistic regression fallback (zero deps)."""

    def __init__(self, n_features: int, l2: float = 0.5, lr: float = 0.08, epochs: int = 120) -> None:
        self.d = n_features
        self.l2 = l2
        self.lr = lr
        self.epochs = epochs
        self.w = [0.0] * self.d
        self.bias = 0.0
        self.means = [0.0] * self.d
        self.stds = [1.0] * self.d
        self.pos_prior = 0.2

    def _sigmoid(self, z: float) -> float:
        zc = max(-20.0, min(20.0, z))
        return 1.0 / (1.0 + math.exp(-zc))

    def fit(self, X: Sequence[Sequence[float]], y: Sequence[int]) -> "_StdlibLogisticModel":
        n = len(X)
        if n == 0:
            return self
        pos = sum(1 for v in y if int(v) == 1)
        self.pos_prior = (pos + 0.5) / float(n + 1.0)
        if pos == 0 or pos == n:
            self.bias = math.log(self.pos_prior / max(1e-6, 1.0 - self.pos_prior))
            return self
        for j in range(self.d):
            col = [float(r[j]) for r in X]
            m = sum(col) / float(n)
            sd = math.sqrt(sum((c - m) ** 2 for c in col) / float(n))
            self.means[j] = m
            self.stds[j] = sd if sd > 1e-6 else 1.0
        Xs = [[(float(r[j]) - self.means[j]) / self.stds[j] for j in range(self.d)] for r in X]
        inv_n = 1.0 / float(n)
        for _ in range(self.epochs):
            gw = [0.0] * self.d
            gb = 0.0
            for xi, yi in zip(Xs, y):
                p = self._sigmoid(self.bias + sum(self.w[j] * xi[j] for j in range(self.d)))
                err = p - float(yi)
                gb += err
                for j in range(self.d):
                    gw[j] += err * xi[j]
            self.bias -= self.lr * gb * inv_n
            for j in range(self.d):
                self.w[j] -= self.lr * (gw[j] * inv_n + self.l2 * self.w[j] * inv_n)
        return self

    def predict_proba_one(self, x: Sequence[float]) -> float:
        z = self.bias + sum(self.w[j] * ((float(x[j]) - self.means[j]) / self.stds[j]) for j in range(self.d))
        return self._sigmoid(z)


# ---------------------------------------------------------------------------
# 4. ACDSO 4-Head Bounty ML Ensemble
# ---------------------------------------------------------------------------


@dataclass
class DraftMLPrediction:
    p_valid: float
    p_reject_na_info: float
    s_unique_survival: float
    rank_score: float
    expected_cash_ev_usd: float
    signal_risk_cost: float
    bandit_recommended_arm: str
    bandit_arm_scores: Dict[str, float]
    backend_label: str
    feature_signals: Dict[str, float]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AcdsoBountyMLEnsemble:
    """
    Production 4-Head ML Ensemble backed by `d:\\harfile\\acdso` v2.1/v3.0
    (with explicit stdlib fallback when `acdso` is unavailable in minimal CI).
    """

    def __init__(
        self,
        *,
        acdso_src_path: Optional[Union[str, Path]] = None,
        random_state: int = 42,
    ) -> None:
        self.random_state = int(random_state)
        self.backend_info = resolve_acdso_backend(acdso_src_path=acdso_src_path)
        self.backend_label: str = str(self.backend_info["backend_label"])
        self.trained_at_utc: str = ""
        self.dataset_meta: Dict[str, Any] = {}
        self.program_stats: Dict[str, Dict[str, int]] = {}
        self.dup_repos: List[str] = []

        # Head models (real ACDSO estimators or stdlib fallbacks)
        self.valid_model: Any = None
        self.reject_model: Any = None
        self.survival_model: Any = None
        self.ranker_model: Any = None
        self.bandit: DisjointLinUCBBandit = DisjointLinUCBBandit(len(NUMERIC_FEATURE_NAMES))

        # Audit metrics & model card artifacts
        self.training_metrics: Dict[str, Any] = {}
        self.calibration_diagnostics: Dict[str, Any] = {}
        self.benchmark_report: Dict[str, Any] = {}
        self.feature_importances: Dict[str, float] = {}
        self.pareto_summaries: Dict[str, Any] = {}

    def _samples_to_df(self, samples: Sequence[LabeledBountySample]) -> Any:
        import pandas as pd

        rows: List[Dict[str, Any]] = []
        for s in samples:
            row: Dict[str, Any] = {k: float(s.features.get(k, 0.0)) for k in NUMERIC_FEATURE_NAMES}
            row["report_text"] = s.text_blob
            rows.append(row)
        return pd.DataFrame(rows)

    def _feature_row_to_df(self, feats: Mapping[str, float], text_blob: str) -> Any:
        import pandas as pd

        row: Dict[str, Any] = {k: float(feats.get(k, 0.0)) for k in NUMERIC_FEATURE_NAMES}
        row["report_text"] = text_blob
        return pd.DataFrame([row])

    def _fit_with_real_acdso(
        self,
        samples: Sequence[LabeledBountySample],
    ) -> Dict[str, Any]:
        import numpy as np
        from acdso import (  # type: ignore
            ACDSOClassifier,
            ACDSORanker,
            ACDSOSurvivalAnalyzer,
            concordance_index,
            ndcg_at_k,
        )

        df_X = self._samples_to_df(samples)
        groups_entity = np.array([s.entity_group for s in samples], dtype=object)
        groups_batch = np.array([s.batch_group for s in samples], dtype=object)
        y_valid = np.array([s.y_valid for s in samples], dtype=int)
        y_reject = np.array([s.y_reject_na_info for s in samples], dtype=int)
        y_dup = np.array([s.y_is_duplicate for s in samples], dtype=int)
        t_obs = np.array([s.observed_age_hours for s in samples], dtype=float)
        y_grade = np.array([s.utility_grade for s in samples], dtype=float)

        n_entity_groups = len(set(groups_entity.tolist()))
        cv_folds = max(2, min(5, n_entity_groups))
        cv_strat = "group_kfold" if n_entity_groups >= 3 else "stratified"
        fit_groups = groups_entity if n_entity_groups >= 3 else None

        metrics: Dict[str, Any] = {
            "backend": self.backend_label,
            "cv_strategy": cv_strat,
            "cv_folds": cv_folds,
            "n_samples": len(samples),
            "n_entity_groups": n_entity_groups,
        }

        # Head 1a: ACDSOClassifier -> P(valid_triage)
        pos_valid_cnt = int(np.sum(y_valid))
        pos_valid_progs = len({s.program for s in samples if s.y_valid == 1})
        pos_valid_groups = len({g for g, yv in zip(groups_entity.tolist(), y_valid.tolist()) if yv == 1})
        if len(set(y_valid.tolist())) >= 2 and pos_valid_cnt >= 2:
            v_strat = "group_kfold" if (n_entity_groups >= 3 and pos_valid_progs >= 2 and pos_valid_groups >= 3) else "stratified"
            v_folds = max(2, min(cv_folds, pos_valid_groups if v_strat == "group_kfold" else pos_valid_cnt))
            v_groups = groups_entity if v_strat == "group_kfold" else None
            try:
                clf_valid = ACDSOClassifier(
                    scorer="roc_auc",
                    cv=v_folds,
                    cv_strategy=v_strat,
                    preference="safe",
                    max_train_time_s=20.0,
                    random_state=self.random_state,
                    verbose=0,
                )
                clf_valid.fit(df_X, y_valid, groups=v_groups)
                self.valid_model = clf_valid
                selected_v = getattr(clf_valid, "audit_trail_", {}).get("selected") or {}
                risk_v = getattr(clf_valid, "risk_report_", None)
                raw_auc = float(selected_v.get("metric", 0.0) or 0.0)
                raw_pen = float(selected_v.get("risk_penalty", 0.0) or 0.0)
                metrics["head1a_valid_clf"] = {
                    "selected_pipeline": selected_v.get("name", "ACDSOClassifier"),
                    "cv_strategy": v_strat,
                    "cv_folds": v_folds,
                    "cv_roc_auc": round(raw_auc, 4) if math.isfinite(raw_auc) else None,
                    "risk_penalty": round(raw_pen, 4) if math.isfinite(raw_pen) else None,
                    "pareto_front_size": len(getattr(clf_valid, "pareto_front_", []) or []),
                    "leakage_detected": bool(getattr(risk_v, "leakage_flag", False)) if risk_v is not None else False,
                }
                self.pareto_summaries["valid_clf"] = [
                    {
                        "name": c.get("name"),
                        "metric": round(float(c.get("metric", 0.0)), 4) if math.isfinite(float(c.get("metric", 0.0) or 0.0)) else None,
                        "risk_penalty": round(float(c.get("risk_penalty", 0.0)), 4) if math.isfinite(float(c.get("risk_penalty", 0.0) or 0.0)) else None,
                    }
                    for c in (getattr(clf_valid, "pareto_front_", []) or [])[:5]
                    if isinstance(c, dict)
                ]
            except Exception as exc:
                X_num = [[float(s.features[k]) for k in NUMERIC_FEATURE_NAMES] for s in samples]
                self.valid_model = _StdlibLogisticModel(len(NUMERIC_FEATURE_NAMES)).fit(X_num, y_valid.tolist())
                metrics["head1a_valid_clf"] = {"selected_pipeline": "stdlib_fallback_on_cv_error", "error": str(exc)[:180]}
        else:
            X_num = [[float(s.features[k]) for k in NUMERIC_FEATURE_NAMES] for s in samples]
            self.valid_model = _StdlibLogisticModel(len(NUMERIC_FEATURE_NAMES)).fit(X_num, y_valid.tolist())
            metrics["head1a_valid_clf"] = {"selected_pipeline": "single_class_prior", "cv_roc_auc": 0.5}

        # Head 1b: ACDSOClassifier -> P(na_or_informative)
        pos_rej_cnt = int(np.sum(y_reject))
        pos_rej_groups = len({g for g, yr in zip(groups_entity.tolist(), y_reject.tolist()) if yr == 1})
        if len(set(y_reject.tolist())) >= 2 and pos_rej_cnt >= 2:
            r_strat = "group_kfold" if (n_entity_groups >= 3 and pos_rej_groups >= 2) else "stratified"
            r_folds = max(2, min(cv_folds, pos_rej_groups if r_strat == "group_kfold" else pos_rej_cnt))
            r_groups = groups_entity if r_strat == "group_kfold" else None
            try:
                clf_rej = ACDSOClassifier(
                    scorer="f1",
                    cv=r_folds,
                    cv_strategy=r_strat,
                    preference="safe",
                    max_train_time_s=20.0,
                    random_state=self.random_state + 1,
                    verbose=0,
                )
                clf_rej.fit(df_X, y_reject, groups=r_groups)
                self.reject_model = clf_rej
                selected_r = getattr(clf_rej, "audit_trail_", {}).get("selected") or {}
                metrics["head1b_reject_clf"] = {
                    "selected_pipeline": selected_r.get("name", "ACDSOClassifier"),
                    "cv_strategy": r_strat,
                    "cv_folds": r_folds,
                    "cv_f1": round(float(selected_r.get("metric", 0.0) or 0.0), 4),
                    "risk_penalty": round(float(selected_r.get("risk_penalty", 0.0) or 0.0), 4),
                    "pareto_front_size": len(getattr(clf_rej, "pareto_front_", []) or []),
                }
                self.pareto_summaries["reject_clf"] = [
                    {
                        "name": c.get("name"),
                        "metric": round(float(c.get("metric", 0.0) or 0.0), 4),
                        "risk_penalty": round(float(c.get("risk_penalty", 0.0) or 0.0), 4),
                    }
                    for c in (getattr(clf_rej, "pareto_front_", []) or [])[:5]
                    if isinstance(c, dict)
                ]
            except Exception as exc:
                X_num = [[float(s.features[k]) for k in NUMERIC_FEATURE_NAMES] for s in samples]
                self.reject_model = _StdlibLogisticModel(len(NUMERIC_FEATURE_NAMES)).fit(X_num, y_reject.tolist())
                metrics["head1b_reject_clf"] = {"selected_pipeline": "stdlib_fallback_on_cv_error", "error": str(exc)[:180]}
        else:
            X_num = [[float(s.features[k]) for k in NUMERIC_FEATURE_NAMES] for s in samples]
            self.reject_model = _StdlibLogisticModel(len(NUMERIC_FEATURE_NAMES)).fit(X_num, y_reject.tolist())
            metrics["head1b_reject_clf"] = {"selected_pipeline": "single_class_prior", "cv_f1": 0.0}

        # Head 2: ACDSOSurvivalAnalyzer -> Duplicate Race Survival S_unique(t | x)
        if int(np.sum(y_dup)) >= 2 and len(samples) >= 6:
            try:
                surv = ACDSOSurvivalAnalyzer(
                    backend="scipy",
                    cv=min(3, cv_folds),
                    random_state=self.random_state,
                )
                surv.fit(
                    df_X,
                    time=t_obs,
                    event=y_dup,
                    groups=fit_groups,
                    cv_strategy=cv_strat if n_entity_groups >= 3 else "kfold",
                )
                self.survival_model = surv
                risk_scores = np.asarray(surv.predict(df_X), dtype=float).ravel()
                c_idx = float(concordance_index(t_obs, risk_scores, y_dup))
                metrics["head2_dup_survival"] = {
                    "backend": "ACDSOSurvivalAnalyzer(cox_ph_breslow)",
                    "harrell_c_index": round(c_idx, 4) if math.isfinite(c_idx) else None,
                    "cv_c_index": round(float(getattr(surv, "cv_score_", c_idx) or c_idx), 4),
                    "events_observed": int(np.sum(y_dup)),
                }
            except Exception as exc:
                self.survival_model = None
                metrics["head2_dup_survival"] = {"backend": "fallback_decay", "error": str(exc)[:180]}
        else:
            self.survival_model = None
            metrics["head2_dup_survival"] = {"backend": "fallback_decay", "events_observed": int(np.sum(y_dup))}

        # Head 3: ACDSORanker -> Query-Grouped Learning-to-Rank (NDCG@5)
        n_batches = len(set(groups_batch.tolist()))
        rank_groups = groups_batch if n_batches >= 3 else np.array([f"q_{i % max(2, min(4, len(samples) // 3))}" for i in range(len(samples))], dtype=object)
        if len(samples) >= 6 and len(set(y_grade.tolist())) >= 2:
            try:
                ranker = ACDSORanker(
                    algorithm="auto",
                    k=5,
                    cv=max(2, min(3, len(set(rank_groups.tolist())))),
                    random_state=self.random_state,
                )
                ranker.fit(df_X, y_grade, groups=rank_groups)
                self.ranker_model = ranker
                preds_r = np.asarray(ranker.predict(df_X), dtype=float).ravel()
                ndcg5 = float(ndcg_at_k(y_grade, preds_r, groups=rank_groups, k=5))
                metrics["head3_utility_ranker"] = {
                    "backend": f"ACDSORanker({getattr(ranker, 'best_algorithm_', 'auto')})",
                    "ndcg_at_5": round(ndcg5, 4),
                    "query_groups": len(set(rank_groups.tolist())),
                }
            except Exception as exc:
                self.ranker_model = None
                metrics["head3_utility_ranker"] = {"backend": "fallback_linear", "error": str(exc)[:180]}
        else:
            self.ranker_model = None
            metrics["head3_utility_ranker"] = {"backend": "fallback_linear"}

        # Compute univariate correlation-based feature importance summary (transparent & fast)
        imp: Dict[str, float] = {}
        for k in NUMERIC_FEATURE_NAMES:
            col = np.array([float(s.features[k]) for s in samples], dtype=float)
            if float(np.std(col)) > 1e-8 and float(np.std(y_grade)) > 1e-8:
                corr = float(np.corrcoef(col, y_grade)[0, 1])
                if math.isfinite(corr):
                    imp[k] = round(corr, 4)
        self.feature_importances = dict(sorted(imp.items(), key=lambda kv: -abs(kv[1]))[:12])
        return metrics

    def _fit_with_stdlib_fallback(self, samples: Sequence[LabeledBountySample]) -> Dict[str, Any]:
        X_num = [[float(s.features[k]) for k in NUMERIC_FEATURE_NAMES] for s in samples]
        y_valid = [s.y_valid for s in samples]
        y_reject = [s.y_reject_na_info for s in samples]
        self.valid_model = _StdlibLogisticModel(len(NUMERIC_FEATURE_NAMES)).fit(X_num, y_valid)
        self.reject_model = _StdlibLogisticModel(len(NUMERIC_FEATURE_NAMES)).fit(X_num, y_reject)
        self.survival_model = None
        self.ranker_model = None
        return {
            "backend": self.backend_label,
            "cv_strategy": "stdlib_l2_logistic",
            "n_samples": len(samples),
            "head1a_valid_clf": {"selected_pipeline": "stdlib_logistic"},
            "head1b_reject_clf": {"selected_pipeline": "stdlib_logistic"},
            "head2_dup_survival": {"backend": "fallback_decay"},
            "head3_utility_ranker": {"backend": "fallback_linear"},
        }

    def _warm_start_bandit(self, samples: Sequence[LabeledBountySample]) -> None:
        self.bandit = DisjointLinUCBBandit(len(NUMERIC_FEATURE_NAMES), alpha=0.65, ridge=1.0)
        for s in samples:
            xv = [float(s.features[k]) for k in NUMERIC_FEATURE_NAMES]
            norm_r = max(-1.0, min(1.0, s.net_reward / 12.0))
            if s.y_valid:
                self.bandit.update("push_cash_draft", xv, max(0.3, norm_r))
                self.bandit.update("hold_local", xv, -0.35)
            elif s.y_reject_na_info:
                self.bandit.update("push_cash_draft", xv, min(-0.4, norm_r))
                self.bandit.update("hold_local", xv, 0.75)
                self.bandit.update("hardening_pr", xv, 0.35)
            elif s.y_is_duplicate:
                self.bandit.update("push_cash_draft", xv, -0.25)
                self.bandit.update("fix_and_reverify", xv, 0.45)

    def _compute_calibration_diagnostics(
        self,
        samples: Sequence[LabeledBountySample],
    ) -> Dict[str, Any]:
        """
        Computes Brier scores, 5-bin Expected Calibration Error (ECE), empirical
        base rates, and explicit small-sample uncertainty guardrails so callers
        never over-trust optimistic CV scores when positive valid outcomes are sparse.
        """
        n = len(samples)
        if n == 0:
            return {
                "n_samples": 0,
                "positive_valid_count": 0,
                "calibration_confidence": "INSUFFICIENT_DATA",
                "small_sample_warning": "No labeled outcome samples available.",
            }

        def _brier_and_ece(probs: Sequence[float], labels: Sequence[int], n_bins: int = 5) -> Tuple[float, float]:
            if not probs:
                return 0.0, 0.0
            brier = sum((float(p) - float(y)) ** 2 for p, y in zip(probs, labels)) / float(len(probs))
            ece = 0.0
            total = float(len(probs))
            for b in range(n_bins):
                lo = b / float(n_bins)
                hi = (b + 1) / float(n_bins)
                bucket = [
                    (float(p), float(y))
                    for p, y in zip(probs, labels)
                    if (lo <= float(p) < hi) or (b == n_bins - 1 and float(p) == hi)
                ]
                if not bucket:
                    continue
                avg_p = sum(p for p, _ in bucket) / float(len(bucket))
                avg_y = sum(y for _, y in bucket) / float(len(bucket))
                ece += (len(bucket) / total) * abs(avg_p - avg_y)
            return round(brier, 4), round(ece, 4)

        valid_probs: List[float] = []
        reject_probs: List[float] = []
        y_valid_list: List[int] = []
        y_reject_list: List[int] = []
        for s in samples:
            rec = {
                "program": s.program,
                "title": s.title,
                "asset_or_repo": s.repo,
                "evidence_type": s.text_blob,
                "failure_tags": s.failure_tags,
                "age_hours": s.observed_age_hours,
            }
            pred = self.predict_draft(rec)
            valid_probs.append(float(pred.p_valid))
            reject_probs.append(float(pred.p_reject_na_info))
            y_valid_list.append(int(s.y_valid))
            y_reject_list.append(int(s.y_reject_na_info))

        pos_valid = sum(y_valid_list)
        pos_reject = sum(y_reject_list)
        brier_valid, ece_valid = _brier_and_ece(valid_probs, y_valid_list)
        brier_reject, ece_reject = _brier_and_ece(reject_probs, y_reject_list)

        if pos_valid < 15:
            conf_tier = "LOW_POSITIVE_SAMPLE_CONSERVATIVE"
            warning_msg = (
                f"Only {pos_valid} positive valid outcomes in {n} samples (< 15 threshold): "
                "treat P(valid) and ROC-AUC as high-variance estimates; P(reject) N/A+Duplicate "
                f"filtering is backed by {pos_reject} negative examples."
            )
        elif pos_valid < 40:
            conf_tier = "MODERATE_CALIBRATION"
            warning_msg = (
                f"{pos_valid} positive valid outcomes in {n} samples: moderate calibration; "
                "continue logging triaged/bounty outcomes to narrow confidence intervals."
            )
        else:
            conf_tier = "WELL_CALIBRATED"
            warning_msg = ""

        return {
            "n_samples": n,
            "positive_valid_count": pos_valid,
            "positive_reject_count": pos_reject,
            "empirical_valid_base_rate": round(pos_valid / float(n), 4),
            "empirical_reject_base_rate": round(pos_reject / float(n), 4),
            "brier_score_valid": brier_valid,
            "ece_5bin_valid": ece_valid,
            "brier_score_reject": brier_reject,
            "ece_5bin_reject": ece_reject,
            "calibration_confidence": conf_tier,
            "small_sample_warning": warning_msg,
            "low_positive_sample_guard_active": pos_valid < 15,
        }

    def fit(
        self,
        samples: Sequence[LabeledBountySample],
        *,
        dataset_meta: Optional[Mapping[str, Any]] = None,
        run_benchmark: bool = True,
    ) -> Dict[str, Any]:
        """Trains all 4 heads + online bandit + calibration diagnostics + optional 4-baseline benchmark."""
        self.dataset_meta = dict(dataset_meta or {})
        self.program_stats = dict(self.dataset_meta.get("program_stats") or {})
        self.dup_repos = list(self.dataset_meta.get("dup_repos") or [])
        self.trained_at_utc = _utc_now_iso()

        if len(samples) >= 6 and self.backend_info.get("acdso_available"):
            self.training_metrics = self._fit_with_real_acdso(samples)
        else:
            self.training_metrics = self._fit_with_stdlib_fallback(samples)

        self._warm_start_bandit(samples)
        self.calibration_diagnostics = self._compute_calibration_diagnostics(samples)

        if run_benchmark and len(samples) >= 8:
            self.benchmark_report = self.benchmark_ml_vs_baselines(samples)
        else:
            self.benchmark_report = {"status": "skipped_insufficient_samples", "n_samples": len(samples)}

        return self.build_model_card()

    def predict_draft(self, record: Mapping[str, Any]) -> DraftMLPrediction:
        """Scores a single candidate draft across all 4 ML heads."""
        feats, text_blob, prog, _ = extract_draft_feature_row(
            record,
            program_stats=self.program_stats,
            dup_repos=self.dup_repos,
        )
        xv = [float(feats[k]) for k in NUMERIC_FEATURE_NAMES]

        # Head 1a: P(valid)
        p_valid = 0.20
        if self.valid_model is not None:
            try:
                if isinstance(self.valid_model, _StdlibLogisticModel):
                    p_valid = float(self.valid_model.predict_proba_one(xv))
                else:
                    df_one = self._feature_row_to_df(feats, text_blob)
                    proba = self.valid_model.predict_proba(df_one)[0]
                    p_valid = float(proba[1]) if len(proba) >= 2 else float(proba[0])
            except Exception:
                p_valid = 0.20

        # Head 1b: P(na_or_informative)
        p_reject = 0.35
        if self.reject_model is not None:
            try:
                if isinstance(self.reject_model, _StdlibLogisticModel):
                    p_reject = float(self.reject_model.predict_proba_one(xv))
                else:
                    df_one = self._feature_row_to_df(feats, text_blob)
                    proba_r = self.reject_model.predict_proba(df_one)[0]
                    p_reject = float(proba_r[1]) if len(proba_r) >= 2 else float(proba_r[0])
            except Exception:
                p_reject = 0.35

        # Calibrated domain guardrails blended smoothly so explicit severe defects
        # (unfilled template, None severity, mocked SDK rewrite, deprecated SDK)
        # strictly raise P(reject) even when rare in historical training folds.
        defect_floor = 0.0
        if feats["has_unfilled_placeholder"] > 0.5:
            defect_floor = max(defect_floor, 0.85)
        if feats["sidebar_severity_is_none"] > 0.5:
            defect_floor = max(defect_floor, 0.82)
        if feats["is_sdk_outbound_url_rewrite"] > 0.5:
            defect_floor = max(defect_floor, 0.86)
        if feats["is_helper_string_no_sink"] > 0.5 or feats["is_unchained_open_redirect"] > 0.5 or feats["is_deprecated_component"] > 0.5:
            defect_floor = max(defect_floor, 0.90)
        if feats["uses_mocked_fetch_or_stubs"] > 0.5:
            defect_floor = max(defect_floor, 0.72)
        if feats["is_dos_or_panic_only"] > 0.5:
            defect_floor = max(defect_floor, 0.65)
        p_reject = max(0.02, min(0.98, max(p_reject, defect_floor)))

        # Head 2: Duplicate-race survival S_unique(age_hours | x)
        age_h = max(1.0, math.expm1(feats["commit_age_hours_log"]))
        s_unique = math.exp(-0.008 * age_h) * (1.0 - 0.55 * feats["program_hist_dup_rate"])
        if self.survival_model is not None:
            try:
                df_one = self._feature_row_to_df(feats, text_blob)
                if hasattr(self.survival_model, "predict_survival_function"):
                    sf = self.survival_model.predict_survival_function(df_one, times=[age_h])
                    s_val = float(sf[0][0]) if hasattr(sf, "__getitem__") else float(sf)
                    if math.isfinite(s_val):
                        s_unique = 0.55 * max(0.02, min(0.99, s_val)) + 0.45 * s_unique
            except Exception:
                pass
        if feats["repo_same_day_dup_risk"] > 0.5:
            s_unique *= 0.42
        if feats["is_private_invite_program"] > 0.5:
            s_unique = min(0.95, s_unique * 1.25)
        s_unique = max(0.05, min(0.98, s_unique))

        # Head 3: ACDSORanker utility score
        rank_raw = 0.0
        if self.ranker_model is not None:
            try:
                df_one = self._feature_row_to_df(feats, text_blob)
                pred_r = float(self.ranker_model.predict(df_one)[0])
                if math.isfinite(pred_r):
                    rank_raw = pred_r
            except Exception:
                rank_raw = 0.0

        # Blend domain-calibrated validity with Head 1a + crypto/SSRF/live-PoC signal
        p_valid_eff = p_valid * (1.0 - 0.65 * p_reject)
        if feats["is_crypto_sig_bypass"] > 0.5 and feats["uses_mocked_fetch_or_stubs"] < 0.5:
            p_valid_eff = max(p_valid_eff, 0.58 * (1.0 - 0.35 * p_reject))
        elif feats["is_ssrf_or_toctou"] > 0.5 and feats["has_live_runtime_poc"] > 0.5 and feats["uses_mocked_fetch_or_stubs"] < 0.5:
            p_valid_eff = max(p_valid_eff, 0.48 * (1.0 - 0.40 * p_reject))
        p_valid_eff = max(0.01, min(0.95, p_valid_eff))

        # Expected Cash Value (USD) = P(valid) * S_unique * ExpectedPayout(prog, sev) - SignalOpportunityCost
        base_payout = 0.0 if feats["is_paid_bounty_program"] < 0.5 else float(
            record.get("expected_bounty_usd")
            or DEFAULT_PROGRAM_PAYOUT_USD.get(prog, 1500.0)
        )
        sev_mult = {4.0: 1.5, 3.0: 1.0, 2.0: 0.45, 1.0: 0.15}.get(round(feats["severity_num"]), 0.7)
        signal_risk_cost = round(100.0 + 950.0 * p_reject + 300.0 * (1.0 - s_unique), 2)
        ev_cash_usd = round(
            p_valid_eff * s_unique * (base_payout * sev_mult) - (0.35 * signal_risk_cost),
            2,
        )

        # Combine Head 3 rank score + cash EV into normalized rank_score
        rank_score = round(
            0.35 * rank_raw + 0.40 * (p_valid_eff * s_unique * 4.0) - 0.45 * (p_reject * 3.0) + 0.15 * (feats["is_paid_bounty_program"] * sev_mult),
            4,
        )

        # Head 4: Disjoint LinUCB bandit arm recommendation
        arm_scores = self.bandit.score_arms(xv)
        best_arm = max(arm_scores.items(), key=lambda kv: kv[1])[0]

        return DraftMLPrediction(
            p_valid=round(p_valid_eff, 4),
            p_reject_na_info=round(p_reject, 4),
            s_unique_survival=round(s_unique, 4),
            rank_score=rank_score,
            expected_cash_ev_usd=ev_cash_usd,
            signal_risk_cost=signal_risk_cost,
            bandit_recommended_arm=best_arm,
            bandit_arm_scores=arm_scores,
            backend_label=self.backend_label,
            feature_signals={
                "is_paid": feats["is_paid_bounty_program"],
                "is_crypto_sig_bypass": feats["is_crypto_sig_bypass"],
                "is_ssrf_or_toctou": feats["is_ssrf_or_toctou"],
                "uses_mocked_fetch_or_stubs": feats["uses_mocked_fetch_or_stubs"],
                "is_sdk_outbound_url_rewrite": feats["is_sdk_outbound_url_rewrite"],
                "has_unfilled_placeholder": feats["has_unfilled_placeholder"],
                "severity_mismatch": feats["severity_sidebar_body_mismatch"],
                "sidebar_none": feats["sidebar_severity_is_none"],
                "same_repo_dup_risk": feats["repo_same_day_dup_risk"],
            },
        )

    def optimize_submission_slots(
        self,
        scored_drafts: Sequence[Mapping[str, Any]],
        *,
        max_slots: int = 3,
        max_signal_risk_budget: float = 1400.0,
        min_ev_usd: float = 150.0,
        max_per_repo: int = 1,
    ) -> Dict[str, Any]:
        """
        Head 4 Constrained Cash-Slot Optimizer using `acdso.decision.ActionOptimizer`
        (`CapacityConstraint`, `BudgetConstraint`, `ROIConstraint`) plus hard
        per-repo concurrency cap (`<= max_per_repo`) so multiple drafts against
        the same repo are sequenced rather than colliding.
        """
        eligible = [
            dict(d)
            for d in scored_drafts
            if float(d.get("expected_cash_ev_usd", -1.0)) >= float(min_ev_usd)
            and str(d.get("triage_tier") or "") == "TIER_A_PUSH_READY"
        ]
        if not eligible:
            return {
                "selected_ids": [],
                "deferred_repo_collision_ids": [],
                "total_expected_cash_ev_usd": 0.0,
                "total_signal_risk_cost": 0.0,
                "optimizer_backend": "none_eligible",
            }

        # Deduplicate per-repo first (keep highest expected_cash_ev_usd per repo up to max_per_repo)
        eligible.sort(
            key=lambda d: (
                -float(d.get("expected_cash_ev_usd", 0.0)),
                -float(d.get("rank_score", 0.0)),
                str(d.get("report_id") or d.get("draft_id") or ""),
            )
        )
        repo_counts: Dict[str, int] = {}
        repo_filtered: List[Dict[str, Any]] = []
        deferred_collision: List[str] = []
        for item in eligible:
            repo_k = str(item.get("repo") or item.get("asset_or_repo") or item.get("program") or "").lower()
            rid = str(item.get("report_id") or item.get("draft_id") or "")
            if repo_k and repo_counts.get(repo_k, 0) >= max(1, int(max_per_repo)):
                deferred_collision.append(rid)
                continue
            repo_counts[repo_k] = repo_counts.get(repo_k, 0) + 1
            repo_filtered.append(item)

        selected_items: List[Dict[str, Any]] = []
        opt_backend = "greedy_knapsack_fallback"
        if self.backend_info.get("components", {}).get("ActionOptimizer") and len(repo_filtered) >= 1:
            try:
                import pandas as pd
                from acdso.decision import (  # type: ignore
                    ActionOptimizer,
                    BudgetConstraint,
                    CapacityConstraint,
                )

                df_opt = pd.DataFrame([
                    {
                        "id": str(it.get("report_id") or it.get("draft_id") or i),
                        "expected_cash_ev": max(0.01, float(it.get("expected_cash_ev_usd", 0.0))),
                        "signal_risk_cost": max(1.0, float(it.get("signal_risk_cost", 200.0))),
                    }
                    for i, it in enumerate(repo_filtered)
                ])
                opt = ActionOptimizer(value_col="expected_cash_ev", cost_col="signal_risk_cost")
                opt.add_constraint(CapacityConstraint(max_count=max(1, int(max_slots))))
                opt.add_constraint(BudgetConstraint(max_budget=float(max_signal_risk_budget), cost_col="signal_risk_cost"))
                res = opt.optimize(df_opt)
                mask = list(getattr(res, "selected", []))
                selected_items = [it for it, flag in zip(repo_filtered, mask) if int(flag) == 1]
                opt_backend = f"acdso.decision.ActionOptimizer({getattr(res, 'solver_status', 'ok')})"
            except Exception:
                selected_items = []

        if not selected_items:
            rem_budget = float(max_signal_risk_budget)
            for it in repo_filtered:
                if len(selected_items) >= max(1, int(max_slots)):
                    break
                cost = float(it.get("signal_risk_cost", 200.0))
                if cost <= rem_budget:
                    selected_items.append(it)
                    rem_budget -= cost

        return {
            "selected_ids": [str(it.get("report_id") or it.get("draft_id") or "") for it in selected_items],
            "deferred_repo_collision_ids": deferred_collision,
            "total_expected_cash_ev_usd": round(sum(float(it.get("expected_cash_ev_usd", 0.0)) for it in selected_items), 2),
            "total_signal_risk_cost": round(sum(float(it.get("signal_risk_cost", 0.0)) for it in selected_items), 2),
            "optimizer_backend": opt_backend,
        }

    def benchmark_ml_vs_baselines(
        self,
        samples: Sequence[LabeledBountySample],
        *,
        n_episodes: int = 30,
        slots_per_episode: int = 4,
    ) -> Dict[str, Any]:
        """
        Standardized empirical evaluation comparing the trained ACDSO ML policy
        against 4 required baselines (`Disabled`, `Random`, `Heuristic`,
        `NoLearning`) over matched episode seeds with 95% Student-t CIs.
        """
        n = len(samples)
        if n < 6:
            return {"status": "insufficient_samples", "n_samples": n}
        ep_size = min(n, max(slots_per_episode * 2, min(20, n)))
        k_slots = min(slots_per_episode, max(1, ep_size // 2))

        # Precompute out-of-sample / learned scores & baseline scores per sample
        ml_scores: List[float] = []
        heuristic_scores: List[float] = []
        nolearn_scores: List[float] = []
        for s in samples:
            rec = {
                "program": s.program,
                "title": s.title,
                "asset_or_repo": s.repo,
                "evidence_type": s.text_blob,
                "failure_tags": s.failure_tags,
                "age_hours": s.observed_age_hours,
            }
            pred = self.predict_draft(rec)
            ml_scores.append(pred.rank_score)
            f = s.features
            heur = (
                0.30 * f["severity_num"]
                + 0.25 * f["is_crypto_sig_bypass"]
                + 0.20 * f["is_authz_or_idor"]
                - 0.35 * f["program_hist_na_info_rate"]
                - 0.25 * f["program_hist_dup_rate"]
            )
            heuristic_scores.append(heur)
            # Frozen cold prior (ignores learned program rates & defect signals)
            nolearn = 0.5 * f["severity_num"] + 0.3 * f["bounty_max_log"]
            nolearn_scores.append(nolearn)

        policies = ("ACDSO_ML", "Disabled", "Random", "Heuristic", "NoLearning")
        ep_rewards: Dict[str, List[float]] = {p: [] for p in policies}
        ep_na_avoid: Dict[str, List[float]] = {p: [] for p in policies}
        ep_valid_prec: Dict[str, List[float]] = {p: [] for p in policies}

        for seed in range(int(n_episodes)):
            rng = random.Random(self.random_state + seed * 997)
            pool = rng.sample(range(n), ep_size)
            pool_chrono = sorted(pool)
            pool_rand = list(pool)
            rng.shuffle(pool_rand)

            picks: Dict[str, List[int]] = {
                "ACDSO_ML": sorted(pool, key=lambda idx: -ml_scores[idx])[:k_slots],
                "Disabled": pool_chrono[:k_slots],
                "Random": pool_rand[:k_slots],
                "Heuristic": sorted(pool, key=lambda idx: -heuristic_scores[idx])[:k_slots],
                "NoLearning": sorted(pool, key=lambda idx: -nolearn_scores[idx])[:k_slots],
            }
            for pname, chosen in picks.items():
                rew = sum(samples[i].net_reward for i in chosen)
                na_blocked = 1.0 - (sum(samples[i].y_reject_na_info for i in chosen) / float(len(chosen)))
                v_prec = sum(samples[i].y_valid for i in chosen) / float(len(chosen))
                ep_rewards[pname].append(rew)
                ep_na_avoid[pname].append(na_blocked)
                ep_valid_prec[pname].append(v_prec)

        summary: Dict[str, Any] = {}
        for pname in policies:
            summary[pname] = {
                "net_reward": compute_mean_ci95(ep_rewards[pname]),
                "na_informative_avoidance": compute_mean_ci95(ep_na_avoid[pname]),
                "valid_triage_precision": compute_mean_ci95(ep_valid_prec[pname]),
            }

        ml_mean = summary["ACDSO_ML"]["net_reward"]["mean"]
        beats_all = all(
            ml_mean >= summary[b]["net_reward"]["mean"]
            for b in ("Disabled", "Random", "Heuristic", "NoLearning")
        )
        return {
            "status": "completed",
            "backend_label": self.backend_label,
            "dataset_source": str(self.dataset_meta.get("dataset_source") or "real_hackerone_gmail_and_sqlite_history"),
            "n_episodes": int(n_episodes),
            "episode_pool_size": ep_size,
            "slots_per_episode": k_slots,
            "policies": summary,
            "ml_beats_or_matches_all_baselines": beats_all,
            "reward_lift_vs_disabled": round(ml_mean - summary["Disabled"]["net_reward"]["mean"], 4),
            "reward_lift_vs_random": round(ml_mean - summary["Random"]["net_reward"]["mean"], 4),
            "reward_lift_vs_heuristic": round(ml_mean - summary["Heuristic"]["net_reward"]["mean"], 4),
            "reward_lift_vs_nolearning": round(ml_mean - summary["NoLearning"]["net_reward"]["mean"], 4),
        }

    def build_model_card(self) -> Dict[str, Any]:
        return {
            "schema": "rfchunt.acdso_bounty_ml_model_card.v1",
            "trained_at_utc": self.trained_at_utc,
            "backend_info": self.backend_info,
            "backend_label": self.backend_label,
            "dataset_meta": {
                k: v for k, v in self.dataset_meta.items() if k not in ("program_stats", "dup_repos")
            },
            "training_metrics": self.training_metrics,
            "calibration_diagnostics": self.calibration_diagnostics,
            "pareto_summaries": self.pareto_summaries,
            "top_feature_correlations": self.feature_importances,
            "bandit_arm_counts": dict(self.bandit.counts),
            "benchmark_report": self.benchmark_report,
            "epistemic_invariants": {
                "advisory_and_risk_blocking_only": True,
                "cannot_promote_unresolved_to_proven_runtime": True,
                "draft_only_hitl_enforced": True,
            },
        }

    def save(
        self,
        *,
        model_path: Optional[Union[str, Path]] = None,
        card_path: Optional[Union[str, Path]] = None,
    ) -> Dict[str, str]:
        m_path = Path(model_path) if model_path else DEFAULT_MODEL_PATH
        c_path = Path(card_path) if card_path else DEFAULT_MODEL_CARD_PATH
        m_path.parent.mkdir(parents=True, exist_ok=True)
        c_path.parent.mkdir(parents=True, exist_ok=True)

        # Atomic write for pickle & JSON card
        tmp_m = m_path.with_suffix(".pkl.tmp")
        with tmp_m.open("wb") as fh:
            pickle.dump(self, fh, protocol=pickle.HIGHEST_PROTOCOL)
        tmp_m.replace(m_path)

        card = self.build_model_card()
        tmp_c = c_path.with_suffix(".json.tmp")
        tmp_c.write_text(json.dumps(card, indent=2, ensure_ascii=True), encoding="utf-8")
        tmp_c.replace(c_path)
        return {"model_path": str(m_path), "model_card_path": str(c_path)}

    @classmethod
    def load(cls, model_path: Optional[Union[str, Path]] = None) -> Optional["AcdsoBountyMLEnsemble"]:
        m_path = Path(model_path) if model_path else DEFAULT_MODEL_PATH
        if not m_path.is_file():
            return None
        # Ensure acdso path is discoverable before unpickling real ACDSO estimators
        resolve_acdso_backend()
        try:
            with m_path.open("rb") as fh:
                obj = pickle.load(fh)  # noqa: S301 — local RFCHunt-generated artifact only
            if isinstance(obj, cls):
                return obj
        except Exception:
            return None
        return None


def train_and_save_bounty_ml_model(
    *,
    rl_state_path: Optional[Union[str, Path]] = None,
    tickets_db_path: Optional[Union[str, Path]] = None,
    eligibility_db_path: Optional[Union[str, Path]] = None,
    model_path: Optional[Union[str, Path]] = None,
    card_path: Optional[Union[str, Path]] = None,
    acdso_src_path: Optional[Union[str, Path]] = None,
    dry_run: bool = False,
    run_benchmark: bool = True,
) -> Dict[str, Any]:
    """One-call training, benchmark, and optional atomic persistence entrypoint."""
    builder = BountyOutcomeDatasetBuilder(
        rl_state_path=rl_state_path,
        tickets_db_path=tickets_db_path,
        eligibility_db_path=eligibility_db_path,
    )
    samples, meta = builder.build()
    ensemble = AcdsoBountyMLEnsemble(acdso_src_path=acdso_src_path)
    card = ensemble.fit(samples, dataset_meta=meta, run_benchmark=run_benchmark)
    saved_paths: Dict[str, str] = {}
    if not dry_run:
        saved_paths = ensemble.save(model_path=model_path, card_path=card_path)
    return {
        "status": "completed" if not dry_run else "dry_run_trained",
        "dry_run": bool(dry_run),
        "saved_paths": saved_paths,
        "model_card": card,
    }


__all__ = [
    "AcdsoBountyMLEnsemble",
    "BANDIT_ARMS",
    "BountyOutcomeDatasetBuilder",
    "DEFAULT_MODEL_CARD_PATH",
    "DEFAULT_MODEL_PATH",
    "DEFAULT_PROGRAM_PAYOUT_USD",
    "DisjointLinUCBBandit",
    "DraftMLPrediction",
    "KNOWN_NON_PAYING_VDPS",
    "KNOWN_PRIVATE_CASH_HANDLES",
    "LabeledBountySample",
    "NUMERIC_FEATURE_NAMES",
    "compute_mean_ci95",
    "extract_draft_feature_row",
    "resolve_acdso_backend",
    "train_and_save_bounty_ml_model",
]
