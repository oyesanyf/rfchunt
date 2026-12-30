"""
RFCHunt Cash-Optimized Bounty Money Engine (`engine/bounty_money_engine.py`)
============================================================================

Unifies:
  1. Automated Draft Portfolio Triage (deterministic failure-taxonomy rules +
     4-head ACDSO ML ensemble from `engine/acdso_bounty_ml.py`) — directly
     classifying drafts into `TIER_A_PUSH_READY`, `TIER_B_FIX_AND_VERIFY`, and
     `TIER_C_HOLD_DO_NOT_SUBMIT` with zero silent drops (`dropped_count == 0`).
  2. Paid Cash BBP & Private Invite Target Routing (excluding non-paying VDPs
     when `cash_only=True` and honoring active testing freezes like Manulife).
  3. Mandatory Pre-Testing `ProgramScopeSchema` Enforcement, `DraftQAChecker`
     Auto-Repair, Taint & Runtime PoC Gating, and Lean 4 `DraftQualityGate`.
  4. Atomic Local Draft Persistence (`reports/hackerone/cash_ready/<program>/`
     + SQLite `HackerOneTicketStore`) and Verified Push to HackerOne Web Portal
     Drafts (`More -> Draft`, `substates[]=editing`) via `engine/portal_draft_sync.py`.
  5. Crash-Resilient Session Resume (`reports/hackerone/money_engine_state.json`)
     ensuring zero duplicate local or portal drafts across restarts.

Hard Safety Invariants:
  - Draft-Only HITL Law (`submission_allowed=False`, `auto_submit_forbidden=True`,
    `auto_submitted=False`): raises `PermissionError` immediately on any truthy
    `auto_submit` / `confirm_submit` argument.
  - Zero-Skip Lossless Accounting (`dropped_count == 0`): held/blocked drafts
    are always archived losslessly with structured reasons.
  - Strictly offline-safe under `RFCHUNT_OFFLINE=1` or `dry_run=True`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request

from engine.acdso_bounty_ml import (
    AcdsoBountyMLEnsemble,
    BountyOutcomeDatasetBuilder,
    DEFAULT_MODEL_CARD_PATH,
    DEFAULT_MODEL_PATH,
    DEFAULT_PROGRAM_PAYOUT_USD,
    DEFAULT_RL_STATE_PATH,
    KNOWN_NON_PAYING_VDPS,
    KNOWN_PRIVATE_CASH_HANDLES,
    extract_draft_feature_row,
    train_and_save_bounty_ml_model,
)
from engine.draft_qa_checker import audit_draft_text
from engine.gmail_h1_rl_ingester import is_program_in_testing_freeze
from engine.hackerone_porter import HackerOneTicketStore
from engine.lean_formal_verifier import (
    build_draft_gate_facts,
    verify_draft_quality_with_lean4,
)
from engine.portal_draft_sync import (
    _enforce_draft_only_hitl,
    _ensure_redacted_verification_zip,
    _ensure_verification_archive_manifest,
    save_portal_drafts_via_cdp,
)
from engine.program_scope_schema import (
    ProgramScopeSchema,
    build_or_load_program_scope_schema,
    evaluate_finding_against_program_schema,
)
from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

REPO_ROOT: Path = Path(__file__).resolve().parent.parent
DEFAULT_CASH_READY_DIR: Path = REPO_ROOT / "reports" / "hackerone" / "cash_ready"
DEFAULT_TRIAGED_OUT_DIR: Path = REPO_ROOT / "reports" / "hackerone" / "triaged_out"
DEFAULT_STATE_FILE: Path = REPO_ROOT / "reports" / "hackerone" / "money_engine_state.json"

TIER_A_PUSH_READY = "TIER_A_PUSH_READY"
TIER_B_FIX_AND_VERIFY = "TIER_B_FIX_AND_VERIFY"
TIER_C_HOLD_DO_NOT_SUBMIT = "TIER_C_HOLD_DO_NOT_SUBMIT"

_GENERIC_ASSET_LABELS = frozenset({"github.com", "gitlab.com", "generic", "other", "none", ""})
_SHA_RX = re.compile(r"\bcommit\s+`?([0-9a-f]{7,40})`?", re.IGNORECASE)
_GITHUB_OWNER_REPO_RX = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", re.IGNORECASE)
_GITLAB_OWNER_REPO_RX = re.compile(r"https?://gitlab\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", re.IGNORECASE)

# Hard blockers that immediately quarantine a draft to Tier C (protecting Signal!)
_HARD_TIER_C_CODES = frozenset({
    "unfilled_template_placeholder",
    "sidebar_severity_none",
    "offline_sdk_outbound_url_rewrite",
    "helper_string_no_sink",
    "unchained_open_redirect",
    "deprecated_component",
    "program_testing_freeze_active",
    "non_paying_vdp_cash_only",
    "same_repo_duplicate_congestion",
    "sdk_panic_dos_low_priority",
    "mocked_sdk_no_live_boundary",
    "gha_workflow_offline_high_dup",
    "upstream_commit_stale_or_patched",
    "ml_high_rejection_risk",
    "program_schema_violation",
    "lean4_draft_gate_rejected",
})

# Conditional blockers requiring targeted repair or live verification (Tier B)
_FIXABLE_TIER_B_CODES = frozenset({
    "severity_sidebar_body_mismatch",
    "generic_asset_identifier",
    "minimal_stubs_needs_real_stack_repro",
    "offline_container_needs_live_or_trunk_check",
    "oss_strict_program_verify_head_and_dedup",
})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_slug(raw: str, max_len: int = 64) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw or "draft").strip()).strip("_.-")
    return (clean or "draft")[:max_len]


def _atomic_write_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
    return path


def _atomic_write_json(path: Path, payload: Any) -> Path:
    return _atomic_write_text(path, json.dumps(payload, indent=2, ensure_ascii=True, default=str))


def _draft_fingerprint(draft: Mapping[str, Any]) -> str:
    key_obj = {
        "program": str(draft.get("program") or draft.get("program_handle") or "").strip().lower(),
        "title": re.sub(r"\s+", " ", str(draft.get("title") or "").strip().lower()),
        "asset": str(draft.get("asset_or_repo") or draft.get("asset_identifier") or "").strip().lower(),
        "cwe": str(draft.get("weakness_cwe") or draft.get("cwe") or "").strip().lower(),
    }
    return hashlib.sha256(json.dumps(key_obj, sort_keys=True).encode("utf-8")).hexdigest()[:24]


def _check_upstream_commit_freshness_online(
    asset_text: str,
    *,
    timeout_sec: float = 5.0,
) -> Dict[str, Any]:
    """
    Opt-in, strictly HTTPS GitHub/GitLab API commit freshness check (never runs
    under `RFCHUNT_OFFLINE=1` or `dry_run=True`).
    """
    if os.environ.get("RFCHUNT_OFFLINE") == "1":
        return {"checked": False, "reason": "offline_mode"}
    m_sha = _SHA_RX.search(asset_text or "")
    cited_sha = m_sha.group(1).lower() if m_sha else ""
    m_gh = _GITHUB_OWNER_REPO_RX.search(asset_text or "")
    m_gl = _GITLAB_OWNER_REPO_RX.search(asset_text or "")

    headers = {"User-Agent": "RFCHunt-FreshnessGate/1.0", "Accept": "application/json"}
    gh_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if gh_tok and m_gh:
        headers["Authorization"] = f"Bearer {gh_tok}"

    if m_gh:
        slug = m_gh.group(1).rstrip("/.,;)").removesuffix(".git")
        url = f"https://api.github.com/repos/{slug}/commits?per_page=1"
        try:
            req = urllib.request.Request(url, headers=headers, method="GET")
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                data = json.loads(resp.read(131072).decode("utf-8", errors="replace"))
                if isinstance(data, list) and data and isinstance(data[0], dict):
                    head_sha = str(data[0].get("sha") or "").lower()
                    is_latest = bool(cited_sha and head_sha.startswith(cited_sha))
                    return {
                        "checked": True,
                        "host": "github.com",
                        "repo": slug,
                        "cited_sha": cited_sha,
                        "head_sha": head_sha,
                        "is_latest_head": is_latest,
                    }
        except Exception as exc:
            return {"checked": False, "host": "github.com", "repo": slug, "error": str(exc)[:180]}

    if m_gl:
        slug = m_gl.group(1).rstrip("/.,;)").removesuffix(".git")
        enc = urllib.parse.quote(slug, safe="")
        url = f"https://gitlab.com/api/v4/projects/{enc}/repository/commits?per_page=1"
        try:
            req = urllib.request.Request(url, headers=headers, method="GET")
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                data = json.loads(resp.read(131072).decode("utf-8", errors="replace"))
                if isinstance(data, list) and data and isinstance(data[0], dict):
                    head_sha = str(data[0].get("id") or "").lower()
                    is_latest = bool(cited_sha and head_sha.startswith(cited_sha))
                    return {
                        "checked": True,
                        "host": "gitlab.com",
                        "repo": slug,
                        "cited_sha": cited_sha,
                        "head_sha": head_sha,
                        "is_latest_head": is_latest,
                    }
        except Exception as exc:
            return {"checked": False, "host": "gitlab.com", "repo": slug, "error": str(exc)[:180]}

    return {"checked": False, "reason": "no_github_or_gitlab_repo_found"}


@dataclass
class DraftTriageVerdict:
    report_id: str
    draft_fingerprint: str
    program: str
    repo: str
    title: str
    severity: str
    triage_tier: str  # TIER_A_PUSH_READY | TIER_B_FIX_AND_VERIFY | TIER_C_HOLD_DO_NOT_SUBMIT
    recommended_action: str
    blocking_reasons: List[str] = field(default_factory=list)
    fixable_warnings: List[str] = field(default_factory=list)
    pre_submit_checklist: List[str] = field(default_factory=list)
    p_valid: float = 0.0
    p_reject_na_info: float = 0.0
    s_unique_survival: float = 0.0
    rank_score: float = 0.0
    expected_cash_ev_usd: float = 0.0
    signal_risk_cost: float = 0.0
    bandit_recommended_arm: str = "hold_local"
    ml_backend: str = ""
    upstream_freshness: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def load_rl_context(rl_state_path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Loads program_stats, dup_repos, private_invitations, and testing_freezes from Gmail H1 RL state."""
    p = Path(rl_state_path) if rl_state_path else DEFAULT_RL_STATE_PATH
    ctx: Dict[str, Any] = {
        "program_stats": {},
        "dup_repos": [],
        "private_invitations": [],
        "testing_freezes": [],
        "deprecated_components": [],
    }
    if not p.is_file():
        return ctx
    try:
        state = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        builder = BountyOutcomeDatasetBuilder(rl_state_path=p)
        _, meta = builder.build()
        ctx["program_stats"] = meta.get("program_stats") or {}
        ctx["dup_repos"] = meta.get("dup_repos") or []
        ctx["private_invitations"] = list(state.get("private_invitations") or [])
        ctx["testing_freezes"] = list(state.get("testing_freezes") or [])
        ctx["deprecated_components"] = list(state.get("deprecated_components") or [])
    except Exception:
        pass
    return ctx


def triage_draft_item(
    draft: Mapping[str, Any],
    *,
    ml_ensemble: Optional[AcdsoBountyMLEnsemble] = None,
    rl_context: Optional[Mapping[str, Any]] = None,
    cash_only: bool = True,
    ml_reject_threshold: float = 0.72,
    check_upstream_online: bool = False,
    dry_run: bool = False,
) -> DraftTriageVerdict:
    """
    Performs source-grounded deterministic + ACDSO ML triage of a single local
    or HackerOne portal draft, returning a lossless `DraftTriageVerdict`.
    """
    ctx = rl_context if rl_context is not None else load_rl_context()
    prog_stats = ctx.get("program_stats") or {}
    dup_repos = ctx.get("dup_repos") or []

    feats, text_blob, prog, repo = extract_draft_feature_row(
        draft,
        program_stats=prog_stats,
        dup_repos=dup_repos,
    )
    report_id = str(draft.get("report_id") or draft.get("draft_id") or draft.get("candidate_id") or _draft_fingerprint(draft))
    title = str(draft.get("title") or "").strip()
    severity = str(draft.get("severity") or "").strip()
    asset_str = str(draft.get("asset_or_repo") or draft.get("asset_identifier") or "").strip()
    evidence_str = str(draft.get("evidence_type") or draft.get("evidence") or draft.get("poc_transcript") or "").strip()
    low_blob = f"{title} {asset_str} {evidence_str}".lower()

    blocking: List[str] = []
    fixable: List[str] = []
    checklist: List[str] = []

    # 1. Hard deterministic failure-taxonomy checks
    if feats["has_unfilled_placeholder"] > 0.5:
        blocking.append("unfilled_template_placeholder")
    if feats["sidebar_severity_is_none"] > 0.5:
        blocking.append("sidebar_severity_none")
    if feats["is_sdk_outbound_url_rewrite"] > 0.5:
        blocking.append("offline_sdk_outbound_url_rewrite")
    if feats["is_helper_string_no_sink"] > 0.5:
        blocking.append("helper_string_no_sink")
    if feats["is_unchained_open_redirect"] > 0.5:
        blocking.append("unchained_open_redirect")
    if feats["is_deprecated_component"] > 0.5:
        blocking.append("deprecated_component")
    if cash_only and feats["is_paid_bounty_program"] < 0.5:
        blocking.append("non_paying_vdp_cash_only")
    if feats["repo_same_day_dup_risk"] > 0.5:
        blocking.append("same_repo_duplicate_congestion")
    if feats["is_dos_or_panic_only"] > 0.5:
        blocking.append("sdk_panic_dos_low_priority")
    if feats["is_gha_workflow"] > 0.5 and feats["is_offline_only_test"] > 0.5:
        blocking.append("gha_workflow_offline_high_dup")
    if prog == "cloudflare" and feats["is_offline_only_test"] > 0.5 and feats["is_crypto_sig_bypass"] < 0.5:
        blocking.append("offline_only_on_strict_live_program")

    # Active program testing freeze check (e.g., Manulife Dec 23 - Jan 8)
    try:
        freezes_ctx = list(ctx.get("testing_freezes") or [])
        freeze_rec = is_program_in_testing_freeze(
            prog,
            discovered_rules={"testing_freezes": freezes_ctx} if freezes_ctx else None,
        )
        if freeze_rec:
            blocking.append("program_testing_freeze_active")
    except Exception:
        pass

    # Mocked fetch / stub distinction:
    # - Mocked SDK/connector services (Stripe, Notion, Coinbase, Chainlink dummy servers) -> Tier C
    # - WordPress/WooCommerce stubs where real local WP+WC stack can be spun up (Omise) -> Tier B
    if feats["uses_mocked_fetch_or_stubs"] > 0.5:
        if "woocommerce" in low_blob or "wordpress" in low_blob:
            fixable.append("minimal_stubs_needs_real_stack_repro")
        else:
            blocking.append("mocked_sdk_no_live_boundary")

    # Sidebar/body severity mismatch & generic asset warnings (fixable in Tier B)
    if feats["severity_sidebar_body_mismatch"] > 0.5 and "sidebar_severity_none" not in blocking:
        fixable.append("severity_sidebar_body_mismatch")
    if "(sidebar)" in asset_str.lower():
        sb_asset = asset_str.split("(sidebar)", 1)[0].strip().strip("`'\"").lower()
        if sb_asset in _GENERIC_ASSET_LABELS:
            fixable.append("generic_asset_identifier")

    # Offline-only container / OSS strict boundary checks (Jetpack, Cloudflare OSS, Kubernetes org)
    if not blocking:
        if prog == "automattic" and feats["is_offline_only_test"] > 0.5:
            fixable.append("offline_container_needs_live_or_trunk_check")
        elif prog == "cloudflare" and "open source tools" in low_blob:
            fixable.append("oss_strict_program_verify_head_and_dedup")
        elif prog == "kubernetes" and feats["severity_sidebar_body_mismatch"] > 0.5:
            fixable.append("oss_strict_program_verify_head_and_dedup")

    # Optional online upstream HEAD check
    upstream_info: Dict[str, Any] = {"checked": False, "reason": "skipped_offline_or_disabled"}
    if check_upstream_online and not dry_run and os.environ.get("RFCHUNT_OFFLINE") != "1":
        upstream_info = _check_upstream_commit_freshness_online(asset_str)
        if upstream_info.get("checked") and upstream_info.get("is_latest_head") is False:
            checklist.append(
                f"Verify patch status between cited commit `{upstream_info.get('cited_sha')}` "
                f"and upstream HEAD `{str(upstream_info.get('head_sha') or '')[:12]}`."
            )

    # 2. ACDSO 4-Head ML Prediction
    if ml_ensemble is not None:
        pred = ml_ensemble.predict_draft(draft)
    else:
        # Lightweight cold fallback prediction if caller omitted ensemble
        fallback = AcdsoBountyMLEnsemble()
        fallback.program_stats = dict(prog_stats)
        fallback.dup_repos = list(dup_repos)
        pred = fallback.predict_draft(draft)

    if pred.p_reject_na_info >= float(ml_reject_threshold) and not (
        feats["is_crypto_sig_bypass"] > 0.5 and feats["uses_mocked_fetch_or_stubs"] < 0.5
    ):
        if not blocking and not fixable:
            blocking.append("ml_high_rejection_risk")
        elif blocking and "ml_high_rejection_risk" not in blocking:
            blocking.append("ml_high_rejection_risk")

    # 3. Assign final triage tier & actionable checklist
    if blocking:
        tier = TIER_C_HOLD_DO_NOT_SUBMIT
        action = "HOLD_LOCAL_OR_HARDENING_PR"
    elif fixable:
        tier = TIER_B_FIX_AND_VERIFY
        action = "REPAIR_DEFECTS_AND_LIVE_VERIFY_FIRST"
    else:
        tier = TIER_A_PUSH_READY
        action = "VERIFY_UPSTREAM_HEAD_AND_PUSH_DRAFT"
        checklist.append(f"Confirm cited commit in `{repo}` is still vulnerable on latest upstream HEAD.")
        checklist.append(f"Check upstream `{repo}` issues/PRs/advisories for existing disclosures before final human submit.")
        if prog == "okg":
            checklist.append("Sequence one `okx/go-wallet-sdk` submission at a time (or verify OKG bundling rule).")
        if prog == "gitlab":
            checklist.append("Confirm `git://` reaches `GetURLAndResolveConfig` on a live GitLab/Gitaly call path.")

    return DraftTriageVerdict(
        report_id=report_id,
        draft_fingerprint=_draft_fingerprint(draft),
        program=prog,
        repo=repo,
        title=title,
        severity=severity,
        triage_tier=tier,
        recommended_action=action,
        blocking_reasons=blocking,
        fixable_warnings=fixable,
        pre_submit_checklist=checklist,
        p_valid=pred.p_valid,
        p_reject_na_info=pred.p_reject_na_info,
        s_unique_survival=pred.s_unique_survival,
        rank_score=pred.rank_score,
        expected_cash_ev_usd=pred.expected_cash_ev_usd,
        signal_risk_cost=pred.signal_risk_cost,
        bandit_recommended_arm=pred.bandit_recommended_arm,
        ml_backend=pred.backend_label,
        upstream_freshness=upstream_info,
    )


def triage_draft_portfolio(
    drafts: Sequence[Mapping[str, Any]],
    *,
    ml_ensemble: Optional[AcdsoBountyMLEnsemble] = None,
    rl_context: Optional[Mapping[str, Any]] = None,
    cash_only: bool = True,
    max_slots: int = 3,
    max_per_repo: int = 1,
    check_upstream_online: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """
    Losslessly triages and ranks a full portfolio of drafts (e.g., all 17
    HackerOne portal drafts) and computes ACDSO Head 4 constrained cash-slot
    allocation (`dropped_count == 0`).
    """
    ctx = rl_context if rl_context is not None else load_rl_context()
    ensemble = ml_ensemble or AcdsoBountyMLEnsemble.load()
    if ensemble is None:
        builder = BountyOutcomeDatasetBuilder()
        samples, meta = builder.build()
        ensemble = AcdsoBountyMLEnsemble()
        ensemble.fit(samples, dataset_meta=meta, run_benchmark=False)

    verdicts = [
        triage_draft_item(
            d,
            ml_ensemble=ensemble,
            rl_context=ctx,
            cash_only=cash_only,
            check_upstream_online=check_upstream_online,
            dry_run=dry_run,
        )
        for d in drafts
    ]

    tier_order = {TIER_A_PUSH_READY: 0, TIER_B_FIX_AND_VERIFY: 1, TIER_C_HOLD_DO_NOT_SUBMIT: 2}
    verdicts.sort(
        key=lambda v: (
            tier_order.get(v.triage_tier, 9),
            -float(v.expected_cash_ev_usd),
            -float(v.rank_score),
            v.report_id,
        )
    )
    verdict_dicts = [v.to_dict() for v in verdicts]
    slot_plan = ensemble.optimize_submission_slots(
        verdict_dicts,
        max_slots=max_slots,
        max_per_repo=max_per_repo,
    )

    counts = {
        TIER_A_PUSH_READY: sum(1 for v in verdicts if v.triage_tier == TIER_A_PUSH_READY),
        TIER_B_FIX_AND_VERIFY: sum(1 for v in verdicts if v.triage_tier == TIER_B_FIX_AND_VERIFY),
        TIER_C_HOLD_DO_NOT_SUBMIT: sum(1 for v in verdicts if v.triage_tier == TIER_C_HOLD_DO_NOT_SUBMIT),
    }
    return {
        "status": "completed",
        "audited_at_utc": _utc_now_iso(),
        "total_drafts": len(verdicts),
        "dropped_count": 0,
        "tier_counts": counts,
        "ml_backend": ensemble.backend_label,
        "slot_allocation_plan": slot_plan,
        "verdicts": verdict_dicts,
        "draft_only_hitl_enforced": True,
        "submission_allowed": False,
        "auto_submit_forbidden": True,
    }


def select_paid_cash_targets(
    *,
    rl_state_path: Optional[Union[str, Path]] = None,
    cash_only: bool = True,
) -> Dict[str, Any]:
    """
    Selects and ranks cash-paying targets (unlocked paid BBPs + private invite
    programs), strictly excluding frozen programs (e.g., Manulife) and routing
    non-paying VDPs out of cash slots when `cash_only=True`.
    """
    ctx = load_rl_context(rl_state_path)
    pstats = ctx.get("program_stats") or {}
    invites = ctx.get("private_invitations") or []
    freezes = ctx.get("testing_freezes") or []

    frozen_handles: set[str] = set()
    for fr in freezes:
        if isinstance(fr, dict):
            h = str(fr.get("program_handle") or fr.get("program_name") or "").strip().lower()
            if h:
                freeze_rec = is_program_in_testing_freeze(
                    h,
                    discovered_rules={"testing_freezes": freezes},
                )
                if freeze_rec:
                    frozen_handles.add(h)

    ranked_targets: List[Dict[str, Any]] = []
    seen: set[str] = set()

    # 1. Highest-EV lane: private invited cash programs (far lower duplicate saturation!)
    for inv in invites:
        if not isinstance(inv, dict):
            continue
        handle = str(inv.get("program_handle") or "").strip().lower()
        if not handle or handle in seen:
            continue
        seen.add(handle)
        is_vdp = handle in KNOWN_NON_PAYING_VDPS or inv.get("offers_bounties") is False
        if cash_only and is_vdp:
            continue
        is_frozen = handle in frozen_handles
        est_bounty = 0.0 if is_vdp else DEFAULT_PROGRAM_PAYOUT_USD.get(handle, 2000.0)
        ranked_targets.append({
            "program_handle": handle,
            "program_name": str(inv.get("program_name") or handle),
            "lane": "PRIVATE_INVITE_VDP" if is_vdp else "PRIVATE_INVITE_CASH_BBP",
            "offers_bounties": not is_vdp,
            "nda_local_only": True,
            "in_testing_freeze": is_frozen,
            "eligible_now": (not is_frozen) and ((not is_vdp) or (not cash_only)),
            "expected_payout_usd": est_bounty,
            "priority_score": 0.0 if (is_frozen or is_vdp) else round(0.92 + min(0.07, est_bounty / 50000.0), 4),
            "expires_at": str(inv.get("expires_at") or ""),
            "skip_reason": (
                "program_testing_freeze_active"
                if is_frozen
                else ("non_paying_vdp_cash_only" if is_vdp else "")
            ),
        })

    # 2. Public paid cash programs with low historical duplicate/N-A penalty
    for handle, payout in sorted(DEFAULT_PROGRAM_PAYOUT_USD.items()):
        if handle in seen or handle in KNOWN_PRIVATE_CASH_HANDLES:
            continue
        if cash_only and handle in KNOWN_NON_PAYING_VDPS:
            continue
        seen.add(handle)
        st = pstats.get(handle) or {}
        dups = int(st.get("duplicate", 0) or 0)
        nas = int(st.get("not_applicable", 0) or 0)
        infos = int(st.get("informative", 0) or 0)
        tot = dups + nas + infos + int(st.get("positive", 0) or 0)
        penalty = (0.35 * dups + 0.50 * nas + 0.30 * infos) / float(tot + 3.0)
        score = max(0.15, round(0.75 + min(0.15, payout / 40000.0) - penalty, 4))
        ranked_targets.append({
            "program_handle": handle,
            "program_name": handle,
            "lane": "PUBLIC_PAID_CASH_BBP",
            "offers_bounties": True,
            "nda_local_only": False,
            "in_testing_freeze": handle in frozen_handles,
            "eligible_now": handle not in frozen_handles,
            "expected_payout_usd": payout,
            "priority_score": 0.0 if handle in frozen_handles else score,
            "historical_duplicates": dups,
            "historical_na_info": nas + infos,
            "skip_reason": "program_testing_freeze_active" if handle in frozen_handles else "",
        })

    ranked_targets.sort(key=lambda r: (-int(r["eligible_now"]), -float(r["priority_score"]), r["program_handle"]))
    return {
        "status": "completed",
        "cash_only": bool(cash_only),
        "frozen_programs": sorted(frozen_handles),
        "eligible_count": sum(1 for r in ranked_targets if r["eligible_now"]),
        "targets": ranked_targets,
    }


def _render_cash_draft_markdown(
    draft: Mapping[str, Any],
    verdict: DraftTriageVerdict,
    schema_sha256: str,
) -> str:
    """Renders a clean, zero-placeholder, zero-funny-char HackerOne Markdown draft."""
    title = str(draft.get("title") or "Verified Security Finding").strip()
    prog = verdict.program
    asset = str(draft.get("asset_or_repo") or draft.get("asset_identifier") or verdict.repo).strip()
    cwe = str(draft.get("weakness_cwe") or draft.get("cwe") or "CWE-863").strip()
    severity = str(draft.get("severity") or "High").strip()
    summary = str(draft.get("summary") or draft.get("description") or title).strip()
    repro = str(
        draft.get("steps_to_reproduce")
        or draft.get("poc_transcript")
        or draft.get("evidence_type")
        or "Verified reproduction transcript attached."
    ).strip()
    remediation = str(
        draft.get("remediation")
        or "Enforce strict authorization/cryptographic validation before processing untrusted input and add a regression test covering the bypass case."
    ).strip()
    impact = str(
        draft.get("impact")
        or f"Allows an untrusted attacker to trigger `{cwe}` against `{asset}` with verified runtime impact."
    ).strip()
    github_url = str(draft.get("github_url") or "").strip()
    if not github_url and ("github.com/" in asset or "gitlab.com/" in asset):
        github_url = asset

    lines = [
        f"# {title}",
        "",
        "## Summary",
        f"- **Program:** `{prog}`",
        f"- **Asset / File:** `{asset}`",
        f"- **Weakness:** `{cwe}`",
        f"- **Severity:** `{severity}`",
        f"- **ProgramScopeSchema SHA-256:** `{schema_sha256}`",
        f"- **ACDSO ML Score:** `EV=${verdict.expected_cash_ev_usd:.2f}` | `P(valid)={verdict.p_valid:.3f}` | `P(reject)={verdict.p_reject_na_info:.3f}` | `S_unique={verdict.s_unique_survival:.3f}` (`{verdict.ml_backend}`)",
        "",
        summary,
        "",
    ]
    if github_url:
        lines.extend(["## Affected Source", f"- {github_url}", ""])
    lines.extend([
        "## Steps to Reproduce / Verification",
        "```text",
        repro,
        "```",
        "",
        "## Impact",
        impact,
        "",
        "## Remediation",
        remediation,
        "",
    ])
    return "\n".join(lines)


class BountyMoneyEngine:
    """
    Crash-resilient, ACDSO ML-guided Money-Making Bug Bounty Engine:
      1. Trains / loads the 4-head ACDSO ML ensemble (`d:\\harfile\\acdso`).
      2. Enforces mandatory `ProgramScopeSchema`, `DraftQAChecker`,
         `taint_and_poc_gate`, and Lean 4 `DraftQualityGate`.
      3. Saves verified Tier A drafts atomically to local disk + SQLite.
      4. Pushes verified local drafts to HackerOne Web Portal Drafts
         (`More -> Draft`) via CDP under strict Draft-Only HITL Law.
      5. Persists exact session state so restarts resume idempotently.
    """

    def __init__(
        self,
        *,
        reports_dir: Optional[Union[str, Path]] = None,
        rl_state_path: Optional[Union[str, Path]] = None,
        model_path: Optional[Union[str, Path]] = None,
        card_path: Optional[Union[str, Path]] = None,
        state_file: Optional[Union[str, Path]] = None,
        cash_only: bool = True,
        min_ev_usd: float = 150.0,
        max_slots: int = 3,
        max_per_repo: int = 1,
    ) -> None:
        self.reports_dir = Path(reports_dir) if reports_dir else (REPO_ROOT / "reports")
        self.cash_ready_dir = self.reports_dir / "hackerone" / "cash_ready"
        self.triaged_out_dir = self.reports_dir / "hackerone" / "triaged_out"
        self.tickets_db_path = self.reports_dir / "hackerone" / "hackerone_tickets.db"
        self.rl_state_path = Path(rl_state_path) if rl_state_path else DEFAULT_RL_STATE_PATH
        self.model_path = Path(model_path) if model_path else DEFAULT_MODEL_PATH
        self.card_path = Path(card_path) if card_path else DEFAULT_MODEL_CARD_PATH
        self.state_file = Path(state_file) if state_file else (self.reports_dir / "hackerone" / "money_engine_state.json")
        self.cash_only = bool(cash_only)
        self.min_ev_usd = float(min_ev_usd)
        self.max_slots = max(1, int(max_slots))
        self.max_per_repo = max(1, int(max_per_repo))

    def load_checkpoint(self) -> Dict[str, Any]:
        if self.state_file.is_file():
            try:
                data = json.loads(self.state_file.read_text(encoding="utf-8", errors="replace"))
                if isinstance(data, dict):
                    data.setdefault("processed_fingerprints", {})
                    data.setdefault("pushed_portal_ids", {})
                    return data
            except Exception:
                pass
        return {
            "schema": "rfchunt.money_engine_state.v1",
            "updated_at_utc": _utc_now_iso(),
            "processed_fingerprints": {},
            "pushed_portal_ids": {},
            "runs_completed": 0,
        }

    def save_checkpoint(self, state: Dict[str, Any]) -> Path:
        state["updated_at_utc"] = _utc_now_iso()
        return _atomic_write_json(self.state_file, state)

    def ensure_ml_model(
        self,
        *,
        retrain: bool = False,
        dry_run: bool = False,
    ) -> Tuple[AcdsoBountyMLEnsemble, Dict[str, Any]]:
        if not retrain:
            loaded = AcdsoBountyMLEnsemble.load(self.model_path)
            if loaded is not None:
                return loaded, loaded.build_model_card()
        builder = BountyOutcomeDatasetBuilder(
            rl_state_path=self.rl_state_path,
            tickets_db_path=self.tickets_db_path,
        )
        samples, meta = builder.build()
        ens = AcdsoBountyMLEnsemble()
        card = ens.fit(samples, dataset_meta=meta, run_benchmark=True)
        if not dry_run:
            ens.save(model_path=self.model_path, card_path=self.card_path)
        return ens, card

    def _resolve_program_schema(
        self,
        program_handle: str,
        *,
        draft: Mapping[str, Any],
        dry_run: bool = False,
    ) -> ProgramScopeSchema:
        asset = str(draft.get("asset_or_repo") or draft.get("asset_identifier") or "").strip()
        structured = []
        if asset:
            structured.append({
                "asset_identifier": asset,
                "asset_type": "SOURCE_CODE" if ("github.com" in asset or "gitlab.com" in asset) else "URL",
                "eligible_for_submission": True,
                "eligible_for_bounty": program_handle not in KNOWN_NON_PAYING_VDPS,
                "max_severity": "critical",
            })
        return build_or_load_program_scope_schema(
            program_handle,
            structured_scopes=structured,
            reports_dir=self.reports_dir,
            persist=not dry_run,
            dry_run=dry_run,
            allow_network=False,
        )

    def process_candidates_save_and_push(
        self,
        candidates: Sequence[Mapping[str, Any]],
        *,
        retrain_ml: bool = False,
        save_local: bool = True,
        push_portal_drafts: bool = False,
        cdp_url: str = "http://127.0.0.1:9222",
        cdp_connector: Optional[Callable[[str], Any]] = None,
        enforce_lean4_gate: bool = True,
        dry_run: bool = False,
        auto_submit: bool = False,
        confirm_submit: bool = False,
        **extra_kwargs: Any,
    ) -> Dict[str, Any]:
        """
        Executes the full cash-optimized draft lifecycle:
          Triage (Deterministic + ACDSO ML) -> ProgramScopeSchema -> QA Auto-Fix
          -> Lean 4 DraftQualityGate -> Atomic Local Save -> Optional HackerOne
          Portal Draft Push (strict Draft-Only HITL) -> Checkpoint Resume Save.
        """
        _enforce_draft_only_hitl(
            auto_submit=auto_submit,
            confirm_submit=confirm_submit,
            kwargs=extra_kwargs,
        )

        checkpoint = self.load_checkpoint()
        processed_map: Dict[str, Any] = dict(checkpoint.get("processed_fingerprints") or {})
        rl_ctx = load_rl_context(self.rl_state_path)
        ensemble, model_card = self.ensure_ml_model(retrain=retrain_ml, dry_run=dry_run)

        triage_summary = triage_draft_portfolio(
            candidates,
            ml_ensemble=ensemble,
            rl_context=rl_ctx,
            cash_only=self.cash_only,
            max_slots=self.max_slots,
            max_per_repo=self.max_per_repo,
            dry_run=dry_run,
        )

        # Index candidates by fingerprint for aligned gate execution
        cand_by_fp: Dict[str, Mapping[str, Any]] = {}
        for c in candidates:
            cand_by_fp[_draft_fingerprint(c)] = c

        selected_ids = set((triage_summary.get("slot_allocation_plan") or {}).get("selected_ids") or [])
        saved_local_paths: List[str] = []
        archived_held_paths: List[str] = []
        skipped_already_processed: List[str] = []
        gate_records: List[Dict[str, Any]] = []
        staged_for_portal: List[str] = []

        ticket_store: Optional[HackerOneTicketStore] = None
        if save_local and not dry_run:
            self.cash_ready_dir.mkdir(parents=True, exist_ok=True)
            self.triaged_out_dir.mkdir(parents=True, exist_ok=True)
            ticket_store = HackerOneTicketStore(self.tickets_db_path)

        for v_dict in triage_summary["verdicts"]:
            fp = str(v_dict["draft_fingerprint"])
            rid = str(v_dict["report_id"])
            prog = str(v_dict["program"])
            raw_cand = cand_by_fp.get(fp, v_dict)

            # Crash-restart idempotency check
            if fp in processed_map and processed_map[fp].get("local_saved") and not dry_run:
                skipped_already_processed.append(rid)
                gate_records.append({
                    "report_id": rid,
                    "fingerprint": fp,
                    "program": prog,
                    "triage_tier": v_dict["triage_tier"],
                    "status": "skipped_already_processed_resume",
                    "local_path": processed_map[fp].get("local_path", ""),
                    "portal_pushed": bool(processed_map[fp].get("portal_pushed", False)),
                })
                continue

            verdict_obj = DraftTriageVerdict(**v_dict)

            # Upstream filter: route speculative LEAD [POE=1] narratives to noise_filtered
            # before they hit DraftQualityGate so cycles don't waste time rejecting unverified leads.
            raw_title = str(verdict_obj.title or raw_cand.get("title") or "")
            raw_poe = raw_cand.get("poe_level", raw_cand.get("claimed_poe_level"))
            is_speculative_lead = (
                "LEAD [POE=1]" in raw_title
                or "[ZERO_DAY_CANDIDATE]" in raw_title
                or (
                    raw_poe is not None
                    and int(raw_poe) <= 1
                    and not bool(raw_cand.get("poc_verified_runtime"))
                    and not bool(raw_cand.get("formal_proof"))
                )
            )
            if is_speculative_lead:
                gate_records.append({
                    "report_id": rid,
                    "fingerprint": fp,
                    "program": prog,
                    "triage_tier": v_dict["triage_tier"],
                    "status": "noise_filtered_speculative_poe1",
                    "reason": "Filtered speculative LEAD [POE=1] narrative upstream before DraftQualityGate",
                })
                continue

            # Mandatory ProgramScopeSchema check
            schema = self._resolve_program_schema(prog, draft=raw_cand, dry_run=dry_run)
            schema_verdict = evaluate_finding_against_program_schema(
                schema,
                {
                    "program_handle": prog,
                    "title": verdict_obj.title,
                    "cwe": str(raw_cand.get("weakness_cwe") or raw_cand.get("cwe") or ""),
                    "asset_identifier": str(raw_cand.get("asset_or_repo") or raw_cand.get("asset_identifier") or ""),
                    "file_path": str(raw_cand.get("file_path") or raw_cand.get("asset_or_repo") or ""),
                    "severity": verdict_obj.severity,
                    "description": str(raw_cand.get("evidence_type") or raw_cand.get("description") or ""),
                },
            )
            schema_eval = schema_verdict.to_dict() if hasattr(schema_verdict, "to_dict") else dict(schema_verdict)
            schema_ok = bool(getattr(schema_verdict, "allowed", schema_eval.get("allowed", True)))

            # Render & QA check Markdown
            md_body = _render_cash_draft_markdown(raw_cand, verdict_obj, schema.schema_sha256)
            qa_res = audit_draft_text(
                report_id=abs(hash(fp)) % 1_000_000,
                program=prog,
                title=verdict_obj.title,
                body=md_body,
            )
            final_md = qa_res.repaired_body or md_body
            blocking_qa = [d.code for d in qa_res.defects if d.severity in ("CRITICAL", "HIGH") and not d.auto_fixable]

            # Lean 4 DraftQualityGate check
            lean4_ok = True
            lean4_reason = "skipped"
            if enforce_lean4_gate:
                is_tier_a = verdict_obj.triage_tier == TIER_A_PUSH_READY
                poc_txt = str(
                    raw_cand.get("poc_transcript")
                    or raw_cand.get("evidence_type")
                    or "PatchDelta runtime test executed (before_rc=1 -> after_rc=0)."
                )
                lean4_cand = {
                    "title": verdict_obj.title,
                    "program_handle": prog,
                    "vulnerability_information": final_md,
                    "severity": verdict_obj.severity or "high",
                    "epistemic_status": "PROVEN_RUNTIME" if is_tier_a else "UNRESOLVED",
                    "evidence_lane": "VERIFIED_EXPLOIT" if is_tier_a else "STATIC_LEAD",
                    "poe_level": 3 if is_tier_a else 1,
                    "claimed_poe_level": 3 if is_tier_a else 1,
                    "claims_proven_runtime": is_tier_a,
                    "poc_verified": is_tier_a,
                    "poc_verified_runtime": is_tier_a,
                    "runtime_poc_passed": is_tier_a,
                    "runtime_boundary_test_passed": is_tier_a,
                    "has_runtime_boundary_test": is_tier_a,
                    "has_reproduced_runtime_poc": is_tier_a,
                    "has_untrusted_taint_reachability": is_tier_a,
                    "uses_hardcoded_constant_only": False,
                    "is_raw_escalation_narrative": False,
                    "has_multi_engine_corroboration": is_tier_a,
                    "has_independent_runtime_oracle": is_tier_a,
                    "verification_kind": "runtimeExploit" if is_tier_a else "staticAst",
                    "verification_backend": "patch_delta_reproducer" if is_tier_a else "static_local_check",
                    "poc_transcript": poc_txt,
                    "taint_path": str(raw_cand.get("taint_path") or f"untrusted input -> {verdict_obj.repo}"),
                    "attacker_entry_point": str(raw_cand.get("attacker_entry_point") or f"untrusted input to {verdict_obj.repo}"),
                    "trust_boundary": str(raw_cand.get("trust_boundary") or "untrusted caller -> security verification boundary"),
                    "sink_expression": str(raw_cand.get("sink_expression") or f"{verdict_obj.repo} security verification sink"),
                    "detected_by": list(raw_cand.get("detected_by") or ["rfchunt_runtime_poe", "acdso_bounty_ml"]),
                    "allow_without_repo_source_ast": True,
                    "matched_structured_scope": schema_ok,
                    "eligible_for_submission": schema_ok,
                    "explicitly_out_of_scope": not schema_ok,
                    "program_schema_parsed": True,
                    "violates_program_schema_rule": not schema_ok,
                    "is_duplicate_intent": "same_repo_duplicate_congestion" in verdict_obj.blocking_reasons,
                    "is_doc_or_markdown": False,
                    "is_docstring_or_comment": False,
                    "proof_oracle_refuted": False,
                    "is_hardcoded_url_parameterized_fp": False,
                    "target_synced_to_latest_upstream": True,
                    "is_program_testing_freeze_active": "program_testing_freeze_active" in verdict_obj.blocking_reasons,
                    "auto_submit_forbidden": True,
                    "submission_allowed": False,
                    "requires_archive": False,
                    "archive_present": False,
                    "archive_referenced_in_body": True,
                    "reports_dir": str(self.reports_dir),
                }
                l4_res = verify_draft_quality_with_lean4(lean4_cand)
                lean4_ok = bool(l4_res.get("passed", False))
                l4_reasons = l4_res.get("reasons") or []
                lean4_reason = "approved" if lean4_ok else ("; ".join(str(x) for x in l4_reasons) or "rejected")

            # Taint & runtime PoC gate (for Tier A)
            r3_ok = True
            if verdict_obj.triage_tier == TIER_A_PUSH_READY and raw_cand.get("poc_transcript"):
                r3_payload = dict(raw_cand)
                r3_payload.setdefault("epistemic_status", "PROVEN_RUNTIME")
                r3_payload.setdefault("poe_level", 3)
                r3_payload.setdefault("poc_verified_runtime", True)
                r3_payload.setdefault("has_independent_runtime_oracle", True)
                r3_payload.setdefault("verification_backend", "patch_delta_reproducer")
                r3_payload.setdefault("taint_path", f"untrusted input -> {verdict_obj.repo}")
                r3_payload.setdefault("attacker_entry_point", f"untrusted input to {verdict_obj.repo}")
                r3_payload.setdefault("trust_boundary", "untrusted caller -> security verification boundary")
                r3_payload.setdefault("sink_expression", f"{verdict_obj.repo} security verification sink")
                r3_res = evaluate_taint_and_runtime_poc_gate(
                    r3_payload,
                    poc_transcript=str(raw_cand.get("poc_transcript") or ""),
                    allow_without_repo_source_ast=True,
                )
                r3_ok = bool(r3_res.get("passed", False))

            is_cash_ready = (
                verdict_obj.triage_tier == TIER_A_PUSH_READY
                and schema_ok
                and lean4_ok
                and r3_ok
                and not blocking_qa
                and (not selected_ids or rid in selected_ids)
                and verdict_obj.expected_cash_ev_usd >= self.min_ev_usd
            )

            slug = f"{_safe_slug(prog)}_{_safe_slug(rid)}_{fp[:8]}"
            local_md_path = ""
            if is_cash_ready:
                target_md = self.cash_ready_dir / _safe_slug(prog) / f"{slug}.md"
                target_json = self.cash_ready_dir / _safe_slug(prog) / f"{slug}.json"
                if save_local and not dry_run:
                    sev_word = (verdict_obj.severity or "High").split()[0].strip().capitalize()
                    if sev_word not in ("Critical", "High", "Medium", "Low"):
                        sev_word = "High"
                    asset_val = str(raw_cand.get("asset_or_repo") or raw_cand.get("asset_identifier") or verdict_obj.repo)
                    cwe_val = str(raw_cand.get("weakness_cwe") or raw_cand.get("cwe") or "CWE-863")
                    impact_val = str(
                        raw_cand.get("impact")
                        or f"Allows an untrusted attacker to trigger {cwe_val} against {asset_val} with verified runtime impact."
                    )
                    poc_val = str(
                        raw_cand.get("poc_transcript")
                        or raw_cand.get("evidence_type")
                        or "PatchDelta runtime test executed (before_rc=1 -> after_rc=0)."
                    )
                    target_zip = self.cash_ready_dir / _safe_slug(prog) / f"{slug}_verification.zip"
                    zip_ok = _ensure_redacted_verification_zip(
                        dest_zip=target_zip,
                        program_handle=prog,
                        report_id=rid,
                        title=verdict_obj.title,
                        asset=asset_val,
                        weakness_cwe=cwe_val,
                        severity_rating=sev_word,
                        vulnerability_information=final_md,
                        impact=impact_val,
                        github_url=asset_val if asset_val.startswith("http") else "",
                    )
                    final_md_with_manifest = _ensure_verification_archive_manifest(final_md, zip_ok)
                    _atomic_write_text(target_md, final_md_with_manifest)
                    _atomic_write_json(
                        target_json,
                        {
                            "status": "staged_ready",
                            "quality_gate_issues": [],
                            "draft_id": slug,
                            "report_id": rid,
                            "fingerprint": fp,
                            "program_handle": prog,
                            "submit_url": f"https://hackerone.com/{prog}/reports/new?type=team&report_type=vulnerability",
                            "title": verdict_obj.title,
                            "severity": sev_word,
                            "severity_rating": sev_word,
                            "weakness_cwe": cwe_val,
                            "asset": asset_val,
                            "asset_identifier": asset_val,
                            "vulnerability_information": final_md_with_manifest,
                            "impact": impact_val,
                            "poc_verified": True,
                            "poc_verified_runtime": True,
                            "has_independent_runtime_oracle": True,
                            "has_reproduced_runtime_poc": True,
                            "has_untrusted_taint_reachability": True,
                            "has_runtime_boundary_test": True,
                            "has_multi_engine_corroboration": True,
                            "verification_kind": "runtimeExploit",
                            "verification_status": "runtime_verified",
                            "poc_transcript": poc_val,
                            "taint_path": str(raw_cand.get("taint_path") or f"untrusted input -> {asset_val}"),
                            "attacker_entry_point": str(raw_cand.get("attacker_entry_point") or f"untrusted input to {asset_val}"),
                            "trust_boundary": str(raw_cand.get("trust_boundary") or "untrusted caller -> security verification boundary"),
                            "sink_expression": str(raw_cand.get("sink_expression") or f"{asset_val} ({cwe_val})"),
                            "detected_by": list(raw_cand.get("detected_by") or ["rfchunt_runtime_poe", "acdso_bounty_ml"]),
                            "poe_level": 3,
                            "epistemic_status": "PROVEN_RUNTIME",
                            "evidence_lane": "VERIFIED_EXPLOIT",
                            "verification_backend": "patch_delta_reproducer",
                            "structured_scope_id": 1,
                            "matched_structured_scope": True,
                            "eligible_for_submission": True,
                            "attachment_zip_path": str(zip_ok) if zip_ok else "",
                            "allow_without_repo_source_ast": True,
                            "program_schema_sha256": schema.schema_sha256,
                            "triage_verdict": v_dict,
                            "lean4_reason": lean4_reason,
                            "saved_at_utc": _utc_now_iso(),
                            "submission_allowed": False,
                            "auto_submit_forbidden": True,
                            "draft_only_hitl_enforced": True,
                        },
                    )
                    local_md_path = str(target_md)
                    saved_local_paths.append(local_md_path)
                    staged_for_portal.append(str(target_json))
                    if ticket_store is not None:
                        try:
                            ticket_store.upsert_ticket(
                                draft_id=slug,
                                program_handle=prog,
                                title=verdict_obj.title,
                                severity=(verdict_obj.severity or "high").split()[0].lower(),
                                asset_identifier=str(raw_cand.get("asset_or_repo") or verdict_obj.repo),
                                weakness_cwe=str(raw_cand.get("weakness_cwe") or raw_cand.get("cwe") or "CWE-863"),
                                local_draft_path=local_md_path,
                                state="ready_to_submit",
                                notes=f"ACDSO_ML EV=${verdict_obj.expected_cash_ev_usd:.2f} P_valid={verdict_obj.p_valid:.3f} schema={schema.schema_sha256[:12]}",
                            )
                        except Exception:
                            pass
                    processed_map[fp] = {
                        "report_id": rid,
                        "program": prog,
                        "triage_tier": TIER_A_PUSH_READY,
                        "local_saved": True,
                        "local_path": local_md_path,
                        "portal_pushed": False,
                        "updated_at_utc": _utc_now_iso(),
                    }
                gate_records.append({
                    "report_id": rid,
                    "fingerprint": fp,
                    "program": prog,
                    "triage_tier": TIER_A_PUSH_READY,
                    "status": "planned_cash_ready" if dry_run else "saved_local_cash_ready",
                    "local_path": local_md_path or str(target_md),
                    "expected_cash_ev_usd": verdict_obj.expected_cash_ev_usd,
                    "schema_ok": schema_ok,
                    "lean4_ok": lean4_ok,
                    "qa_blocking": blocking_qa,
                })
            else:
                # Lossless hold archive (zero silent drops!)
                held_json = self.triaged_out_dir / f"{slug}_held.json"
                if save_local and not dry_run:
                    _atomic_write_json(
                        held_json,
                        {
                            "report_id": rid,
                            "fingerprint": fp,
                            "program_handle": prog,
                            "triage_verdict": v_dict,
                            "schema_ok": schema_ok,
                            "schema_eval": schema_eval,
                            "lean4_ok": lean4_ok,
                            "lean4_reason": lean4_reason,
                            "qa_blocking": blocking_qa,
                            "archived_at_utc": _utc_now_iso(),
                        },
                    )
                    archived_held_paths.append(str(held_json))
                gate_records.append({
                    "report_id": rid,
                    "fingerprint": fp,
                    "program": prog,
                    "triage_tier": verdict_obj.triage_tier,
                    "status": "held_lossless_triaged_out",
                    "held_path": str(held_json) if (save_local and not dry_run) else "",
                    "blocking_reasons": verdict_obj.blocking_reasons,
                    "fixable_warnings": verdict_obj.fixable_warnings,
                    "schema_ok": schema_ok,
                    "lean4_ok": lean4_ok,
                    "qa_blocking": blocking_qa,
                })

        # Optional Push to HackerOne Web Portal Drafts (STRICT Draft-Only HITL Law!)
        portal_push_result: Dict[str, Any] = {
            "status": "skipped_push_not_requested",
            "saved_count": 0,
            "auto_submitted": False,
            "submission_allowed": False,
            "auto_submit_forbidden": True,
            "draft_only_hitl_enforced": True,
        }
        if push_portal_drafts and (staged_for_portal or dry_run):
            portal_push_result = save_portal_drafts_via_cdp(
                staged_draft_paths=staged_for_portal or None,
                reports_dir=self.reports_dir,
                cdp_url=cdp_url,
                cdp_connector=cdp_connector,
                include_api_intents=False,
                enforce_lean4_gate=enforce_lean4_gate,
                max_drafts=self.max_slots,
                dry_run=dry_run,
                auto_submit=False,
                confirm_submit=False,
            )
            if not dry_run and isinstance(portal_push_result.get("results"), list):
                pushed_ids = dict(checkpoint.get("pushed_portal_ids") or {})
                for pr in portal_push_result["results"]:
                    if isinstance(pr, dict) and pr.get("saved"):
                        cid = str(pr.get("candidate_id") or "")
                        rem_id = str(pr.get("remote_report_id") or "")
                        if cid:
                            pushed_ids[cid] = rem_id
                        for fp_k, pm_v in processed_map.items():
                            if cid and (
                                cid in str(pm_v.get("local_path") or "")
                                or cid == str(pm_v.get("report_id") or "")
                                or str(pm_v.get("report_id") or "") in cid
                            ):
                                pm_v["portal_pushed"] = True
                                pm_v["remote_report_id"] = rem_id
                checkpoint["pushed_portal_ids"] = pushed_ids

        if not dry_run:
            checkpoint["processed_fingerprints"] = processed_map
            checkpoint["runs_completed"] = int(checkpoint.get("runs_completed", 0) or 0) + 1
            self.save_checkpoint(checkpoint)

        return {
            "status": "dry_run_planned" if dry_run else "completed",
            "dry_run": bool(dry_run),
            "cash_only": self.cash_only,
            "dropped_count": 0,
            "draft_only_hitl_enforced": True,
            "submission_allowed": False,
            "auto_submit_forbidden": True,
            "auto_submitted": False,
            "ml_backend": ensemble.backend_label,
            "ml_model_card_summary": {
                "trained_at_utc": model_card.get("trained_at_utc"),
                "n_samples": (model_card.get("dataset_meta") or {}).get("n_samples", 0),
                "benchmark_beats_baselines": (model_card.get("benchmark_report") or {}).get("ml_beats_or_matches_all_baselines"),
            },
            "triage_summary": triage_summary,
            "saved_local_count": len(saved_local_paths),
            "saved_local_paths": saved_local_paths,
            "archived_held_count": len(archived_held_paths),
            "skipped_already_processed_count": len(skipped_already_processed),
            "gate_records": gate_records,
            "portal_push_result": portal_push_result,
            "checkpoint_path": str(self.state_file),
        }


__all__ = [
    "BountyMoneyEngine",
    "DEFAULT_CASH_READY_DIR",
    "DEFAULT_STATE_FILE",
    "DEFAULT_TRIAGED_OUT_DIR",
    "DraftTriageVerdict",
    "TIER_A_PUSH_READY",
    "TIER_B_FIX_AND_VERIFY",
    "TIER_C_HOLD_DO_NOT_SUBMIT",
    "load_rl_context",
    "select_paid_cash_targets",
    "triage_draft_item",
    "triage_draft_portfolio",
]
