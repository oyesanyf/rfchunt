"""
Per-Program CLI Flag Router, Bounded Local-LLM Need Orchestrator & Violation Pause Gate
(`engine/program_flag_orchestrator.py`)
=======================================================================================
Routes `--all`, `--proxy`, `--ensemble`, and `--hackerone` CLI flags dynamically per
target program's live Rules of Engagement (RoE), structured scopes, and Signal requirement:

  1. Deterministic Hard-Boundary Policy Router (runs FIRST; cannot be overridden by LLM):
     - Enforces Signal requirement (`live_signal >= signal_required`) -> pauses on unmet Signal.
     - Enforces Tier-1 RoE `explicitly_prohibited` -> disables active proxy/automated scanners
       to preserve Safe Harbor.
     - Routes `--all --ensemble` for `SOURCE_CODE` repos and `--proxy auto` (with program
       `max_rps`, attribution headers, and `no_oos_redirects=True`) for authorized Web/API scopes.
     - Defaults API staging to Signal-safe `report_intents` drafts (`--stage-drafts-api`,
       `auto_submitted=False`) and enforces the HIGH/CRITICAL HackerOne floor.
  2. Optional Local LLM Program-Need Orchestrator (`use_llm=True`, `<=400ms` health probe):
     - Consults local ModelFusion (:5000) or Ollama (:11434) when reachable to prioritize
       target-specific vulnerability classes (e.g., OIDC/JWT, P2P framing, wallet TOCTOU),
       strictly clamped inside the deterministic RoE & quality-gate envelope.
  3. Violation Circuit Breaker & Quality-Gate Pause (`evaluate_violation_pause`):
     - Halts staging/submission immediately on ANY hard safety, RoE, Signal, scope, secret,
       or critical QA defect violation (`paused=True`, `quality_gates_passed=False`).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import urllib.request
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class ProgramFlagPlan:
    """Computed per-program CLI routing plan with RoE bounds, LLM focus hints, and pause state."""

    program_handle: str
    status: str  # "ready", "paused_signal_requirement", "paused_program_inactive", "paused_on_violation"
    paused: bool
    pause_reason: str
    scan_profile: str
    enable_all: bool
    enable_ensemble: bool
    proxy_mode: str  # "auto", "passive_only", "disabled_by_roe", "none"
    automated_active_allowed: bool
    max_rps: float
    required_headers: List[str] = field(default_factory=list)
    user_agent: str = ""
    no_oos_redirects: bool = True
    stage_drafts_api: bool = True
    auto_submit_forbidden: bool = True
    routed_cli_flags: List[str] = field(default_factory=list)
    focus_surfaces: List[str] = field(default_factory=list)
    llm_orchestration_used: bool = False
    llm_advisory_notes: str = ""
    quality_gates: List[str] = field(default_factory=list)
    violations: List[str] = field(default_factory=list)
    program_scope_schema_sha256: str = ""
    schema_excluded_vuln_classes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _probe_local_llm_focus(
    program_handle: str,
    asset_summary: str,
    *,
    ollama_endpoint: str = "http://127.0.0.1:11434",
    timeout_sec: float = 0.4,
) -> tuple[bool, List[str], str]:
    """
    Fast <=400ms health-probed local LLM advisory hint generator.
    Strictly read-only & bounded: never mutates flags outside hard RoE policy bounds.
    """
    eff_probe = min(max(float(timeout_sec), 0.05), 0.4)
    base = ollama_endpoint.rstrip("/")
    try:
        with urllib.request.urlopen(f"{base}/api/tags", timeout=eff_probe) as resp:
            if int(resp.status) != 200:
                return False, [], "local_ollama_unreachable"
            tags = json.loads(resp.read().decode("utf-8", errors="ignore"))
            models = [str(m.get("name") or "") for m in (tags.get("models") or []) if isinstance(m, dict) and m.get("name")]
            if not models:
                return False, [], "no_local_models_loaded"
            _skip_toks = ("moondream", "llava", "embed", "nomic", "minilm", "bge-")
            _heavy_toks = ("glm-4.7", "glm-5", "26b", "27b", "30b", "32b", "70b", "72b", "strix-deepseek")
            generative = [m for m in models if not any(t in m.lower() for t in _skip_toks)]
            env_model = os.environ.get("RFCHUNT_OLLAMA_MODEL", "").strip()
            chosen = ""
            if env_model:
                env_low = env_model.lower()
                chosen = next(
                    (
                        m for m in (generative or models)
                        if m.lower() == env_low or m.lower().startswith(env_low + ":") or env_low.startswith(m.lower() + ":")
                    ),
                    "",
                )
            if not chosen:
                compact = [m for m in generative if not any(h in m.lower() for h in _heavy_toks)]
                pool = compact or generative or models
                chosen = next(
                    (m for pref in ("foundation-sec", "qwen2.5:7b", "qwen2.5:3b", "qwen2.5:1.5b", "glm4:9b", "gemma", "qwen") for m in pool if pref in m.lower()),
                    pool[0],
                )
    except Exception:  # noqa: BLE001
        return False, [], "local_llm_probe_offline"

    prompt = (
        f"You are a defensive security audit planner for program '{program_handle}'. "
        f"Assets: {asset_summary[:300]}. "
        "Return ONLY a JSON object with keys 'focus_surfaces' (list of up to 4 short security audit focus tags "
        "like 'jwt_auth_parity', 'p2p_framing_dos', 'ssrf_redirect', 'bola_idor') and 'rationale' (one short sentence)."
    )
    payload = json.dumps(
        {
            "model": chosen,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0, "num_predict": 120},
        }
    ).encode("utf-8")
    try:
        req = urllib.request.Request(
            f"{base}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="ignore"))
            parsed = json.loads(str(body.get("response") or "{}"))
            raw_focus = parsed.get("focus_surfaces") or []
            focus = [
                str(x).strip()[:48]
                for x in raw_focus
                if isinstance(x, str) and str(x).strip()
            ][:4]
            note = str(parsed.get("rationale") or f"advised_by:{chosen}")[:200]
            return True, focus, note
    except Exception:  # noqa: BLE001
        return False, [], f"local_llm_fallback_deterministic:{chosen}"


def _derive_deterministic_focus_surfaces(
    *,
    has_source_repos: bool,
    has_web_or_api: bool,
    has_mobile: bool,
    has_ai_assets: bool,
) -> List[str]:
    surfaces: List[str] = []
    if has_source_repos:
        surfaces.extend(["semantic_auth_parity", "parser_framing_invariants", "supply_chain_secrets"])
    if has_web_or_api:
        surfaces.extend(["oauth_jwt_binding", "post_auth_bola", "openapi_graphql_authz"])
    if has_mobile:
        surfaces.append("mobile_ipc_and_token_storage")
    if has_ai_assets:
        surfaces.append("llm_mcp_boundary_guard")
    return surfaces[:6] or ["general_static_and_formal_invariants"]


def orchestrate_program_flags(
    program_handle: str,
    *,
    eligibility_db_path: Optional[str] = None,
    live_signal_score: Optional[float] = None,
    requested_all: bool = True,
    requested_ensemble: bool = True,
    requested_proxy: Optional[str] = "auto",
    hackerone_mode: bool = True,
    use_llm: bool = False,
    offline: Optional[bool] = None,
    has_api_credentials: Optional[bool] = None,
    program_record_override: Optional[Dict[str, Any]] = None,
    policy_text: str = "",
    structured_scopes: Optional[Sequence[Dict[str, Any]]] = None,
    external_policy_urls: Sequence[str] = (),
    reports_dir: str | Path = "reports",
) -> ProgramFlagPlan:
    """
    Computes the RoE-compliant, Signal-aware per-program CLI flag routing plan for
    `--all --proxy --ensemble --hackerone`, with optional bounded local-LLM focus orchestration.
    """
    handle = str(program_handle or "generic").strip().lower()
    is_offline = bool(offline if offline is not None else (os.environ.get("RFCHUNT_OFFLINE") == "1"))
    scan_profile = "hackerone" if (hackerone_mode and handle != "generic") else "general"
    quality_gates = (
        [
            "program_scope_schema_gate",
            "stride_trust_boundary_gate",
            "4_tier_evidence_standard_gate",
            "asset_scope_and_dos_gate",
            "z3_proof_oracle_and_lean4_non_negation",
            "signal_protection_local_env_cli_guard",
            "high_critical_severity_floor",
            "14_check_draft_qa_and_secret_redaction",
        ]
        if scan_profile == "hackerone"
        else [
            "zero_skip_lossless_accounting",
            "4_state_epistemic_lattice",
            "lean4_non_negation",
        ]
    )

    rec_data: Dict[str, Any] = {}
    if isinstance(program_record_override, dict):
        rec_data = dict(program_record_override)
    elif handle != "generic":
        try:
            from engine.program_eligibility_db import ProgramEligibilityDB

            db = ProgramEligibilityDB(db_path=eligibility_db_path)
            rec = db.get(handle)
            if rec is not None:
                rec_data = rec.to_dict() if hasattr(rec, "to_dict") else dict(vars(rec))
        except Exception:  # noqa: BLE001
            rec_data = {}

    schema_sha = ""
    schema_excluded_classes: List[str] = []
    parsed_schema = None
    if scan_profile == "hackerone" and handle != "generic":
        try:
            from engine.program_scope_schema import build_or_load_program_scope_schema

            parsed_schema = build_or_load_program_scope_schema(
                handle,
                policy_text=policy_text,
                structured_scopes=structured_scopes,
                external_policy_urls=external_policy_urls,
                eligibility_db_path=eligibility_db_path,
                program_meta=rec_data or None,
                reports_dir=reports_dir,
                allow_network=False,
                dry_run=True,
                persist=False,
            )
            schema_sha = parsed_schema.schema_sha256
            schema_excluded_classes = list(parsed_schema.excluded_vuln_classes)
        except Exception:  # noqa: BLE001
            parsed_schema = None

    db_status = str(rec_data.get("status") or "UNLOCKED").upper()
    sig_req = rec_data.get("signal_required")
    sub_state = str(rec_data.get("submission_state") or "open").lower()
    roe_prohib = bool(
        rec_data.get("roe_automated_prohibited", False)
        or (str(rec_data.get("roe_automation_tier") or "") == "explicitly_prohibited")
        or (parsed_schema is not None and parsed_schema.testing_constraints.automated_scanning_prohibited)
    )
    max_rps = 0.0 if roe_prohib else float(
        rec_data.get("roe_max_rps")
        or (parsed_schema.testing_constraints.max_rps if parsed_schema is not None else 0.0)
        or 2.0
    )
    req_headers = list(
        dict.fromkeys(
            [str(h) for h in (rec_data.get("roe_required_headers") or []) if str(h).strip()]
            + (list(parsed_schema.testing_constraints.required_headers) if parsed_schema is not None else [])
        )
    )
    user_agent = str(
        rec_data.get("roe_user_agent")
        or (parsed_schema.testing_constraints.required_user_agent if parsed_schema is not None else "")
        or ""
    ).strip()
    no_oos_redirs = bool(rec_data.get("roe_no_oos_redirects", True))

    in_repos = list(
        dict.fromkeys(
            list(rec_data.get("in_scope_repos") or [])
            + (list(parsed_schema.in_scope_repos) if parsed_schema is not None else [])
        )
    )
    in_assets = list(
        dict.fromkeys(
            list(rec_data.get("in_scope_assets") or [])
            + (
                [a.asset_identifier for a in parsed_schema.in_scope_assets]
                if parsed_schema is not None
                else []
            )
        )
    )
    has_source_repos = bool(in_repos) or int(rec_data.get("source_repo_count") or 0) > 0
    has_web_or_api = (
        int(rec_data.get("domain_count") or 0) > 0
        or int(rec_data.get("wildcard_count") or 0) > 0
        or int(rec_data.get("api_asset_count") or 0) > 0
        or any(("." in a and "github.com" not in a.lower()) for a in in_assets)
    )
    has_mobile = int(rec_data.get("mobile_asset_count") or 0) > 0
    has_ai_assets = int(rec_data.get("ai_asset_count") or 0) > 0

    violations: List[str] = []
    if handle != "generic":
        if parsed_schema is not None and parsed_schema.testing_constraints.testing_freeze_active:
            violations.append(f"PROGRAM_TESTING_FREEZE_ACTIVE:{handle}")
            return ProgramFlagPlan(
                program_handle=handle,
                status="paused_testing_freeze",
                paused=True,
                pause_reason=f"Program '{handle}' has an active testing freeze per ProgramScopeSchema.",
                scan_profile=scan_profile,
                enable_all=False,
                enable_ensemble=False,
                proxy_mode="none",
                automated_active_allowed=False,
                max_rps=0.0,
                required_headers=req_headers,
                user_agent=user_agent,
                no_oos_redirects=True,
                stage_drafts_api=False,
                auto_submit_forbidden=True,
                routed_cli_flags=[],
                focus_surfaces=[],
                quality_gates=quality_gates,
                violations=violations,
                program_scope_schema_sha256=schema_sha,
                schema_excluded_vuln_classes=schema_excluded_classes,
            )

        if db_status in ("PAUSED", "NOT_FOUND") or sub_state != "open":
            violations.append(f"PROGRAM_INACTIVE:{db_status}:{sub_state}")
            return ProgramFlagPlan(
                program_handle=handle,
                status="paused_program_inactive",
                paused=True,
                pause_reason=f"Program '{handle}' is not actively accepting submissions ({db_status}/{sub_state}).",
                scan_profile=scan_profile,
                enable_all=False,
                enable_ensemble=False,
                proxy_mode="none",
                automated_active_allowed=False,
                max_rps=0.0,
                required_headers=req_headers,
                user_agent=user_agent,
                no_oos_redirects=True,
                stage_drafts_api=False,
                auto_submit_forbidden=True,
                routed_cli_flags=[],
                focus_surfaces=[],
                quality_gates=quality_gates,
                violations=violations,
                program_scope_schema_sha256=schema_sha,
                schema_excluded_vuln_classes=schema_excluded_classes,
            )

        if sig_req is not None and live_signal_score is not None and float(live_signal_score) < float(sig_req):
            violations.append(f"SIGNAL_REQUIREMENT_UNMET:{float(live_signal_score):.2f}<{float(sig_req):.2f}")
        elif db_status == "BLOCKED_SIGNAL" and (
            sig_req is None or live_signal_score is None or float(live_signal_score) < float(sig_req)
        ):
            violations.append(f"SIGNAL_BLOCKED_IN_ELIGIBILITY_DB:{handle}")

        if violations:
            return ProgramFlagPlan(
                program_handle=handle,
                status="paused_signal_requirement",
                paused=True,
                pause_reason=f"Paused '{handle}': {'; '.join(violations)}",
                scan_profile=scan_profile,
                enable_all=False,
                enable_ensemble=False,
                proxy_mode="none",
                automated_active_allowed=False,
                max_rps=0.0,
                required_headers=req_headers,
                user_agent=user_agent,
                no_oos_redirects=True,
                stage_drafts_api=False,
                auto_submit_forbidden=True,
                routed_cli_flags=[],
                focus_surfaces=[],
                quality_gates=quality_gates,
                violations=violations,
                program_scope_schema_sha256=schema_sha,
                schema_excluded_vuln_classes=schema_excluded_classes,
            )

    # Determine per-program proxy & tool routing strictly inside RoE bounds
    req_proxy = str(requested_proxy or "").strip().lower()
    if roe_prohib:
        eff_proxy = "disabled_by_roe"
        active_allowed = False
    elif has_web_or_api and req_proxy not in ("", "none", "off", "false"):
        eff_proxy = req_proxy if req_proxy else "auto"
        active_allowed = True
    elif has_source_repos and not has_web_or_api:
        # Pure source-code program (e.g. Chia repos) does not need an active HTTP proxy by default
        eff_proxy = "none"
        active_allowed = False
    else:
        eff_proxy = req_proxy if req_proxy not in ("", "none", "off", "false") else "none"
        active_allowed = eff_proxy != "none"

    if has_api_credentials is None:
        try:
            from engine.hackerone_porter import HackerOneApiClient

            api_ready = HackerOneApiClient().has_credentials
        except Exception:  # noqa: BLE001
            api_ready = False
    else:
        api_ready = bool(has_api_credentials)

    eff_stage_api = bool(hackerone_mode and handle != "generic" and api_ready)
    routed_flags: List[str] = []
    if requested_all:
        routed_flags.append("--all")
    if requested_ensemble:
        routed_flags.append("--ensemble")
    if eff_proxy not in ("none", "disabled_by_roe"):
        routed_flags.extend(["--proxy", eff_proxy])
    if hackerone_mode and handle != "generic":
        routed_flags.extend(["--hackerone", "--hackerone-program", handle, "--scan-profile", "hackerone"])
    if eff_stage_api:
        routed_flags.append("--stage-drafts-api")
    if roe_prohib:
        routed_flags.append("--no-external-scanners")

    focus_surfaces = _derive_deterministic_focus_surfaces(
        has_source_repos=has_source_repos,
        has_web_or_api=has_web_or_api,
        has_mobile=has_mobile,
        has_ai_assets=has_ai_assets,
    )

    llm_used = False
    llm_notes = "deterministic_roe_router"
    if use_llm and not is_offline:
        summary_str = f"repos={in_repos[:5]}, assets={in_assets[:8]}, roe_prohib={roe_prohib}"
        ok_llm, llm_focus, note = _probe_local_llm_focus(handle, summary_str)
        llm_notes = note
        if ok_llm and llm_focus:
            llm_used = True
            # Advisory merge only — NEVER weakens RoE, Signal, or quality gates
            for item in llm_focus:
                if item not in focus_surfaces:
                    focus_surfaces.append(item)

    return ProgramFlagPlan(
        program_handle=handle,
        status="ready",
        paused=False,
        pause_reason="",
        scan_profile=scan_profile,
        enable_all=bool(requested_all),
        enable_ensemble=bool(requested_ensemble),
        proxy_mode=eff_proxy,
        automated_active_allowed=active_allowed,
        max_rps=max_rps,
        required_headers=req_headers,
        user_agent=user_agent,
        no_oos_redirects=no_oos_redirs,
        stage_drafts_api=eff_stage_api,
        auto_submit_forbidden=True,
        routed_cli_flags=routed_flags,
        focus_surfaces=focus_surfaces[:8],
        llm_orchestration_used=llm_used,
        llm_advisory_notes=llm_notes,
        quality_gates=quality_gates,
        violations=[],
        program_scope_schema_sha256=schema_sha,
        schema_excluded_vuln_classes=schema_excluded_classes,
    )


def evaluate_violation_pause(
    *,
    program_plan: Optional[ProgramFlagPlan] = None,
    draft_violations: Sequence[Dict[str, Any]] = (),
    submission_violations: Sequence[str] = (),
    roe_violations: Sequence[str] = (),
    pause_sentinel_path: Optional[Path] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """
    Fail-closed Violation Pause & Quality Gate Controller.
    Pauses staging/submission immediately if ANY hard policy, RoE, Signal, secret-leak,
    or critical QA violation is present.
    """
    reasons: List[str] = []
    if program_plan is not None and program_plan.paused:
        reasons.append(program_plan.pause_reason or f"program_plan_paused:{program_plan.status}")
        reasons.extend(program_plan.violations)

    for item in draft_violations or ():
        if not isinstance(item, dict):
            continue
        for v in item.get("violations") or ():
            if isinstance(v, dict) and str(v.get("severity") or "").upper() in ("CRITICAL", "HIGH"):
                reasons.append(f"DRAFT_VIOLATION:{v.get('code')}:{item.get('file', '')}")

    for sv in submission_violations or ():
        s_txt = str(sv or "").strip()
        if s_txt:
            reasons.append(f"SUBMISSION_VIOLATION:{s_txt}")

    for rv in roe_violations or ():
        r_txt = str(rv or "").strip()
        if r_txt:
            reasons.append(f"ROE_VIOLATION:{r_txt}")

    dedup_reasons = list(dict.fromkeys(reasons))
    paused = len(dedup_reasons) > 0
    sentinel_written = False
    if paused and pause_sentinel_path is not None and not dry_run:
        sp = Path(pause_sentinel_path)
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(
            json.dumps({"paused_on_violation": True, "reasons": dedup_reasons}, indent=2) + "\n",
            encoding="utf-8",
        )
        sentinel_written = True

    return {
        "paused": paused,
        "quality_gates_passed": not paused,
        "action": "PAUSE_AND_HOLD" if paused else "PROCEED_WITH_QUALITY_GATES",
        "violation_count": len(dedup_reasons),
        "violations": dedup_reasons,
        "pause_sentinel_written": sentinel_written,
    }


__all__ = [
    "ProgramFlagPlan",
    "evaluate_violation_pause",
    "orchestrate_program_flags",
]
