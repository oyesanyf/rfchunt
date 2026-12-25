---
name: rfchunt-bounty-money-ml
description: >-
  Run RFCHunt's ACDSO 4-head ML Bounty Intelligence Ensemble (d:\harfile\acdso),
  losslessly triage HackerOne portal and local drafts into Tier A/B/C, route
  paid cash BBP and private invite programs, save verified drafts atomically
  locally, push verified drafts to HackerOne Web Portal Drafts (Draft-Only HITL),
  and route live web/API scanners through a unified loopback outbound proxy.
---

# RFCHunt Money-Making Bounty Engine & ACDSO 4-Head ML Runbook

## 1. Architecture & Strict Role Boundaries

- **ACDSO 4-Head ML Ensemble (`engine/acdso_bounty_ml.py`, backed by `d:\harfile\acdso`)**:
  - **Head 1a (`ACDSOClassifier`)**: `P(valid_triage | x)` with leak-free entity-grouped `GroupKFold` CV, 6-objective Pareto knee-point selection, and leakage audit trail.
  - **Head 1b (`ACDSOClassifier`)**: `P(na_or_informative | x)` protecting Signal against N/A and Informative closures.
  - **Head 2 (`ACDSOSurvivalAnalyzer`)**: Cox PH Breslow survival + Fenwick-tree Harrell's C-index predicting un-duplicated survival `S_unique(age_hours | x)`.
  - **Head 3 (`ACDSORanker`)**: Query-grouped Learning-to-Rank (`ndcg_at_k`) ranking candidates by net cash-and-signal utility.
  - **Head 4 (`ActionOptimizer` + Online Disjoint LinUCB Bandit)**: Constrained cash-slot portfolio selection (`max_slots`, `max_signal_risk_budget`, `max_per_repo=1`) + contextual bandit arm scoring.
- **Cash-Optimized Bounty Money Engine (`engine/bounty_money_engine.py`)**:
  - Losslessly triages drafts into `TIER_A_PUSH_READY`, `TIER_B_FIX_AND_VERIFY`, and `TIER_C_HOLD_DO_NOT_SUBMIT` (`dropped_count == 0`).
  - Enforces `ProgramScopeSchema`, `DraftQAChecker`, `taint_and_poc_gate`, and Lean 4 `DraftQualityGate`.
  - Saves verified Tier A drafts atomically under `reports/hackerone/cash_ready/<program>/` + SQLite `HackerOneTicketStore`, pushes them to HackerOne Web Portal Drafts (`More -> Draft`) via CDP under strict **Draft-Only HITL Law** (`auto_submit_forbidden=True`, `submission_allowed=False`), and checkpoints resume state in `reports/hackerone/money_engine_state.json`.
- **Unified Outbound Proxy Routing (`engine/proxy_routing.py`)**:
  - `--outbound-proxy http://127.0.0.1:8788` (or active `--embedded-proxy`) propagates cleanly to `httpx`, `katana`, `nuclei`, Kitesurf CDP, `money_toolkit_wrappers`, `TwoAccountAuthzDiffer`, `api_jwt_sdjwt_auditor`, and `rea_integrator` with fail-closed loopback validation (leaving `--proxy [SPEC]` intact for RFC 9112 loopback fuzzing).

## 2. CLI Commands

```powershell
# 1. Train & benchmark the real ACDSO 4-head ML model on your HackerOne outcome history
python main.py train-bounty-ml --json

# 2. List ranked unlocked paid cash BBP & private invite targets (excluding testing freezes & VDPs)
python main.py bounty-money --money-targets --json

# 3. Triage a portfolio of local or HackerOne portal drafts (e.g. 17 drafts)
python main.py bounty-money --triage-drafts drafts.json --dry-run --json

# 4. Save verified Tier A cash drafts locally & push to HackerOne Web Portal Drafts (Draft-Only HITL)
python main.py bounty-money --triage-drafts drafts.json --save-local-drafts --push-portal-drafts --cdp-url http://127.0.0.1:9222 --json

# 5. Route live authorized web/API scanners through a unified loopback recording MITM proxy
python main.py --money-toolkit --host https://target.example --authorized --outbound-proxy http://127.0.0.1:8788 --json
```

## 3. MCP & Direct Standalone Tool Parity

- `train_acdso_bounty_ml`
- `triage_bounty_drafts_ml`
- `run_bounty_money_pipeline`

## 4. Non-Negotiable Safety Invariants

1. **Draft-Only HITL Law**: Never auto-submit HackerOne reports (`submission_allowed=False`, `auto_submit_forbidden=True`).
2. **Epistemic Non-Promotion**: ML predictions can prioritize, demote, or hold drafts — they NEVER promote `UNRESOLVED` static findings to `PROVEN_RUNTIME` or bypass Lean 4 `DraftQualityGate` or `ProgramScopeSchema`.
3. **Strict Backend Labeling**: Always report whether `acdso_real_v<ver>` (`d:\harfile\acdso`) or `stdlib_rfchunt_parity_fallback` executed, alongside matched-seed 95% CI comparisons against `Disabled`, `Random`, `Heuristic`, and `NoLearning`.
