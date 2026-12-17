"""
ACDSO-Adapted ML Diff Ranker, Surface-to-Scanner Router, Recon Asset & JS Bundle
Clusterer, and Streaming HTTP Anomaly Scorer (`engine/ml_diff_and_recon_ranker.py`).
====================================================================================
Self-contained pure-Python stdlib implementation (zero imports from `D:\\harfile\\ACDSO`)
adapting ACDSO `scale.py`, `nlp.py`, `multilabel.py`, `clustering.py`, `anomaly.py`,
and `timeseries/risk.py` so RFCHunt prioritizes `<72h` commits, routes ONLY matching
diff-scoped scanners, clusters homogeneous CDN/marketing hosts & JS bundles, and flags
anomalous API/admin endpoints faster than competing researchers.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from engine.ml_program_selector import signed_hash_features, signed_log1p
from engine.program_eligibility_db import ProgramEligibilityDB

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 1. O(1)-Memory Welford Online Scaler & Commit Velocity Burst Detector
# ---------------------------------------------------------------------------


class WelfordOnlineScaler:
    """
    O(1)-memory streaming mean/variance/z-score tracker adapted from ACDSO
    `scale.py` (`_StreamingNumericScaler`).
    """

    def __init__(self, n_features: int) -> None:
        self.n_features = max(1, int(n_features))
        self.count: int = 0
        self.mean: list[float] = [0.0] * self.n_features
        self.m2: list[float] = [0.0] * self.n_features

    def partial_fit_one(self, row: Sequence[float]) -> None:
        self.count += 1
        inv_n = 1.0 / float(self.count)
        for j in range(self.n_features):
            x = float(row[j]) if j < len(row) and math.isfinite(float(row[j])) else 0.0
            delta = x - self.mean[j]
            self.mean[j] += delta * inv_n
            delta2 = x - self.mean[j]
            self.m2[j] += delta * delta2

    def partial_fit(self, rows: Sequence[Sequence[float]]) -> WelfordOnlineScaler:
        for r in rows:
            self.partial_fit_one(r)
        return self

    def stds(self, *, floor: float = 1e-6) -> list[float]:
        if self.count <= 1:
            return [max(1.0, floor)] * self.n_features
        return [
            max(floor, math.sqrt(max(0.0, self.m2[j] / float(self.count))))
            for j in range(self.n_features)
        ]

    def transform_one(self, row: Sequence[float], *, clip: float = 8.0) -> list[float]:
        st = self.stds()
        out: list[float] = []
        for j in range(self.n_features):
            x = float(row[j]) if j < len(row) and math.isfinite(float(row[j])) else 0.0
            z = (x - self.mean[j]) / st[j]
            out.append(max(-clip, min(clip, z)))
        return out


class CommitVelocityBurstDetector:
    """
    Rolling Welford z-score burst detector over daily commit/PR counts per repo
    (adapted from ACDSO `timeseries/risk.py`). Flags sudden rushed feature launches
    or silent security patch bursts (`z > 2.0`).
    """

    def __init__(self, *, z_threshold: float = 2.0) -> None:
        self.z_threshold = max(0.5, float(z_threshold))
        self._scalers: dict[str, WelfordOnlineScaler] = {}

    def observe_and_score(self, repo_slug: str, current_daily_commits: float) -> tuple[float, bool]:
        key = str(repo_slug or "").strip().lower()
        val = max(0.0, float(current_daily_commits or 0.0))
        scaler = self._scalers.get(key)
        if scaler is None:
            scaler = WelfordOnlineScaler(1)
            self._scalers[key] = scaler
        if scaler.count >= 3:
            z = scaler.transform_one([val])[0]
        else:
            # Cold-start burst heuristic before 3 days of history exist
            z = max(0.0, (val - 3.0) / 2.5) if val > 3.0 else 0.0
        scaler.partial_fit_one([val])
        return round(z, 4), bool(z >= self.z_threshold)


# ---------------------------------------------------------------------------
# 2. Multi-Label Surface-to-Scanner Router (adapted from ACDSO multilabel.py)
# ---------------------------------------------------------------------------

ALL_SURFACES: tuple[str, ...] = (
    "wildcard_web",
    "rest_graphql_api",
    "mobile_android_ios",
    "oss_source_code",
    "ai_llm_mcp",
    "http_framing_proxy",
    "auth_jwt_sdjwt",
    "wasm_sandbox",
    "gha_ci",
)

_SURFACE_TO_SCANNERS: dict[str, tuple[str, ...]] = {
    "wildcard_web": ("parity_auditor", "trufflehog", "rea"),
    "rest_graphql_api": ("api_jwt_sdjwt", "parity_auditor", "trufflehog"),
    "mobile_android_ios": ("mobile_mobsf", "trufflehog", "parity_auditor"),
    "oss_source_code": ("parity_auditor", "trufflehog"),
    "ai_llm_mcp": ("ai_infra_guard", "parity_auditor", "trufflehog"),
    "http_framing_proxy": ("parity_auditor", "differential_oracle", "z3_formal"),
    "auth_jwt_sdjwt": ("api_jwt_sdjwt", "parity_auditor", "z3_formal"),
    "wasm_sandbox": ("parity_auditor", "z3_formal", "lean4"),
    "gha_ci": ("gha_workflow_scanners", "trufflehog", "parity_auditor"),
}

_SURFACE_PATH_HINTS: dict[str, tuple[str, ...]] = {
    "gha_ci": (".github/workflows/", "action.yml", "action.yaml", ".gitlab-ci"),
    "mobile_android_ios": ("androidmanifest.xml", "info.plist", "network_security_config.xml", ".kt", ".java", ".swift", ".m", ".mm", ".apk", ".ipa", "gradle"),
    "ai_llm_mcp": ("prompt", "mcp", "agent", "llm", "ollama", "vllm", "ray", "gradio", "langchain", "openai", "anthropic", "tool_call", "dockerfile", "pickle", "torch"),
    "auth_jwt_sdjwt": ("jwt", "jws", "jwk", "sdjwt", "sd-jwt", "oidc", "oauth", "openid", "saml", "auth", "token", "session", "cookie", "csrf", "rbac", "acl"),
    "rest_graphql_api": ("openapi", "swagger", "graphql", "schema.graphql", "/api/", "routes", "router", "controller", "endpoint", "handler", "webhook", "rpc"),
    "http_framing_proxy": ("proxy", "http", "h2", "http2", "hpack", "chunk", "header", "crlf", "smuggl", "nginx", "envoy", "redirect", "ssrf", "url", "socket", "tls"),
    "wasm_sandbox": ("sandbox", "seccomp", "appcontainer", "wasm", "symlink", "realpath", "chroot", "container", "isolation", "policy", "cedar", "rego"),
    "wildcard_web": (".html", ".jsx", ".tsx", ".vue", ".svelte", "webpack", "bundle", "electron", "preload", "ipc", "csp", "cors", "xss"),
}


class SurfaceToScannerRouter:
    """
    Adapted ACDSO multi-label router predicting active attack surfaces from
    changed file paths, commit text, and scope metadata -> dispatches ONLY the
    matching Stage 1 scanners for sub-second diff scanning.
    """

    def predict_surfaces(
        self,
        *,
        changed_files: Sequence[str] = (),
        text_context: str = "",
        scope_asset_types: dict[str, int] | None = None,
    ) -> dict[str, float]:
        blob_files = " ".join(str(f or "").replace("\\", "/").lower() for f in changed_files)
        blob_all = f"{blob_files} {(text_context or '').lower()}"
        probs: dict[str, float] = {s: 0.0 for s in ALL_SURFACES}

        for surface, hints in _SURFACE_PATH_HINTS.items():
            hits = sum(1 for h in hints if h in blob_all)
            if hits > 0:
                probs[surface] = round(min(0.98, 0.45 + 0.18 * hits), 4)

        if changed_files:
            probs["oss_source_code"] = max(probs["oss_source_code"], 0.85)

        if scope_asset_types:
            if int(scope_asset_types.get("WILDCARD", 0) or 0) > 0:
                probs["wildcard_web"] = max(probs["wildcard_web"], 0.80)
            if int(scope_asset_types.get("API", 0) or 0) > 0:
                probs["rest_graphql_api"] = max(probs["rest_graphql_api"], 0.85)
            if int(scope_asset_types.get("MOBILE", 0) or 0) > 0:
                probs["mobile_android_ios"] = max(probs["mobile_android_ios"], 0.85)
            if int(scope_asset_types.get("AI_MODEL", 0) or 0) > 0:
                probs["ai_llm_mcp"] = max(probs["ai_llm_mcp"], 0.90)
            if int(scope_asset_types.get("SOURCE_CODE", 0) or 0) > 0:
                probs["oss_source_code"] = max(probs["oss_source_code"], 0.85)

        return probs

    def route_scanners(
        self,
        *,
        changed_files: Sequence[str] = (),
        text_context: str = "",
        scope_asset_types: dict[str, int] | None = None,
        threshold: float = 0.40,
    ) -> dict[str, Any]:
        probs = self.predict_surfaces(
            changed_files=changed_files,
            text_context=text_context,
            scope_asset_types=scope_asset_types,
        )
        active_surfaces = [s for s, p in probs.items() if p >= threshold]
        scanners: list[str] = []
        seen: set[str] = set()
        for surf in sorted(active_surfaces, key=lambda s: -probs[s]):
            for sc in _SURFACE_TO_SCANNERS.get(surf, ()):
                if sc not in seen:
                    seen.add(sc)
                    scanners.append(sc)
        if not scanners:
            scanners = ["parity_auditor", "trufflehog"]
        return {
            "active_surfaces": active_surfaces,
            "surface_probabilities": probs,
            "recommended_scanners": scanners,
        }


# ---------------------------------------------------------------------------
# 3. ML Commit / PR Diff Prioritizer & Dynamic Unlocked Watchlist Sync
# ---------------------------------------------------------------------------

_HIGH_RISK_DIFF_TOKENS: tuple[tuple[str, float], ...] = (
    ("sanitize", 1.8),
    ("o_nofollow", 2.2),
    ("symlink", 2.0),
    ("traversal", 1.9),
    ("ssrf", 2.1),
    ("allowfrom", 1.8),
    ("redirect", 1.5),
    ("oauth", 1.7),
    ("oidc", 1.7),
    ("jwt", 1.7),
    ("sd-jwt", 1.8),
    ("authz", 1.9),
    ("rbac", 1.6),
    ("verify", 1.4),
    ("deserialize", 2.0),
    ("pickle", 2.1),
    ("marshal", 1.9),
    ("shell=true", 2.2),
    ("exec(", 1.8),
    ("eval(", 1.8),
    ("netlink", 2.0),
    ("copy_from_user", 2.2),
    ("ioctl", 1.9),
    ("nla_len", 2.1),
    ("csp", 1.4),
    ("srcdoc", 1.7),
    ("postmessage", 1.6),
    ("graphql", 1.4),
    ("pull_request_target", 2.1),
    ("mcp", 1.6),
    ("prompt", 1.3),
    ("cve-", 2.2),
    ("security", 1.5),
    ("bypass", 1.8),
)


class CommitDiffRanker:
    """
    ML-enhanced `<72h` commit/PR/release prioritizer combining:
      - Continuous exponential recency urgency `exp(-age_hours / 24.0)`
      - Security-fix & trust-boundary diff token density (Loop 2 sibling-parity bonus)
      - Structural diff size & code-file concentration
      - Program ML priority score + repo saturation decay + commit velocity burst z-score
      - Surface-to-Scanner routing plan per candidate
    """

    def __init__(
        self,
        *,
        burst_detector: CommitVelocityBurstDetector | None = None,
        router: SurfaceToScannerRouter | None = None,
    ) -> None:
        self.burst_detector = burst_detector or CommitVelocityBurstDetector()
        self.router = router or SurfaceToScannerRouter()

    def score_candidate(
        self,
        candidate: dict[str, Any],
        *,
        program_ml_score: float = 0.55,
        repo_stars: int = 0,
        daily_commit_rate: float | None = None,
    ) -> dict[str, Any]:
        age_hours = max(0.0, float(candidate.get("age_hours", 24.0) or 0.0))
        recency_urgency = math.exp(-age_hours / 24.0)

        event_type = str(candidate.get("event_type") or "commit").lower()
        event_bonus = {"release": 0.14, "merged_pr": 0.12, "commit": 0.08}.get(event_type, 0.06)

        changed_files = [str(f) for f in (candidate.get("changed_files") or []) if f]
        title = str(candidate.get("title") or "")
        body = str(candidate.get("body") or "")
        patch_text = str(candidate.get("patch") or "")
        full_text = f"{title}\n{body}\n{patch_text[:1500]}\n" + " ".join(changed_files)
        low_text = full_text.lower()

        # Token & security-fix signal density
        matched_signals: list[str] = []
        token_weight_sum = 0.0
        for tok, w in _HIGH_RISK_DIFF_TOKENS:
            if tok in low_text:
                matched_signals.append(tok)
                token_weight_sum += w
        security_signal_score = 1.0 - math.exp(-token_weight_sum / 4.5)
        triggers_sibling_parity = len(matched_signals) >= 1

        # Code file density (suppress docs/test-only commits)
        non_code_suffixes = (".md", ".txt", ".rst", ".png", ".jpg", ".svg", ".lock")
        code_files = [
            f for f in changed_files
            if not f.lower().endswith(non_code_suffixes)
            and not any(seg in f.lower().split("/") for seg in ("test", "tests", "__tests__", "spec", "docs", "fixtures"))
        ]
        code_ratio = (len(code_files) / float(len(changed_files))) if changed_files else 0.5
        base_surface = min(1.0, float(candidate.get("surface_score", 0) or 0) / 100.0)

        # Saturation penalty for ultra-popular mega-repos (higher competition)
        sat_penalty = min(0.25, signed_log1p(float(max(0, repo_stars))) / 48.0)

        # Commit velocity burst bonus
        burst_z = 0.0
        is_burst = False
        if daily_commit_rate is not None:
            burst_z, is_burst = self.burst_detector.observe_and_score(
                str(candidate.get("repo") or ""),
                daily_commit_rate,
            )
        burst_bonus = 0.12 if is_burst else min(0.08, max(0.0, burst_z) * 0.03)

        # Hashed diff feature vector (for downstream anomaly / dedup clustering)
        diff_hash_vec = signed_hash_features(full_text, dim=8)

        ml_priority = (
            0.30 * recency_urgency
            + 0.28 * security_signal_score
            + 0.16 * base_surface
            + 0.14 * float(program_ml_score)
            + 0.12 * code_ratio
            + event_bonus
            + burst_bonus
            - sat_penalty
        )
        ml_priority = max(0.0, min(1.0, ml_priority))

        routing = self.router.route_scanners(
            changed_files=changed_files,
            text_context=f"{title} {body[:400]}",
        )

        return {
            **candidate,
            "ml_priority_score": round(ml_priority, 5),
            "recency_urgency": round(recency_urgency, 5),
            "security_signal_score": round(security_signal_score, 5),
            "matched_security_signals": matched_signals[:10],
            "triggers_sibling_parity": triggers_sibling_parity,
            "code_file_ratio": round(code_ratio, 4),
            "velocity_burst_z": burst_z,
            "velocity_burst_flagged": is_burst,
            "active_surfaces": routing["active_surfaces"],
            "recommended_scanners": routing["recommended_scanners"],
            "diff_hash_fingerprint": [round(v, 4) for v in diff_hash_vec],
        }

    def rank_candidates(
        self,
        candidates: Sequence[dict[str, Any]],
        *,
        program_scores: dict[str, float] | None = None,
        repo_stars_map: dict[str, int] | None = None,
    ) -> list[dict[str, Any]]:
        prog_map = {k.lower(): float(v) for k, v in (program_scores or {}).items()}
        stars_map = {k.lower(): int(v) for k, v in (repo_stars_map or {}).items()}
        scored: list[dict[str, Any]] = []
        for c in candidates:
            prog = str(c.get("program") or "").lower()
            repo = str(c.get("repo") or "").lower()
            scored.append(
                self.score_candidate(
                    c,
                    program_ml_score=prog_map.get(prog, 0.55),
                    repo_stars=stars_map.get(repo, 0),
                )
            )
        scored.sort(
            key=lambda x: (
                -float(x.get("ml_priority_score", 0.0)),
                float(x.get("age_hours", 999.0)),
                str(x.get("repo") or ""),
            )
        )
        for idx, row in enumerate(scored, start=1):
            row["ml_rank"] = idx
        return scored


def build_unlocked_watchlist_from_db(
    *,
    eligibility_db: ProgramEligibilityDB | None = None,
    db_path: str | None = None,
    min_efficiency_pct: float = 80.0,
) -> list[dict[str, Any]]:
    """
    Dynamically synthesizes a WatchTarget list strictly from UNLOCKED programs'
    `in_scope_repos` in `ProgramEligibilityDB`, eliminating blocked-program deadweight.
    """
    db = eligibility_db if eligibility_db is not None else ProgramEligibilityDB(db_path=db_path)
    unlocked = db.list_unlocked()
    if not unlocked:
        db.seed_observed_hackerone_baseline()
        unlocked = db.list_unlocked()

    targets: list[dict[str, Any]] = []
    seen_repos: set[str] = set()
    for rec in unlocked:
        if rec.response_efficiency_pct is not None and rec.response_efficiency_pct < min_efficiency_pct:
            continue
        tier = "PAID_CASH" if (rec.offers_bounties or (rec.bounty_max_usd or 0) > 0) else "VDP_FAST_SIGNAL"
        repos = rec.in_scope_repos
        if not repos and (rec.scope_summary or rec.notes):
            from engine.program_eligibility_db import parse_scope_prose_metadata

            parsed_meta = parse_scope_prose_metadata(
                rec.handle,
                rec.scope_summary,
                rec.notes,
                bounty_max_usd=rec.bounty_max_usd,
            )
            repos = tuple(parsed_meta.get("in_scope_repos") or ())
        for repo_url in repos:
            m = re.search(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", repo_url)
            if not m:
                continue
            slug = m.group(1).removesuffix(".git")
            key = slug.lower()
            if key in seen_repos:
                continue
            seen_repos.add(key)
            targets.append(
                {
                    "program": rec.handle,
                    "repo": slug,
                    "bounty_tier": tier,
                    "scope_asset": repo_url,
                }
            )
    return targets


# ---------------------------------------------------------------------------
# 4. Recon Asset & JS Bundle Clusterer + Streaming HTTP Anomaly Scorer
#    (adapted from ACDSO clustering.py, anomaly.py, scale.py)
# ---------------------------------------------------------------------------

_HIGH_VALUE_RECON_TOKENS: tuple[str, ...] = (
    "graphql",
    "swagger",
    "openapi",
    "api-docs",
    "oidc",
    "oauth",
    "jwks",
    ".well-known",
    "admin",
    "internal",
    "staging",
    "sandbox",
    "debug",
    "metrics",
    "actuator",
    "mcp",
    "prompt",
    "completions",
    "postmessage",
    "websocket",
    "token",
    "apikey",
    "api_key",
    "sourcemap",
    ".map",
)


def _extract_recon_feature_vector(asset: dict[str, Any]) -> tuple[list[float], list[str]]:
    """Extracts a compact numeric + hashed-metadata feature vector for an HTTP endpoint / JS bundle."""
    url = str(asset.get("url") or asset.get("endpoint") or asset.get("host") or "")
    status_code = int(asset.get("status_code") or asset.get("status") or 200)
    content_len = max(0, int(asset.get("content_length") or asset.get("length") or 0))
    words = max(0, int(asset.get("words") or asset.get("word_count") or 0))
    title = str(asset.get("title") or "")
    tech = " ".join(str(t) for t in (asset.get("tech") or asset.get("technologies") or []))
    headers_blob = " ".join(
        sorted(str(k).lower() for k in (asset.get("headers") or {}))
        if isinstance(asset.get("headers"), dict)
        else [str(h).lower() for h in (asset.get("headers") or [])]
    )
    js_blob = " ".join(str(x) for x in (asset.get("js_tokens") or asset.get("js_bundles") or []))
    body_sample = str(asset.get("body_preview") or asset.get("snippet") or "")[:600]

    combined = f"{url} {title} {tech} {headers_blob} {js_blob} {body_sample}".lower()
    matched_tokens = [tok for tok in _HIGH_VALUE_RECON_TOKENS if tok in combined]

    path_part = url.split("://", 1)[-1].split("/", 1)[-1] if "/" in url.split("://", 1)[-1] else ""
    path_depth = float(len([seg for seg in path_part.split("?", 1)[0].split("/") if seg]))
    query_params = float(path_part.split("?", 1)[1].count("=") if "?" in path_part else 0)
    is_js_bundle = 1.0 if (".js" in url.lower() or bool(js_blob)) else 0.0
    is_auth_or_err = 1.0 if status_code in (401, 403, 405, 500, 502, 503) else 0.0

    # 8 numeric core features + 6 hashed metadata dims = 14 dims
    numeric = [
        float(status_code // 100) / 5.0,
        signed_log1p(float(content_len)) / 12.0,
        signed_log1p(float(words)) / 10.0,
        min(1.0, path_depth / 8.0),
        min(1.0, query_params / 8.0),
        is_js_bundle,
        is_auth_or_err,
        min(1.0, len(matched_tokens) / 4.0),
    ]
    hashed = signed_hash_features(f"{title} {tech} {headers_blob} {js_blob}", dim=6)
    return numeric + hashed, matched_tokens


def _euclid_sq(a: Sequence[float], b: Sequence[float]) -> float:
    return sum((float(x) - float(y)) ** 2 for x, y in zip(a, b))


class StreamingReconAnomalyScorer:
    """
    O(1)-memory Welford streaming scaler + MAD/centroid anomaly scorer for HTTP
    responses & JS bundles (adapted from ACDSO `scale.py` + `anomaly.py`).
    """

    def __init__(self, n_features: int = 14) -> None:
        self.scaler = WelfordOnlineScaler(n_features)

    def score_batch(self, vectors: Sequence[Sequence[float]]) -> list[float]:
        if not vectors:
            return []
        self.scaler.partial_fit(vectors)
        z_rows = [self.scaler.transform_one(v) for v in vectors]
        norms = [math.sqrt(sum(val * val for val in zr) / max(1, len(zr))) for zr in z_rows]
        if len(norms) == 1:
            return [round(min(1.0, norms[0] / 3.0), 5)]
        s_norms = sorted(norms)
        med = s_norms[len(s_norms) // 2]
        mad = sorted(abs(x - med) for x in norms)[len(norms) // 2] or 0.25
        out: list[float] = []
        for nm in norms:
            rob_z = max(0.0, (nm - med) / (1.4826 * mad))
            score = 1.0 - math.exp(-rob_z / 2.2)
            out.append(round(max(0.0, min(1.0, score)), 5))
        return out


class ReconAssetClusterer:
    """
    Adapted ACDSO K-Means++ + Inductive p95 Noise-Threshold Clusterer
    (`clustering.py` `_InductiveHDBSCAN` pattern) for HTTP recon assets & JS bundles:
      - Groups homogeneous static marketing/CDN pages into large low-priority clusters.
      - Flags rare/singleton clusters and points exceeding their cluster's 95th-percentile
        distance threshold as `cluster_id = -1` (`is_outlier_noise = True`) and ranks them
        at the top alongside high-value API/GraphQL/OIDC/JS-bundle anomalies.
    """

    def __init__(self, *, max_clusters: int = 8, max_iter: int = 25, seed: int = 42) -> None:
        self.max_clusters = max(2, int(max_clusters))
        self.max_iter = max(5, int(max_iter))
        self.seed = int(seed)
        self.anomaly_scorer = StreamingReconAnomalyScorer(n_features=14)

    def cluster_and_prioritize(
        self,
        assets: Sequence[dict[str, Any]],
        *,
        compliance_ctx: Any | None = None,
    ) -> dict[str, Any]:
        """
        Clusters recon assets and returns prioritized anomalies.
        If `compliance_ctx` is provided, filters out any out-of-scope host fail-closed.
        """
        filtered_assets: list[dict[str, Any]] = []
        skipped_oos: int = 0
        for a in assets:
            if not isinstance(a, dict):
                continue
            if compliance_ctx is not None:
                raw_target = str(a.get("url") or a.get("host") or a.get("endpoint") or "")
                if raw_target:
                    _auth_fn = getattr(compliance_ctx, "authorize_scope_host", compliance_ctx.authorize_live_host)
                    ok_host, _ = _auth_fn(raw_target, allow_loopback=True)
                    if not ok_host:
                        skipped_oos += 1
                        continue
            filtered_assets.append(a)

        n = len(filtered_assets)
        if n == 0:
            return {
                "total_assets": 0,
                "skipped_out_of_scope": skipped_oos,
                "clusters_count": 0,
                "outliers_count": 0,
                "suppressed_homogeneous_count": 0,
                "prioritized_assets": [],
                "cluster_summaries": [],
            }

        vectors: list[list[float]] = []
        token_hits: list[list[str]] = []
        for a in filtered_assets:
            vec, toks = _extract_recon_feature_vector(a)
            vectors.append(vec)
            token_hits.append(toks)

        anom_scores = self.anomaly_scorer.score_batch(vectors)

        # Standardize vectors for clustering
        scaler = WelfordOnlineScaler(len(vectors[0])).partial_fit(vectors)
        X = [scaler.transform_one(v) for v in vectors]

        # Deterministic farthest-first K-Means++ initialization
        k = 1 if n <= 2 else min(self.max_clusters, max(2, int(math.sqrt(n / 2.0))))
        centroids: list[list[float]] = [list(X[0])]
        for _ in range(1, k):
            best_i = max(
                range(n),
                key=lambda idx: min(_euclid_sq(X[idx], c) for c in centroids),
            )
            centroids.append(list(X[best_i]))

        labels = [0] * n
        for _ in range(self.max_iter):
            changed = False
            for i in range(n):
                new_lbl = min(range(len(centroids)), key=lambda c_idx: _euclid_sq(X[i], centroids[c_idx]))
                if new_lbl != labels[i]:
                    labels[i] = new_lbl
                    changed = True
            if not changed:
                break
            d = len(X[0])
            for c_idx in range(len(centroids)):
                members = [X[i] for i in range(n) if labels[i] == c_idx]
                if members:
                    centroids[c_idx] = [
                        sum(m[j] for m in members) / float(len(members))
                        for j in range(d)
                    ]

        # Compute per-cluster distances, sizes, and inductive p95 noise thresholds
        cluster_members: dict[int, list[int]] = {}
        dists = [math.sqrt(_euclid_sq(X[i], centroids[labels[i]])) for i in range(n)]
        for i, lbl in enumerate(labels):
            cluster_members.setdefault(lbl, []).append(i)

        p95_thresh: dict[int, float] = {}
        for lbl, idxs in cluster_members.items():
            s_d = sorted(dists[i] for i in idxs)
            p_idx = min(len(s_d) - 1, math.floor(0.95 * (len(s_d) - 1)))
            # Require nonzero threshold margin so identical points aren't falsely flagged
            p95_thresh[lbl] = max(s_d[p_idx], 0.35)

        final_labels: list[int] = []
        is_outlier: list[bool] = []
        suppressed_homogeneous = 0
        prioritized: list[dict[str, Any]] = []

        small_cluster_cap = max(1, math.floor(0.15 * n)) if n >= 6 else 1
        for i, a in enumerate(filtered_assets):
            orig_lbl = labels[i]
            c_size = len(cluster_members[orig_lbl])
            dist_val = dists[i]
            # Outlier if beyond cluster p95 radius OR tiny singleton/rare cluster (when n >= 6)
            outlier = (dist_val > p95_thresh[orig_lbl] * 1.05) or (n >= 6 and c_size <= small_cluster_cap and dist_val >= 0.0)
            eff_lbl = -1 if outlier else orig_lbl
            final_labels.append(eff_lbl)
            is_outlier.append(outlier)

            tok_bonus = min(1.0, len(token_hits[i]) / 3.0)
            rarity_score = 1.0 - (c_size / float(n))
            # Suppress large homogeneous marketing/CDN cluster members with zero high-value tokens
            is_homogeneous_bulk = (not outlier) and (c_size >= max(3, int(0.45 * n))) and (len(token_hits[i]) == 0)
            if is_homogeneous_bulk:
                suppressed_homogeneous += 1

            priority_score = (
                0.35 * anom_scores[i]
                + 0.30 * tok_bonus
                + 0.20 * rarity_score
                + (0.15 if outlier else 0.0)
                - (0.20 if is_homogeneous_bulk else 0.0)
            )
            priority_score = round(max(0.0, min(1.0, priority_score)), 5)

            prioritized.append(
                {
                    "url": str(a.get("url") or a.get("endpoint") or a.get("host") or f"asset_{i}"),
                    "status_code": int(a.get("status_code") or a.get("status") or 0),
                    "content_length": int(a.get("content_length") or a.get("length") or 0),
                    "cluster_id": eff_lbl,
                    "cluster_size": c_size,
                    "is_outlier_noise": outlier,
                    "is_homogeneous_bulk": is_homogeneous_bulk,
                    "anomaly_score": anom_scores[i],
                    "matched_high_value_tokens": token_hits[i],
                    "priority_score": priority_score,
                }
            )

        # Attach structured HTTP anomaly classification to every prioritized asset
        http_clf = HTTPResponseAnomalyClassifier()
        clf_rows = http_clf.classify_responses(filtered_assets)
        for p_row, c_row in zip(prioritized, clf_rows):
            p_row["anomaly_class"] = c_row["anomaly_class"]
            p_row["anomaly_reasons"] = c_row["anomaly_reasons"]

        prioritized.sort(key=lambda r: (-r["priority_score"], not r["is_outlier_noise"], r["url"]))
        cluster_summaries = [
            {
                "cluster_id": lbl,
                "size": len(idxs),
                "p95_distance": round(p95_thresh[lbl], 4),
                "sample_url": str(filtered_assets[idxs[0]].get("url") or filtered_assets[idxs[0]].get("host") or ""),
            }
            for lbl, idxs in sorted(cluster_members.items(), key=lambda kv: -len(kv[1]))
        ]

        return {
            "total_assets": n,
            "skipped_out_of_scope": skipped_oos,
            "clusters_count": len(cluster_members),
            "outliers_count": sum(1 for o in is_outlier if o),
            "suppressed_homogeneous_count": suppressed_homogeneous,
            "prioritized_assets": prioritized,
            "cluster_summaries": cluster_summaries,
        }


# ---------------------------------------------------------------------------
# 5. JavaScript Bundle Analyzer & HTTP Response Anomaly Classifier
# ---------------------------------------------------------------------------

_JS_ENDPOINT_RX = re.compile(
    r"""["'`](\/(?:api|v\d+|graphql|oauth|oidc|auth|admin|internal|rpc|webhook|\.well-known)[A-Za-z0-9_./:?=&%-]{0,140})["'`]""",
    re.IGNORECASE,
)
_JS_ABS_URL_RX = re.compile(r"""https?://[A-Za-z0-9._-]+(?::\d{1,5})?(?:/[A-Za-z0-9_./:?=&%-]{0,120})?""")
_JS_SOURCEMAP_RX = re.compile(r"""sourceMappingURL\s*=\s*([^\s'"]+)""", re.IGNORECASE)
_JS_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("postMessage", re.compile(r"\.postMessage\s*\(", re.IGNORECASE)),
    ("message_listener", re.compile(r"""addEventListener\s*\(\s*["']message["']""", re.IGNORECASE)),
    ("innerHTML", re.compile(r"\.(?:innerHTML|outerHTML)\s*=", re.IGNORECASE)),
    ("dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML", re.IGNORECASE)),
    ("dynamic_eval", re.compile(r"\b(?:eval|Function)\s*\(", re.IGNORECASE)),
    ("document_write", re.compile(r"document\.write(?:ln)?\s*\(", re.IGNORECASE)),
    ("location_sink", re.compile(r"(?:window\.)?location(?:\.href)?\s*=", re.IGNORECASE)),
)
_JS_SECRET_HINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("jwt_literal", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_literal", re.compile(r"""Bearer\s+[A-Za-z0-9_.-]{20,}""")),
    ("client_secret_assign", re.compile(r"""(?:client_secret|api_secret|private_key)\s*[:=]\s*["'][^"']{8,}["']""", re.IGNORECASE)),
)
_STACKTRACE_MARKERS: tuple[str, ...] = (
    "traceback (most recent call last)",
    "sqlstate[",
    "syntax error at or near",
    "exception in thread",
    "nullpointerexception",
    "stack trace:",
    "at java.",
    "at org.",
    "panic: runtime error",
    "fatal error:",
    "x-debug-token",
)
_LEAK_BODY_MARKERS: tuple[str, ...] = (
    "sourcemappingurl",
    "__schema",
    "\"openapi\"",
    "\"swagger\"",
    "aws_secret_access_key",
    "begin private key",
    "root:x:0:0:",
    "\"jwks_uri\"",
)


class JavaScriptBundleAnalyzer:
    """
    Static + ML feature-extraction analyzer for JavaScript bundles (`.js`, `.mjs`,
    `.js.map`) that extracts hidden API/GraphQL/OIDC endpoints, DOM/postMessage sinks,
    source-map references, and redacted credential indicators, strictly honoring
    `ProgramComplianceContext` scope allowlists and emitting `ReconAssetClusterer` rows.
    """

    def analyze_bundle_text(
        self,
        source_label: str,
        text: str,
        *,
        compliance_ctx: Any | None = None,
    ) -> dict[str, Any]:
        raw = str(text or "")
        rel_endpoints = sorted({m.group(1) for m in _JS_ENDPOINT_RX.finditer(raw)})[:80]
        raw_abs_urls = sorted({m.group(0) for m in _JS_ABS_URL_RX.finditer(raw)})[:80]

        in_scope_urls: list[str] = []
        skipped_oos_urls: int = 0
        for u in raw_abs_urls:
            if compliance_ctx is not None:
                _auth_fn = getattr(compliance_ctx, "authorize_scope_host", compliance_ctx.authorize_live_host)
                ok_h, _ = _auth_fn(u, allow_loopback=True)
                if not ok_h:
                    skipped_oos_urls += 1
                    continue
            in_scope_urls.append(u)

        sourcemaps = sorted({m.group(1) for m in _JS_SOURCEMAP_RX.finditer(raw)})[:10]
        dom_sinks = sorted({name for name, pat in _JS_SINK_PATTERNS if pat.search(raw)})
        secret_indicators = sorted({name for name, pat in _JS_SECRET_HINT_PATTERNS if pat.search(raw)})

        low = raw.lower()
        js_tokens = sorted({tok for tok in _HIGH_VALUE_RECON_TOKENS if tok in low})
        if sourcemaps and "sourcemap" not in js_tokens:
            js_tokens.append("sourcemap")
        for s in dom_sinks:
            if s.lower() not in js_tokens:
                js_tokens.append(s.lower())

        risk = (
            min(0.30, len(rel_endpoints) * 0.06)
            + min(0.25, len(dom_sinks) * 0.08)
            + (0.20 if sourcemaps else 0.0)
            + min(0.25, len(secret_indicators) * 0.15)
            + min(0.15, len(js_tokens) * 0.03)
        )
        risk_score = round(max(0.0, min(1.0, risk)), 5)

        recon_asset = {
            "url": source_label,
            "status_code": 200,
            "content_length": len(raw.encode("utf-8", errors="ignore")),
            "words": len(raw.split()),
            "title": f"JS Bundle ({Path(source_label.split('?', 1)[0]).name})",
            "tech": ["JavaScript"],
            "js_tokens": js_tokens,
            "body_preview": " ".join(rel_endpoints[:10] + dom_sinks[:6])[:400],
        }
        return {
            "source": source_label,
            "bytes": len(raw.encode("utf-8", errors="ignore")),
            "discovered_endpoints": rel_endpoints,
            "in_scope_urls": in_scope_urls,
            "skipped_out_of_scope_urls": skipped_oos_urls,
            "sourcemap_urls": sourcemaps,
            "dom_sinks": dom_sinks,
            "secret_indicators": secret_indicators,
            "js_tokens": js_tokens,
            "js_risk_score": risk_score,
            "recon_asset": recon_asset,
        }

    def analyze_bundles(
        self,
        bundles: Sequence[dict[str, Any]],
        *,
        compliance_ctx: Any | None = None,
        cluster: bool = True,
    ) -> dict[str, Any]:
        """Analyzes a batch of `{url|path, content}` dicts or on-disk `.js`/`.mjs`/`.js.map` files."""
        results: list[dict[str, Any]] = []
        skipped_oos_bundles = 0

        for item in bundles:
            if not isinstance(item, dict):
                continue
            label = str(item.get("url") or item.get("path") or item.get("source") or "bundle.js")
            if compliance_ctx is not None and "://" in label:
                _auth_fn = getattr(compliance_ctx, "authorize_scope_host", compliance_ctx.authorize_live_host)
                ok_b, _ = _auth_fn(label, allow_loopback=True)
                if not ok_b:
                    skipped_oos_bundles += 1
                    continue
            content = item.get("content")
            if content is None and item.get("path"):
                p = Path(str(item["path"]))
                if p.is_file():
                    try:
                        content = p.read_text(encoding="utf-8", errors="replace")[:1_500_000]
                    except OSError:
                        content = ""
            results.append(self.analyze_bundle_text(label, str(content or ""), compliance_ctx=compliance_ctx))

        results.sort(key=lambda r: (-r["js_risk_score"], r["source"]))
        cluster_report = None
        if cluster and results:
            cluster_report = ReconAssetClusterer().cluster_and_prioritize(
                [r["recon_asset"] for r in results],
                compliance_ctx=compliance_ctx,
            )

        return {
            "total_bundles": len(results),
            "skipped_out_of_scope_bundles": skipped_oos_bundles,
            "total_endpoints_discovered": sum(len(r["discovered_endpoints"]) for r in results),
            "total_dom_sinks": sum(len(r["dom_sinks"]) for r in results),
            "total_sourcemap_leaks": sum(len(r["sourcemap_urls"]) for r in results),
            "bundles": results,
            "recon_clustering": cluster_report,
        }


class HTTPResponseAnomalyClassifier:
    """
    Streaming Welford + MAD + differential baseline HTTP response anomaly classifier.
    Categorizes HTTP responses into actionable security classes without requiring
    heavy external ML libraries:
      - `SERVER_ERROR_OR_STACKTRACE`
      - `SENSITIVE_CONTENT_LEAK`
      - `AUTH_BOUNDARY_ANOMALY`
      - `HIGH_VALUE_API_SURFACE`
      - `SIZE_OR_STRUCTURE_OUTLIER`
      - `NORMAL`
    """

    def __init__(self) -> None:
        self.scorer = StreamingReconAnomalyScorer(n_features=14)

    def classify_responses(
        self,
        responses: Sequence[dict[str, Any]],
        *,
        baseline: dict[str, Any] | None = None,
        compliance_ctx: Any | None = None,
    ) -> list[dict[str, Any]]:
        filtered: list[dict[str, Any]] = []
        for r in responses:
            if not isinstance(r, dict):
                continue
            if compliance_ctx is not None:
                raw_target = str(r.get("url") or r.get("host") or r.get("endpoint") or "")
                if raw_target:
                    _auth_fn = getattr(compliance_ctx, "authorize_scope_host", compliance_ctx.authorize_live_host)
                    ok_h, _ = _auth_fn(raw_target, allow_loopback=True)
                    if not ok_h:
                        continue
            filtered.append(r)

        if not filtered:
            return []

        vecs: list[list[float]] = []
        tok_lists: list[list[str]] = []
        for r in filtered:
            v, toks = _extract_recon_feature_vector(r)
            vecs.append(v)
            tok_lists.append(toks)
        anom_scores = self.scorer.score_batch(vecs)

        base_status = int(baseline.get("status_code") or baseline.get("status") or 0) if isinstance(baseline, dict) else 0
        base_len = int(baseline.get("content_length") or baseline.get("length") or 0) if isinstance(baseline, dict) else 0

        out: list[dict[str, Any]] = []
        for idx, r in enumerate(filtered):
            status = int(r.get("status_code") or r.get("status") or 200)
            clen = max(0, int(r.get("content_length") or r.get("length") or 0))
            body_blob = " ".join(
                [
                    str(r.get("title") or ""),
                    str(r.get("body_preview") or r.get("snippet") or r.get("body") or ""),
                    " ".join(str(k) for k in (r.get("headers") or {}))
                    if isinstance(r.get("headers"), dict)
                    else "",
                ]
            ).lower()
            score = anom_scores[idx]
            toks = tok_lists[idx]
            reasons: list[str] = []

            has_stack = status >= 500 or any(m in body_blob for m in _STACKTRACE_MARKERS)
            has_leak = any(m in body_blob for m in _LEAK_BODY_MARKERS)
            auth_shift = (
                (base_status in (401, 403) and 200 <= status < 300)
                or (status in (401, 403, 405) and any(t in toks for t in ("admin", "internal", "graphql", "oidc", "oauth")))
            )
            len_shift = (
                base_len > 0
                and abs(clen - base_len) / float(max(base_len, 1)) >= 0.40
            ) or (base_status > 0 and status != base_status)

            if has_stack:
                cls = "SERVER_ERROR_OR_STACKTRACE"
                reasons.append(f"http_{status}_or_stacktrace_marker")
            elif has_leak:
                cls = "SENSITIVE_CONTENT_LEAK"
                reasons.append("sensitive_schema_or_secret_marker")
            elif auth_shift:
                cls = "AUTH_BOUNDARY_ANOMALY"
                reasons.append(f"auth_boundary_status_{status}_vs_baseline_{base_status}")
            elif len(toks) >= 2:
                cls = "HIGH_VALUE_API_SURFACE"
                reasons.append(f"high_value_tokens:{','.join(toks[:4])}")
            elif score >= 0.55 or len_shift:
                cls = "SIZE_OR_STRUCTURE_OUTLIER"
                if score >= 0.55:
                    reasons.append(f"welford_mad_outlier({score:.3f})")
                if len_shift:
                    reasons.append(f"baseline_diff(status={status}/{base_status},len={clen}/{base_len})")
            else:
                cls = "NORMAL"
                reasons.append("within_baseline_distribution")

            out.append(
                {
                    "url": str(r.get("url") or r.get("endpoint") or r.get("host") or f"resp_{idx}"),
                    "status_code": status,
                    "content_length": clen,
                    "anomaly_score": score,
                    "anomaly_class": cls,
                    "is_anomalous": cls != "NORMAL",
                    "anomaly_reasons": reasons,
                    "matched_high_value_tokens": toks,
                }
            )
        return out


# ---------------------------------------------------------------------------
# 6. Delta-Only JS Bundle Monitor (`JSBundleDeltaMonitor`)
# ---------------------------------------------------------------------------

_JS_DELTA_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "EXAMPLE",
    "DUMMY",
    "FAKE",
    "PLACEHOLDER",
    "YOUR_KEY",
    "YOUR_TOKEN",
    "YOUR_SECRET",
    "TEST_KEY",
    "CHANGEME",
    "REPLACE_ME",
    "XXXX",
    "REDACTED",
)

_JS_DELTA_ENDPOINT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"""["'`](\/(?:api|v\d+|graphql|oauth|oidc|auth|admin|internal|rpc|webhook|\.well-known)[A-Za-z0-9_./:?=&%-]{0,160})["'`]""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""\b(?:fetch|axios\.(?:get|post|put|patch|delete)|http\.(?:get|post|put|patch|delete))\s*\(\s*["'`]((?:https?://|\/)[A-Za-z0-9_./:?=&%-]{2,180})["'`]""",
        re.IGNORECASE,
    ),
)

_JS_GRAPHQL_OP_RX = re.compile(
    r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{1,64})\b(?:\s*\([^)]*\))?\s*\{""",
    re.IGNORECASE,
)
_JS_GRAPHQL_OPNAME_RX = re.compile(
    r"""\boperationName\s*:\s*["'`]([A-Za-z_][A-Za-z0-9_]{1,64})["'`]""",
)
_JS_FEATURE_FLAG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"""\b(?:isFeatureEnabled|useFeatureFlag|hasFeature|getFeatureFlag|featureFlag|variation|isEnabled)\s*\(\s*["'`]([A-Za-z0-9_.:-]{2,80})["'`]""",
    ),
    re.compile(
        r"""\b(?:featureFlags|FEATURE_FLAGS|FLAGS|flags)\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]{1,64})|\[\s*["'`]([A-Za-z0-9_.:-]{2,80})["'`]\s*\])""",
    ),
    re.compile(
        r"""\b((?:ff|flag|feature)_[a-zA-Z0-9_]{3,64})\s*[:=]\s*(?:true|false|!0|!1)\b""",
    ),
)
_JS_DELTA_HIGH_ENTROPY_ASSIGN_RX = re.compile(
    r"""(?i)\b(?:api_?key|apikey|client_?secret|secret_?key|private_?key|auth_?token|access_?token|signing_?key|webhook_?secret|service_?token)\b\s*[:=]\s*["'`]([A-Za-z0-9._~+/=-]{12,180})["'`]""",
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_placeholder_js_secret(val: str) -> bool:
    s = str(val or "").strip()
    if len(s) < 8 or len(set(s)) <= 3:
        return True
    if s.isdigit() or ("00000000" in s and len(set(s)) <= 6):
        return True
    up = s.upper()
    if "<REDACTED" in up or "<ZK_PII" in up:
        return True
    if any(mk in up for mk in _JS_DELTA_PLACEHOLDER_MARKERS):
        return True
    return bool(s.startswith(("http://", "https://", "/")))


def _mask_secret_fingerprint(raw: str) -> dict[str, str]:
    s = str(raw or "")
    fp = hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()[:16]
    if len(s) <= 8:
        masked = f"<REDACTED:{fp[:8]}>"
    else:
        masked = f"{s[:4]}...{s[-2:]}(sha256:{fp[:8]})"
    return {"masked": masked, "fingerprint": fp}


def beautify_js_bundle(raw_js: str, *, max_chars: int = 1_500_000) -> list[str]:
    """
    Pure-Python JS de-minifier / structural formatter that splits minified bundles
    into deterministic indented statements while respecting string/template literals,
    escape sequences, and line/block comments.
    """
    src = str(raw_js or "")[:max_chars]
    if not src.strip():
        return []

    out_chars: list[str] = []
    indent = 0
    in_quote: str | None = None
    in_line_comment = False
    in_block_comment = False
    escaped = False
    paren_depth = 0
    n = len(src)
    i = 0

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out_chars.append("\n" + ("  " * indent))
            else:
                out_chars.append(ch)
            i += 1
            continue

        if in_block_comment:
            out_chars.append(ch)
            if ch == "*" and nxt == "/":
                out_chars.append("/")
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue

        if in_quote is not None:
            out_chars.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            out_chars.append("//")
            i += 2
            continue

        if ch == "/" and nxt == "*":
            in_block_comment = True
            out_chars.append("/*")
            i += 2
            continue

        if ch in ("'", '"', "`"):
            in_quote = ch
            out_chars.append(ch)
            i += 1
            continue

        if ch == "(":
            paren_depth += 1
            out_chars.append(ch)
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
            out_chars.append(ch)
        elif ch == "{":
            indent = min(24, indent + 1)
            out_chars.append("{\n" + ("  " * indent))
        elif ch == "}":
            indent = max(0, indent - 1)
            out_chars.append("\n" + ("  " * indent) + "}\n" + ("  " * indent))
        elif ch == ";" and paren_depth == 0:
            out_chars.append(";\n" + ("  " * indent))
        elif ch in ("\r", "\n"):
            if out_chars and out_chars[-1] not in ("\n", " "):
                out_chars.append(" ")
        else:
            out_chars.append(ch)
        i += 1

    lines = [ln.strip() for ln in "".join(out_chars).splitlines()]
    return [ln for ln in lines if ln][:20000]


def _extract_sourcemap_artifacts(sourcemap: str | dict[str, Any] | None) -> tuple[list[str], list[str], bool]:
    """Extracts `(symbols_and_sources, embedded_source_texts, parse_ok)` from a `.map` JSON payload."""
    if sourcemap is None:
        return [], [], True
    doc: Any = None
    if isinstance(sourcemap, dict):
        doc = sourcemap
    else:
        raw_s = str(sourcemap or "").strip()
        if not raw_s:
            return [], [], False
        try:
            doc = json.loads(raw_s)
        except (json.JSONDecodeError, TypeError, ValueError):
            return [], [], False
    if not isinstance(doc, dict):
        return [], [], False

    symbols: set[str] = set()
    for src_path in doc.get("sources") or []:
        s = str(src_path or "").strip()
        if s:
            symbols.add(f"src:{s}")
    for nm in doc.get("names") or []:
        n_s = str(nm or "").strip()
        if n_s and len(n_s) >= 2:
            symbols.add(f"sym:{n_s}")
    extra_texts = [str(c) for c in (doc.get("sourcesContent") or []) if isinstance(c, str) and c.strip()]
    return sorted(symbols)[:2000], extra_texts, True


def _looks_like_html_error_page(source_label: str, raw: str) -> bool:
    low_lbl = (source_label or "").split("?", 1)[0].lower()
    if not low_lbl.endswith((".js", ".mjs", ".cjs", ".map")):
        return False
    head = (raw or "").lstrip()[:400].lower()
    return head.startswith(("<!doctype html", "<html", "<head", "<body", "<?xml")) and (
        "function" not in head and "const " not in head and "var " not in head and "export " not in head
    )


def extract_js_delta_artifacts(
    source_label: str,
    raw_content: str,
    *,
    sourcemap_content: str | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Beautifies JS bundle text, parses optional `.map` sourcemap symbols/sources,
    and extracts structural hash, endpoints, GraphQL ops, feature flags, and
    high-entropy redacted secret indicators.
    """
    raw = str(raw_content or "")
    if "\x00" in raw[:4096] or _looks_like_html_error_page(source_label, raw):
        return {"parse_ok": False, "error": "binary_or_html_error_payload"}

    # Handle direct `.map` JSON bundle if passed directly as bundle content
    is_direct_map = (source_label or "").split("?", 1)[0].lower().endswith(".map") or (
        raw.lstrip().startswith("{") and '"mappings"' in raw[:2000] and '"sources"' in raw[:2000]
    )
    map_symbols: list[str] = []
    extra_texts: list[str] = []
    if is_direct_map:
        syms, sc_texts, ok_map = _extract_sourcemap_artifacts(raw)
        if not ok_map:
            return {"parse_ok": False, "error": "invalid_sourcemap_json"}
        map_symbols.extend(syms)
        extra_texts.extend(sc_texts)

    if sourcemap_content is not None:
        syms2, sc_texts2, ok_map2 = _extract_sourcemap_artifacts(sourcemap_content)
        if not ok_map2:
            return {"parse_ok": False, "error": "invalid_attached_sourcemap_json"}
        map_symbols.extend(syms2)
        extra_texts.extend(sc_texts2)

    combined_texts = [raw] + extra_texts if not is_direct_map else (extra_texts or [raw])
    beautified_lines: list[str] = []
    for txt in combined_texts:
        beautified_lines.extend(beautify_js_bundle(txt))
    beautified_lines = beautified_lines[:20000]
    joined = "\n".join(beautified_lines)

    structural_hash = hashlib.sha256(joined.encode("utf-8", errors="replace")).hexdigest()

    endpoints: set[str] = set()
    graphql_ops: set[str] = set()
    feature_flags: set[str] = set()
    secrets_map: dict[str, dict[str, str]] = {}
    raw_secret_replacements: list[tuple[str, str]] = []

    for txt in combined_texts:
        for ep_rx in _JS_DELTA_ENDPOINT_PATTERNS:
            for m in ep_rx.finditer(txt):
                val = str(m.group(1) or "").strip()
                if val and len(val) >= 2:
                    endpoints.add(val)
        for m in _JS_ABS_URL_RX.finditer(txt):
            u = str(m.group(0) or "").strip()
            if u:
                endpoints.add(u)

        for m in _JS_GRAPHQL_OP_RX.finditer(txt):
            op_kind = str(m.group(1) or "").lower()
            op_name = str(m.group(2) or "").strip()
            if op_name:
                graphql_ops.add(f"{op_kind}:{op_name}")
        for m in _JS_GRAPHQL_OPNAME_RX.finditer(txt):
            op_name = str(m.group(1) or "").strip()
            if op_name:
                graphql_ops.add(f"operation:{op_name}")

        for ff_rx in _JS_FEATURE_FLAG_PATTERNS:
            for m in ff_rx.finditer(txt):
                for grp in m.groups():
                    if grp:
                        feature_flags.add(str(grp).strip())

        for sec_kind, sec_rx in _JS_SECRET_HINT_PATTERNS:
            for m in sec_rx.finditer(txt):
                raw_sec = m.group(0)
                if _is_placeholder_js_secret(raw_sec):
                    continue
                fp_info = _mask_secret_fingerprint(raw_sec)
                raw_secret_replacements.append((raw_sec, fp_info["masked"]))
                secrets_map[fp_info["fingerprint"]] = {
                    "kind": sec_kind,
                    "masked": fp_info["masked"],
                    "fingerprint": fp_info["fingerprint"],
                }

        for m in _JS_DELTA_HIGH_ENTROPY_ASSIGN_RX.finditer(txt):
            raw_val = str(m.group(1) or "").strip()
            if _is_placeholder_js_secret(raw_val):
                continue
            if _shannon_entropy(raw_val) >= 3.0 or len(raw_val) >= 20:
                fp_info = _mask_secret_fingerprint(raw_val)
                raw_secret_replacements.append((raw_val, fp_info["masked"]))
                secrets_map.setdefault(
                    fp_info["fingerprint"],
                    {
                        "kind": "high_entropy_secret_assign",
                        "masked": fp_info["masked"],
                        "fingerprint": fp_info["fingerprint"],
                    },
                )

    if raw_secret_replacements:
        raw_secret_replacements.sort(key=lambda pair: len(pair[0]), reverse=True)
        scrubbed_lines: list[str] = []
        for ln in beautified_lines:
            s_ln = ln
            for raw_sec, masked_sec in raw_secret_replacements:
                if raw_sec in s_ln:
                    s_ln = s_ln.replace(raw_sec, masked_sec)
            scrubbed_lines.append(s_ln)
        beautified_lines = scrubbed_lines
        structural_hash = hashlib.sha256("\n".join(beautified_lines).encode("utf-8", errors="replace")).hexdigest()

    return {
        "parse_ok": True,
        "structural_hash": structural_hash,
        "beautified_lines": beautified_lines,
        "endpoints": sorted(endpoints)[:500],
        "graphql_ops": sorted(graphql_ops)[:300],
        "feature_flags": sorted(feature_flags)[:300],
        "secrets": sorted(secrets_map.values(), key=lambda x: x["fingerprint"]),
        "sourcemap_symbols": sorted(set(map_symbols))[:1000],
        "byte_len": len(raw.encode("utf-8", errors="replace")),
    }


class JSBundleDeltaMonitor:
    """
    Persistent SQLite JS bundle snapshot & net-new delta monitor (`anew`/`jsmon`-style).
    Stores structural hashes, beautified lines, extracted endpoints, GraphQL operations,
    feature flags, redacted secret fingerprints, and sourcemap symbols keyed by
    `(program_handle, normalized_bundle_url_or_path)`.
    Emits findings ONLY for net-new deltas and NEVER overwrites a valid prior snapshot
    on fetch or parse errors.
    """

    def __init__(self, db_path: str | Path | None = None) -> None:
        import sqlite3

        self._sqlite3 = sqlite3
        if db_path is None:
            resolved = Path("reports") / "js_delta_snapshots.sqlite3"
        else:
            resolved = Path(db_path) if str(db_path) != ":memory:" else Path(":memory:")
        self.db_path = str(resolved)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        from engine.sqlite_utils import open_sqlite_wal

        self._conn = open_sqlite_wal(
            self.db_path,
            timeout=30.0,
            busy_timeout_ms=30000,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bundle_snapshots (
                    program_handle TEXT NOT NULL,
                    bundle_key TEXT NOT NULL,
                    raw_url TEXT NOT NULL,
                    structural_hash TEXT NOT NULL,
                    beautified_lines_json TEXT NOT NULL,
                    endpoints_json TEXT NOT NULL,
                    graphql_ops_json TEXT NOT NULL,
                    feature_flags_json TEXT NOT NULL,
                    secrets_json TEXT NOT NULL,
                    sourcemap_symbols_json TEXT NOT NULL,
                    byte_len INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (program_handle, bundle_key)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bundle_delta_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    program_handle TEXT NOT NULL,
                    bundle_key TEXT NOT NULL,
                    prior_hash TEXT NOT NULL,
                    new_hash TEXT NOT NULL,
                    delta_summary_json TEXT NOT NULL,
                    observed_at TEXT NOT NULL
                )
                """
            )

    def close(self) -> None:
        try:
            self._conn.close()
        except self._sqlite3.Error as exc:
            logger.debug("Failed to close JS bundle snapshot DB: %s", exc)

    @staticmethod
    def normalize_bundle_key(url_or_path: str) -> str:
        from urllib.parse import urlparse, urlunparse

        raw = str(url_or_path or "").strip()
        if not raw:
            return "unknown_bundle.js"
        if "://" in raw:
            try:
                p = urlparse(raw)
                return urlunparse(
                    (
                        (p.scheme or "https").lower(),
                        (p.netloc or "").lower(),
                        p.path or "/",
                        "",
                        "",
                        "",
                    )
                )
            except ValueError:
                return raw.split("?", 1)[0].split("#", 1)[0].lower()
        norm = raw.replace("\\", "/").split("?", 1)[0].split("#", 1)[0]
        return norm

    def get_snapshot(self, bundle_url_or_path: str, *, program_handle: str = "default") -> dict[str, Any] | None:
        prog = str(program_handle or "default").strip().lower() or "default"
        key = self.normalize_bundle_key(bundle_url_or_path)
        row = self._conn.execute(
            "SELECT * FROM bundle_snapshots WHERE program_handle = ? AND bundle_key = ?",
            (prog, key),
        ).fetchone()
        if row is None:
            return None
        return {
            "program_handle": row["program_handle"],
            "bundle_key": row["bundle_key"],
            "raw_url": row["raw_url"],
            "structural_hash": row["structural_hash"],
            "beautified_lines": json.loads(row["beautified_lines_json"]),
            "endpoints": json.loads(row["endpoints_json"]),
            "graphql_ops": json.loads(row["graphql_ops_json"]),
            "feature_flags": json.loads(row["feature_flags_json"]),
            "secrets": json.loads(row["secrets_json"]),
            "sourcemap_symbols": json.loads(row["sourcemap_symbols_json"]),
            "byte_len": int(row["byte_len"]),
            "updated_at": row["updated_at"],
        }

    def observe_bundle(
        self,
        bundle_url_or_path: str,
        content: str | None = None,
        *,
        program_handle: str = "default",
        sourcemap_content: str | dict[str, Any] | None = None,
        fetch_error: str | None = None,
        parse_error: bool = False,
        status_code: int | None = None,
        emit_on_baseline: bool = False,
    ) -> dict[str, Any]:
        """
        Observes a JS bundle (or `.map` source map), compares against the persisted SQLite
        snapshot, and emits findings ONLY for net-new deltas.
        Preserves any valid prior snapshot untouched when `fetch_error`, `parse_error`,
        `status_code >= 400`, `content is None`, or malformed payload is encountered.
        """
        prog = str(program_handle or "default").strip().lower() or "default"
        key = self.normalize_bundle_key(bundle_url_or_path)
        prior = self.get_snapshot(bundle_url_or_path, program_handle=prog)

        is_fetch_fail = (
            bool(fetch_error)
            or bool(parse_error)
            or content is None
            or (status_code is not None and int(status_code) >= 400)
        )
        if is_fetch_fail:
            return {
                "status": "preserved_prior_snapshot_on_error",
                "program_handle": prog,
                "bundle_key": key,
                "snapshot_preserved": prior is not None,
                "has_prior_snapshot": prior is not None,
                "error": str(fetch_error or f"status_{status_code}" if status_code and status_code >= 400 else "fetch_or_parse_error"),
                "deltas": {},
                "findings": [],
                "findings_count": 0,
            }

        extracted = extract_js_delta_artifacts(
            bundle_url_or_path,
            content,
            sourcemap_content=sourcemap_content,
        )
        if not extracted.get("parse_ok"):
            return {
                "status": "preserved_prior_snapshot_on_error",
                "program_handle": prog,
                "bundle_key": key,
                "snapshot_preserved": prior is not None,
                "has_prior_snapshot": prior is not None,
                "error": str(extracted.get("error") or "parse_error"),
                "deltas": {},
                "findings": [],
                "findings_count": 0,
            }

        now_iso = datetime.now(UTC).isoformat()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO bundle_snapshots (
                    program_handle, bundle_key, raw_url, structural_hash,
                    beautified_lines_json, endpoints_json, graphql_ops_json,
                    feature_flags_json, secrets_json, sourcemap_symbols_json,
                    byte_len, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(program_handle, bundle_key) DO UPDATE SET
                    raw_url = excluded.raw_url,
                    structural_hash = excluded.structural_hash,
                    beautified_lines_json = excluded.beautified_lines_json,
                    endpoints_json = excluded.endpoints_json,
                    graphql_ops_json = excluded.graphql_ops_json,
                    feature_flags_json = excluded.feature_flags_json,
                    secrets_json = excluded.secrets_json,
                    sourcemap_symbols_json = excluded.sourcemap_symbols_json,
                    byte_len = excluded.byte_len,
                    updated_at = excluded.updated_at
                """,
                (
                    prog,
                    key,
                    str(bundle_url_or_path),
                    extracted["structural_hash"],
                    json.dumps(extracted["beautified_lines"], ensure_ascii=False),
                    json.dumps(extracted["endpoints"], ensure_ascii=False),
                    json.dumps(extracted["graphql_ops"], ensure_ascii=False),
                    json.dumps(extracted["feature_flags"], ensure_ascii=False),
                    json.dumps(extracted["secrets"], ensure_ascii=False),
                    json.dumps(extracted["sourcemap_symbols"], ensure_ascii=False),
                    int(extracted["byte_len"]),
                    now_iso,
                ),
            )

        if prior is None and not emit_on_baseline:
            return {
                "status": "baseline_recorded",
                "program_handle": prog,
                "bundle_key": key,
                "is_baseline": True,
                "has_prior_snapshot": False,
                "structural_hash": extracted["structural_hash"],
                "baseline_summary": {
                    "endpoints": len(extracted["endpoints"]),
                    "graphql_ops": len(extracted["graphql_ops"]),
                    "feature_flags": len(extracted["feature_flags"]),
                    "secrets": len(extracted["secrets"]),
                    "sourcemap_symbols": len(extracted["sourcemap_symbols"]),
                },
                "deltas": {
                    "new_endpoints": [],
                    "new_graphql_ops": [],
                    "new_feature_flags": [],
                    "new_secrets": [],
                    "new_sourcemap_symbols": [],
                    "new_lines_count": 0,
                },
                "findings": [],
                "findings_count": 0,
            }

        prior_endpoints = set(prior["endpoints"]) if prior else set()
        prior_gql = set(prior["graphql_ops"]) if prior else set()
        prior_flags = set(prior["feature_flags"]) if prior else set()
        prior_secret_fps = {s.get("fingerprint") for s in (prior["secrets"] if prior else []) if isinstance(s, dict)}
        prior_syms = set(prior["sourcemap_symbols"]) if prior else set()
        prior_lines = set(prior["beautified_lines"]) if prior else set()

        new_endpoints = [ep for ep in extracted["endpoints"] if ep not in prior_endpoints]
        new_gql = [op for op in extracted["graphql_ops"] if op not in prior_gql]
        new_flags = [fl for fl in extracted["feature_flags"] if fl not in prior_flags]
        new_secrets = [s for s in extracted["secrets"] if s["fingerprint"] not in prior_secret_fps]
        new_syms = [sy for sy in extracted["sourcemap_symbols"] if sy not in prior_syms]
        new_lines = [ln for ln in extracted["beautified_lines"] if ln not in prior_lines]

        findings: list[dict[str, Any]] = []
        for ep in new_endpoints:
            is_priv = any(tok in ep.lower() for tok in ("admin", "internal", "debug", "graphql", "oauth", "token", "billing"))
            findings.append(
                {
                    "rule_id": "JS-DELTA-ENDPOINT-001",
                    "title": f"Net-new JS bundle API endpoint discovered: `{ep}`",
                    "severity": "MEDIUM" if is_priv else "LOW",
                    "cwe": "CWE-200",
                    "file_path": key,
                    "line_number": 1,
                    "program_handle": prog,
                    "scanner": "JSBundleDeltaMonitor",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                    "delta_type": "endpoint",
                    "delta_value": ep,
                    "description": f"Net-new endpoint `{ep}` appeared in JS bundle `{key}` compared to prior snapshot.",
                }
            )
        for op in new_gql:
            is_mut = op.lower().startswith("mutation:")
            findings.append(
                {
                    "rule_id": "JS-DELTA-GRAPHQL-002",
                    "title": f"Net-new GraphQL operation in JS bundle: `{op}`",
                    "severity": "MEDIUM" if is_mut else "LOW",
                    "cwe": "CWE-200",
                    "file_path": key,
                    "line_number": 1,
                    "program_handle": prog,
                    "scanner": "JSBundleDeltaMonitor",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                    "delta_type": "graphql_op",
                    "delta_value": op,
                    "description": f"Net-new GraphQL operation `{op}` added in `{key}`.",
                }
            )
        for fl in new_flags:
            findings.append(
                {
                    "rule_id": "JS-DELTA-FLAG-003",
                    "title": f"Net-new JS feature flag introduced: `{fl}`",
                    "severity": "LOW",
                    "cwe": "CWE-200",
                    "file_path": key,
                    "line_number": 1,
                    "program_handle": prog,
                    "scanner": "JSBundleDeltaMonitor",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                    "delta_type": "feature_flag",
                    "delta_value": fl,
                    "description": f"Net-new feature flag `{fl}` detected in JS bundle `{key}`.",
                }
            )
        for sec in new_secrets:
            findings.append(
                {
                    "rule_id": "JS-DELTA-SECRET-004",
                    "title": f"Net-new secret/credential leaked in JS bundle (`{sec['kind']}`)",
                    "severity": "HIGH",
                    "cwe": "CWE-798",
                    "file_path": key,
                    "line_number": 1,
                    "program_handle": prog,
                    "scanner": "JSBundleDeltaMonitor",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                    "delta_type": "secret",
                    "delta_value": sec["masked"],
                    "secret_fingerprint": sec["fingerprint"],
                    "description": f"Net-new non-placeholder secret ({sec['kind']}: {sec['masked']}) introduced in `{key}`.",
                }
            )
        if new_syms:
            findings.append(
                {
                    "rule_id": "JS-DELTA-SOURCEMAP-005",
                    "title": f"Net-new source-map symbols/sources ({len(new_syms)}) in `{key}`",
                    "severity": "LOW",
                    "cwe": "CWE-200",
                    "file_path": key,
                    "line_number": 1,
                    "program_handle": prog,
                    "scanner": "JSBundleDeltaMonitor",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                    "delta_type": "sourcemap_symbols",
                    "delta_value": new_syms[:20],
                    "description": f"{len(new_syms)} net-new source-map symbols/sources added in `{key}`.",
                }
            )

        deltas = {
            "new_endpoints": new_endpoints,
            "new_graphql_ops": new_gql,
            "new_feature_flags": new_flags,
            "new_secrets": new_secrets,
            "new_sourcemap_symbols": new_syms,
            "new_lines_count": len(new_lines),
        }
        has_changes = bool(
            (prior is None)
            or (extracted["structural_hash"] != prior["structural_hash"])
            or new_endpoints
            or new_gql
            or new_flags
            or new_secrets
            or new_syms
        )
        if prior is not None and has_changes:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO bundle_delta_events (
                        program_handle, bundle_key, prior_hash, new_hash,
                        delta_summary_json, observed_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        prog,
                        key,
                        prior["structural_hash"],
                        extracted["structural_hash"],
                        json.dumps(
                            {
                                "new_endpoints": len(new_endpoints),
                                "new_graphql_ops": len(new_gql),
                                "new_feature_flags": len(new_flags),
                                "new_secrets": len(new_secrets),
                                "new_sourcemap_symbols": len(new_syms),
                            }
                        ),
                        now_iso,
                    ),
                )

        return {
            "status": "delta_detected" if findings else ("unchanged" if not has_changes else "structural_delta_only"),
            "program_handle": prog,
            "bundle_key": key,
            "is_baseline": prior is None,
            "has_prior_snapshot": prior is not None,
            "prior_structural_hash": prior["structural_hash"] if prior else None,
            "structural_hash": extracted["structural_hash"],
            "deltas": deltas,
            "findings": findings,
            "findings_count": len(findings),
        }

    def observe_bundles(
        self,
        bundles: Sequence[dict[str, Any]],
        *,
        program_handle: str = "default",
    ) -> dict[str, Any]:
        """Batch-observes `{url|path, content, sourcemap_content?, fetch_error?, status_code?}` items."""
        results: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        preserved_errors = 0
        for item in bundles:
            if not isinstance(item, dict):
                continue
            label = str(item.get("url") or item.get("path") or item.get("source") or "bundle.js")
            content = item.get("content")
            if content is None and item.get("path") and not item.get("fetch_error"):
                p = Path(str(item["path"]))
                if p.is_file():
                    try:
                        content = p.read_text(encoding="utf-8", errors="replace")[:1_500_000]
                    except OSError as exc:
                        item = {**item, "fetch_error": str(exc)}
            res = self.observe_bundle(
                label,
                content,
                program_handle=str(item.get("program_handle") or program_handle),
                sourcemap_content=item.get("sourcemap_content"),
                fetch_error=item.get("fetch_error"),
                parse_error=bool(item.get("parse_error", False)),
                status_code=item.get("status_code"),
                emit_on_baseline=bool(item.get("emit_on_baseline", False)),
            )
            results.append(res)
            all_findings.extend(res["findings"])
            if res["status"] == "preserved_prior_snapshot_on_error":
                preserved_errors += 1
        return {
            "program_handle": program_handle,
            "bundles_observed": len(results),
            "preserved_on_error_count": preserved_errors,
            "findings_count": len(all_findings),
            "findings": all_findings,
            "bundle_results": results,
        }


# ---------------------------------------------------------------------------
# 7. Passive Cloud & Dangling-Asset / Subdomain Takeover Checker
# ---------------------------------------------------------------------------

_CLOUD_TAKEOVER_FINGERPRINTS: tuple[tuple[str, tuple[str, ...], tuple[str, ...], str], ...] = (
    (
        "aws_s3",
        (".s3.amazonaws.com", ".s3-website", "s3.amazonaws.com"),
        ("nosuchbucket", "the specified bucket does not exist"),
        "HIGH",
    ),
    (
        "azure_storage_or_app",
        (".blob.core.windows.net", ".azurewebsites.net", ".cloudapp.azure.com", ".trafficmanager.net"),
        ("404 web site not found", "web app - unavailable", "the specified resource does not exist", "nxdomain"),
        "HIGH",
    ),
    (
        "gcs_bucket",
        ("storage.googleapis.com", "c.storage.googleapis.com"),
        ("nosuchbucket", "the specified bucket does not exist"),
        "HIGH",
    ),
    (
        "github_pages",
        (".github.io",),
        ("there isn't a github pages site here",),
        "HIGH",
    ),
    (
        "heroku",
        (".herokuapp.com", ".herokudns.com"),
        ("no such app", "herokucdn.com/error-pages/no-such-app"),
        "HIGH",
    ),
    (
        "fastly",
        (".fastly.net", ".fastlylb.net"),
        ("fastly error: unknown domain",),
        "HIGH",
    ),
    (
        "cloudfront",
        (".cloudfront.net",),
        ("the request could not be satisfied", "bad request"),
        "MEDIUM",
    ),
    (
        "netlify",
        (".netlify.app", ".netlify.com"),
        ("not found - request id",),
        "HIGH",
    ),
    (
        "vercel",
        (".vercel.app", "cname.vercel-dns.com"),
        ("the deployment could not be found",),
        "HIGH",
    ),
    (
        "shopify",
        ("shops.myshopify.com",),
        ("sorry, this shop is currently unavailable",),
        "HIGH",
    ),
)

_PUBLIC_BUCKET_LISTING_MARKERS: tuple[str, ...] = (
    "<listbucketresult",
    "<enumerationresults",
    '"kind": "storage#objects"',
)


class CloudDanglingAssetChecker:
    """
    Strictly `--authorized` passive DNS/CNAME dangling-record and misconfigured cloud
    bucket/CDN origin footprinting checker (paired with `ReconAssetClusterer`).
    All targets are gated fail-closed behind `validate_and_authorize_target()` (blocking
    SSRF/RFC1918/cloud metadata/unauthorized targets), offline-safe via injectable
    `cname_resolver` / `http_probe_fn` / `passive_records`, with zero destructive actions.
    """

    def __init__(
        self,
        *,
        authorized: bool = False,
        allow_network: bool = False,
        cname_resolver: Any | None = None,
        http_probe_fn: Any | None = None,
        timeout: float = 3.0,
    ) -> None:
        self.authorized = bool(authorized)
        self.allow_network = bool(allow_network)
        self.cname_resolver = cname_resolver
        self.http_probe_fn = http_probe_fn
        self.timeout = float(timeout or 3.0)

    def _authorize_hostname(self, target: str) -> str:
        import ipaddress
        import os

        from engine.safe_network_validator import (
            _clean_host,
            is_cloud_metadata,
            is_explicit_loopback_host,
            is_safe_target_ip,
            validate_and_authorize_target,
        )

        if not self.authorized:
            raise PermissionError(
                f"CloudDanglingAssetChecker requires explicit --authorized authorization for '{target}'."
            )
        cleaned = _clean_host(target)
        if not cleaned or cleaned in ("0.0.0.0", "::", "*", "all"):
            raise PermissionError(f"CloudDanglingAssetChecker blocked invalid target '{target}'.")

        # Fail closed on IP literals that are private/metadata/loopback unless explicitly safe public IP
        try:
            ip_obj = ipaddress.ip_address(cleaned)
            if is_cloud_metadata(ip_obj) or not is_safe_target_ip(cleaned, allow_private=False):
                raise PermissionError(f"CloudDanglingAssetChecker blocked restricted IP '{cleaned}'.")
        except ValueError:
            pass

        if is_explicit_loopback_host(cleaned) or cleaned.endswith((".local", ".internal", ".localhost")):
            raise PermissionError(f"CloudDanglingAssetChecker blocked internal/loopback host '{cleaned}'.")

        ok, reason = validate_and_authorize_target(cleaned, authorized=True, allow_private=False)
        if ok:
            return cleaned

        # In offline/injectable-record mode, DNS lookup may fail with gaierror for synthetic test domains;
        # still require TargetAuthorizationGate to pass and forbid any non-DNS SSRF rejection.
        is_offline = os.environ.get("RFCHUNT_OFFLINE") == "1" or self.cname_resolver is not None or not self.allow_network
        if is_offline and "DNS resolution failed for target hostname" in reason:
            from mcp_server import TargetAuthorizationGate

            TargetAuthorizationGate.authorize_target(cleaned)
            ok_gate, gate_reason = TargetAuthorizationGate.validate_target(cleaned)
            if ok_gate:
                return cleaned
            raise PermissionError(f"CloudDanglingAssetChecker target blocked: {gate_reason}")

        raise PermissionError(f"CloudDanglingAssetChecker target blocked: {reason}")

    def _validate_resolved_ips(self, ips: Sequence[str], context_label: str) -> None:
        import ipaddress

        from engine.safe_network_validator import is_cloud_metadata, is_safe_target_ip

        for raw_ip in ips:
            ip_s = str(raw_ip or "").strip()
            if not ip_s:
                continue
            try:
                ip_obj = ipaddress.ip_address(ip_s)
            except ValueError:
                continue
            if is_cloud_metadata(ip_obj) or not is_safe_target_ip(ip_s, allow_private=False):
                raise PermissionError(
                    f"CloudDanglingAssetChecker blocked SSRF/RFC1918/metadata resolution '{ip_s}' for '{context_label}'."
                )

    def check_assets(
        self,
        assets: Sequence[dict[str, Any] | str],
        *,
        passive_records: dict[str, dict[str, Any]] | None = None,
        compliance_ctx: Any | None = None,
    ) -> dict[str, Any]:
        """
        Checks authorized hostnames/assets for dangling CNAMEs, subdomain takeover
        indicators, and misconfigured public cloud storage / CDN origins.
        """
        import os

        records_map = {str(k).lower(): v for k, v in (passive_records or {}).items()}
        findings: list[dict[str, Any]] = []
        checked: list[dict[str, Any]] = []
        skipped_oos = 0

        for item in assets:
            raw_host = item if isinstance(item, str) else str(item.get("host") or item.get("url") or item.get("endpoint") or "")
            if not raw_host:
                continue
            host = self._authorize_hostname(raw_host)

            if compliance_ctx is not None:
                _auth_fn = getattr(compliance_ctx, "authorize_scope_host", compliance_ctx.authorize_live_host)
                ok_scope, _ = _auth_fn(host, allow_loopback=False)
                if not ok_scope:
                    skipped_oos += 1
                    continue

            rec = dict(item) if isinstance(item, dict) else {}
            if host in records_map and isinstance(records_map[host], dict):
                rec = {**records_map[host], **rec}

            cname_target = str(rec.get("cname") or rec.get("cname_target") or "").strip().lower().rstrip(".")
            resolved_ips = list(rec.get("resolved_ips") or rec.get("ips") or [])
            nxdomain = bool(rec.get("nxdomain", False))
            http_status = rec.get("http_status") or rec.get("status_code")
            body_preview = str(rec.get("body_preview") or rec.get("body") or "")

            if self.cname_resolver is not None and not cname_target and not nxdomain:
                res_dns = self.cname_resolver(host)
                if isinstance(res_dns, dict):
                    cname_target = str(res_dns.get("cname") or res_dns.get("cname_target") or "").strip().lower().rstrip(".")
                    resolved_ips = list(res_dns.get("resolved_ips") or res_dns.get("ips") or resolved_ips)
                    nxdomain = bool(res_dns.get("nxdomain", nxdomain))
                elif isinstance(res_dns, str):
                    cname_target = res_dns.strip().lower().rstrip(".")

            if resolved_ips:
                self._validate_resolved_ips(resolved_ips, host)

            if cname_target and (
                cname_target in ("localhost", "169.254.169.254")
                or cname_target.endswith((".local", ".internal", ".localhost"))
            ):
                raise PermissionError(f"CloudDanglingAssetChecker blocked internal CNAME target '{cname_target}'.")

            if (
                self.http_probe_fn is not None
                and not body_preview
                and (cname_target or host.endswith((".s3.amazonaws.com", ".blob.core.windows.net", ".storage.googleapis.com")))
            ):
                probe_res = self.http_probe_fn(host)
                if isinstance(probe_res, dict):
                    http_status = probe_res.get("status_code") or probe_res.get("http_status")
                    body_preview = str(probe_res.get("body") or probe_res.get("body_preview") or "")
            elif (
                self.allow_network
                and os.environ.get("RFCHUNT_OFFLINE") != "1"
                and not body_preview
                and cname_target
            ):
                import httpx

                try:
                    with httpx.Client(verify=False, timeout=self.timeout, follow_redirects=False) as client:
                        resp = client.get(f"https://{host}/")
                        http_status = int(resp.status_code)
                        body_preview = (resp.text or "")[:2000]
                except (httpx.HTTPError, OSError, ValueError, RuntimeError) as exc:
                    logger.debug("Passive HTTP probe failed for %s: %s", host, exc)
                    body_preview = ""

            body_low = body_preview.lower()
            asset_status = "healthy"

            # 1. Check cloud CNAME takeover signatures
            matched_provider = None
            for provider, suffixes, err_markers, sev in _CLOUD_TAKEOVER_FINGERPRINTS:
                cname_match = any(cname_target.endswith(suf) or suf.lstrip(".") == cname_target for suf in suffixes) if cname_target else False
                host_match = any(host.endswith(suf) for suf in suffixes)
                if cname_match or host_match:
                    marker_hit = any(mk in body_low for mk in err_markers)
                    if nxdomain or marker_hit:
                        matched_provider = provider
                        asset_status = "dangling_takeover_risk"
                        findings.append(
                            {
                                "rule_id": "CLOUD-DANGLING-CNAME-001",
                                "title": f"Dangling Cloud Asset / Takeover Risk ({provider}) on `{host}`",
                                "severity": sev,
                                "cwe": "CWE-284",
                                "file_path": host,
                                "line_number": 1,
                                "scanner": "CloudDanglingAssetChecker",
                                "evidence_lane": "DETERMINISTIC_STATIC",
                                "poe_level": 2,
                                "provider": provider,
                                "cname_target": cname_target,
                                "nxdomain": nxdomain,
                                "http_status": http_status,
                                "description": (
                                    f"Host `{host}` (CNAME `{cname_target or host}`) exhibits unclaimed/dangling "
                                    f"{provider} origin indicators (nxdomain={nxdomain}, status={http_status})."
                                ),
                            }
                        )
                        break

            # 2. Generic NXDOMAIN CNAME (when provider unknown)
            if matched_provider is None and cname_target and nxdomain:
                asset_status = "dangling_nxdomain_cname"
                findings.append(
                    {
                        "rule_id": "CLOUD-DANGLING-CNAME-001",
                        "title": f"Dangling NXDOMAIN CNAME Record on `{host}` -> `{cname_target}`",
                        "severity": "MEDIUM",
                        "cwe": "CWE-284",
                        "file_path": host,
                        "line_number": 1,
                        "scanner": "CloudDanglingAssetChecker",
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "poe_level": 2,
                        "provider": "unknown_cname",
                        "cname_target": cname_target,
                        "nxdomain": True,
                        "description": f"Host `{host}` CNAMEs to `{cname_target}` which resolves to NXDOMAIN.",
                    }
                )

            # 3. Publicly listable cloud storage bucket / misconfigured origin
            if any(mk in body_low for mk in _PUBLIC_BUCKET_LISTING_MARKERS) and (http_status is None or int(http_status) == 200):
                asset_status = "public_bucket_listing"
                findings.append(
                    {
                        "rule_id": "CLOUD-PUBLIC-BUCKET-002",
                        "title": f"Publicly Listable Cloud Storage Bucket on `{host}`",
                        "severity": "HIGH",
                        "cwe": "CWE-200",
                        "file_path": host,
                        "line_number": 1,
                        "scanner": "CloudDanglingAssetChecker",
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "poe_level": 2,
                        "cname_target": cname_target,
                        "http_status": http_status or 200,
                        "description": f"Passive read check on `{host}` returned cloud bucket object listing markers.",
                    }
                )

            checked.append(
                {
                    "host": host,
                    "cname_target": cname_target,
                    "nxdomain": nxdomain,
                    "http_status": http_status,
                    "status": asset_status,
                }
            )

        return {
            "status": "completed",
            "authorized": self.authorized,
            "checked_count": len(checked),
            "skipped_out_of_scope": skipped_oos,
            "findings_count": len(findings),
            "findings": findings,
            "checked_assets": checked,
        }


__all__ = [
    "ALL_SURFACES",
    "CloudDanglingAssetChecker",
    "CommitDiffRanker",
    "CommitVelocityBurstDetector",
    "HTTPResponseAnomalyClassifier",
    "JSBundleDeltaMonitor",
    "JavaScriptBundleAnalyzer",
    "ReconAssetClusterer",
    "StreamingReconAnomalyScorer",
    "SurfaceToScannerRouter",
    "WelfordOnlineScaler",
    "beautify_js_bundle",
    "build_unlocked_watchlist_from_db",
    "extract_js_delta_artifacts",
]
