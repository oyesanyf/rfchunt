"""
Runtime-Fidelity & Mock-Platform Anti-Substitution Gate (`engine/runtime_fidelity_gate.py`).
=============================================================================================

Prevents false-positive `PROVEN_RUNTIME` (`poe_level == 3`) promotions caused by executing
platform-specific target code inside a **substitute runtime** with divergent security
semantics (calibrated on HackerOne Cloudflare `#4337618` `cloudflare/containers`
`ContainerProxy.fetch`):

  1. **`cloudflare_workerd` (Cloudflare Workers / Durable Objects / Containers)**:
     - Authentic runtimes: `workerd`, `miniflare`, `@cloudflare/vitest-pool-workers`,
       `wrangler dev`, `unstable_dev`, or live deployed Worker HTTP wire traces.
     - Substitute-runtime drift blocked: running a `WorkerEntrypoint` / `ContainerProxy`
       under plain Node.js (`undici`) with a mocked `cloudflare:workers` shim or
       `new Request(url)` (which defaults `request.redirect` to `"follow"` in Node.js,
       whereas `workerd` delivers incoming requests with `request.redirect === "manual"`
       and `fetch(request)` preserves `"manual"`).

  2. **`browser_chromium_dom` (Browser CSP / DOM Navigation / WebExtensions)**:
     - Authentic runtimes: `playwright`, `puppeteer`, `chromium`, `chrome-devtools` CDP,
       `selenium` / WebDriver.
     - Substitute-runtime drift blocked: claiming live browser CSP, Trusted Types, or
       `chrome.runtime` / `declarativeNetRequest` enforcement bypass using only `jsdom`,
       `happy-dom`, `linkedom`, or a mocked `globalThis.chrome` stub in Node.js.

  3. **`nextjs_edge_middleware` (Next.js / Vercel Edge Runtime Middleware)**:
     - Authentic runtimes: `@edge-runtime/vm`, `EdgeRuntime`, `next start` / `next dev`.
     - Substitute-runtime drift blocked: stubbing `next/server` (`class NextRequest {}`)
       in a plain unit mock without the Edge/Next middleware router.

Epistemic & Lossless Invariant:
  - Never deletes or drops findings (`dropped_count == 0`).
  - Substitute-runtime harnesses are capped at `LEVEL_2_MOCK_HARNESS`
    (`PROVEN_STATIC_INVARIANT` max, never `PROVEN_RUNTIME` / `poe_level >= 3`) and
    flagged with `runtime_environment_faithful = False`.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

RUNTIME_GENERIC_NATIVE = "generic_native"
RUNTIME_CLOUDFLARE_WORKERD = "cloudflare_workerd"
RUNTIME_BROWSER_CHROMIUM_DOM = "browser_chromium_dom"
RUNTIME_NEXTJS_EDGE_MIDDLEWARE = "nextjs_edge_middleware"

VERDICT_FAITHFUL_RUNTIME = "FAITHFUL_TARGET_RUNTIME"
VERDICT_NO_RUNTIME_EXECUTION = "NO_RUNTIME_EXECUTION"
VERDICT_SUBSTITUTE_MOCK_SHIM = "SUBSTITUTE_RUNTIME_MOCK_SHIM"

# ---------------------------------------------------------------------------
# Target Runtime Signatures
# ---------------------------------------------------------------------------

_WORKERD_TARGET_RX = re.compile(
    r"(?:"
    r"\bcloudflare:workers\b"
    r"|\b@cloudflare/containers\b"
    r"|\bcloudflare/containers\b"
    r"|\bContainerProxy(?:\.fetch|\.prototype\.fetch)?\b"
    r"|\bWorkerEntrypoint\b"
    r"|\bDurableObject\b"
    r"|\bwrangler\.(?:toml|jsonc?)\b"
    r"|\bworkerd\b"
    r")",
    re.IGNORECASE,
)

_BROWSER_DOM_TARGET_RX = re.compile(
    r"(?:"
    r"\bContent-Security-Policy\s+bypass\b"
    r"|\bCSP\s+(?:enforcement|policy)\s+bypass\b"
    r"|\bdeclarativeNetRequest\b"
    r"|\bchrome\.(?:runtime|tabs|webRequest|scripting)\b"
    r"|\bTrustedTypes\s+bypass\b"
    r")",
    re.IGNORECASE,
)

_EDGE_MIDDLEWARE_TARGET_RX = re.compile(
    r"(?:"
    r"\bNextRequest\b[\s\S]{0,200}\bruntime\s*:\s*['\"]edge['\"]"
    r"|\b@vercel/edge\b"
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Authentic vs. Substitute Runtime & Platform-Shim Patterns
# ---------------------------------------------------------------------------

_AUTHENTIC_WORKERD_EXEC_RX = re.compile(
    r"(?:"
    r"\bworkerd\b"
    r"|\bminiflare\b"
    r"|\b@cloudflare/vitest-pool-workers\b"
    r"|\bdefineWorkersConfig\b"
    r"|\bwrangler\s+(?:dev|versions|deploy)\b"
    r"|\bunstable_dev\b"
    r"|\bhttps?://[A-Za-z0-9._-]+\.workers\.dev\b"
    r")",
    re.IGNORECASE,
)

_MOCKED_CLOUDFLARE_SHIM_RX = re.compile(
    r"(?:"
    r"\bclass\s+WorkerEntrypoint\b"
    r"|\b(?:vi|jest)\.mock\(\s*['\"]cloudflare:(?:workers|sockets|email)['\"]"
    r"|\bmock\.module\(\s*['\"]cloudflare:(?:workers|sockets|email)['\"]"
    r"|\bcloudflare:workers\s+(?:stub|mock|shim)\b"
    r"|\bModule\._load\b[\s\S]{0,160}\bcloudflare:"
    r"|\bnew\s+ContainerProxy\s*\("
    r"|\bContainerProxy\.prototype\.fetch\s*\("
    r")",
    re.IGNORECASE,
)

_WORKERD_REDIRECT_CLAIM_RX = re.compile(
    r"(?:"
    r"\b(?:unchecked|unvalidated|follows?|auto[- ]?follows?)\s+(?:http\s+)?(?:30[12378]\s+)?redirects?\b"
    r"|\bredirect(?:s|\s+chain|\s+hop)?\s+bypass(?:es|ing)?\b"
    r"|\b30[12378]\b[\s\S]{0,120}\bLocation\s*:"
    r")",
    re.IGNORECASE,
)

_NODE_FOLLOW_REDIRECT_DRIFT_RX = re.compile(
    r"(?:"
    r"\brequest\.redirect\s*(?:===?|==|:)\s*['\"]follow['\"]"
    r"|\boriginal[_\s]+request\.redirect\s*[:=]\s*['\"]?follow['\"]?"
    r"|\bundici\b"
    r"|\bnode(?:\.exe)?\s+(?:--input-type=module\s+)?(?:-e\b|[^\n]{0,80}\.(?:m?js|ts)\b)"
    r")",
    re.IGNORECASE,
)

_EXPLICIT_MANUAL_REDIRECT_VERIFIED_RX = re.compile(
    r"(?:"
    r"\brequest\.redirect\s*(?:===?|==|:)\s*['\"]manual['\"]"
    r"|\boriginal_request_redirect\s*[:=]\s*['\"]?manual['\"]?"
    r"|\boriginal\s+`?request\.redirect`?\s*[:=]\s*['\"]?manual['\"]?"
    r")",
    re.IGNORECASE,
)

_AUTHENTIC_BROWSER_EXEC_RX = re.compile(
    r"\b(?:playwright|puppeteer|chromium|chrome[-_]devtools|webdriver|selenium|headless[_\s-]?chrome)\b",
    re.IGNORECASE,
)

_SUBSTITUTE_DOM_SHIM_RX = re.compile(
    r"\b(?:jsdom|happy-dom|linkedom)\b|\bglobal(?:This)?\.chrome\s*=\s*\{",
    re.IGNORECASE,
)

_AUTHENTIC_EDGE_EXEC_RX = re.compile(
    r"\b(?:@edge-runtime/vm|EdgeRuntime|next\s+(?:dev|start))\b",
    re.IGNORECASE,
)

_SUBSTITUTE_NEXT_SHIM_RX = re.compile(
    r"\bclass\s+NextRequest\b|\b(?:vi|jest)\.mock\(\s*['\"]next/server['\"]",
    re.IGNORECASE,
)


@dataclass
class RuntimeFidelityVerdict:
    """Machine-readable verdict for target-vs-executed runtime fidelity."""

    verdict: str
    runtime_environment_faithful: bool
    required_runtime: str
    executed_runtime: str
    max_evidence_level: int  # 2 when substitute/mock shim detected, else 4
    mocked_platform_modules: list[str] = field(default_factory=list)
    semantic_drift_flags: list[str] = field(default_factory=list)
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _has_wrangler_or_workers_manifest(repo_path: str | Path | None) -> bool:
    if not repo_path or not str(repo_path).strip():
        return False
    try:
        root = Path(repo_path).resolve(strict=False)
    except OSError:
        return False
    if not root.is_dir():
        return False
    for name in ("wrangler.toml", "wrangler.json", "wrangler.jsonc"):
        if (root / name).is_file():
            return True
    pkg = root / "package.json"
    if pkg.is_file():
        try:
            txt = pkg.read_text(encoding="utf-8", errors="replace")[:32_000]
            if any(
                k in txt
                for k in (
                    "@cloudflare/containers",
                    "@cloudflare/workers-types",
                    "@cloudflare/vitest-pool-workers",
                    '"workerd"',
                )
            ):
                return True
        except OSError:
            pass
    return False


class RuntimeFidelityGate:
    """
    Deterministic validator ensuring Level 3 `PROVEN_RUNTIME` claims execute in the
    authentic target runtime without platform-module shims or semantic defaults drift.
    """

    @classmethod
    def detect_required_target_runtime(
        cls,
        finding: Mapping[str, Any],
        *,
        repo_path: str | Path | None = None,
    ) -> str:
        explicit = str(finding.get("required_target_runtime") or "").strip().lower()
        if explicit in (
            RUNTIME_CLOUDFLARE_WORKERD,
            RUNTIME_BROWSER_CHROMIUM_DOM,
            RUNTIME_NEXTJS_EDGE_MIDDLEWARE,
            RUNTIME_GENERIC_NATIVE,
        ):
            return explicit

        target_blob = "\n".join(
            str(finding.get(k) or "")
            for k in (
                "title",
                "file_path",
                "asset_identifier",
                "sink_expression",
                "code_snippet",
                "snippet",
                "description",
                "summary",
                "vulnerability_information",
            )
        )
        eff_repo = repo_path or finding.get("repo_path") or finding.get("repo_root")
        if _WORKERD_TARGET_RX.search(target_blob) or _has_wrangler_or_workers_manifest(eff_repo):
            return RUNTIME_CLOUDFLARE_WORKERD
        if _EDGE_MIDDLEWARE_TARGET_RX.search(target_blob):
            return RUNTIME_NEXTJS_EDGE_MIDDLEWARE
        if _BROWSER_DOM_TARGET_RX.search(target_blob):
            return RUNTIME_BROWSER_CHROMIUM_DOM
        return RUNTIME_GENERIC_NATIVE

    @classmethod
    def evaluate_runtime_fidelity(
        cls,
        finding: Mapping[str, Any],
        *,
        repo_path: str | Path | None = None,
        verification_meta: Mapping[str, Any] | None = None,
        poc_transcript: str = "",
        generated_test_code: str = "",
    ) -> RuntimeFidelityVerdict:
        # 1. Honor explicit boolean override when provided by caller/facts
        for key in ("runtime_environment_faithful", "runtimeEnvironmentFaithful"):
            if key in finding and finding[key] is not None:
                val = finding[key]
                if isinstance(val, bool) and val is False:
                    req_rt = cls.detect_required_target_runtime(finding, repo_path=repo_path)
                    return RuntimeFidelityVerdict(
                        verdict=VERDICT_SUBSTITUTE_MOCK_SHIM,
                        runtime_environment_faithful=False,
                        required_runtime=req_rt,
                        executed_runtime=str(finding.get("executed_runtime") or "substitute_harness"),
                        max_evidence_level=2,
                        semantic_drift_flags=["explicit_unfaithful_runtime_flag"],
                        rationale="Candidate explicitly marked runtime_environment_faithful=False.",
                    )

        meta: dict[str, Any] = {}
        if isinstance(finding.get("verification_meta"), Mapping):
            meta.update(finding["verification_meta"])
        if isinstance(verification_meta, Mapping):
            meta.update(verification_meta)

        req_runtime = cls.detect_required_target_runtime(finding, repo_path=repo_path)

        backend = str(
            meta.get("backend")
            or meta.get("verification_backend")
            or finding.get("verification_backend")
            or finding.get("verification_method")
            or finding.get("verification_mode")
            or ""
        ).strip()
        cmd_str = str(
            meta.get("verification_command")
            or meta.get("command")
            or finding.get("verification_command")
            or finding.get("command")
            or ""
        ).strip()
        transcript_blob = "\n".join(
            str(x)
            for x in (
                poc_transcript,
                finding.get("poc_transcript"),
                finding.get("runtime_transcript"),
                finding.get("poc_output"),
                finding.get("runtime_trace"),
                meta.get("poc_transcript"),
                meta.get("stdout"),
            )
            if isinstance(x, str) and x.strip()
        )
        harness_blob = "\n".join(
            str(x)
            for x in (
                generated_test_code,
                finding.get("generated_test_code"),
                finding.get("reproduction_code"),
                finding.get("poc_code"),
                cmd_str,
                transcript_blob,
            )
            if isinstance(x, str) and x.strip()
        )
        narrative_blob = "\n".join(
            str(finding.get(k) or "")
            for k in ("title", "description", "summary", "vulnerability_information")
        )

        claims_runtime = bool(
            finding.get("poc_verified_runtime") is True
            or finding.get("runtime_poe_verified") is True
            or str(finding.get("epistemic_status") or "").strip().upper() == "PROVEN_RUNTIME"
            or int(finding.get("poe_level") or finding.get("claimed_poe_level") or 0) >= 3
            or bool(transcript_blob.strip())
            or bool(harness_blob.strip())
        )

        if not claims_runtime:
            return RuntimeFidelityVerdict(
                verdict=VERDICT_NO_RUNTIME_EXECUTION,
                runtime_environment_faithful=True,
                required_runtime=req_runtime,
                executed_runtime="none",
                max_evidence_level=4,
                rationale="No runtime execution claimed yet; standard PoC gate applies.",
            )

        mocked_modules: list[str] = []
        drift_flags: list[str] = []

        # ------------------------------------------------------------------
        # Platform 1: Cloudflare Workers / Containers (`workerd`)
        # ------------------------------------------------------------------
        if req_runtime == RUNTIME_CLOUDFLARE_WORKERD:
            exec_probe = f"{backend}\n{harness_blob}"
            has_authentic_workerd = bool(_AUTHENTIC_WORKERD_EXEC_RX.search(exec_probe))
            has_mock_cf_shim = bool(_MOCKED_CLOUDFLARE_SHIM_RX.search( f"{harness_blob}\n{narrative_blob}" ))
            claims_redirect_bypass = bool(_WORKERD_REDIRECT_CLAIM_RX.search(f"{narrative_blob}\n{harness_blob}"))
            has_node_follow_drift = bool(_NODE_FOLLOW_REDIRECT_DRIFT_RX.search(exec_probe))
            has_manual_redirect_proof = bool(_EXPLICIT_MANUAL_REDIRECT_VERIFIED_RX.search(exec_probe))

            if has_mock_cf_shim:
                mocked_modules.append("cloudflare:workers")
                drift_flags.append("mocked_worker_entrypoint_or_direct_prototype_call")

            if not has_authentic_workerd:
                drift_flags.append("missing_workerd_runtime_executed_in_substitute_harness")

            if claims_redirect_bypass and (has_node_follow_drift or not (has_authentic_workerd and has_manual_redirect_proof)):
                drift_flags.append("workerd_incoming_request_redirect_manual_vs_node_follow_drift")

            if mocked_modules or drift_flags:
                exec_label = "node_undici_substitute" if not has_authentic_workerd else "workerd_with_mock_shim"
                return RuntimeFidelityVerdict(
                    verdict=VERDICT_SUBSTITUTE_MOCK_SHIM,
                    runtime_environment_faithful=False,
                    required_runtime=RUNTIME_CLOUDFLARE_WORKERD,
                    executed_runtime=exec_label,
                    max_evidence_level=2,
                    mocked_platform_modules=mocked_modules,
                    semantic_drift_flags=drift_flags,
                    rationale=(
                        "Cloudflare Workers/Containers (`workerd`) target must be verified inside an authentic "
                        "`workerd` runtime (`workerd`, `miniflare`, `@cloudflare/vitest-pool-workers`, or `wrangler dev`) "
                        "using the unmodified package and preserving incoming `request.redirect === 'manual'` "
                        "(precedent: Cloudflare #4337618 where Node.js `new Request()` defaulted `redirect` to `'follow'`). "
                        "Capped at Level 2 Mock Harness."
                    ),
                )

            return RuntimeFidelityVerdict(
                verdict=VERDICT_FAITHFUL_RUNTIME,
                runtime_environment_faithful=True,
                required_runtime=RUNTIME_CLOUDFLARE_WORKERD,
                executed_runtime=RUNTIME_CLOUDFLARE_WORKERD,
                max_evidence_level=4,
                rationale="Verified inside authentic Cloudflare `workerd` runtime environment.",
            )

        # ------------------------------------------------------------------
        # Platform 2: Browser Chromium DOM / CSP / WebExtension
        # ------------------------------------------------------------------
        if req_runtime == RUNTIME_BROWSER_CHROMIUM_DOM:
            exec_probe = f"{backend}\n{harness_blob}"
            has_real_browser = bool(_AUTHENTIC_BROWSER_EXEC_RX.search(exec_probe))
            has_dom_shim = bool(_SUBSTITUTE_DOM_SHIM_RX.search(exec_probe))
            if has_dom_shim or not has_real_browser:
                if has_dom_shim:
                    mocked_modules.append("browser_dom_or_chrome_api_shim")
                drift_flags.append("browser_policy_tested_without_real_chromium_engine")
                return RuntimeFidelityVerdict(
                    verdict=VERDICT_SUBSTITUTE_MOCK_SHIM,
                    runtime_environment_faithful=False,
                    required_runtime=RUNTIME_BROWSER_CHROMIUM_DOM,
                    executed_runtime="node_dom_shim",
                    max_evidence_level=2,
                    mocked_platform_modules=mocked_modules,
                    semantic_drift_flags=drift_flags,
                    rationale=(
                        "Browser CSP / Trusted Types / WebExtension enforcement claim requires real Chromium/Playwright "
                        "execution rather than a Node.js `jsdom`/`happy-dom` or mocked `global.chrome` shim. "
                        "Capped at Level 2 Mock Harness."
                    ),
                )

        # ------------------------------------------------------------------
        # Platform 3: Next.js / Vercel Edge Middleware
        # ------------------------------------------------------------------
        if req_runtime == RUNTIME_NEXTJS_EDGE_MIDDLEWARE:
            exec_probe = f"{backend}\n{harness_blob}"
            has_edge_rt = bool(_AUTHENTIC_EDGE_EXEC_RX.search(exec_probe))
            has_next_shim = bool(_SUBSTITUTE_NEXT_SHIM_RX.search(exec_probe))
            if has_next_shim and not has_edge_rt:
                mocked_modules.append("next/server")
                drift_flags.append("mocked_next_request_without_edge_runtime")
                return RuntimeFidelityVerdict(
                    verdict=VERDICT_SUBSTITUTE_MOCK_SHIM,
                    runtime_environment_faithful=False,
                    required_runtime=RUNTIME_NEXTJS_EDGE_MIDDLEWARE,
                    executed_runtime="mocked_next_server_unit_shim",
                    max_evidence_level=2,
                    mocked_platform_modules=mocked_modules,
                    semantic_drift_flags=drift_flags,
                    rationale=(
                        "Edge Middleware claim mocked `next/server` without executing `@edge-runtime/vm` or a running "
                        "Next.js server. Capped at Level 2 Mock Harness."
                    ),
                )

        return RuntimeFidelityVerdict(
            verdict=VERDICT_FAITHFUL_RUNTIME,
            runtime_environment_faithful=True,
            required_runtime=req_runtime,
            executed_runtime=backend or RUNTIME_GENERIC_NATIVE,
            max_evidence_level=4,
            rationale="Execution runtime is compatible with target platform semantics.",
        )
