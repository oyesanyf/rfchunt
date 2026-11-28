"""
Unit and regression tests for `engine/ts_auth_edge_detectors.py`,
`engine/bounty_audit_pipeline.py`, and their integration into `engine/deep_repo_audit.py`.

Verifies BOTH true positives on minimal vulnerable TypeScript patterns AND zero false
positives on their corresponding defensive remediations.
"""

from __future__ import annotations

from pathlib import Path

from engine.bounty_audit_pipeline import run_reusable_bounty_audit
from engine.deep_repo_audit import run_trust_boundary_review
from engine.hackerone_porter import HackerOneTicketStore
from engine.ts_auth_edge_detectors import (
    audit_ts_auth_edge_file,
    scan_repository_ts_auth_edge,
)


def test_host_wildcard_scheme_bypass_true_positive_and_patched_negative(tmp_path: Path) -> None:
    vuln_file = tmp_path / "packages" / "auth" / "src" / "trusted-origins.ts"
    vuln_file.parent.mkdir(parents=True)
    vuln_file.write_text(
        """
export const matchesOriginPattern = (url: string, pattern: string): boolean => {
    const hasWildcard = pattern.includes("*") || pattern.includes("?");
    if (hasWildcard && !pattern.includes("://")) {
        const host = getHost(url);
        if (!host) return false;
        return wildcardMatch(pattern)(host) && isAllowedIPv4Host(pattern, host);
    }
    const protocol = getProtocol(url);
    return protocol === "https:" && pattern === getOrigin(url);
};
""",
        encoding="utf-8",
    )
    # Also add an Expo-style cookie-forwarding hook to verify cross-plugin enrichment
    expo_file = tmp_path / "packages" / "expo" / "src" / "index.ts"
    expo_file.parent.mkdir(parents=True)
    expo_file.write_text(
        """
export function expoAfterHook(ctx: any) {
    const headers = ctx.context.responseHeaders;
    const location = headers?.get("location");
    const redirectURL = new URL(location);
    if (!ctx.context.isTrustedOrigin(location)) return;
    const cookie = headers?.get("set-cookie");
    if (!cookie) return;
    redirectURL.searchParams.set("cookie", cookie);
    ctx.setHeader("location", redirectURL.toString());
}
""",
        encoding="utf-8",
    )

    hits = scan_repository_ts_auth_edge(tmp_path)
    rule_ids = [h["rule_id"] for h in hits]
    assert "TB-TS-ORIGIN-HOST-WILDCARD-SCHEME" in rule_ids
    hit = next(h for h in hits if h["rule_id"] == "TB-TS-ORIGIN-HOST-WILDCARD-SCHEME")
    assert hit["epistemic_status"] == "PROVEN_STATIC_INVARIANT"
    assert "packages/expo/src/index.ts" in hit["related_files"]

    # Remediated version enforces http:/https: protocol before getHost()
    patched_file = tmp_path / "packages" / "auth" / "src" / "trusted-origins-fixed.ts"
    patched_file.write_text(
        """
export const matchesOriginPattern = (url: string, pattern: string): boolean => {
    const hasWildcard = pattern.includes("*") || pattern.includes("?");
    const protocol = getProtocol(url);
    if (hasWildcard && !pattern.includes("://")) {
        if (protocol !== "http:" && protocol !== "https:") return false;
        const host = getHost(url);
        if (!host) return false;
        return wildcardMatch(pattern)(host) && isAllowedIPv4Host(pattern, host);
    }
    return false;
};
""",
        encoding="utf-8",
    )
    assert audit_ts_auth_edge_file(patched_file, tmp_path) == []


def test_oauth_proxy_unvalidated_unwrap_true_positive_and_patched_negative(tmp_path: Path) -> None:
    vuln_file = tmp_path / "src" / "plugins" / "oauth-proxy" / "index.ts"
    vuln_file.parent.mkdir(parents=True)
    vuln_file.write_text(
        """
export function afterCallbackHook(ctx: any) {
    const headers = ctx.context.responseHeaders;
    const location = headers?.get("location");
    if (!location?.includes("/oauth-proxy?callbackURL")) return;
    const locationURL = new URL(location);
    if (locationURL.origin === "https://prod.example.com") {
        const newLocation = locationURL.searchParams.get("callbackURL");
        if (!newLocation) return;
        ctx.setHeader("location", newLocation);
    }
}
""",
        encoding="utf-8",
    )
    hits = audit_ts_auth_edge_file(vuln_file, tmp_path)
    assert [h.rule_id for h in hits] == ["TB-TS-OAUTH-PROXY-UNVALIDATED-UNWRAP"]

    patched_file = tmp_path / "src" / "plugins" / "oauth-proxy" / "index-fixed.ts"
    patched_file.write_text(
        """
export function afterCallbackHook(ctx: any) {
    const headers = ctx.context.responseHeaders;
    const location = headers?.get("location");
    if (!location?.includes("/oauth-proxy?callbackURL")) return;
    const locationURL = new URL(location);
    if (locationURL.origin === "https://prod.example.com") {
        const newLocation = locationURL.searchParams.get("callbackURL");
        if (!newLocation || !ctx.context.isTrustedOrigin(newLocation, { allowRelativePaths: true })) return;
        ctx.setHeader("location", newLocation);
    }
}
""",
        encoding="utf-8",
    )
    assert audit_ts_auth_edge_file(patched_file, tmp_path) == []


def test_rfc8707_empty_resource_bypass_true_positive_and_device_code_negative(tmp_path: Path) -> None:
    vuln_file = tmp_path / "packages" / "oauth-provider" / "src" / "token.ts"
    vuln_file.parent.mkdir(parents=True)
    vuln_file.write_text(
        """
export function checkVerificationValue(resource: string[] | undefined, storedResources: string[] | undefined) {
    if (resource && storedResources) {
        const authorizedSet = new Set(storedResources);
        for (const r of resource) {
            if (!authorizedSet.has(r)) {
                throw new APIError("BAD_REQUEST", { error: "invalid_target" });
            }
        }
    }
}

export function handleRefreshTokenGrant(resources: string[] | undefined, refreshToken: { resources?: string[] }) {
    if (
        resources &&
        refreshToken.resources &&
        !resources.every((v) => refreshToken.resources?.includes(v))
    ) {
        throw new APIError("BAD_REQUEST", { error: "invalid_target" });
    }
}
""",
        encoding="utf-8",
    )
    hits = audit_ts_auth_edge_file(vuln_file, tmp_path)
    assert len(hits) == 2
    assert all(h.rule_id == "TB-TS-OAUTH-RFC8707-EMPTY-RESOURCE-BYPASS" for h in hits)

    # Safe fail-closed pattern (like device-code.ts) must NOT trigger
    safe_file = tmp_path / "packages" / "oauth-provider" / "src" / "device-code.ts"
    safe_file.write_text(
        """
export function prepareRedemption(requestedResources: string[] | undefined, boundResources: string[] | undefined) {
    if (requestedResources) {
        const boundResourceSet = new Set(boundResources);
        if (!boundResources || requestedResources.some((r) => !boundResourceSet.has(r))) {
            throw new APIError("BAD_REQUEST", { error: "invalid_target" });
        }
    }
}
""",
        encoding="utf-8",
    )
    assert audit_ts_auth_edge_file(safe_file, tmp_path) == []


def test_edge_isr_query_rewrite_and_cdn_wildcard_offload_detectors(tmp_path: Path) -> None:
    isr_file = tmp_path / "src" / "presets" / "vercel" / "runtime" / "vercel.web.ts"
    isr_file.parent.mkdir(parents=True)
    isr_file.write_text(
        """
export function fetchHandler(req: Request) {
    const isrURL = isrRouteRewrite(req.url, req.headers.get("x-now-route-matches"));
    if (isrURL) {
        req = new Request(new URL(isrURL[0], req.url).href, req);
    }
    return req;
}
""",
        encoding="utf-8",
    )
    cdn_file = tmp_path / "src" / "presets" / "vercel" / "utils.ts"
    cdn_file.parent.mkdir(parents=True, exist_ok=True)
    cdn_file.write_text(
        """
export function generateBuildConfig(cdnRedirectPaths: string[]) {
    return cdnRedirectPaths.map((p) => ({
        src: p,
        headers: { Location: "/$1" },
    }));
}
""",
        encoding="utf-8",
    )

    hits = scan_repository_ts_auth_edge(tmp_path)
    rule_ids = {h["rule_id"] for h in hits}
    assert "TB-TS-EDGE-ISR-QUERY-REWRITE" in rule_ids
    assert "TB-TS-CDN-WILDCARD-RULE-OFFLOAD" in rule_ids

    # Patched ISR file with canonical origin-form validation
    patched_isr = tmp_path / "src" / "presets" / "vercel" / "runtime" / "vercel-fixed.ts"
    patched_isr.write_text(
        """
export function fetchHandler(req: Request) {
    const isrURL = isrRouteRewrite(req.url, req.headers.get("x-now-route-matches"));
    if (isrURL && isCanonicalOriginFormPath(isrURL[0])) {
        req = new Request(new URL(isrURL[0], req.url).href, req);
    }
    return req;
}
""",
        encoding="utf-8",
    )
    assert audit_ts_auth_edge_file(patched_isr, tmp_path) == []


def test_deep_repo_audit_and_reusable_bounty_pipeline_offline_e2e(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    repo_dir = tmp_path / "sample_auth_repo"
    target = repo_dir / "src" / "auth" / "trusted-origins.ts"
    target.parent.mkdir(parents=True)
    target.write_text(
        """
export const matchesOriginPattern = (url: string, pattern: string): boolean => {
    const hasWildcard = pattern.includes("*");
    if (hasWildcard && !pattern.includes("://")) {
        const host = getHost(url);
        return Boolean(host) && wildcardMatch(pattern)(host);
    }
    return false;
};
""",
        encoding="utf-8",
    )

    # 1. Verify deep_repo_audit integration picks up the new detector automatically
    deep_res = run_trust_boundary_review(repo_dir, max_files=20, max_workers=1)
    deep_rules = {f["rule_id"] for f in deep_res["findings"]}
    assert "TB-TS-ORIGIN-HOST-WILDCARD-SCHEME" in deep_rules

    # 2. Verify full reusable bounty audit pipeline writes defensive draft & persists held_cool_off to SQLite
    db_file = tmp_path / "tickets.db"
    out_dir = tmp_path / "drafts"
    res = run_reusable_bounty_audit(
        repo_dir,
        github_repo="example/sample-auth",
        program_handle="vercel",
        db_path=db_file,
        output_dir=out_dir,
        allow_network=False,
        cool_off_active=True,
        write_drafts=True,
        persist_sqlite=True,
    )
    assert res["findings_count"] == 1
    assert len(res["drafts_written"]) == 1
    draft_md = Path(res["drafts_written"][0]).read_text(encoding="utf-8")
    assert "[DRAFT / COOL-OFF HOLD]" in draft_md
    assert "Recommended Defensive Remediation" in draft_md

    store = HackerOneTicketStore(str(db_file))
    tickets = store.list_tickets(state="held_cool_off")
    assert len(tickets) == 1
    assert tickets[0]["source_rule_id"] == "TB-TS-ORIGIN-HOST-WILDCARD-SCHEME"
