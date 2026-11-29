"""
Regression Tests for Adaptive Proxy Auto-Switch Engine (`engine/proxy_auto_switcher.py`).

Verifies that RFCHunt hunts know exactly WHEN to switch to `--proxy` (loopback HTTP proxy
fuzzing) and/or `--embedded-proxy` (live recording MITM proxy), AND when NOT to switch
(non-HTTP kernel drivers, Safe Harbor scan bans, dry-run, approval-deny, opt-out).
"""

from __future__ import annotations

from pathlib import Path

from engine.hackerone_porter import HackerOneAutonomousRunner
from engine.preflight_discovery import run_preflight_discovery
from engine.proxy_auto_switcher import ProxySwitchAdvisor, evaluate_proxy_switch
from rfc_hunt_swarm import parse_swarm_arguments


def test_auto_switches_to_loopback_proxy_for_http_proxy_repo_with_safe_exec_gate(tmp_path: Path) -> None:
    repo = tmp_path / "proxy_repo"
    (repo / "dist" / "sandbox").mkdir(parents=True)
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "http-proxy.ts").write_text(
        "export function createHttpProxyServer(opts) { /* handles CONNECT and Transfer-Encoding */ }\n",
        encoding="utf-8",
    )
    (repo / "dist" / "sandbox" / "http-proxy.js").write_text(
        "export function createHttpProxyServer() { return {}; }\n",
        encoding="utf-8",
    )

    # 1. Without --allow-repo-exec: detects proxy surface and recommends `--proxy auto --allow-repo-exec` WITHOUT auto-executing untrusted code
    adv_only = evaluate_proxy_switch(repo_path=repo, allow_repo_exec=False)
    assert adv_only.should_switch_to_proxy is True
    assert adv_only.proxy_mode == "loopback_proxy_fuzz"
    assert adv_only.auto_activated is False
    assert adv_only.activate_loopback_proxy_fuzz is False
    assert "--proxy" in adv_only.recommended_cli_flags
    assert "--allow-repo-exec" in adv_only.recommended_cli_flags
    assert "repo_compiled_proxy_entrypoint" in adv_only.trigger_signals
    assert "requires_allow_repo_exec_or_loopback_proxy_port" in adv_only.suppressed_reasons

    # 2. With --allow-repo-exec: auto-activates `--proxy auto` cleanly!
    auto_on = evaluate_proxy_switch(repo_path=repo, allow_repo_exec=True)
    assert auto_on.should_switch_to_proxy is True
    assert auto_on.proxy_mode == "loopback_proxy_fuzz"
    assert auto_on.auto_activated is True
    assert auto_on.activate_loopback_proxy_fuzz is True
    assert auto_on.resolved_proxy_target == "auto"

    # 3. With explicit --no-auto-proxy: suppresses automatic switching
    opt_out = evaluate_proxy_switch(repo_path=repo, allow_repo_exec=True, auto_proxy_enabled=False)
    assert opt_out.auto_activated is False
    assert "auto_proxy_disabled_by_user" in opt_out.suppressed_reasons


def test_auto_switches_to_embedded_mitm_proxy_for_authorized_web_api_roe_and_auth(tmp_path: Path) -> None:
    # Authorized HackerOne Tier-2 API hunt (e.g., Common Codes EUDI Wallet sandbox: <= 2 req/s, X-HackerOne header, OAuth/multi-account)
    dec = evaluate_proxy_switch(
        target_host="wallet-backend-sandbox.apps.sandbox.nwb.youniqx.com",
        authorized=True,
        auth_profiles={"alice": {"headers": {"Authorization": "Bearer a"}}},
        custom_headers=["X-HackerOne: oyesanyf"],
        user_agent="HackerOne/oyesanyf",
        max_rps=2.0,
        policy_text="Max 2 req/s per endpoint. Include X-HackerOne: oyesanyf header for OAuth/EUDI API testing.",
        observed_http_signals={"status_codes": [200, 429], "response_headers": {"CF-Ray": "abc123"}},
        offline=False,
    )
    assert dec.should_switch_to_proxy is True
    assert dec.proxy_mode == "embedded_mitm_proxy"
    assert dec.auto_activated is True
    assert dec.activate_embedded_mitm_proxy is True
    assert "--embedded-proxy" in dec.recommended_cli_flags
    assert "multi_account_auth_profiles_need_traffic_receipts" in dec.trigger_signals
    assert "roe_rate_cap_or_attribution_headers_active" in dec.trigger_signals
    assert "waf_or_rate_limit_throttle_detected" in dec.trigger_signals

    # Unauthorized remote host MUST NOT auto-activate MITM proxy
    unauth = evaluate_proxy_switch(
        target_host="wallet-backend-sandbox.apps.sandbox.nwb.youniqx.com",
        authorized=False,
        max_rps=2.0,
        custom_headers=["X-HackerOne: oyesanyf"],
    )
    assert unauth.should_switch_to_proxy is True
    assert unauth.auto_activated is False
    assert unauth.activate_embedded_mitm_proxy is False
    assert "remote_target_requires_authorized_flag" in unauth.suppressed_reasons
    assert "--authorized" in unauth.recommended_cli_flags


def test_does_not_switch_to_proxy_for_kernel_drivers_or_roe_prohibited_programs(tmp_path: Path) -> None:
    # 1. Pure Android/OEM kernel C Netlink driver repo -> NEVER switch to --proxy
    krepo = tmp_path / "kernel_driver"
    krepo.mkdir()
    (krepo / "oplus_game_first.c").write_text(
        "static const struct genl_ops ops[] = {{ .cmd = 1, .flags = 0 }};\n",
        encoding="utf-8",
    )
    k_dec = evaluate_proxy_switch(repo_path=krepo, allow_repo_exec=True)
    assert k_dec.should_switch_to_proxy is False
    assert k_dec.proxy_mode == "none"
    assert k_dec.auto_activated is False

    # 2. HackerOne Tier-1 Safe Harbor ban (automated scanning prohibited) -> NEVER switch to MITM proxy
    banned = evaluate_proxy_switch(
        target_host="api.example.com",
        authorized=True,
        max_rps=2.0,
        automated_scanning_prohibited=True,
    )
    assert banned.should_switch_to_proxy is False
    assert banned.proxy_mode == "none"
    assert banned.auto_activated is False
    assert "blocked_by_roe_automated_scanning_prohibited" in banned.suppressed_reasons


def test_hybrid_repo_plus_live_host_recommends_both_proxy_modes_and_integrates_preflight_and_cli(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "hybrid_backend"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "proxy_server.js").write_text(
        "const http = require('http'); http.createServer((req, res) => { /* Transfer-Encoding proxy_pass */ });\n",
        encoding="utf-8",
    )

    both = evaluate_proxy_switch(
        repo_path=repo,
        target_host="127.0.0.1",
        max_rps=2.0,
        custom_headers=["X-HackerOne: oyesanyf"],
        findings=[{"rule_id": "RFC-9112-TE-CL", "title": "HTTP request smuggling framing lead", "poe_level": 1}],
    )
    assert both.should_switch_to_proxy is True
    assert both.proxy_mode == "both"
    assert both.activate_embedded_mitm_proxy is True
    assert "--proxy" in both.recommended_cli_flags
    assert "--embedded-proxy" in both.recommended_cli_flags

    # Preflight discovery emits proxy_switch_decision in JSON + Markdown checklist
    pre = run_preflight_discovery(
        str(repo),
        target_host="127.0.0.1",
        policy_text="Max 2 req/s with X-HackerOne: oyesanyf for OAuth API testing.",
        live=False,
        dry_run=True,
    )
    assert pre["proxy_switch_decision"]["proxy_mode"] == "both"
    assert "Auto `--proxy` Switch Mode:" in pre["checklist_markdown"]

    # CLI flags `--auto-proxy` (default ON) and `--no-auto-proxy`
    args_def = parse_swarm_arguments(["--all", "--folder", str(repo)])
    assert args_def.auto_proxy is True
    args_off = parse_swarm_arguments(["--all", "--folder", str(repo), "--no-auto-proxy"])
    assert args_off.auto_proxy is False

    # HackerOneAutonomousRunner respects Safe Harbor ban vs. Tier-2 rate-limited API
    runner = HackerOneAutonomousRunner(output_dir=str(tmp_path / "h1"))
    dry_banned = runner.run_campaign_workflow(
        program_handle="agoda",
        policy_text_override="Do not use automated scanners.",
        structured_scopes_override=[{"asset_identifier": "api.agoda.invalid", "asset_type": "URL", "eligible_for_submission": True}],
        researcher_username="oyesanyf",
        dry_run=True,
    )
    assert dry_banned["program_results"][0]["proxy_switch_decision"]["proxy_mode"] == "none"

    dry_tier2 = runner.run_campaign_workflow(
        program_handle="common_codes",
        policy_text_override="Max 2 req/s per endpoint. Include X-HackerOne: oyesanyf header for EUDI OAuth API.",
        structured_scopes_override=[{"asset_identifier": "wallet-backend-sandbox.apps.sandbox.nwb.youniqx.com", "asset_type": "URL", "eligible_for_submission": True}],
        researcher_username="oyesanyf",
        dry_run=True,
    )
    assert dry_tier2["program_results"][0]["proxy_switch_decision"]["proxy_mode"] == "embedded_mitm_proxy"
    assert dry_tier2["program_results"][0]["proxy_switch_decision"]["auto_activated"] is False  # dry-run never launches live proxy
