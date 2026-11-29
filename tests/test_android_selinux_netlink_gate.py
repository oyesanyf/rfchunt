"""tests/test_android_selinux_netlink_gate.py"""
from benchmarks.runtime_poes.verify_http_proxy_rfc9110 import run_loopback_http_proxy_suite
from engine.cash_bounty_tuner import score_finding_cash_ev
from engine.epistemic_state import EpistemicStatus
from engine.proof_oracle_suite import (
    ProofOracleSuite,
    STATUS_DY_BLOCKED_BY_LAYER,
    STATUS_SAT_WITNESS,
)
from engine.scan_accuracy_gate import (
    ScanAccuracyGate,
    TIER_REFUTED_INACCURATE,
)


def test_android_selinux_netlink_oracle_blocks_unprivileged_genl():
    # Precedent: OPPO #4243961 (oplus_dns_hook.c) & #4243946 (frk_netlink.c)
    # Without a verified Binder bridge, AOSP app_neverallows.te blocks untrusted_app from NETLINK_GENERIC.
    blocked = ProofOracleSuite.verify_dolev_yao_protocol(
        "android_selinux_netlink_reachability",
        params={
            "selinux_enforcing": True,
            "uses_netlink_generic": True,
            "driver_requires_cap_net_admin": False,
            "has_verified_binder_bridge": False,
            "attacker_is_untrusted_app": True,
        },
    )
    assert blocked.status == STATUS_DY_BLOCKED_BY_LAYER
    assert blocked.is_refuted is True

    # With an explicitly verified unprivileged Binder bridge -> SAT (still capped below runtime!)
    bridged = ProofOracleSuite.verify_dolev_yao_protocol(
        "android_selinux_netlink_reachability",
        params={
            "selinux_enforcing": True,
            "uses_netlink_generic": True,
            "driver_requires_cap_net_admin": False,
            "has_verified_binder_bridge": True,
            "attacker_is_untrusted_app": True,
        },
    )
    assert bridged.status == STATUS_SAT_WITNESS
    assert bridged.witness["untrusted_app_binder_bridge_reachable"] is True


def test_scan_accuracy_gate_auto_refutes_unverified_android_genl_findings():
    # General scan (even outside cash bounty scoring) auto-detects SELinux NETLINK_GENERIC barrier
    findings = [
        {
            "rule_id": "KERNEL-GENL-001",
            "title": "frk_netlink.c — sk_buff Leak DoS & client_pid Hijack on oplus_frk_nl",
            "file_path": "kernel/framework_stability/oplus_stability_helper/frk_netlink.c",
            "description": "Generic Netlink family oplus_frk_nl omits GENL_ADMIN_PERM and leaks skb_get.",
            "program_handle": "oppo_bbp",
            "severity": "HIGH",
            "poe_level": 1,
        },
        {
            "rule_id": "KERNEL-GENL-002",
            "title": "oplus_dns_hook.c — DNS Poisoning & Slab OOB Read",
            "file_path": "net/oplus_modules/oplus_dns_hook/oplus_dns_hook.c",
            "description": "Generic Netlink dns_hook calls ntohs on host-order nla->nla_len.",
            "program_handle": "oppo_bbp",
            "severity": "HIGH",
            "poe_level": 1,
        },
    ]

    out = ScanAccuracyGate.apply_to_findings(findings)
    assert out["summary"]["dropped_count"] == 0
    for f in out["findings"]:
        assert f["proof_oracle_status"] == STATUS_DY_BLOCKED_BY_LAYER
        assert f["epistemic_status"] == EpistemicStatus.REFUTED.value
        assert f["accuracy_tier"] == TIER_REFUTED_INACCURATE
        # Also verify CashBountyTuner blocks bounty submission (p_valid == 0.0)
        ev = score_finding_cash_ev(
            f,
            program_meta={"handle": "oppo_bbp", "min_evidence_standard": 4, "offers_bounties": True},
            dry_run=True,
        )
        assert ev.p_valid == 0.0
        assert ev.recommended_route == "HOLD_DO_NOT_SUBMIT"


def test_loopback_http_proxy_differential_harness():
    summary = run_loopback_http_proxy_suite(trials=3)
    assert summary["bind_host"] == "127.0.0.1"
    assert summary["cases_total"] == 3
    assert summary["cases_all_passed"] == 3
