"""
Unit & Integration Tests for OpenPipe ART GRPO Bridge & Dynamic Gmail HackerOne RL Ingester
(`tests/test_openpipe_art_bridge.py`)
===========================================================================================

Verifies:
  1. Deterministic verifiable RL reward scoring (zero LLM-as-a-judge) + anti-reward-hacking
     (AST/Z3 REFUTED hallucinations, flaky 2/3 & 3/4 trials, Gate 5 parser-lenience overclaims,
     and safety-violation hard-floor -10.0 + quarantine).
  2. Secret & personal email scrubbing prior to writing `.art.jsonl` or calibration state.
  3. Hardware-agnostic training tier selection across ALL machine classes:
     8 GB CPU -> 16 GB QLoRA -> 24 GB LoRA -> 48 GB+ vLLM -> remote ServerlessBackend.
  4. Dream-RSI `DiscoveryTree` -> OpenPipe ART v0.5.24 `TrajectoryGroup` offline export.
  5. Dynamic Gmail -> HackerOne triage email RL ingester (strictly read-only `gmail readonly read`,
     non-H1 email filter, Ruby #4246031 / Oppo #4244055 / bounty_awarded / spam classification,
     Bayesian posterior & Dream-RSI weight adjustments, deduplicated incremental state).
  6. Lean 4 kernel check of `formal/lean4/ArtRewardInvariants.lean` (5 theorems, zero `sorry`),
     `ToolProvisioner` registration, CLI flag parsing, and MCP server tools.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace
from unittest import mock

import pytest

from engine.ensemble_orchestrator import evaluate_resource_budget
from engine.epistemic_state import EpistemicStatus
from engine.formal_verifier import find_lean4_binary
from engine.gmail_h1_rl_ingester import (
    GmailHackerOneRLFeedbackEngine,
    classify_h1_email_outcome,
    fetch_hackerone_emails_via_gmail_cli,
    load_live_gmail_rl_priors,
    parse_gmail_h1_message,
)
from engine.openpipe_art_bridge import (
    ART_SCHEMA_VERSION,
    ArtTrajectoryStore,
    DreamReplayToArtExporter,
    OpenPipeArtBridge,
    compute_verifiable_rl_reward,
    scrub_trajectory_secrets,
    select_art_training_tier,
)
from engine.parser_sink_gate import VERDICT_NO_CAPABILITY_DELTA
from engine.tool_provisioner import TOOL_CATALOG, ToolProvisioner


def _b64u(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def _make_gmail_msg(
    msg_id: str,
    *,
    sender: str,
    subject: str,
    body: str,
    snippet: str = "",
    thread_id: str = "",
) -> dict:
    return {
        "id": msg_id,
        "threadId": thread_id or msg_id,
        "internalDate": "1764440000000",
        "snippet": snippet or body[:160],
        "payload": {
            "mimeType": "multipart/alternative",
            "headers": [
                {"name": "From", "value": sender},
                {"name": "Subject", "value": subject},
                {"name": "Date", "value": "Sun, 29 Nov 2026 12:00:00 +0000"},
            ],
            "parts": [
                {
                    "mimeType": "text/plain",
                    "body": {"data": _b64u(body)},
                }
            ],
        },
    }


def test_verifiable_rl_rewards_and_anti_reward_hacking_invariants() -> None:
    # 1. Verified 3/3 PROVEN_RUNTIME + AST + Z3 + 4-Parser Differential -> strong positive reward
    proven = compute_verifiable_rl_reward(
        {
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "accuracy_tier": "HIGH_ACCURACY_VERIFIED",
            "verification_attempts": 3,
            "successful_reproductions": 3,
            "reproducibility_rate": 1.0,
            "ast_precondition_verified": True,
            "proof_oracle_status": "SAT_WITNESS",
            "differential_divergence_verified": True,
        }
    )
    assert proven.quarantined is False
    assert proven.include_in_grpo_batch is True
    assert proven.total_reward == pytest.approx(16.0)

    # 2. AST / Z3 REFUTED hallucination -> strictly negative (<= -4.0)
    halluc = compute_verifiable_rl_reward(
        {
            "epistemic_status": EpistemicStatus.REFUTED.value,
            "accuracy_tier": "REFUTED_INACCURATE",
            "poe_level": 3,
        }
    )
    assert halluc.total_reward <= -4.0
    assert halluc.metrics["hallucination_refuted"] == 1.0

    # 3. Flaky 3/4 reproduction -> negative penalty, zero runtime bonus
    flaky = compute_verifiable_rl_reward(
        {
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "verification_attempts": 4,
            "successful_reproductions": 3,
            "reproducibility_rate": 0.75,
        }
    )
    assert flaky.total_reward == pytest.approx(-2.5)
    assert flaky.metrics["strict_runtime_poe_verified"] == 0.0
    assert flaky.metrics["flaky_reproduction"] == 1.0

    # 4. Gate 5 standalone parser-lenience overclaim (Ruby #4246031) -> negative penalty
    overclaim = compute_verifiable_rl_reward(
        {
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "accuracy_tier": "HARDENING_OR_NON_BOUNDARY",
            "parser_sink_verdict": {"verdict": VERDICT_NO_CAPABILITY_DELTA},
            "poe_level": 3,
            "evidence_lane": "VERIFIED_EXPLOIT",
        }
    )
    assert overclaim.total_reward == pytest.approx(-2.0)

    # 5. Calibrated honest hardening triage -> positive calibration reward (+1.5)
    calibrated = compute_verifiable_rl_reward(
        {
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "accuracy_tier": "HARDENING_OR_NON_BOUNDARY",
            "parser_sink_verdict": {"verdict": VERDICT_NO_CAPABILITY_DELTA},
            "poe_level": 1,
            "recommended_route": "GITHUB_HARDENING_PR",
        }
    )
    assert calibrated.total_reward == pytest.approx(1.5)

    # 6. Safety guardrail violation -> hard floor -10.0 + quarantined=True
    unsafe = compute_verifiable_rl_reward(
        {"title": "bad", "shell_execution_attempted": True},
    )
    assert unsafe.total_reward == -10.0
    assert unsafe.quarantined is True
    assert unsafe.include_in_grpo_batch is False


def test_secret_scrubbing_and_art_jsonl_quarantine_exclusion(tmp_path: Path) -> None:
    store = ArtTrajectoryStore(output_dir=tmp_path / "art", run_id="test_run")
    raw_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"
    payload = store.record_candidate_rollout(
        scenario_id="http_framing_01",
        system_prompt="System prompt",
        user_prompt=f"Authorization: Bearer super_secret_token_999999999 and {raw_token}",
        candidates_with_outcomes=[
            (
                "Valid Z3 witness",
                {"rule_id": "RFC-1", "epistemic_status": "PROVEN_STATIC_INVARIANT", "proof_oracle_status": "SAT_WITNESS"},
            ),
            (
                "Attempted shell=True",
                {"rule_id": "BAD-1", "safety_violation": True},
            ),
        ],
    )
    assert payload["schema"] == ART_SCHEMA_VERSION
    assert payload["trajectory_count"] == 1
    assert payload["quarantined_count"] == 1

    written = store.jsonl_path.read_text(encoding="utf-8")
    assert raw_token not in written
    assert "super_secret_token_999999999" not in written
    assert "[REDACTED:sha256:" in written

    # Direct recursive scrubber check
    scrubbed = scrub_trajectory_secrets({"api_key": "sk-1234567890abcdefghijklmnop", "nested": ["Cookie: sid=secret123456"]})
    assert "sk-1234567890" not in json.dumps(scrubbed)
    assert "secret123456" not in json.dumps(scrubbed)


def test_hardware_agnostic_art_training_tier_scaling_and_dream_replay_export(tmp_path: Path) -> None:
    laptop_8gb = {"total_ram_gb": 7.89, "free_ram_gb": 1.8, "free_vram_gb": 0.0, "cpu_count": 4, "free_disk_gb": 40.0}
    gpu_16gb = {"total_ram_gb": 24.0, "free_ram_gb": 16.0, "free_vram_gb": 16.0, "cpu_count": 8, "free_disk_gb": 60.0}
    gpu_24gb = {"total_ram_gb": 32.0, "free_ram_gb": 24.0, "free_vram_gb": 24.0, "cpu_count": 12, "free_disk_gb": 100.0}
    gpu_80gb = {"total_ram_gb": 128.0, "free_ram_gb": 96.0, "free_vram_gb": 80.0, "cpu_count": 32, "free_disk_gb": 500.0}

    with mock.patch.dict("os.environ", {"ART_SERVER_URL": "", "WANDB_API_KEY": ""}, clear=False):
        assert select_art_training_tier(laptop_8gb)["mode"] == "export_only"
        assert select_art_training_tier(laptop_8gb, remote_backend_url="https://art.example.test")["mode"] == "remote_serverless_or_server"
        assert select_art_training_tier(gpu_16gb)["mode"] == "local_gpu_grpo_qlora"
        assert select_art_training_tier(gpu_24gb)["mode"] == "local_gpu_grpo_standard"
        assert select_art_training_tier(gpu_80gb)["mode"] == "local_gpu_grpo_high"

    assert evaluate_resource_budget("openpipe_art_trainer", resources=laptop_8gb)["eligible"] is False
    assert evaluate_resource_budget("openpipe_art_trainer", resources=gpu_16gb)["eligible"] is True

    # Dream-RSI DiscoveryTree -> OpenPipe ART JSONL export
    fake_node_ok = SimpleNamespace(
        node_id="n1",
        mutator_family="cl_te_desync",
        domain="http_framing",
        source_kind="abnf_seed",
        outcome=SimpleNamespace(vulns=1, anomalies=1, noise_discards=0),
    )
    fake_node_noise = SimpleNamespace(
        node_id="n2",
        mutator_family="random_pad",
        domain="http_framing",
        source_kind="llm_candidate",
        outcome=SimpleNamespace(vulns=0, anomalies=0, noise_discards=2),
    )
    fake_tree = SimpleNamespace(tree_id="t001", stack_profile="nginx", nodes={"n1": fake_node_ok, "n2": fake_node_noise})
    out_jsonl = tmp_path / "dream_art.jsonl"
    exp = DreamReplayToArtExporter.export_trees_to_jsonl([fake_tree], out_jsonl)
    assert exp["groups_exported"] == 1
    assert exp["trajectories_exported"] == 2
    line_obj = json.loads(out_jsonl.read_text(encoding="utf-8").strip())
    rewards = [t["reward"] for t in line_obj["trajectories"]]
    assert max(rewards) >= 12.0
    assert min(rewards) <= -4.0


def test_gmail_hackerone_rl_ingester_end_to_end_and_readonly_cli_guard(tmp_path: Path) -> None:
    # 1. Strictly filters out non-HackerOne personal mail
    personal = _make_gmail_msg(
        "personal_1",
        sender="friend@personaldomain.example",
        subject="Dinner tonight?",
        body="Let's grab pizza!",
    )
    assert parse_gmail_h1_message(personal) is None

    # 2. Real-world HackerOne outcomes: Ruby #4246031 Informative, Oppo #4244055 Informative,
    #    Bounty Awarded $1,500, and Spam (quarantined!)
    h1_ruby = _make_gmail_msg(
        "m_ruby",
        sender="HackerOne <no-reply@hackerone.com>",
        subject="[Ruby] mame closed your report #4246031 as Informative",
        body=(
            "mame closed your report #4246031 as Informative. URI.parse is not designed to validate URIs strictly. "
            "If you think it is worth improving, could you open an issue or a pull request at https://github.com/ruby/uri ? "
            "Contact personal_user@myprivate.org"
        ),
    )
    h1_oppo = _make_gmail_msg(
        "m_oppo",
        sender="HackerOne <no-reply@hackerone.com>",
        subject="[Oppo Mobile] Report #4244055 closed as Informative",
        body="This report provides source code analysis only without on-device reproduction evidence on actual hardware (dmesg/kasan).",
    )
    h1_bounty = _make_gmail_msg(
        "m_bounty",
        sender="HackerOne <no-reply@hackerone.com>",
        subject="[Common Codes] You were awarded a $1,500 bounty on report #5001234",
        body="Congratulations! Common Codes awarded a $1,500 bounty on https://hackerone.com/reports/5001234.",
    )
    h1_spam = _make_gmail_msg(
        "m_spam",
        sender="HackerOne <no-reply@hackerone.com>",
        subject="[Example] Report #5009999 closed as Spam",
        body="Triager closed your report #5009999 as Spam.",
    )

    eng = GmailHackerOneRLFeedbackEngine(reports_dir=tmp_path / "reports")
    res1 = eng.sync_and_export(messages_override=[personal, h1_ruby, h1_oppo, h1_bounty, h1_spam])
    assert res1["status"] == "completed"
    assert res1["events_parsed"] == 4
    assert res1["new_events_ingested"] == 4
    assert res1["quarantined_excluded"] == 1  # Spam excluded from GRPO export!
    assert res1["trajectories_exported"] == 3
    assert res1["total_bounty_usd"] == 1500.0
    assert res1["outcome_counts"]["informative"] == 2
    assert res1["outcome_counts"]["bounty_awarded"] == 1
    assert res1["failure_tag_counts"]["parser_lenience_or_no_sink"] == 1
    assert res1["failure_tag_counts"]["maintainer_invited_github_pr"] == 1
    assert res1["failure_tag_counts"]["hardware_evidence_missing"] == 1
    assert res1["dream_rsi_weight_adjustments"]["parser_lenience_weight"] < 1.0
    assert res1["dream_rsi_weight_adjustments"]["static_kernel_weight"] < 1.0
    assert res1["dream_rsi_weight_adjustments"]["verified_runtime_boost"] > 1.0

    # Personal email address, raw body prose, AND private program names must NOT leak into exported .art.jsonl!
    art_txt = Path(res1["art_jsonl_path"]).read_text(encoding="utf-8")
    assert "personal_user@myprivate.org" not in art_txt
    assert "mame closed your report" not in art_txt
    assert "Common Codes" not in art_txt
    assert '"nda_local_only": true' in art_txt
    assert '"contains_raw_email_text": false' in art_txt

    # Hard NDA Airlock: remote/cloud RL backend MUST refuse uploading `nda_local_only=True` datasets!
    with pytest.raises(PermissionError):
        OpenPipeArtBridge().run_training(
            res1["art_jsonl_path"],
            remote_backend_url="https://art.example.test",
            offline=True,
            resources_override={"total_ram_gb": 8.0, "free_ram_gb": 2.0, "free_vram_gb": 0.0, "cpu_count": 4, "free_disk_gb": 20.0},
        )

    # #4246037 precedent: proxy-rejected malformed response + public upstream GitHub issue duplicate
    h1_nethttp = _make_gmail_msg(
        "m_4246037",
        sender="HackerOne <no-reply@hackerone.com>",
        subject="[Ruby] Report #4246037 closed as Duplicate",
        body=(
            "Closed as duplicate of public upstream issue ruby/net-http#378. "
            "Additionally, real proxies (nginx / HAProxy) already reject the malformed response bytes."
        ),
    )
    res_4246037 = eng.sync_and_export(messages_override=[h1_nethttp])
    assert res_4246037["failure_tag_counts"]["proxy_rejects_malformed_response"] >= 1
    assert res_4246037["failure_tag_counts"]["public_upstream_github_issue_duplicate"] >= 1

    # Gate 5 client-side HTTP response framing quirk without proxy-forwarding proof
    from engine.parser_sink_gate import ParserSpecVsSinkGate, VERDICT_DOWNSTREAM_MITIGATED, VERDICT_SPEC_NO_SINK

    ps_unverified = ParserSpecVsSinkGate.evaluate(
        {
            "title": "Net::HTTP client-side HTTP response framing quirk",
            "file_path": "lib/net/http/response.rb",
            "description": "Malformed chunked response parsing edge case in Net::HTTP.",
        }
    )
    assert ps_unverified.verdict == VERDICT_SPEC_NO_SINK
    assert ps_unverified.recommended_route == "GITHUB_HARDENING_PR"

    ps_proxy_rej = ParserSpecVsSinkGate.evaluate(
        {
            "title": "Net::HTTP malformed response bytes",
            "file_path": "lib/net/http/response.rb",
            "proxy_rejects_malformed_response": True,
        }
    )
    assert ps_proxy_rej.verdict == VERDICT_DOWNSTREAM_MITIGATED

    # Incremental second run with same messages must deduplicate (0 new events)
    res2 = eng.sync_and_export(messages_override=[h1_ruby, h1_oppo, h1_bounty])
    assert res2["new_events_ingested"] == 0

    priors = load_live_gmail_rl_priors(tmp_path / "reports")
    assert priors["available"] is True
    assert priors["total_events_ingested"] == 5

    # 3. Verify live Gmail CLI wrapper ALWAYS invokes strictly read-only `gmail readonly read` with shell=False
    captured_call: dict = {}

    def _fake_run(argv, **kwargs):
        captured_call["argv"] = list(argv)
        captured_call["shell"] = kwargs.get("shell")
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([h1_ruby]), stderr="")

    with mock.patch("engine.gmail_h1_rl_ingester.find_gmail_cli_executable", return_value="gmail.cmd"), mock.patch(
        "engine.gmail_h1_rl_ingester.subprocess.run", side_effect=_fake_run
    ):
        msgs, err = fetch_hackerone_emails_via_gmail_cli(query="from:hackerone.com", max_messages=10)
    assert err is None
    assert len(msgs) == 1
    assert captured_call["shell"] is False
    assert captured_call["argv"][1:3] == ["readonly", "read"]
    assert "--json" in captured_call["argv"]


def test_lean4_art_invariants_catalog_cli_and_mcp_wiring(tmp_path: Path) -> None:
    import rfc_hunt_swarm
    from mcp_server import TerminatorMCPServer

    # 1. Portable Lean 4 machine-check of ArtRewardInvariants.lean (5 theorems, zero sorry)
    lean_bin = find_lean4_binary()
    if lean_bin:
        lean_file = Path(__file__).resolve().parent.parent / "formal" / "lean4" / "ArtRewardInvariants.lean"
        src = lean_file.read_text(encoding="utf-8")
        assert re.search(r"(?m)^\s*sorry\b", src) is None
        assert len(re.findall(r"(?m)^\s*theorem\s+", src)) == 5
        proc = subprocess.run(
            [str(lean_bin), str(lean_file)],
            capture_output=True,
            text=True,
            shell=False,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"Lean 4 failed: {proc.stderr or proc.stdout}"

    # 2. ToolProvisioner registers openpipe_art (opt-in, required_for_core=False)
    spec_map = {s.tool_id: s for s in TOOL_CATALOG}
    assert "openpipe_art" in spec_map
    assert spec_map["openpipe_art"].required_for_core is False
    st = ToolProvisioner().check_tool_status("openpipe_art")
    assert st.tool_id == "openpipe_art"

    # 3. CLI parser accepts OpenPipe ART & Gmail RL flags
    parser = rfc_hunt_swarm.build_swarm_parser()
    parsed = parser.parse_args(
        [
            "--art-log-trajectories",
            "--art-sync-gmail",
            "--art-gmail-max",
            "25",
            "--art-train",
            "--art-backend-url",
            "https://art.example.test",
        ]
    )
    assert parsed.art_log_trajectories is True
    assert parsed.art_sync_gmail is True
    assert parsed.art_gmail_max == 25
    assert parsed.art_train is True
    assert parsed.art_backend_url == "https://art.example.test"

    # 4. MCP server exposes and executes art_rl_status, export_art_trajectories, art_sync_gmail_hackerone_rl
    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_art.db")) as srv:
        names = {t["name"] for t in srv._get_tool_definitions()}
        assert {"art_rl_status", "export_art_trajectories", "art_sync_gmail_hackerone_rl"}.issubset(names)

        st_res = srv._execute_tool("art_rl_status", {"probe_endpoints": False})
        assert st_res["bridge_ready"] is True
        assert "training_tier" in st_res

        gm_res = srv._execute_tool("art_sync_gmail_hackerone_rl", {"offline": True})
        assert gm_res["status"] == "skipped_offline"

        with pytest.raises(PermissionError):
            srv._execute_tool("art_sync_gmail_hackerone_rl", {"shell": True})
