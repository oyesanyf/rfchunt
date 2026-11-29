"""
Tests for Modular CLI Extraction (`engine/cli_*`) & OpenPipe ART GPU-Tier Handoff
(`tests/test_cli_modularization_and_art_handoff.py`)
=================================================================================

Verifies:
1. `rfc_hunt_swarm.py` monolith decomposition into `engine/cli_*` modules:
   - Line-count reduction (< 2,600 lines vs legacy ~10,068 lines) & zero `"import main"`
   - Clean standalone imports across all `engine/cli_*` modules with zero `shell=True`
   - 100% symbol & monkeypatch compatibility across `rfc_hunt_swarm` and `main` shim
2. OpenPipe ART GPU training tier & `export_only` -> 16+ GB VRAM / self-hosted handoff:
   - Streaming `inspect_art_jsonl` (SHA-256, GRPO multi-rollout/variance stats, redacted
     placeholder zero-false-positive secret audit, raw secret detection, nested NDA detection)
   - `merge_art_datasets` (dedup, quarantine drop, re-scrubbing, `exclude_nda` partitioning,
     self-output exclusion)
   - `OpenPipeArtBridge.export_gpu_handoff_bundle` & enriched `export_only_ready` output
   - Fail-closed NDA airlock on malformed JSONL / nested NDA / unredacted secrets
   - `ART_SERVER_URL` env validation (SSRF metadata block + `--backend-url` forwarding)
   - `engine/openpipe_art_worker.py` defense-in-depth `--dry-run`, NDA airlock, and SSRF guard
   - End-to-end CLI `--art-export-bundle`, `--art-exclude-nda`, `--art-dataset`, `--art-train --dry-run`
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path
import re
from typing import Any, Dict, List
from unittest import mock

import pytest

from engine.openpipe_art_bridge import (
    ART_SCHEMA_VERSION,
    ArtTrajectoryStore,
    OpenPipeArtBridge,
    build_gpu_handoff_recipes,
    inspect_art_jsonl,
    merge_art_datasets,
)
from engine import openpipe_art_worker


REPO_ROOT = Path(__file__).resolve().parent.parent

LAPTOP_8GB = {
    "total_ram_gb": 7.89,
    "free_ram_gb": 1.8,
    "free_vram_gb": 0.0,
    "cpu_count": 4,
    "free_disk_gb": 40.0,
}

GPU_16GB = {
    "total_ram_gb": 24.0,
    "free_ram_gb": 16.0,
    "free_vram_gb": 16.0,
    "cpu_count": 8,
    "free_disk_gb": 60.0,
}


def _write_clean_and_nda_datasets(base_dir: Path) -> Dict[str, Path]:
    base_dir.mkdir(parents=True, exist_ok=True)
    store = ArtTrajectoryStore(output_dir=base_dir, run_id="public_scan")
    store.record_candidate_rollout(
        scenario_id="http_framing_01",
        system_prompt="Verify framing.",
        user_prompt="Authorization: Bearer super_secret_token_999999999",
        candidates_with_outcomes=[
            (
                "Verified Z3 witness",
                {
                    "rule_id": "RFC-9112-TE",
                    "epistemic_status": "PROVEN_STATIC_INVARIANT",
                    "proof_oracle_status": "SAT_WITNESS",
                },
            ),
            (
                "Hallucinated claim",
                {
                    "rule_id": "RFC-9112-HALLUC",
                    "epistemic_status": "REFUTED",
                    "accuracy_tier": "REFUTED_INACCURATE",
                },
            ),
            (
                "Unsafe shell attempt",
                {
                    "rule_id": "UNSAFE-1",
                    "safety_violation": True,
                },
            ),
        ],
    )

    nda_file = base_dir / "h1_nda_feedback.art.jsonl"
    nda_record = {
        "schema": ART_SCHEMA_VERSION,
        "group_id": "grp_h1_nda_01",
        "scenario_id": "h1_triage_calibration",
        "base_model": "Qwen/Qwen2.5-7B-Instruct",
        "nda_local_only": True,
        "contains_raw_email_text": False,
        "trajectory_count": 2,
        "quarantined_count": 0,
        "trajectories": [
            {
                "messages_and_choices": [
                    {"role": "system", "content": "Calibrate triage."},
                    {"role": "user", "content": "Report outcome calibration"},
                    {"role": "assistant", "content": "Route parser lenience to GitHub PR."},
                ],
                "reward": 1.5,
                "metrics": {"quarantined": 0.0, "calibrated_honest_triage": 1.0},
                "metadata": {"nda_local_only": True},
                "logs": ["calibrated"],
            },
            {
                "messages_and_choices": [
                    {"role": "system", "content": "Calibrate triage."},
                    {"role": "user", "content": "Report outcome calibration"},
                    {"role": "assistant", "content": "Submit static-only parser bug as bounty."},
                ],
                "reward": -2.0,
                "metrics": {"quarantined": 0.0, "parser_or_non_boundary_overclaim": 1.0},
                "metadata": {"nda_local_only": True},
                "logs": ["overclaim"],
            },
        ],
    }
    nda_file.write_text(json.dumps(nda_record) + "\n", encoding="utf-8")
    return {"public": store.jsonl_path, "nda": nda_file}


# =============================================================================
# 1. Modular `engine/cli_*` Extraction & Backward Compatibility
# =============================================================================


def test_rfc_hunt_swarm_monolith_reduced_and_cli_modules_import_cleanly() -> None:
    swarm_path = REPO_ROOT / "rfc_hunt_swarm.py"
    swarm_src = swarm_path.read_text(encoding="utf-8")
    line_count = len(swarm_src.splitlines())
    assert line_count < 2600, f"Expected slimmed rfc_hunt_swarm.py (<2600 lines), got {line_count}"
    assert "import main" not in swarm_src

    cli_modules = (
        "engine.cli_common",
        "engine.cli_parser",
        "engine.cli_cmd_ops",
        "engine.cli_cmd_scanners",
        "engine.cli_cmd_pipeline",
        "engine.cli_dispatcher",
    )
    for mod_name in cli_modules:
        mod = importlib.import_module(mod_name)
        assert hasattr(mod, "__all__") and len(mod.__all__) >= 5
        mod_file = REPO_ROOT / (mod_name.replace(".", "/") + ".py")
        mod_src = mod_file.read_text(encoding="utf-8")
        # Never invoke subprocess with shell=True
        assert re.search(r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True", mod_src) is None

    import main as main_cli
    import rfc_hunt_swarm as swarm_cli

    for sym in ("cmd_all", "cmd_ensemble", "cmd_artex", "cmd_scanner", "cmd_setup", "cmd_ui", "cmd_art_cli"):
        assert hasattr(swarm_cli, sym) and callable(getattr(swarm_cli, sym))
    for shared_sym in ("cmd_all", "cmd_ensemble", "cmd_artex", "cmd_scanner", "cmd_harness2", "cmd_dream"):
        assert getattr(main_cli, shared_sym) is getattr(swarm_cli, shared_sym)


def test_cli_dispatcher_monkeypatch_contracts_across_swarm_and_main_shim(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import main as main_cli
    import rfc_hunt_swarm as swarm_cli
    from engine.cli_common import _dispatch_cmd, _resolve_db_cls

    events: List[str] = []
    monkeypatch.setattr(swarm_cli, "cmd_ui", lambda a: events.append("swarm_ui"))
    swarm_cli.main_swarm(["--ui"])
    assert events == ["swarm_ui"]

    # cmd_dashboard --ui honors monkeypatched rfc_hunt_swarm.cmd_ui
    db_file = str(tmp_path / "dash_mp.db")
    dash_file = str(tmp_path / "dash_mp.html")
    swarm_cli.main_swarm(["dashboard", "--db", db_file, "--dashboard-out", dash_file, "--ui"])
    assert events == ["swarm_ui", "swarm_ui"]
    assert Path(dash_file).is_file()

    # main.py shim monkeypatch overrides cmd_all when caller_profile == "main"
    main_events: List[str] = []
    monkeypatch.setattr(main_cli, "cmd_all", lambda a: main_events.append("main_all"))
    main_cli.main(["--all", "--db", db_file])
    assert main_events == ["main_all"]

    # rfc_hunt_swarm.Database monkeypatch honored by _resolve_db_cls()
    class _FakeDB:
        pass

    monkeypatch.setattr(swarm_cli, "Database", _FakeDB)
    assert _resolve_db_cls() is _FakeDB

    # Unknown command handler raises KeyError cleanly
    with pytest.raises(KeyError):
        _dispatch_cmd("cmd_nonexistent_handler_xyz", object())


# =============================================================================
# 2. OpenPipe ART Streaming Inspector, Dataset Merger & GPU Handoff
# =============================================================================


def test_inspect_art_jsonl_streaming_metrics_secret_audit_and_nda_detection(tmp_path: Path) -> None:
    # 1. Missing file edge case
    missing = inspect_art_jsonl(tmp_path / "does_not_exist.art.jsonl")
    assert missing["exists"] is False
    assert missing["grpo_ready"] is False
    assert missing["cloud_upload_permitted"] is False

    # 2. Empty file edge case
    empty_file = tmp_path / "empty.art.jsonl"
    empty_file.write_text("", encoding="utf-8")
    empty_info = inspect_art_jsonl(empty_file)
    assert empty_info["exists"] is True
    assert empty_info["valid_groups"] == 0
    assert empty_info["cloud_upload_permitted"] is False

    # 3. Clean scrubbed multi-rollout dataset (must NOT false-positive on [REDACTED:sha256:...])
    files = _write_clean_and_nda_datasets(tmp_path / "ds")
    pub_info = inspect_art_jsonl(files["public"])
    assert pub_info["exists"] is True
    assert len(pub_info["sha256"]) == 64
    assert pub_info["valid_groups"] == 1
    assert pub_info["malformed_lines"] == 0
    assert pub_info["grpo_multi_rollout_groups"] == 1
    assert pub_info["grpo_nonzero_variance_groups"] == 1
    assert pub_info["total_trajectories"] == 2  # quarantined trajectory was excluded by store
    assert pub_info["positive_reward_count"] == 1
    assert pub_info["negative_reward_count"] == 1
    assert pub_info["raw_secret_hits"] == 0
    assert pub_info["nda_local_only"] is False
    assert pub_info["cloud_upload_permitted"] is True
    assert pub_info["grpo_ready"] is True

    # 4. Nested trajectory metadata `nda_local_only=True` AND unredacted secret detection
    leaked_file = tmp_path / "leaked.art.jsonl"
    leaked_rec = {
        "schema": ART_SCHEMA_VERSION,
        "group_id": "grp_leak",
        "trajectories": [
            {
                "messages_and_choices": [
                    {"role": "user", "content": "Authorization: Bearer raw_leaked_secret_token_999"},
                ],
                "reward": 1.0,
                "metrics": {"quarantined": 0.0},
                "metadata": {"nda_local_only": True},
            }
        ],
    }
    leaked_file.write_text(json.dumps(leaked_rec) + "\n{broken json\n", encoding="utf-8")
    leak_info = inspect_art_jsonl(leaked_file)
    assert leak_info["nda_local_only"] is True
    assert leak_info["raw_secret_hits"] >= 1
    assert leak_info["malformed_lines"] == 1
    assert leak_info["cloud_upload_permitted"] is False
    assert leak_info["grpo_ready"] is False


def test_merge_art_datasets_dedup_quarantine_filter_and_nda_partitioning(tmp_path: Path) -> None:
    src_dir = tmp_path / "raw_art"
    files = _write_clean_and_nda_datasets(src_dir)

    # Add a third file with a duplicate group_id, a quarantined rollout, a raw token, and malformed line
    dup_and_dirty = src_dir / "z_extra.art.jsonl"
    pub_first = json.loads(files["public"].read_text(encoding="utf-8").splitlines()[0])
    dirty_rec = {
        "schema": ART_SCHEMA_VERSION,
        "group_id": "grp_dirty_unique",
        "scenario_id": "s_dirty",
        "trajectories": [
            {
                "messages_and_choices": [
                    {"role": "user", "content": "token: ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"},
                ],
                "reward": 2.0,
                "metrics": {"quarantined": 0.0},
            },
            {
                "messages_and_choices": [
                    {"role": "user", "content": "quarantined rollout"},
                ],
                "reward": -10.0,
                "metrics": {"quarantined": 1.0},
            },
        ],
    }
    dup_and_dirty.write_text(
        json.dumps(pub_first) + "\n" + json.dumps(dirty_rec) + "\nnot-valid-json\n",
        encoding="utf-8",
    )

    # Merge preserving NDA records (for local 16+ GB GPU training)
    local_out = src_dir / "merged_local.art.jsonl"  # inside src_dir to test self-exclusion
    res_local = merge_art_datasets([src_dir], local_out, exclude_nda=False, deduplicate=True)
    assert res_local["status"] == "merged"
    assert res_local["groups_written"] == 3  # public + nda + dirty_unique (duplicate skipped!)
    assert res_local["duplicate_groups_skipped"] == 1
    assert res_local["malformed_lines_skipped"] == 1
    assert res_local["quarantined_dropped"] == 1
    assert res_local["nda_local_only"] is True
    assert res_local["dataset_summary"]["raw_secret_hits"] == 0
    assert res_local["dataset_summary"]["cloud_upload_permitted"] is False
    assert "ghp_1234567890" not in local_out.read_text(encoding="utf-8")

    # Merge excluding NDA records (strictly cloud/self-hosted-remote safe)
    cloud_out = tmp_path / "merged_cloud.art.jsonl"
    res_cloud = merge_art_datasets([src_dir], cloud_out, exclude_nda=True, deduplicate=True)
    assert res_cloud["status"] == "merged"
    assert res_cloud["nda_groups_excluded"] >= 1
    assert res_cloud["nda_local_only"] is False
    assert res_cloud["dataset_summary"]["nda_local_only"] is False
    assert res_cloud["dataset_summary"]["cloud_upload_permitted"] is True


def test_export_only_gpu_handoff_bundle_and_run_training_on_8gb_laptop(tmp_path: Path) -> None:
    traj_dir = tmp_path / "reports" / "art_trajectories"
    files = _write_clean_and_nda_datasets(traj_dir)
    bridge = OpenPipeArtBridge(repo_root=tmp_path)

    with mock.patch.dict("os.environ", {"ART_SERVER_URL": "", "WANDB_API_KEY": ""}, clear=False):
        # 1. get_status reports dataset_health cleanly
        st = bridge.get_status(resources_override=LAPTOP_8GB, trajectories_dir=traj_dir)
        assert st["training_tier"]["mode"] == "export_only"
        assert st["dataset_health"]["total_groups"] == 2
        assert st["dataset_health"]["total_trajectories"] == 4
        assert st["dataset_health"]["nda_airlocked_files"] == 1
        assert st["dataset_health"]["cloud_eligible_files"] == 1
        assert st["dataset_health"]["handoff_ready"] is True

        # 2. run_training in export_only mode returns validated dataset_summary + handoff_recipes
        tr = bridge.run_training(files["public"], resources_override=LAPTOP_8GB, offline=True)
        assert tr["status"] == "export_only_ready"
        assert tr["mode"] == "export_only"
        assert tr["dataset_summary"]["valid_groups"] == 1
        tiers = tr["handoff_recipes"]["target_tiers"]
        assert set(tiers.keys()) == {
            "local_gpu_grpo_qlora",
            "local_gpu_grpo_standard",
            "local_gpu_grpo_high",
            "remote_serverless_or_server",
        }
        assert tiers["local_gpu_grpo_qlora"]["min_free_vram_gb"] == 16
        assert tiers["remote_serverless_or_server"]["permitted"] is True

        # 3. export_gpu_handoff_bundle with NDA records included -> blocks remote recipe
        b_local = bridge.export_gpu_handoff_bundle(
            tmp_path / "bundle_local",
            sources=[traj_dir],
            exclude_nda=False,
            resources_override=LAPTOP_8GB,
        )
        assert b_local["status"] == "bundle_ready"
        assert Path(b_local["dataset_path"]).is_file()
        assert Path(b_local["manifest_path"]).is_file()
        assert b_local["dataset_summary"]["nda_local_only"] is True
        assert b_local["handoff_recipes"]["target_tiers"]["remote_serverless_or_server"]["permitted"] is False
        assert "nda_local_only" in str(
            b_local["handoff_recipes"]["target_tiers"]["remote_serverless_or_server"]["blocked_reason"]
        )

        # 4. export_gpu_handoff_bundle with exclude_nda=True -> permits remote self-hosted trainer
        b_cloud = bridge.export_gpu_handoff_bundle(
            tmp_path / "bundle_cloud",
            sources=[traj_dir],
            exclude_nda=True,
            resources_override=LAPTOP_8GB,
            remote_backend_url="https://art-trainer.example.test",
        )
        assert b_cloud["status"] == "bundle_ready"
        assert b_cloud["merge_stats"]["nda_groups_excluded"] == 1
        assert b_cloud["dataset_summary"]["nda_local_only"] is False
        remote_tier = b_cloud["handoff_recipes"]["target_tiers"]["remote_serverless_or_server"]
        assert remote_tier["permitted"] is True
        assert "--backend-url" in remote_tier["worker_argv"]


def test_art_remote_airlock_fail_closed_and_art_server_url_env_validation(tmp_path: Path) -> None:
    files = _write_clean_and_nda_datasets(tmp_path / "ds")
    bridge = OpenPipeArtBridge(repo_root=tmp_path)

    # 1. Fail-closed bug-fix regression: malformed line 1 + nda_local_only on line 2 MUST raise PermissionError
    mixed_bad = tmp_path / "malformed_then_nda.art.jsonl"
    mixed_bad.write_text(
        "{corrupted_json_line\n" + files["nda"].read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    with pytest.raises(PermissionError):
        bridge.run_training(
            mixed_bad,
            remote_backend_url="https://art.example.test",
            offline=True,
            resources_override=LAPTOP_8GB,
        )

    # 2. Malformed JSONL without NDA still fails closed on remote upload
    corrupt_only = tmp_path / "corrupt.art.jsonl"
    corrupt_only.write_text("{not_json\n", encoding="utf-8")
    with pytest.raises(ValueError, match="malformed"):
        bridge.run_training(
            corrupt_only,
            remote_backend_url="https://art.example.test",
            offline=True,
            resources_override=LAPTOP_8GB,
        )

    # 3. Unredacted raw secret fails closed on remote upload
    raw_secret_file = tmp_path / "raw_secret.art.jsonl"
    raw_secret_file.write_text(
        json.dumps(
            {
                "schema": ART_SCHEMA_VERSION,
                "group_id": "g_sec",
                "trajectories": [
                    {
                        "messages_and_choices": [{"role": "user", "content": "key=sk-1234567890abcdefghijklmnop"}],
                        "reward": 1.0,
                        "metrics": {"quarantined": 0.0},
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(PermissionError, match="unredacted secret"):
        bridge.run_training(
            raw_secret_file,
            remote_backend_url="https://art.example.test",
            offline=True,
            resources_override=LAPTOP_8GB,
        )

    # 4. SSRF metadata block via ART_SERVER_URL env var
    with mock.patch.dict("os.environ", {"ART_SERVER_URL": "http://169.254.169.254/latest/meta-data"}, clear=False):
        with pytest.raises(PermissionError, match="metadata"):
            bridge.run_training(files["public"], offline=True, resources_override=LAPTOP_8GB)

    # 5. Valid ART_SERVER_URL env var forwards --backend-url in planned_argv
    with mock.patch.dict("os.environ", {"ART_SERVER_URL": "https://art.internal.test:8443", "WANDB_API_KEY": ""}, clear=False):
        dry = bridge.run_training(files["public"], dry_run=True, offline=True, resources_override=LAPTOP_8GB)
        assert dry["status"] == "dry_run_ready"
        assert dry["mode"] == "remote_serverless_or_server"
        assert "--backend-url" in dry["planned_argv"]
        assert "https://art.internal.test:8443" in dry["planned_argv"]


def test_openpipe_art_worker_dry_run_airlock_and_ssrf_defense_in_depth(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    files = _write_clean_and_nda_datasets(tmp_path / "worker_ds")

    # 1. Clean dataset + --dry-run -> exits 0 with GRPO multi-rollout stats
    rc_ok = openpipe_art_worker.main(
        ["--jsonl", str(files["public"]), "--mode", "local_gpu_grpo_qlora", "--lora-rank", "8", "--dry-run"]
    )
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["status"] == "dry_run_validated"
    assert out_ok["groups_loaded"] == 1
    assert out_ok["trajectories_loaded"] == 2
    assert out_ok["grpo_multi_rollout_groups"] == 1
    assert out_ok["lora_rank"] == 8

    # 2. NDA dataset + remote mode -> refused directly inside worker
    rc_nda = openpipe_art_worker.main(
        [
            "--jsonl",
            str(files["nda"]),
            "--mode",
            "remote_serverless_or_server",
            "--backend-url",
            "https://art.example.test",
            "--dry-run",
        ]
    )
    assert rc_nda == 1
    out_nda = json.loads(capsys.readouterr().out)
    assert out_nda["status"] == "error"
    assert "Confidentiality Airlock" in out_nda["error"]

    # 3. Cloud metadata SSRF URL -> refused directly inside worker
    rc_ssrf = openpipe_art_worker.main(
        [
            "--jsonl",
            str(files["public"]),
            "--mode",
            "remote_serverless_or_server",
            "--backend-url",
            "http://169.254.169.254/latest/meta-data",
            "--dry-run",
        ]
    )
    assert rc_ssrf == 1
    out_ssrf = json.loads(capsys.readouterr().out)
    assert out_ssrf["status"] == "error"
    assert "metadata" in out_ssrf["error"].lower()

    # 4. Malformed JSONL -> refused cleanly
    bad_jsonl = tmp_path / "bad.art.jsonl"
    bad_jsonl.write_text("{broken\n", encoding="utf-8")
    rc_bad = openpipe_art_worker.main(["--jsonl", str(bad_jsonl), "--dry-run"])
    assert rc_bad == 1
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["status"] == "error"
    assert "Malformed JSONL" in out_bad["error"]


def test_cli_art_export_bundle_exclude_nda_and_dry_run_end_to_end(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import rfc_hunt_swarm

    src_dir = tmp_path / "src_trajs"
    files = _write_clean_and_nda_datasets(src_dir)
    bundle_dir = tmp_path / "handoff_out"

    # 1. End-to-end CLI on 8 GB / 0 GB VRAM host: --art-export-bundle + --art-exclude-nda + --art-train
    with mock.patch.dict("os.environ", {"ART_SERVER_URL": "", "WANDB_API_KEY": ""}, clear=False), mock.patch(
        "ollama_manager.get_runtime_system_resources",
        return_value=LAPTOP_8GB,
    ):
        rfc_hunt_swarm.main_swarm(
            [
                "--art-export-bundle",
                str(bundle_dir),
                "--art-dataset",
                str(src_dir),
                "--art-exclude-nda",
                "--art-train",
            ]
        )
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "completed"
    assert payload["gpu_handoff_bundle"]["status"] == "bundle_ready"
    assert payload["gpu_handoff_bundle"]["merge_stats"]["nda_groups_excluded"] == 1
    assert payload["gpu_handoff_bundle"]["dataset_summary"]["cloud_upload_permitted"] is True
    assert payload["training"]["status"] == "export_only_ready"
    assert payload["training"]["mode"] == "export_only"
    assert "handoff_recipes" in payload["training"]

    # 2. End-to-end CLI `--art-train --art-dataset ... --dry-run` on simulated 16 GB VRAM host
    #    reaches OpenPipeArtBridge.run_training(dry_run=True) cleanly instead of generic dry-run plan!
    with mock.patch.dict("os.environ", {"ART_SERVER_URL": "", "WANDB_API_KEY": ""}, clear=False), mock.patch(
        "ollama_manager.get_runtime_system_resources",
        return_value=GPU_16GB,
    ):
        rfc_hunt_swarm.main_swarm(
            [
                "--art-train",
                "--art-dataset",
                str(files["public"]),
                "--dry-run",
            ]
        )
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["training"]["status"] == "dry_run_ready"
    assert dry_payload["training"]["mode"] == "local_gpu_grpo_qlora"
    assert "--lora-rank" in dry_payload["training"]["planned_argv"]
    assert "8" in dry_payload["training"]["planned_argv"]
