"""
Unit & regression tests for fail-closed `--clone` repository cloner
(`engine/repo_cloner.py`) and unified CLI / `hunt.py` / `scripts/autonomous_hunt.py` wiring.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess

import pytest

from engine.cli_cmd_scanners import build_autonomous_hunt_argv
from engine.cli_parser import build_swarm_parser
from engine.repo_cloner import (
    AUTO_UNLOCKED_SENTINEL,
    clone_or_update_repo,
    parse_clone_spec,
    split_clone_specs,
)
import hunt
from scripts.autonomous_hunt import build_parser as build_ah_parser, execute_hunt_cycle


def test_parse_clone_spec_valid_forms() -> None:
    s1 = parse_clone_spec("https://github.com/circlefin/evm-cpn-contracts")
    assert s1.host == "github.com"
    assert s1.slug == "circlefin/evm-cpn-contracts"
    assert s1.https_url == "https://github.com/circlefin/evm-cpn-contracts.git"
    assert s1.cache_dir_name == "circlefin__evm-cpn-contracts"
    assert s1.program_handle == "generic"

    s2 = parse_clone_spec("circle-bbp=circlefin/evm-cpn-contracts.git")
    assert s2.program_handle == "circle-bbp"
    assert s2.slug == "circlefin/evm-cpn-contracts"

    s3 = parse_clone_spec("https://gitlab.com/my-org/my_repo.git")
    assert s3.host == "gitlab.com"
    assert s3.cache_dir_name == "gitlab.com__my-org__my_repo"

    s4 = parse_clone_spec("https://bitbucket.org/team1/app1")
    assert s4.host == "bitbucket.org"
    assert s4.slug == "team1/app1"


@pytest.mark.parametrize(
    "bad_target",
    [
        "http://github.com/org/repo",
        "file:///etc/passwd",
        "ssh://git@github.com/org/repo.git",
        "git@github.com:org/repo.git",
        "ext::sh -c id",
        "--upload-pack=calc.exe",
        "-u/tmp/evil",
        "https://user:pass@github.com/org/repo",
        "https://evil.example.com/org/repo",
        "https://github.com/org/repo?foo=bar",
        "https://github.com/org/repo#frag",
        "../org/repo",
        "org/repo\\evil",
        "org/repo\nwhoami",
    ],
)
def test_parse_clone_spec_rejects_unsafe_inputs(bad_target: str) -> None:
    with pytest.raises((PermissionError, ValueError)):
        parse_clone_spec(bad_target)


def test_clone_or_update_repo_dry_run_offline_and_local_git_roundtrip(tmp_path: Path) -> None:
    cache_root = tmp_path / "cache"
    spec = parse_clone_spec("circle-bbp=circlefin/demo-repo")

    # 1. Dry-run performs zero writes
    dry_res = clone_or_update_repo(spec, cache_root, dry_run=True)
    assert dry_res.status == "dry_run_planned"
    assert dry_res.dry_run is True
    assert not cache_root.exists()

    # 2. Offline uncached fails closed cleanly
    off_fail = clone_or_update_repo(spec, cache_root, offline=True)
    assert off_fail.status == "failed"
    assert "RFCHUNT_OFFLINE" in off_fail.error

    # 3. Create a local source git repo and exercise real shallow clone + update + offline cache hit
    origin_repo = tmp_path / "origin_repo"
    origin_repo.mkdir()
    win_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "RFCHunt Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "RFCHunt Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "init", str(origin_repo)], check=True, capture_output=True, creationflags=win_flags, env=git_env)
    (origin_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(origin_repo), "add", "app.py"], check=True, capture_output=True, creationflags=win_flags, env=git_env)
    subprocess.run(["git", "-C", str(origin_repo), "commit", "-m", "init"], check=True, capture_output=True, creationflags=win_flags, env=git_env)

    res_clone = clone_or_update_repo(spec, cache_root, offline=False, clone_url_override=str(origin_repo))
    assert res_clone.status == "cloned"
    cloned_p = Path(res_clone.local_path)
    assert (cloned_p / "app.py").read_text(encoding="utf-8") == "x = 1\n"

    # Push a new commit into origin_repo and verify update pulls it
    (origin_repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(origin_repo), "add", "app.py"], check=True, capture_output=True, creationflags=win_flags, env=git_env)
    subprocess.run(["git", "-C", str(origin_repo), "commit", "-m", "v2"], check=True, capture_output=True, creationflags=win_flags, env=git_env)

    res_upd = clone_or_update_repo(spec, cache_root, offline=False, clone_url_override=str(origin_repo))
    assert res_upd.status == "updated"
    assert (cloned_p / "app.py").read_text(encoding="utf-8") == "x = 2\n"

    # Offline hit uses existing cached clone cleanly
    res_off = clone_or_update_repo(spec, cache_root, offline=True)
    assert res_off.status == "cached_offline"
    assert res_off.local_path == str(cloned_p)

    # Windows MAX_PATH protection helper returns `-c core.longpaths=true` on Windows
    from engine.repo_cloner import _git_longpath_args

    lp = _git_longpath_args()
    if os.name == "nt":
        assert lp == ["-c", "core.longpaths=true"]
    else:
        assert lp == []


def test_cli_clone_flag_parsing_forwarding_and_autohunt_dry_run(tmp_path: Path) -> None:
    parser = build_swarm_parser()

    # 1. Bare `--clone` during `--hunt` activates `--clone-unlocked`
    ns_bare = parser.parse_args(["--hunt", "--clone", "--dry-run"])
    unlk, expl = split_clone_specs(ns_bare.clone_specs)
    assert unlk is True and expl == []
    assert AUTO_UNLOCKED_SENTINEL in ns_bare.clone_specs
    hunt_argv_bare = build_autonomous_hunt_argv(ns_bare)
    assert "--clone-unlocked" in hunt_argv_bare

    # 2. Explicit `--clone <url>` forwards cleanly through `--hunt` -> `hunt.py` -> `autonomous_hunt.py`
    ns_url = parser.parse_args(
        ["--hunt", "--clone", "https://github.com/circlefin/evm-cpn-contracts", "--once", "--dry-run"]
    )
    hunt_argv_url = build_autonomous_hunt_argv(ns_url)
    assert "--clone" in hunt_argv_url and "https://github.com/circlefin/evm-cpn-contracts" in hunt_argv_url
    ns_hunt = hunt.build_parser().parse_args(hunt_argv_url)
    fwd_argv = hunt.build_hunt_argv(ns_hunt)
    assert "--clone" in fwd_argv and "https://github.com/circlefin/evm-cpn-contracts" in fwd_argv

    # 3. `--all --ensemble --clone <slug>` parses cleanly
    ns_all = parser.parse_args(["--all", "--ensemble", "--clone", "circlefin/evm-cpn-contracts", "--dry-run"])
    unlk2, expl2 = split_clone_specs(ns_all.clone_specs)
    assert unlk2 is False and expl2 == ["circlefin/evm-cpn-contracts"]

    # 4. Dry-run `execute_hunt_cycle` with `--clone` plans shallow clone with zero side effects
    ah_parser = build_ah_parser()
    out_dir = tmp_path / "ah_clone_dry"
    res = execute_hunt_cycle(
        ah_parser.parse_args(
            [
                "--clone",
                "circlefin/evm-cpn-contracts",
                "--out",
                str(out_dir),
                "--dry-run",
                "--no-browser-hunt",
                "--no-llm",
                "--skip-freshness",
                "--skip-lean",
                "--skip-qa-drafts",
                "--skip-check-drafts",
                "--skip-email-sync",
                "--skip-ml-ranking",
                "--skip-har-hunt",
                "--allow-blocked",
            ]
        ),
        cycle_num=1,
    )
    clone_steps = [s for s in res["steps"] if str(s.get("label") or "").startswith("stage2_clone:")]
    assert len(clone_steps) == 1
    assert clone_steps[0]["status"] == "dry_run_planned"
    assert not out_dir.exists()
