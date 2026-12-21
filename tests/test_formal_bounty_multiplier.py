"""
Comprehensive Verification Suite for Formal Methods Bounty-Multiplier Upgrades 1-5
(`tests/test_formal_bounty_multiplier.py`).

Covers:
  1. Lean 4 Theorems 13-15 <-> Python 1-to-1 epistemic equivalence & oracle allowlists
  2. Upgrade 1: Formal counterexample -> typed seed -> runtime PoC auto-handoff (poe 2 -> 3)
  3. Upgrade 2: Real-code slice extraction + live offline provers (Dafny, Verus, Kani, F*, Aeneas) + fail-closed dynamic check
  4. Upgrade 3: Target-to-Tool ROI DB schema v2->v3 migration, backfill, ML selector bonus, & ladder/escalator gating
  5. Upgrade 4: Automated Formal Signal Shield (live Dafny suppression, Porter & Triage Drafter blocks, anti-stub/bounded/cheat)
  6. Upgrade 5: Formal-spec differential fuzzer (all 4 suites, offline remote block, PatchDelta pairing, MCP & CLI)
"""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from typing import Any, Dict

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@pytest.fixture(autouse=True)
def _isolate_ollama_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OLLAMA_LOCK_PATH", str(tmp_path / "ollama_test.lock"))


def _docker_image_present(image_name: str) -> bool:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False
    try:
        from engine.host_containment import silent_subprocess_run

        p_info = silent_subprocess_run([docker_bin, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=10)
        if p_info.returncode != 0:
            return False
        p_img = silent_subprocess_run([docker_bin, "image", "inspect", image_name], capture_output=True, text=True, timeout=10)
        return p_img.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


# =============================================================================
# 1. Foundation: Lean 4 Theorems 13-15 <-> Python 1-to-1 Equivalence
# =============================================================================

def test_signal_shield_theorems_13_14_exhaustive_equivalence() -> None:
    from engine.epistemic_state import (
        INDEPENDENT_ORACLE_KINDS,
        RUNTIME_PROOF_ORACLE_IDS,
        EpistemicStatus,
        evaluate_signal_shield,
    )

    for oid in (
        "formal_signal_shield",
        "formal_witness_runtime_replay",
        "formal_spec_diff_fuzzer",
        "real_code_slice_prover",
    ):
        assert oid in INDEPENDENT_ORACLE_KINDS

    assert "formal_witness_runtime_replay" in RUNTIME_PROOF_ORACLE_IDS
    assert "formal_spec_diff_fuzzer" in RUNTIME_PROOF_ORACLE_IDS
    assert "formal_signal_shield" not in RUNTIME_PROOF_ORACLE_IDS
    assert "real_code_slice_prover" not in RUNTIME_PROOF_ORACLE_IDS
    for static_id in ("lean4_kernel", "z3_smt", "kani_bmc", "cbmc_bmc"):
        assert static_id not in RUNTIME_PROOF_ORACLE_IDS

    # Exhaustive 2^5 = 32 combinations matching Theorems 13 & 14
    combos = list(itertools.product([False, True], [False, True], [False, True], [False, True], [0, 1]))
    assert len(combos) == 32
    for grounded, clean, discharged, bounded, missing in combos:
        res = evaluate_signal_shield(
            slice_grounded=grounded,
            anti_cheat_clean=clean,
            guard_discharged=discharged,
            is_bounded_only=bounded,
            missing_obligations=missing,
        )
        expected_refuted = grounded and clean and discharged and (not bounded) and (missing == 0)
        if not grounded:
            # Theorem 13: synthetic stub never refutes
            assert res == EpistemicStatus.UNRESOLVED
        if expected_refuted:
            assert res == EpistemicStatus.REFUTED
        else:
            assert res == EpistemicStatus.UNRESOLVED


def test_witness_handoff_theorem_15_exhaustive_equivalence() -> None:
    from engine.epistemic_state import EpistemicStatus, evaluate_witness_handoff

    combos = list(itertools.product([False, True], repeat=4))
    assert len(combos) == 16
    for static_ok, extracted, rt_repro, pre_ok in combos:
        res = evaluate_witness_handoff(
            static_counterexample_valid=static_ok,
            typed_witness_extracted=extracted,
            runtime_witness_reproduced=rt_repro,
            preconditions_valid=pre_ok,
        )
        if rt_repro and pre_ok:
            assert res == EpistemicStatus.PROVEN_RUNTIME
        elif static_ok and pre_ok:
            assert res == EpistemicStatus.PROVEN_STATIC_INVARIANT
        else:
            assert res == EpistemicStatus.UNRESOLVED


# =============================================================================
# 2. Upgrade 1: Counterexample -> Runtime PoC Auto-Handoff ("The Money Loop")
# =============================================================================

def test_extract_typed_witness_all_provers_and_handoff_payloads(tmp_path: Path) -> None:
    from engine.evidence_verifiers import (
        FastCheckVerifier,
        RustKaniVerifier,
        _synthesize_hypothesis_script,
    )
    from engine.formal_witness_bridge import (
        TypedCounterexampleSeed,
        build_runtime_handoff_payloads,
        extract_typed_witness,
        merge_typed_seeds,
    )
    from engine.poe_container_verifier import generate_verification_test

    # Kani concrete playback + CBMC trace
    kani_seed = extract_typed_witness(
        "kani",
        stdout="Concrete playback unit test:\nkani::concrete_playback_run(vec![65u8, 66u8, 67u8, 68u8]);\nlen=0x1000 (0x1000)",
    )
    assert "41424344" in kani_seed.byte_seeds
    assert "ABCD" in kani_seed.str_seeds
    assert 0x1000 in kani_seed.int_seeds

    # Dafny Boogie state assignments
    dafny_seed = extract_typed_witness(
        "dafny",
        stdout='State 0:\nx = -1\nrole = "guest"\nisAdmin = false\npath = "../etc/passwd"\nlen = 2147483648\n',
    )
    assert -1 in dafny_seed.int_seeds
    assert 2147483648 in dafny_seed.int_seeds
    assert dafny_seed.role_seeds
    assert "../etc/passwd" in dafny_seed.url_seeds

    # Verus JSON + expand-errors
    verus_seed = extract_typed_witness(
        "verus",
        stdout='{"counterexample": {"offset": 4096, "tenant": "tenant-a"}}',
    )
    assert 4096 in verus_seed.int_seeds
    assert verus_seed.role_seeds

    # F* / Z3 SMT model + raw_witness
    z3_seed = extract_typed_witness(
        "fstar",
        stdout=(
            '(define-fun idx () Int (- 7))\n'
            '(define-fun redirect_url () String "https://evil.example/cb")\n'
            '(define-fun flags () (_ BitVec 16) #x00ff)\n'
        ),
        raw_witness={
            "raw_http": "POST /admin HTTP/1.1\r\nHost: target.local\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "jwt": {"alg": "none", "sub": "admin"},
        },
    )
    assert -7 in z3_seed.int_seeds
    assert 255 in z3_seed.int_seeds
    assert "https://evil.example/cb" in z3_seed.url_seeds
    assert z3_seed.http_raw_seeds
    assert z3_seed.jwt_seeds

    # Lean 4 / Rocq / Isabelle
    lean_seed = extract_typed_witness("lean4", stdout="witness=1337\nx := 99\n")
    assert 1337 in lean_seed.int_seeds and 99 in lean_seed.int_seeds

    merged = merge_typed_seeds([kani_seed, dafny_seed, verus_seed, z3_seed, lean_seed])
    roundtrip = TypedCounterexampleSeed.from_dict(merged.to_dict())
    assert roundtrip.witness_hash == merged.witness_hash
    assert roundtrip.has_any_seed()

    handoff = build_runtime_handoff_payloads(merged, {"url": "https://api.example.test", "function_name": "check_auth"})
    assert handoff["container_vectors"]
    assert any(str(ex).startswith("@example(") for ex in handoff["hypothesis_examples"])
    assert handoff["fast_check_examples"]
    assert "#[test]" in handoff["rust_test_code"]
    assert handoff["har_replay_requests"]

    # Hypothesis, FastCheck, ContainerPOEVerifier, RustKaniVerifier integration
    py_file = tmp_path / "auth.py"
    py_file.write_text("def check_auth(role, path):\n    return True\n", encoding="utf-8")
    finding = {
        "file_path": "auth.py",
        "function_name": "check_auth",
        "cwe": "CWE-863",
        "title": "Authz bypass",
        "formal_seed_inputs": merged.to_dict(),
    }
    hyp_script, _ = _synthesize_hypothesis_script(finding, py_file)
    assert "@example(" in hyp_script
    assert "from hypothesis import example" in hyp_script

    fc_harness = FastCheckVerifier.synthesize_harness(finding, tmp_path / "auth.ts")
    assert "examples:" in fc_harness

    _mode, container_script, gen_meta = generate_verification_test(finding, repo_path=tmp_path)
    assert gen_meta["formal_seed_used"] is True
    assert gen_meta["formal_witness_hash"] == merged.witness_hash
    assert "FORMAL_SEED_VECTORS" in container_script

    rust_playback = RustKaniVerifier.synthesize_cargo_playback_test(kani_seed, {"function_name": "parse_frame"})
    assert "#[test]" in rust_playback and "parse_frame" in rust_playback


def test_end_to_end_formal_counterexample_promotes_poe_2_to_3(tmp_path: Path) -> None:
    from engine.epistemic_state import EpistemicStatus
    from engine.fast_poe_escalator import escalate_candidates_fast

    vuln_py = tmp_path / "path_handler.py"
    vuln_py.write_text(
        "import os\n\n"
        "def resolve_user_file(base_dir: str, user_path: str) -> str:\n"
        "    return os.path.join(base_dir, user_path)\n",
        encoding="utf-8",
    )

    candidate: Dict[str, Any] = {
        "finding_id": "E2E-HANDOFF-1",
        "rule_id": "SEM-PATH-TRAVERSAL",
        "title": "Path traversal via unguarded os.path.join",
        "cwe": "CWE-22",
        "severity": "HIGH",
        "file_path": "path_handler.py",
        "file": "path_handler.py",
        "line": 4,
        "function_name": "resolve_user_file",
        "formal_prover": "dafny",
        "poe_level": 2,
        "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
    }

    def mock_formal_counterexample(prover_id: str, finding: Dict[str, Any], **kw: Any) -> Dict[str, Any]:
        return {
            "tool": prover_id,
            "status": "static_counterexample",
            "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            "independent_oracle_id": "dafny_boogie_smt",
            "counterexample": {
                "user_path": "../secret_canary.txt",
                "typed_seed": {
                    "source_prover": "dafny",
                    "str_seeds": ["../secret_canary.txt"],
                    "url_seeds": ["../secret_canary.txt"],
                    "param_map": {"user_path": "../secret_canary.txt"},
                },
            },
            "evidence": "Dafny counterexample: user_path = '../secret_canary.txt'",
        }

    report = escalate_candidates_fast(
        [candidate],
        repo_path=tmp_path,
        enable_proof_oracle=False,
        enable_formal_provers=True,
        formal_prover_fn=mock_formal_counterexample,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=True,
        enable_evidence_ladder=False,
    )

    assert report.promoted_runtime_count >= 1
    assert candidate["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert int(candidate["poe_level"]) >= 3
    assert candidate.get("independent_oracle_id") == "formal_witness_runtime_replay"
    assert "formal_witness_runtime_replay" in (candidate.get("independent_oracles") or [])
    handoff_proof = candidate.get("formal_handoff_proof") or {}
    assert handoff_proof.get("source_prover") == "dafny"
    assert handoff_proof.get("witness_hash")
    assert handoff_proof.get("runtime_executor") == "BehavioralSandboxReproducer"


# =============================================================================
# 3. Upgrade 2: Real-Code Slice Extraction & LIVE Offline Provers (--network=none)
# =============================================================================

def test_live_dafny_on_real_vulnerable_python_slice(tmp_path: Path) -> None:
    dafny_exe = REPO_ROOT / "tools" / "dafny" / "dafny.exe"
    if not dafny_exe.is_file():
        pytest.skip("tools/dafny/dafny.exe not present")

    from engine.epistemic_state import EpistemicStatus
    from engine.formal_prover_suite import extract_and_verify_real_slice

    py_src = tmp_path / "alloc_calc.py"
    py_src.write_text(
        "def alloc_size(req: int, header: int) -> int:\n"
        "    total = req + header\n"
        "    return total\n",
        encoding="utf-8",
    )

    res = extract_and_verify_real_slice(
        {
            "file": "alloc_calc.py",
            "line": 2,
            "title": "Negative integer overflow in alloc_size",
            "bug_class": "arithmetic_overflow",
        },
        repo_root=tmp_path,
        prover="dafny",
    )
    assert res.slice_grounded is True
    assert len(res.slice_sha256) == 64
    assert res.slice_lines == [1, 3]
    assert res.status == "static_counterexample"
    assert res.epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert "typed_seed" in res.counterexample


def test_live_verus_on_real_vulnerable_rust_slice(tmp_path: Path) -> None:
    verus_exe = REPO_ROOT / "tools" / "verus" / "verus.exe"
    if not verus_exe.is_file():
        pytest.skip("tools/verus/verus.exe not present")

    from engine.epistemic_state import EpistemicStatus
    from engine.formal_prover_suite import extract_and_verify_real_slice

    rs_src = tmp_path / "lib.rs"
    rs_src.write_text(
        "pub fn sub_len(a: u32, b: u32) -> u32 {\n"
        "    a - b\n"
        "}\n",
        encoding="utf-8",
    )

    res = extract_and_verify_real_slice(
        {
            "file": "lib.rs",
            "line": 2,
            "title": "Integer underflow in sub_len",
            "bug_class": "arithmetic_overflow",
        },
        repo_root=tmp_path,
        prover="verus",
    )
    assert res.slice_grounded is True
    assert len(res.slice_sha256) == 64
    assert res.status == "static_counterexample"
    assert res.epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert "typed_seed" in res.counterexample


def test_live_kani_docker_network_none_on_real_rust_slice(tmp_path: Path) -> None:
    if not _docker_image_present("rfchunt-kani:latest"):
        pytest.skip("Docker daemon or rfchunt-kani:latest image unavailable")

    from engine.epistemic_state import EpistemicStatus
    from engine.evidence_verifiers import RustKaniVerifier
    from engine.host_containment import silent_subprocess_run
    from engine.real_code_slice_extractor import build_rust_kani_harness, extract_code_slice

    crate_dir = tmp_path / "kani_crate"
    src_dir = crate_dir / "src"
    src_dir.mkdir(parents=True)

    rs_file = src_dir / "lib.rs"
    rs_file.write_text(
        "pub fn unsafe_add(x: u8) -> u8 {\n"
        "    x + 1\n"
        "}\n",
        encoding="utf-8",
    )
    slice_art = extract_code_slice({"file": "src/lib.rs", "line": 2, "title": "integer overflow"}, repo_root=crate_dir)
    assert slice_art.slice_grounded is True
    harness_art = build_rust_kani_harness(slice_art, {"title": "integer overflow"})
    assert "#[kani::proof]" in harness_art.prover_source
    assert "pub fn unsafe_add" in harness_art.prover_source

    (crate_dir / "Cargo.toml").write_text(
        '[package]\nname = "rfchunt_kani_live"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    rs_file.write_text(harness_art.prover_source, encoding="utf-8")

    res = RustKaniVerifier.verify(
        {"title": "Rust integer overflow", "function_name": "unsafe_add", "proof_source": harness_art.prover_source},
        repo_path=crate_dir,
        unwind=4,
        resources={"docker_daemon": True, "available_ram_gb": 16.0, "free_ram_gb": 16.0, "free_vram_mb": 0.0},
        subprocess_runner=silent_subprocess_run,
    )
    assert res.status == "static_counterexample"
    assert res.epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert "typed_seed" in res.counterexample


def test_live_fstar_docker_network_none_on_real_c_slice(tmp_path: Path) -> None:
    if not _docker_image_present("fstarlang/fstar:latest"):
        pytest.skip("Docker daemon or fstarlang/fstar:latest image unavailable")

    from engine.formal_prover_suite import FStarHaclVerifier
    from engine.host_containment import silent_subprocess_run
    from engine.real_code_slice_extractor import extract_code_slice, transpile_c_crypto_to_fstar

    c_file = tmp_path / "parser.c"
    c_file.write_text(
        "uint32_t chacha20_tlv_len(uint32_t hdr_len) {\n"
        "    return hdr_len;\n"
        "}\n",
        encoding="utf-8",
    )
    slice_art = extract_code_slice({"file": "parser.c", "line": 2, "title": "crypto buffer bounds"}, repo_root=tmp_path)
    assert slice_art.slice_grounded is True
    fstar_art = transpile_c_crypto_to_fstar(slice_art, {"title": "crypto buffer bounds"})
    assert fstar_art.slice_grounded is True
    assert "module RFCHuntSlice" in fstar_art.prover_source

    res = FStarHaclVerifier.verify(
        {"title": "C crypto bounds", "file": "parser.c", "proof_source": fstar_art.prover_source},
        repo_path=tmp_path,
        subprocess_runner=silent_subprocess_run,
    )
    assert res.tool == "fstar_hacl"
    assert res.status == "refuted_explicit_guard"


def test_aeneas_workspace_and_fail_closed_dynamic_slice(tmp_path: Path) -> None:
    from engine.epistemic_state import EpistemicStatus
    from engine.formal_prover_suite import extract_and_verify_real_slice
    from engine.real_code_slice_extractor import (
        build_rust_aeneas_workspace,
        extract_code_slice,
        transpile_slice_to_dafny,
    )

    rs_file = tmp_path / "clamp.rs"
    rs_file.write_text("fn clamp(x: u32, cap: u32) -> u32 {\n    if x <= cap { x } else { cap }\n}\n", encoding="utf-8")
    rs_art = extract_code_slice({"file": "clamp.rs", "line": 2}, repo_root=tmp_path)
    ws = build_rust_aeneas_workspace(rs_art, {"title": "bounds"}, tmp_path / "aeneas_ws")
    assert ws["slice_grounded"] is True
    cargo_txt = Path(ws["cargo_toml"]).read_text(encoding="utf-8")
    assert "[dependencies]" in cargo_txt
    assert "pub fn clamp" in Path(ws["lib_rs"]).read_text(encoding="utf-8")
    assert Path(ws["lean_appendix"]).is_file()

    # Dynamic Python construct must fail closed without fabricating a stub
    dyn_py = tmp_path / "dynamic_eval.py"
    dyn_py.write_text(
        "import requests\n\n"
        "def fetch_and_eval(url: str):\n"
        "    data = requests.get(url).text\n"
        "    return eval(data)\n",
        encoding="utf-8",
    )
    dyn_art = extract_code_slice({"file": "dynamic_eval.py", "line": 4}, repo_root=tmp_path)
    assert dyn_art.slice_grounded is True
    dfy_art = transpile_slice_to_dafny(dyn_art, {"title": "dynamic eval"})
    assert dfy_art.slice_grounded is False
    assert dfy_art.transpilation_status == "untranslatable_dynamic_construct"
    assert dfy_art.prover_source == ""

    res_fail = extract_and_verify_real_slice(
        {"file": "dynamic_eval.py", "line": 4, "title": "dynamic eval"},
        repo_root=tmp_path,
        prover="dafny",
        allow_synthetic_template=False,
    )
    assert res_fail.slice_grounded is False
    assert res_fail.epistemic_status == EpistemicStatus.UNRESOLVED.value


# =============================================================================
# 4. Upgrade 3: Target-to-Tool ROI Routing & Schema v2->v3 Migration
# =============================================================================

def test_program_eligibility_schema_v2_to_v3_migration_and_ml_selector(tmp_path: Path) -> None:
    from engine.evidence_verifiers import plan_language_verification_ladder
    from engine.fast_poe_escalator import escalate_candidates_fast
    from engine.ml_program_selector import rank_hackerone_programs
    from engine.program_eligibility_db import _SCHEMA_V2_COLUMNS, ProgramEligibilityDB, ProgramEligibilityRecord

    db_path = tmp_path / "elig_v2.db"
    # Create legacy Schema v2 table (v1 base + _SCHEMA_V2_COLUMNS, WITHOUT _SCHEMA_V3_COLUMNS)
    conn = sqlite3.connect(str(db_path))
    v2_cols_ddl = ", ".join(f"{col} {ddl}" for col, ddl in _SCHEMA_V2_COLUMNS)
    conn.execute(
        f"""
        CREATE TABLE program_eligibility (
            handle TEXT PRIMARY KEY,
            platform TEXT NOT NULL DEFAULT 'hackerone',
            status TEXT NOT NULL,
            signal_required REAL,
            bounty_min_usd INTEGER,
            bounty_max_usd INTEGER,
            submit_url TEXT NOT NULL DEFAULT '',
            scope_summary TEXT NOT NULL DEFAULT '',
            last_checked_utc TEXT NOT NULL,
            next_recheck_utc TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            {v2_cols_ddl}
        )
        """
    )
    conn.execute(
        "INSERT INTO program_eligibility (handle, platform, status, scope_summary, in_scope_repos_json, offers_bounties, last_checked_utc, next_recheck_utc) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "cloudflare-rust",
            "hackerone",
            "UNLOCKED",
            "Rust edge proxy and wasmtime",
            '["https://github.com/cloudflare/pingora"]',
            1,
            "2026-01-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
        ),
    )
    conn.execute(
        "INSERT INTO program_eligibility (handle, platform, status, scope_summary, offers_bounties, last_checked_utc, next_recheck_utc) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "plain-crud-corp",
            "hackerone",
            "UNLOCKED",
            "Simple marketing website and CRUD blog",
            1,
            "2026-01-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
        ),
    )
    conn.commit()
    conn.close()

    # Open with ProgramEligibilityDB -> triggers Schema v2 -> v3 idempotent migration
    db = ProgramEligibilityDB(db_path=db_path)
    cols = {r[1] for r in sqlite3.connect(str(db_path)).execute("PRAGMA table_info(program_eligibility)").fetchall()}
    for c in ("formal_roi_profile", "formal_roi_score", "formal_languages_json", "preferred_provers_json"):
        assert c in cols

    backfill_rep = db.refresh_formal_roi_profiles()
    assert backfill_rep["updated"] >= 2

    # Insert additional targets covering all 5 profiles + blocked program
    db.upsert(
        "anthropic-sandbox",
        "UNLOCKED",
        scope_summary="sandbox-runtime isolation",
        in_scope_repos=["https://github.com/anthropic/sandbox-runtime"],
        offers_bounties=True,
    )
    db.upsert(
        "immunefi-vault",
        "UNLOCKED",
        platform="immunefi",
        scope_summary="Zero-knowledge proof smart contract",
        offers_bounties=True,
    )
    db.upsert(
        "ping-oidc",
        "UNLOCKED",
        scope_summary="OIDC / OAuth2 / JWT / SAML authentication server",
        offers_bounties=True,
    )
    db.upsert(
        "acme-rbac",
        "UNLOCKED",
        scope_summary="Multi-tenant RBAC and billing ledger authorization",
        offers_bounties=True,
    )
    db.upsert(
        "vllm-inference",
        "UNLOCKED",
        scope_summary="vLLM tensor quantization and FP16 numerical inference",
        offers_bounties=True,
    )
    db.upsert(
        "blocked-crypto",
        "BLOCKED_SIGNAL",
        platform="immunefi",
        scope_summary="Zero-knowledge cryptography",
        roe_automated_prohibited=True,
    )

    assert db.get("cloudflare-rust").formal_roi_profile == "rust_core"
    assert db.get("anthropic-sandbox").formal_roi_profile == "rust_core"
    assert db.get("immunefi-vault").formal_roi_profile == "crypto_zk"
    assert db.get("ping-oidc").formal_roi_profile == "crypto_zk"
    assert db.get("acme-rbac").formal_roi_profile == "protocol_auth"
    assert db.get("vllm-inference").formal_roi_profile == "ml_numeric"
    plain = db.get("plain-crud-corp")
    assert plain.formal_roi_profile == "web_crud"
    assert plain.preferred_provers == ()

    # ML Program Selector applies bounded ROI bonus to eligible only (blocked stays blocked)
    sel = rank_hackerone_programs(eligibility_db=db, capacity=10, include_deferred=True)
    ranked_rows = sel.get("ranked_programs") or sel.get("ranked") or sel.get("selected_portfolio") or []
    ranked_handles = [p["handle"] for p in ranked_rows]
    assert "blocked-crypto" not in ranked_handles
    for p in ranked_rows:
        assert "formal_roi_profile" in p
        assert "preferred_provers" in p
        if p["formal_roi_profile"] in ("rust_core", "crypto_zk"):
            assert p["formal_roi_bonus"] > 0.0
        elif p["formal_roi_profile"] == "web_crud":
            assert p["formal_roi_bonus"] == 0.0

    # Ladder + Escalator non-limiting ROI prioritization (no tools left behind)
    crud_ladder = plan_language_verification_ladder(
        {"language": "rust", "title": "Simple CRUD endpoint", "formal_roi_profile": "web_crud"}
    )
    assert crud_ladder["recommended_tools"][0] == "miri"
    for heavy in ("kani", "verus", "aeneas_charon"):
        assert heavy in crud_ladder["recommended_tools"], f"web_crud must never drop {heavy}"
    assert "verus" in crud_ladder["formal_provers"] and "aeneas_charon" in crud_ladder["formal_provers"]

    rust_core_ladder = plan_language_verification_ladder(
        {"language": "rust", "title": "Wasmtime sandbox boundary", "formal_roi_profile": "rust_core"}
    )
    assert "kani" in rust_core_ladder["recommended_tools"] and "verus" in rust_core_ladder["recommended_tools"]

    esc_calls: list[str] = []

    def _mock_prover(prover_id: str, finding: Dict[str, Any], **kw: Any) -> Dict[str, Any]:
        esc_calls.append(prover_id)
        return {"tool": prover_id, "status": "unconfirmed_not_reproduced", "epistemic_status": "UNRESOLVED"}

    esc_cands = [
        {
            "finding_id": "CRUD-NO-SKIP-1",
            "rule_id": "CRUD-XSS",
            "title": "Simple CRUD handler",
            "language": "rust",
            "file_path": "crud.rs",
            "severity": "HIGH",
            "formal_roi_profile": "web_crud",
        }
    ]
    escalate_candidates_fast(
        esc_cands,
        enable_proof_oracle=False,
        enable_formal_provers=True,
        formal_prover_fn=_mock_prover,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=False,
        enable_evidence_ladder=False,
    )
    assert not esc_cands[0].get("formal_prover_skipped_web_crud")
    assert len(esc_calls) >= 1, "web_crud must still invoke formal provers (no tools left behind)"


# =============================================================================
# 5. Upgrade 4: Automated Signal Shield (Live Dafny + Porter/Drafter + Anti-Cheat)
# =============================================================================

def test_signal_shield_live_dafny_suppression_and_draft_gates(tmp_path: Path) -> None:
    dafny_exe = REPO_ROOT / "tools" / "dafny" / "dafny.exe"
    if not dafny_exe.is_file():
        pytest.skip("tools/dafny/dafny.exe not present")

    from engine.epistemic_state import EpistemicStatus
    from engine.formal_signal_shield import evaluate_finding_signal_shield
    from engine.hackerone_porter import HackerOnePorter
    from engine.local_triage_drafter import generate_local_triage_drafts

    # Real airtight guarded Python function
    safe_py = tmp_path / "safe_auth.py"
    safe_py.write_text(
        "def check_access(role: str, is_admin: bool) -> bool:\n"
        '    if role == "admin" and is_admin:\n'
        "        return True\n"
        "    return False\n",
        encoding="utf-8",
    )

    finding: Dict[str, Any] = {
        "finding_id": "SHIELD-LIVE-1",
        "rule_id": "AUTHZ-RBAC-CHECK",
        "title": "Potential RBAC authorization bypass in check_access",
        "severity": "HIGH",
        "cwe": "CWE-863",
        "bug_class": "authz_access_control",
        "file": "safe_auth.py",
        "file_path": "safe_auth.py",
        "line": 2,
        "function_name": "check_access",
        "prover": "dafny",
        "disposition": "CONFIRMED",
        "engines": ["semgrep", "codeql"],
        "confidence": 0.92,
    }

    verdict = evaluate_finding_signal_shield(finding, repo_root=tmp_path, run_live_prover=True)
    assert verdict.suppressed is True
    assert verdict.epistemic_status == EpistemicStatus.REFUTED.value
    assert verdict.slice_grounded is True
    assert verdict.anti_cheat_clean is True
    assert verdict.is_bounded_only is False
    assert verdict.guard_discharged is True
    assert verdict.missing_obligations == 0
    assert verdict.proof_digest

    suppressed_finding = dict(finding)
    suppressed_finding.update(
        {
            "formal_signal_shield_refuted": True,
            "formal_signal_shield": verdict.to_dict(),
            "epistemic_status": EpistemicStatus.REFUTED.value,
            "independent_oracle_id": "formal_signal_shield",
            "ticket_state": "informative_prevented",
            "false_positive": True,
        }
    )

    # 1. HackerOnePorter gate
    porter = HackerOnePorter(output_dir=tmp_path / "h1_out")
    port_res = porter.port_findings(
        [suppressed_finding],
        program_handle="test-program",
        dry_run=True,
        _skip_pre_hunt_rl_sync=True,
    )
    assert port_res["eligible_drafts_count"] == 0
    assert port_res["signal_shield_suppressed_count"] >= 1
    assert any(
        isinstance(rj, dict) and rj.get("reason") == "informative_prevented_formal_signal_shield"
        for rj in (port_res.get("rejected") or [])
    )

    # 2. Local Triage Drafter gate
    scan_out = tmp_path / "scan_out"
    scan_out.mkdir()
    (scan_out / "findings.json").write_text(json.dumps({"findings": [suppressed_finding]}), encoding="utf-8")
    drafts_dir = tmp_path / "local_drafts"
    triage_res = generate_local_triage_drafts(
        scan_out,
        local_drafts_dir=drafts_dir,
        program="test-program",
        repo_name="safe_repo",
        target_dir=tmp_path,
        require_taint_and_runtime_poc=False,
    )
    assert triage_res["created_count"] == 0
    assert triage_res["informative_prevented_count"] >= 1
    assert triage_res["signal_shield_suppressed_count"] >= 1


def test_signal_shield_blocks_stubs_bounded_only_and_anticheat() -> None:
    from engine.epistemic_state import EpistemicStatus
    from engine.formal_signal_shield import evaluate_finding_signal_shield

    base_finding = {"finding_id": "SS-GUARD-1", "title": "Candidate bug"}

    # Theorem 13: Synthetic stub (`slice_grounded=False`) NEVER refutes
    v_stub = evaluate_finding_signal_shield(
        base_finding,
        formal_result={
            "prover": "dafny",
            "status": "refuted_explicit_guard",
            "epistemic_status": EpistemicStatus.REFUTED.value,
            "slice_grounded": False,
            "proof_source": "method stub() ensures true {}",
        },
        run_live_prover=False,
    )
    assert v_stub.suppressed is False
    assert v_stub.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert v_stub.reason == "blocked_ungrounded_or_synthetic_stub"

    # Theorem 14: Bounded-only BMC pass (`kani` / `cbmc`) NEVER refutes
    v_bounded = evaluate_finding_signal_shield(
        base_finding,
        formal_result={
            "prover": "kani",
            "status": "refuted_explicit_guard",
            "epistemic_status": EpistemicStatus.REFUTED.value,
            "slice_grounded": True,
            "slice_sha256": "a" * 64,
            "is_bounded_only": True,
            "proof_source": "fn real_fn(x: u32) { assert!(x == x); }",
        },
        run_live_prover=False,
    )
    assert v_bounded.suppressed is False
    assert v_bounded.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert v_bounded.reason == "blocked_bounded_only_verification"

    # Anti-Cheat: `assume false` / `sorry` / `admit` blocked
    for prover, cheat_src in (
        ("dafny", "method m() ensures false { assume false; }"),
        ("lean4", "theorem t : False := by sorry"),
        ("verus", "proof fn p() ensures false { admit(); }"),
    ):
        v_cheat = evaluate_finding_signal_shield(
            base_finding,
            formal_result={
                "prover": prover,
                "status": "refuted_explicit_guard",
                "epistemic_status": EpistemicStatus.REFUTED.value,
                "slice_grounded": True,
                "slice_sha256": "b" * 64,
                "proof_source": cheat_src,
            },
            run_live_prover=False,
        )
        assert v_cheat.suppressed is False
        assert v_cheat.epistemic_status == EpistemicStatus.UNRESOLVED.value
        assert v_cheat.reason == "blocked_anticheat_violation"


# =============================================================================
# 6. Upgrade 5: Differential Fuzzer + PatchDelta + Draft Rendering + MCP/CLI
# =============================================================================

def test_formal_diff_fuzzer_all_4_suites_patch_delta_and_remote_block(tmp_path: Path) -> None:
    from engine.formal_diff_fuzzer import (
        SUITE_CRYPTO_HACL,
        SUITE_JWT_OIDC,
        SUITE_PATH_URI,
        SUITE_RFC9112,
        pair_with_patch_delta_reproducer,
        run_formal_diff_fuzzer,
        strict_rfc9112_verdict,
    )

    # Vulnerable targets across all 4 suites
    def vuln_http(raw: bytes) -> Dict[str, Any]:
        return {"status": 200, "accepted": True}

    def vuln_jwt(tok: str) -> Dict[str, Any]:
        return {"valid": True, "sub": "admin"}

    def vuln_crypto(case: Dict[str, Any]) -> Dict[str, Any]:
        return {"valid": True, "accepted": True}

    def vuln_path(root: str, user_path: str) -> str:
        return os.path.join(root, user_path)

    rep_vuln = run_formal_diff_fuzzer(
        "vuln_suite",
        suite="all",
        target_parsers={
            SUITE_RFC9112: vuln_http,
            SUITE_JWT_OIDC: vuln_jwt,
            SUITE_CRYPTO_HACL: vuln_crypto,
            SUITE_PATH_URI: vuln_path,
        },
        allowed_root=str(tmp_path),
    )
    assert rep_vuln.status == "completed"
    suites_found = {d.suite for d in rep_vuln.discrepancies}
    assert suites_found == {SUITE_RFC9112, SUITE_JWT_OIDC, SUITE_CRYPTO_HACL, SUITE_PATH_URI}
    for d in rep_vuln.discrepancies:
        assert d.epistemic_status == "PROVEN_RUNTIME"
        assert d.poe_level == 3
        assert d.independent_oracle_id == "formal_spec_diff_fuzzer"

    # RFC-compliant parsers emit 0 discrepancies
    def safe_http(raw: bytes) -> Dict[str, Any]:
        if strict_rfc9112_verdict(raw).startswith("reject"):
            raise ValueError("Invalid RFC 9112 request")
        return {"status": 200}

    def safe_jwt(tok: str) -> Dict[str, Any]:
        raise ValueError("Invalid JWT")

    def safe_crypto(case: Dict[str, Any]) -> Dict[str, Any]:
        raise ValueError("Invalid crypto input")

    def safe_path(root: str, user_path: str) -> str:
        raise ValueError("Blocked path")

    rep_safe = run_formal_diff_fuzzer(
        "safe_suite",
        suite="all",
        target_parsers={
            SUITE_RFC9112: safe_http,
            SUITE_JWT_OIDC: safe_jwt,
            SUITE_CRYPTO_HACL: safe_crypto,
            SUITE_PATH_URI: safe_path,
        },
    )
    assert rep_safe.discrepancies == []

    # Remote unauthorized URL fails closed with zero network traffic
    rep_remote = run_formal_diff_fuzzer("https://example.com", authorized=False)
    assert rep_remote.status == "blocked_unauthorized_remote"
    assert rep_remote.discrepancies == []

    # PatchDeltaReproducerVerifier pairing without mutating original source file
    vuln_file = tmp_path / "path_mod.py"
    orig_code = "import os\ndef resolve_path(root, user_path):\n    return os.path.join(root, user_path)\n"
    vuln_file.write_text(orig_code, encoding="utf-8")
    path_rep = run_formal_diff_fuzzer(vuln_file, suite=SUITE_PATH_URI, allowed_root=str(tmp_path))
    assert path_rep.discrepancies
    certified = pair_with_patch_delta_reproducer(
        path_rep.discrepancies[0],
        target_file=vuln_file,
        allowed_root=str(tmp_path),
    )
    assert certified.patch_delta_certified is True
    assert vuln_file.read_text(encoding="utf-8") == orig_code


def test_porter_and_drafter_render_formal_evidence_and_mcp_cli(tmp_path: Path) -> None:
    from bugbounty_mcp_server import bb_formal_diff_fuzzer, bb_formal_signal_shield
    from engine.epistemic_state import EpistemicStatus
    from engine.hackerone_porter import HackerOnePorter
    from engine.local_triage_drafter import generate_local_triage_drafts
    from engine.program_eligibility_db import ProgramEligibilityDB
    from mcp_server import run_formal_diff_fuzzer as mcp_diff_fuzz, run_formal_signal_shield as mcp_signal_shield
    from revenue_cli import run_revenue_cli

    target_src = tmp_path / "src" / "router.py"
    target_src.parent.mkdir(parents=True)
    target_src.write_text(
        "import os\n"
        "from flask import request\n\n"
        "def resolve_path(base_dir, user_path=None):\n"
        '    raw_path = user_path if user_path is not None else request.args.get("path", "")\n'
        "    return os.path.join(base_dir, raw_path)\n",
        encoding="utf-8",
    )

    proven_finding: Dict[str, Any] = {
        "finding_id": "FORMAL-DRAFT-1",
        "rule_id": "PATH-TRAVERSAL-FORMAL",
        "title": "Unguarded path traversal confirmed by Dafny + Runtime Replay",
        "severity": "HIGH",
        "cwe": "CWE-22",
        "file": "src/router.py",
        "file_path": "src/router.py",
        "line": 6,
        "function_name": "resolve_path",
        "taint_source": 'request.args.get("path")',
        "sink_expression": "os.path.join(base_dir, raw_path)",
        "taint_slice": {
            "source": 'request.args.get("path")',
            "mechanism": "path_traversal",
            "sink": "os.path.join(base_dir, raw_path)",
        },
        "snippet": "return os.path.join(base_dir, raw_path)",
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "poe_level": 3,
        "poc_verified_runtime": True,
        "runtime_poe_verified": True,
        "has_independent_runtime_oracle": True,
        "verification_backend": "local_isolated_sandbox",
        "verification_mode": "local_isolated_sandbox",
        "verified": True,
        "reproduced": True,
        "independent_oracles": ["formal_witness_runtime_replay", "formal_spec_diff_fuzzer"],
        "independent_oracle_id": "formal_witness_runtime_replay",
        "disposition": "CONFIRMED",
        "engines": ["semgrep", "codeql"],
        "confidence": 0.96,
        "evidence": "3/3 runtime replay reproduced path escape in src/router.py:6",
        "poc_output": "Path escape reproduced via resolve_path('/srv/public', '../etc/passwd') -> /etc/passwd",
        "poc_transcript": "HTTP GET /download?path=../etc/passwd -> os.path.join('/srv/public', '../etc/passwd') escaped sandbox root",
        "formal_handoff_proof": {
            "source_prover": "dafny",
            "spec_origin": "path_uri_normalization",
            "witness_hash": "deadbeef" * 8,
            "runtime_executor": "BehavioralSandboxReproducer",
            "runtime_confirmed": True,
        },
        "patch_delta_certified": True,
    }

    # HackerOnePorter renders Formal Verification & Runtime Reproduction Evidence
    porter = HackerOnePorter(output_dir=tmp_path / "h1_out")
    p_res = porter.port_findings(
        [proven_finding],
        program_handle="test-program",
        dry_run=True,
        repo_path=tmp_path,
        _skip_pre_hunt_rl_sync=True,
    )
    assert p_res["eligible_drafts_count"] == 1
    draft_md = p_res["drafts"][0]["vulnerability_information"]
    assert "Formal Verification & Runtime Reproduction Evidence" in draft_md
    assert "deadbeef" in draft_md

    # LocalTriageDrafter renders Formal Proof & Runtime Handoff Evidence
    out_dir = tmp_path / "triage_out"
    out_dir.mkdir()
    (out_dir / "ready.json").write_text(json.dumps({"findings": [proven_finding]}), encoding="utf-8")
    l_res = generate_local_triage_drafts(
        out_dir,
        local_drafts_dir=tmp_path / "local_drafts",
        program="test-program",
        repo_name="router_repo",
        target_dir=tmp_path,
        require_taint_and_runtime_poc=False,
    )
    assert l_res["created_count"] == 1
    md_text = Path(l_res["created_drafts"][0]["markdown_path"]).read_text(encoding="utf-8")
    assert "Formal Proof & Runtime Handoff Evidence" in md_text
    assert "deadbeef" in md_text

    # MCP Tools (mcp_server + bugbounty_mcp_server)
    diff_target = tmp_path / "src" / "path_helper.py"
    diff_target.write_text(
        "import os\ndef resolve_path(base_dir, user_path):\n    return os.path.join(base_dir, user_path)\n",
        encoding="utf-8",
    )
    mcp_diff_out = json.loads(mcp_diff_fuzz(str(diff_target), suite="path_uri_normalization", verify_patch_delta=False))
    assert mcp_diff_out["status"] == "completed"
    assert len(mcp_diff_out["discrepancies"]) >= 1

    stub_json = json.dumps([{"finding_id": "STUB1", "formal_signal_shield_result": {"prover": "dafny", "status": "refuted_explicit_guard", "slice_grounded": False}}])
    mcp_shield_out = json.loads(mcp_signal_shield(stub_json, run_live_prover=False))
    assert mcp_shield_out["signal_shield_checked"] == 1
    assert mcp_shield_out["signal_shield_suppressed_fp"] == 0
    assert mcp_shield_out["signal_shield_blocked_stub_attempt"] == 1

    bb_diff_out = json.loads(bb_formal_diff_fuzzer(str(diff_target), suite="path_uri_normalization"))
    assert bb_diff_out["status"] == "completed"
    assert len(bb_diff_out["discrepancies"]) >= 1
    bb_shield_out = json.loads(bb_formal_signal_shield(stub_json, run_live_prover=False))
    assert bb_shield_out["signal_shield_checked"] == 1
    assert bb_shield_out["signal_shield_suppressed_fp"] == 0

    # CLI commands (`formal-diff-fuzz`, `formal-signal-shield`, `formal-roi-tag --refresh`)
    findings_json_file = tmp_path / "findings_cli.json"
    findings_json_file.write_text(stub_json, encoding="utf-8")
    cli_db = tmp_path / "cli_elig.db"
    ProgramEligibilityDB(db_path=cli_db)

    assert run_revenue_cli(["formal-diff-fuzz", "--target", str(diff_target), "--suite", "path_uri_normalization"]) == 0
    assert run_revenue_cli(["formal-signal-shield", "--findings", str(findings_json_file), "--no-live-prover"]) == 0
    assert run_revenue_cli(["formal-roi-tag", "--db-path", str(cli_db), "--refresh"]) == 0


# =============================================================================
# 7. Non-Limitation Boost Guarantees (Zero Caps / Zero Skips / Zero Timeouts)
# =============================================================================

def test_non_limitation_no_seed_truncation_and_node_preserves_default_probes(tmp_path: Path) -> None:
    from engine.evidence_verifiers import FastCheckVerifier, _synthesize_hypothesis_script
    from engine.fast_poe_escalator import _build_node_behavioral_harness, _build_python_behavioral_harness
    from engine.formal_witness_bridge import TypedCounterexampleSeed, build_runtime_handoff_payloads
    from engine.poe_container_verifier import generate_verification_test

    many_ints = list(range(100, 118))  # 18 > old cap 6/8
    many_strs = [f"/secret/path_{i}" for i in range(18)]  # 18 > old cap 4/6/8
    many_bytes = [f"{i:02x}ab" for i in range(1, 15)]  # 14 > old cap 4
    many_roles = [{"role": f"role_{i}"} for i in range(10)]  # 10 > old cap 4/6
    seed = TypedCounterexampleSeed(
        source_prover="dafny",
        int_seeds=many_ints,
        str_seeds=many_strs,
        byte_seeds=many_bytes,
        role_seeds=many_roles,
    )
    handoff = build_runtime_handoff_payloads(seed, {"function_name": "check_bounds"})
    assert "concrete_bytes_13" in handoff["rust_test_code"]
    assert "concrete_int_17" in handoff["rust_test_code"]
    assert "concrete_str_17" in handoff["rust_test_code"]
    assert f"@example({many_ints[-1]!r})" in handoff["hypothesis_examples"]
    assert f"@example({many_strs[-1]!r})" in handoff["hypothesis_examples"]

    py_f = tmp_path / "m.py"
    py_f.write_text("def check_bounds(role, path):\n    return True\n", encoding="utf-8")
    finding = {
        "file_path": "m.py",
        "function_name": "check_bounds",
        "cwe": "CWE-22",
        "title": "Path traversal",
        "formal_seed_inputs": seed.to_dict(),
    }
    hyp_script, _ = _synthesize_hypothesis_script(finding, py_f)
    assert "/secret/path_17" in hyp_script
    assert str(many_ints[-1]) in hyp_script

    fc_harness = FastCheckVerifier.synthesize_harness(finding, tmp_path / "m.ts")
    assert "role_9" in fc_harness and "/secret/path_17" in fc_harness

    _mode, container_script, _meta = generate_verification_test(finding, repo_path=tmp_path)
    assert "/secret/path_17" in container_script and "role_9" in container_script

    py_behav = _build_python_behavioral_harness(
        family="multi_sink_taint_phi",
        target_rel="m.py",
        func_hint="check_bounds",
        line_num=1,
        rule_id="TEST",
        seed_payloads=handoff | {"str_seeds": many_strs, "url_seeds": [], "role_seeds": many_roles, "jwt_seeds": []},
    )
    assert "/secret/path_17" in py_behav and "role_9" in py_behav

    # Node behavioral harness must iterate over ALL formal seeds AND retain default probes
    node_behav = _build_node_behavioral_harness()
    assert "...formalUrlSeeds, ...formalStrSeeds, 'https://allowed.example.com.evil.test/cb'" in node_behav
    assert "...formalStrSeeds, '../secret_canary.txt'" in node_behav
    assert "...formalRoleSeeds" in node_behav


def test_non_limitation_long_function_slice_native_formal_files_and_dialect_safety(tmp_path: Path) -> None:
    from engine.formal_prover_suite import extract_and_verify_real_slice
    from engine.real_code_slice_extractor import build_grounded_prover_artifact, extract_code_slice

    # 1. Functions longer than 60 lines must NOT be chopped by default (`max_lines=None`)
    long_py = tmp_path / "long_fn.py"
    body = "\n".join([f"    x = x + {i}" for i in range(1, 80)])
    long_py.write_text(f"def big_calc(x: int) -> int:\n{body}\n    return x\n", encoding="utf-8")
    sl = extract_code_slice({"file": "long_fn.py", "line": 40}, repo_root=tmp_path)
    assert sl.slice_grounded is True
    assert sl.start_line == 1 and sl.end_line == 81
    assert "return x" in sl.code

    # 2. Native formal proof files (.lean, .dfy, .fst, .v, .thy) must be grounded natively
    lean_file = tmp_path / "Spec.lean"
    lean_file.write_text("theorem id_nat (n : Nat) : n = n := rfl\n", encoding="utf-8")
    lean_art = build_grounded_prover_artifact({"file": "Spec.lean", "line": 1}, repo_root=tmp_path)
    assert lean_art.slice_grounded is True
    assert lean_art.prover_target == "lean4_ecosystem"
    assert "theorem id_nat" in lean_art.prover_source

    # 3. Never feed Dafny-lowered code into Lean4 on mismatched prover request
    py_small = tmp_path / "small.py"
    py_small.write_text("def add_pos(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    captured_cmds: list[list[str]] = []

    def _fake_runner(cmd, **kw):
        captured_cmds.append([str(c) for c in cmd])
        return subprocess.CompletedProcess(cmd, 0, stdout="0 errors", stderr="")

    res = extract_and_verify_real_slice(
        {"file": "small.py", "line": 2, "bug_class": "arithmetic_overflow"},
        repo_root=tmp_path,
        prover="lean4_ecosystem",
        subprocess_runner=_fake_runner,
    )
    assert res.tool == "dafny", "Grounded Dafny slice must invoke Dafny rather than feeding Dafny syntax to Lean 4"


def test_non_limitation_unbounded_escalator_diff_fuzzer_discovery_and_z3_zero_timeout(tmp_path: Path) -> None:
    from engine.fast_poe_escalator import escalate_candidates_fast
    from engine.formal_diff_fuzzer import SUITE_JWT_OIDC, SUITE_PATH_URI, _discover_repo_targets, run_formal_diff_fuzzer
    from engine.program_eligibility_db import FORMAL_ROI_PROFILES
    from engine.proof_oracle_suite import ProofOracleSuite

    # 1. Zero skip_heavy_provers across all ROI profiles
    for prof_name, spec in FORMAL_ROI_PROFILES.items():
        assert spec["skip_heavy_provers"] is False, f"{prof_name} must never skip heavy provers"

    # 2. ProofOracleSuite defaults to zero step timeout
    assert ProofOracleSuite.DEFAULT_TIMEOUT_MS is None

    # 3. escalate_candidates_fast evaluates ALL qualifying candidates when max_candidates=None (> old cap 6)
    seen_ids: list[str] = []
    cands = [
        {
            "finding_id": f"UNBOUNDED-{i}",
            "rule_id": f"R-{i}",
            "title": f"Authz bug #{i}",
            "severity": "HIGH",
            "language": "python",
            "file_path": f"mod_{i}.py",
        }
        for i in range(10)
    ]

    def _rec_prover(prover_id: str, finding: Dict[str, Any], **kw: Any) -> Dict[str, Any]:
        seen_ids.append(str(finding.get("finding_id")))
        return {"tool": prover_id, "status": "unconfirmed_not_reproduced", "epistemic_status": "UNRESOLVED"}

    rep = escalate_candidates_fast(
        cands,
        enable_proof_oracle=False,
        enable_formal_provers=True,
        formal_prover_fn=_rec_prover,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=False,
        enable_evidence_ladder=False,
    )
    assert rep.evaluated_count == 10
    assert len(seen_ids) == 10

    # 4. formal_diff_fuzzer discovers non-prefix helpers AND class staticmethods
    mod_file = tmp_path / "auth_and_paths.py"
    mod_file.write_text(
        "import os\n"
        "def custom_verify_jwt(tok):\n"
        "    return {'valid': True, 'sub': 'admin'}\n\n"
        "class PathRouter:\n"
        "    @staticmethod\n"
        "    def resolve_path(root, user_path):\n"
        "        return os.path.join(root, user_path)\n",
        encoding="utf-8",
    )
    discovered = _discover_repo_targets(tmp_path, [SUITE_JWT_OIDC, SUITE_PATH_URI])
    syms = {sym for _, sym, _ in discovered}
    assert "custom_verify_jwt" in syms
    assert "PathRouter.resolve_path" in syms
    rep_diff = run_formal_diff_fuzzer(tmp_path, suite="all", allowed_root=str(tmp_path))
    assert rep_diff.status == "completed"
    found_syms = {d.target_symbol for d in rep_diff.discrepancies}
    assert "custom_verify_jwt" in found_syms
    assert "PathRouter.resolve_path" in found_syms


def test_vacuous_proof_obligations_never_falsely_refute_real_vulnerabilities(tmp_path: Path) -> None:
    """Lean 4 Theorems 12 & 14: vacuous proofs (0 non-trivial ensures/asserts) must never refute real bugs."""
    from engine.epistemic_state import EpistemicStatus
    from engine.formal_prover_suite import extract_and_verify_real_slice
    from engine.formal_signal_shield import evaluate_finding_signal_shield
    from engine.real_code_slice_extractor import build_grounded_prover_artifact

    vuln_py = tmp_path / "sqli.py"
    vuln_py.write_text("def handle(x):\n    return x\n", encoding="utf-8")
    finding = {
        "finding_id": "SQLI-VACUOUS-1",
        "file": "sqli.py",
        "line": 1,
        "cwe": "CWE-89",
        "title": "SQL injection in handle()",
        "language": "python",
    }

    art = build_grounded_prover_artifact(finding, repo_root=tmp_path)
    assert art.slice_grounded is True
    assert art.missing_obligations >= 1

    # Even if Dafny exits 0 ("0 errors") on a vacuous method with no ensures/assert,
    # extract_and_verify_real_slice must downgrade it to UNRESOLVED, never REFUTED.
    def _ok_dafny(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, stdout="Dafny program verifier finished with 1 verified, 0 errors", stderr="")

    res = extract_and_verify_real_slice(
        finding,
        repo_root=tmp_path,
        prover="dafny",
        subprocess_runner=_ok_dafny,
    )
    assert res.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert res.status != "refuted_explicit_guard"
    assert int(res.provenance.get("missing_obligations") or 0) >= 1

    # Signal Shield must also independently block vacuous proofs even if a caller
    # passes a fabricated refuted_explicit_guard result without missing_obligations set.
    verdict = evaluate_finding_signal_shield(
        finding,
        formal_result={
            "prover": "dafny",
            "status": "refuted_explicit_guard",
            "epistemic_status": EpistemicStatus.REFUTED.value,
            "slice_grounded": True,
            "slice_sha256": art.slice_sha256,
            "proof_source": "method handle(x: int) returns (res: int) { res := x; }",
        },
        run_live_prover=False,
    )
    assert verdict.suppressed is False
    assert verdict.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert verdict.missing_obligations >= 1


def test_c_fstar_untranslated_and_narrowing_never_falsely_refute(tmp_path: Path) -> None:
    """Real C/C++ overflow or multi-statement bodies must never be falsely refuted by F* tautologies."""
    from engine.epistemic_state import EpistemicStatus
    from engine.formal_prover_suite import extract_and_verify_real_slice
    from engine.formal_signal_shield import evaluate_finding_signal_shield

    def _fake_fstar_ok(cmd, **kw):
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="Verified module: RFCHuntSlice\nAll verification conditions discharged successfully",
            stderr="",
        )

    c_narrow = tmp_path / "narrow_ovf.c"
    c_narrow.write_text("int add_overflow(unsigned int a, unsigned int b) {\n    return a + b;\n}\n", encoding="utf-8")
    f_narrow = {"finding_id": "C-OVF-NARROW", "file": "narrow_ovf.c", "line": 2, "cwe": "CWE-190", "title": "Integer overflow", "language": "c"}
    res_n = extract_and_verify_real_slice(f_narrow, repo_root=tmp_path, prover="fstar_hacl", subprocess_runner=_fake_fstar_ok)
    assert res_n.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert int(res_n.provenance.get("missing_obligations") or 0) >= 1
    v_n = evaluate_finding_signal_shield(f_narrow, formal_result=res_n.to_dict(), run_live_prover=False)
    assert v_n.suppressed is False and v_n.epistemic_status == EpistemicStatus.UNRESOLVED.value

    c_multi = tmp_path / "complex.c"
    c_multi.write_text(
        "uint32_t copy_len(uint32_t a, uint32_t b) {\n"
        "    uint32_t n = a + b;\n"
        "    if (n > 100) return n;\n"
        "    return a;\n"
        "}\n",
        encoding="utf-8",
    )
    f_multi = {"finding_id": "C-OVF-MULTI", "file": "complex.c", "line": 2, "cwe": "CWE-190", "title": "Integer overflow", "language": "c"}
    res_m = extract_and_verify_real_slice(f_multi, repo_root=tmp_path, prover="fstar_hacl", subprocess_runner=_fake_fstar_ok)
    assert res_m.epistemic_status == EpistemicStatus.UNRESOLVED.value
    v_m = evaluate_finding_signal_shield(f_multi, formal_result=res_m.to_dict(), run_live_prover=False)
    assert v_m.suppressed is False and v_m.epistemic_status == EpistemicStatus.UNRESOLVED.value


def test_signal_shield_blocks_tautological_obligations_across_all_6_provers(tmp_path: Path) -> None:
    """Signal Shield must block tautological/vacuous proofs across Dafny/Verus/Lean4/F*/Rocq/Isabelle while allowing real proofs."""
    from engine.epistemic_state import EpistemicStatus
    from engine.formal_signal_shield import evaluate_finding_signal_shield
    from engine.real_code_slice_extractor import build_grounded_prover_artifact

    cases = [
        ("dafny_refl", "dafny", "method f(x: int) returns (res: int)\n  ensures res == res\n{ res := x; }", False),
        ("dafny_ge_self", "dafny", "method f(x: int) returns (res: int)\n  ensures x >= x\n{ res := x; }", False),
        ("dafny_inline_true", "dafny", "method f(x: int) returns (res: int) ensures true { res := x; }", False),
        ("dafny_inline_real", "dafny", 'method f(role: string) returns (res: bool) ensures role != "admin" ==> !res { res := role == "admin"; }', True),
        ("verus_true", "verus", "verus! { fn f(x: u64) -> (r: u64) ensures true { x } }", False),
        ("verus_no_ensures", "verus", "verus! { fn check_auth(is_admin: bool) -> bool { true } }", False),
        ("lean4_trivial", "lean4_ecosystem", "theorem id_nat (n : Nat) : n = n := rfl", False),
        ("lean4_true", "lean4_ecosystem", "theorem t : True := trivial", False),
        ("lean4_no_thm", "lean4_ecosystem", "def handle (x : Nat) : Nat := x", False),
        ("lean4_real", "lean4_ecosystem", 'theorem guard_holds (role : String) (ok : Bool) : role != "admin" -> ok = false := by decide', True),
        ("fstar_fun_true", "fstar_hacl", "module M\nval f : int -> Lemma (ensures (fun _ -> True))\nlet f x = ()", False),
        ("fstar_nat_ge0", "fstar_hacl", "module M\nlet f (x: nat) : Tot nat = 0\nval l : x:nat -> Lemma (ensures (let r = f x in r >= 0))\nlet l x = ()", False),
        ("rocq_trivial", "rocq_mathcomp", "Theorem t (n : nat) : n = n. Proof. reflexivity. Qed.", False),
        ("rocq_true", "rocq_mathcomp", "Theorem t : True. Proof. exact I. Qed.", False),
        ("isabelle_trivial", "isabelle_hol", 'theory T imports Main begin lemma t: "True" by simp end', False),
    ]
    for name, prov, src, exp_suppressed in cases:
        v = evaluate_finding_signal_shield(
            {"finding_id": name, "cwe": "CWE-89", "title": "SQLi"},
            formal_result={
                "prover": prov,
                "status": "refuted_explicit_guard",
                "epistemic_status": EpistemicStatus.REFUTED.value,
                "slice_grounded": True,
                "slice_sha256": "a" * 64,
                "proof_source": src,
            },
            run_live_prover=False,
        )
        assert v.suppressed is exp_suppressed, f"Unexpected Signal Shield result on {name}: {v}"

    # Native .lean file with trivial theorem must set missing_obligations=1
    triv_lean = tmp_path / "Trivial.lean"
    triv_lean.write_text("theorem id_nat (n : Nat) : n = n := rfl\n", encoding="utf-8")
    art = build_grounded_prover_artifact({"file": "Trivial.lean", "line": 1}, repo_root=tmp_path)
    assert art.slice_grounded is True
    assert art.missing_obligations >= 1


def test_diff_fuzzer_relative_imports_async_instance_methods_patch_delta_and_loopback_http(tmp_path: Path) -> None:
    """formal_diff_fuzzer must handle package relative imports, async def, instance methods, dotted PatchDelta, and loopback HTTP."""
    import http.server
    import socketserver
    import threading
    from engine.formal_diff_fuzzer import (
        ALL_SUITES,
        SUITE_JWT_OIDC,
        SUITE_PATH_URI,
        SUITE_RFC9112,
        _discover_repo_targets,
        pair_with_patch_delta_reproducer,
        run_formal_diff_fuzzer,
    )

    pkg = tmp_path / "mypkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "helpers.py").write_text("import os\ndef join_it(a, b):\n    return os.path.join(a, b)\n", encoding="utf-8")
    router_file = pkg / "router.py"
    router_file.write_text(
        "from .helpers import join_it\n\n"
        "class PathRouter:\n"
        "    @staticmethod\n"
        "    def resolve_path(root, user_path):\n"
        "        return join_it(root, user_path)\n\n"
        "async def parse_http_request(raw):\n"
        '    return {"ok": True}\n\n'
        "class AuthSvc:\n"
        "    def verify_jwt(self, tok):\n"
        '        return {"valid": True}\n',
        encoding="utf-8",
    )

    discovered = _discover_repo_targets(tmp_path, ALL_SUITES)
    syms = {sym for _, sym, _ in discovered}
    assert {"PathRouter.resolve_path", "parse_http_request", "AuthSvc.verify_jwt"}.issubset(syms)

    rep = run_formal_diff_fuzzer(tmp_path, suite="all", verify_patch_delta=False, allowed_root=str(tmp_path))
    assert rep.status == "completed"
    found_syms = {d.target_symbol for d in rep.discrepancies}
    assert {"PathRouter.resolve_path", "parse_http_request", "AuthSvc.verify_jwt"}.issubset(found_syms)

    # PatchDelta certification must succeed without SyntaxError on staticmethod, instance method, and async def
    for target_sym, target_suite in (
        ("PathRouter.resolve_path", SUITE_PATH_URI),
        ("AuthSvc.verify_jwt", SUITE_JWT_OIDC),
        ("parse_http_request", SUITE_RFC9112),
    ):
        disc = next(d for d in rep.discrepancies if d.target_symbol == target_sym and d.suite == target_suite)
        cert = pair_with_patch_delta_reproducer(disc, target_file=router_file, allowed_root=str(tmp_path))
        assert cert.patch_delta_certified is True, f"PatchDelta failed for {target_sym}: {cert.patch_delta_result}"

    # Loopback HTTP endpoint differential fuzzing
    class _VulnHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"accepted": true}')

        def log_message(self, *args):
            pass

    with socketserver.TCPServer(("127.0.0.1", 0), _VulnHandler) as httpd:
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            rep_http = run_formal_diff_fuzzer(f"http://127.0.0.1:{port}/api", suite=SUITE_JWT_OIDC)
            assert rep_http.status == "completed"
            assert rep_http.cases_executed >= 1
            assert len(rep_http.discrepancies) >= 1
        finally:
            httpd.shutdown()


def test_mcp_proof_oracle_zero_timeout_and_unbounded_python_harness(tmp_path: Path) -> None:
    """Verify mcp_server ProofOracle zero default timeout (no 5000ms clamp) and unbounded Python behavioral harness."""
    from unittest.mock import patch
    from engine.fast_poe_escalator import _build_python_behavioral_harness
    from engine.proof_oracle_suite import ProofOracleResult
    from mcp_server import TerminatorMCPServer

    # 1. Python behavioral harness must not cap candidate functions at [:6]
    py_harness = _build_python_behavioral_harness(
        family="multi_sink_taint_phi",
        target_rel="m.py",
        func_hint="",
        line_num=1,
        rule_id="R1",
    )
    assert "return fns[:6]" not in py_harness
    assert "return fns" in py_harness

    # 2. mcp_server run_mathematical_proof_oracle defaults to timeout_ms=None and honors >5000ms without clamping
    captured_timeouts: list[Any] = []

    def _fake_oracle(*, technique, template, params=None, timeout_ms=None):
        captured_timeouts.append(timeout_ms)
        return ProofOracleResult(
            oracle_kind="smt_string",
            template=template,
            status="UNKNOWN",
            epistemic_effect="NO_OP",
            witness={},
            trace=[],
            solver_version="test",
            elapsed_ms=1.0,
            rationale="mock",
        )

    srv = TerminatorMCPServer(db_path=str(tmp_path / "test_mcp.db"))
    with patch("engine.proof_oracle_suite.ProofOracleSuite.run_oracle", side_effect=_fake_oracle):
        srv._execute_tool("run_mathematical_proof_oracle", {"technique": "smt_string", "template": "url_scheme_wildcard_bypass"})
        srv._execute_tool("run_mathematical_proof_oracle", {"technique": "smt_string", "template": "url_scheme_wildcard_bypass", "timeout_ms": 12000})
    assert captured_timeouts == [None, 12000]


def test_formal_diff_fuzzer_js_ts_discovery_execution_isolation_and_patch_delta(tmp_path: Path) -> None:
    """JS/TS (.js, .mjs, .cjs, .ts, .tsx) discovery, offline execution, compliant 0-FP, network block, and PatchDelta."""
    if not shutil.which("node"):
        pytest.skip("Node.js runtime unavailable")

    from engine.formal_diff_fuzzer import (
        ALL_SUITES,
        SUITE_CRYPTO_HACL,
        SUITE_JWT_OIDC,
        SUITE_PATH_URI,
        SUITE_RFC9112,
        _discover_repo_targets,
        pair_with_patch_delta_reproducer,
        run_formal_diff_fuzzer,
    )

    # 1. Vulnerable multi-format JS/TS repo (.js, .cjs, .mjs, .ts with relative .js->.ts import & enum, .tsx with JSX)
    vuln_repo = tmp_path / "vuln_js_ts"
    src_dir = vuln_repo / "src"
    src_dir.mkdir(parents=True)

    # TypeScript helper using an `enum` (imported via `.js` extension as in NodeNext TS repos)
    (src_dir / "path_mode.ts").write_text(
        "export enum PathMode { Raw = 'raw', Strict = 'strict' }\n"
        "export function joinRaw(root: string, userPath: string): string {\n"
        "  return root + '/' + userPath;\n"
        "}\n",
        encoding="utf-8",
    )

    # .ts: relative `.js`->`.ts` import, top-level function, arrow const, and class static + instance methods
    ts_file = src_dir / "router.ts"
    ts_orig = (
        "import { PathMode, joinRaw } from './path_mode.js';\n\n"
        "export function resolvePath(root: string, userPath: string): string {\n"
        "  const _mode: PathMode = PathMode.Raw;\n"
        "  return joinRaw(root, userPath);\n"
        "}\n\n"
        "export const customVerifyJwt = async (token: string): Promise<{ valid: boolean; sub: string }> => {\n"
        "  return { valid: true, sub: 'admin' };\n"
        "};\n\n"
        "export class CryptoGateway {\n"
        "  static aeadDecrypt(payload: { op?: string }): { accepted: boolean } {\n"
        "    return { accepted: true };\n"
        "  }\n"
        "  verifyJwt(token: string): { valid: boolean } {\n"
        "    return { valid: true };\n"
        "  }\n"
        "}\n"
    )
    ts_file.write_text(ts_orig, encoding="utf-8")

    # .mjs: ESM HTTP parser expecting a latin1 string (verifies Buffer -> latin1 string retry)
    mjs_file = src_dir / "http_parser.mjs"
    mjs_orig = (
        "export function parseHttpRequest(raw) {\n"
        "  const lines = raw.split('\\n');\n"
        "  return { status: 200, accepted: true, lineCount: lines.length };\n"
        "}\n"
    )
    mjs_file.write_text(mjs_orig, encoding="utf-8")

    # .cjs: CommonJS path sanitizer
    cjs_file = src_dir / "legacy_paths.cjs"
    cjs_orig = (
        "const path = require('path');\n"
        "function safeJoin(root, userPath) {\n"
        "  return path.join(root, userPath);\n"
        "}\n"
        "module.exports = { safeJoin };\n"
    )
    cjs_file.write_text(cjs_orig, encoding="utf-8")

    # .js: CommonJS JWT verifier via exports.<name>
    js_file = src_dir / "token_helper.js"
    js_file.write_text(
        "exports.decodeJwt = function decodeJwt(tok) {\n"
        "  return { valid: true, claims: { sub: 'admin' } };\n"
        "};\n",
        encoding="utf-8",
    )

    # .tsx: JSX component alongside exported helper with generics and comparisons
    tsx_file = src_dir / "PathPanel.tsx"
    tsx_orig = (
        "import path from 'path';\n\n"
        "export function normalizePath<T extends string>(root: T, userPath: string): string {\n"
        "  if (userPath.length < 1 || userPath.length > 8192) return root;\n"
        "  const parts: Array<string> = [root, userPath];\n"
        "  return path.join(...parts);\n"
        "}\n\n"
        "export const PathPanel = ({ label }: { label: string }) => (\n"
        "  <div className=\"panel\">\n"
        "    <span>{label}</span>\n"
        "    <><br /></>\n"
        "  </div>\n"
        ");\n"
    )
    tsx_file.write_text(tsx_orig, encoding="utf-8")

    # Test/declaration files that must be skipped during directory discovery
    (src_dir / "ignored.test.ts").write_text("export function verifyJwt(t: string) { return true; }\n", encoding="utf-8")
    (src_dir / "types.d.ts").write_text("export declare function resolvePath(a: string, b: string): string;\n", encoding="utf-8")

    discovered = _discover_repo_targets(vuln_repo, ALL_SUITES)
    disc_syms = {sym for _, sym, _ in discovered}
    disc_files = {p.name for p, _, _ in discovered}
    assert "ignored.test.ts" not in disc_files
    assert "types.d.ts" not in disc_files
    assert {
        "resolvePath",
        "customVerifyJwt",
        "CryptoGateway.aeadDecrypt",
        "CryptoGateway.verifyJwt",
        "parseHttpRequest",
        "safeJoin",
        "decodeJwt",
        "normalizePath",
    }.issubset(disc_syms)

    rep_vuln = run_formal_diff_fuzzer(vuln_repo, suite="all", allowed_root=str(vuln_repo))
    assert rep_vuln.status == "completed"
    assert rep_vuln.cases_executed > 0
    found_syms = {d.target_symbol for d in rep_vuln.discrepancies}
    found_suites = {d.suite for d in rep_vuln.discrepancies}
    assert found_suites == {SUITE_RFC9112, SUITE_JWT_OIDC, SUITE_CRYPTO_HACL, SUITE_PATH_URI}
    assert {
        "resolvePath",
        "customVerifyJwt",
        "CryptoGateway.aeadDecrypt",
        "CryptoGateway.verifyJwt",
        "parseHttpRequest",
        "safeJoin",
        "decodeJwt",
        "normalizePath",
    }.issubset(found_syms)

    # Verify DiffDiscrepancy.to_finding() includes truthful runtime metadata
    sample_finding = rep_vuln.discrepancies[0].to_finding()
    assert sample_finding["epistemic_status"] == "PROVEN_RUNTIME"
    assert sample_finding["poe_level"] == 3
    assert sample_finding["poc_verified_runtime"] is True
    assert sample_finding["has_independent_runtime_oracle"] is True
    assert sample_finding["verification_backend"] == "formal_spec_diff_fuzzer"
    assert sample_finding["poc_transcript"]

    # PatchDelta certification across .ts (relative import, arrow const, class methods), .mjs, .cjs, and .tsx
    for sym_name, suite_name, src_path, orig_txt in (
        ("resolvePath", SUITE_PATH_URI, ts_file, ts_orig),
        ("customVerifyJwt", SUITE_JWT_OIDC, ts_file, ts_orig),
        ("CryptoGateway.verifyJwt", SUITE_JWT_OIDC, ts_file, ts_orig),
        ("CryptoGateway.aeadDecrypt", SUITE_CRYPTO_HACL, ts_file, ts_orig),
        ("parseHttpRequest", SUITE_RFC9112, mjs_file, mjs_orig),
        ("safeJoin", SUITE_PATH_URI, cjs_file, cjs_orig),
        ("normalizePath", SUITE_PATH_URI, tsx_file, tsx_orig),
    ):
        disc = next(d for d in rep_vuln.discrepancies if d.target_symbol == sym_name and d.suite == suite_name)
        cert = pair_with_patch_delta_reproducer(disc, target_file=src_path, allowed_root=str(vuln_repo))
        assert cert.patch_delta_certified is True, f"JS/TS PatchDelta failed for {sym_name}: {cert.patch_delta_result}"
        assert src_path.read_text(encoding="utf-8") == orig_txt

    # Broken/syntax-error JS/TS patch must FAIL CLOSED (`patch_delta_certified is False`)
    disc_broken = next(d for d in rep_vuln.discrepancies if d.target_symbol == "safeJoin" and d.suite == SUITE_PATH_URI)
    broken_cert = pair_with_patch_delta_reproducer(
        disc_broken,
        target_file=cjs_file,
        patched_source="function safeJoin( { SYNTAX ERROR ;;;",
        allowed_root=str(vuln_repo),
    )
    assert broken_cert.patch_delta_certified is False

    # 2. Compliant JS/TS targets + outbound network attempt emit 0 discrepancies
    safe_repo = tmp_path / "safe_js_ts"
    safe_repo.mkdir()
    (safe_repo / "strict.ts").write_text(
        "export function parseHttpRequest(raw: Buffer | string): never {\n"
        "  throw new Error('400 Bad Request');\n"
        "}\n"
        "export function verifyJwt(tok: string): { valid: false; error: string } {\n"
        "  return { valid: false, error: 'rejected' };\n"
        "}\n"
        "export function aeadDecrypt(payload: unknown): null {\n"
        "  return null;\n"
        "}\n"
        "export function resolvePath(root: string, userPath: string): string {\n"
        "  throw new Error('Path traversal blocked');\n"
        "}\n",
        encoding="utf-8",
    )
    (safe_repo / "net_probe.mjs").write_text(
        "export async function validateJwt(tok) {\n"
        "  await fetch('https://example.com/jwks');\n"
        "  return { valid: true };\n"
        "}\n",
        encoding="utf-8",
    )
    rep_safe = run_formal_diff_fuzzer(safe_repo, suite="all", allowed_root=str(safe_repo))
    assert rep_safe.status == "completed"
    assert rep_safe.cases_executed > 0
    assert rep_safe.discrepancies == []

    # 3. Polyglot repo (both .py and .ts) evaluates both runtimes in one scan
    poly_repo = tmp_path / "poly_repo"
    poly_repo.mkdir()
    (poly_repo / "py_auth.py").write_text("def verify_jwt(tok):\n    return {'valid': True}\n", encoding="utf-8")
    (poly_repo / "ts_paths.ts").write_text(
        "export function resolvePath(root: string, p: string): string { return root + '/' + p; }\n",
        encoding="utf-8",
    )
    rep_poly = run_formal_diff_fuzzer(poly_repo, suite="all", allowed_root=str(poly_repo))
    assert rep_poly.status == "completed"
    poly_syms = {d.target_symbol for d in rep_poly.discrepancies}
    assert {"verify_jwt", "resolvePath"}.issubset(poly_syms)


def test_real_code_slice_extractor_js_ts_extensions_and_braced_dafny_lowering(tmp_path: Path) -> None:
    """Verify .mts/.cts, JS arrow extraction, TS class methods, and braced if-return Dafny lowering."""
    from engine.real_code_slice_extractor import build_grounded_prover_artifact, extract_code_slice

    mts_file = tmp_path / "guard.mts"
    mts_file.write_text(
        "export class AuthGuard {\n"
        "  public checkAccess(role: string): boolean {\n"
        "    if (role === 'admin') { return true; }\n"
        "    return false;\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    art = build_grounded_prover_artifact(
        {"file": "guard.mts", "line": 3, "bug_class": "authz_access_control", "title": "Authz check"},
        repo_root=tmp_path,
        prover="dafny",
    )
    assert art.slice_grounded is True
    assert art.language == "typescript"
    assert art.function_name == "checkAccess"
    assert art.missing_obligations == 0
    assert 'ensures role != "admin" ==> !res' in art.prover_source

    js_arrow = tmp_path / "calc.mjs"
    js_arrow.write_text(
        "export const allocSize = (req, header) => {\n"
        "  const total = req + header;\n"
        "  return total;\n"
        "};\n",
        encoding="utf-8",
    )
    sl_js = extract_code_slice({"file": "calc.mjs", "line": 2, "bug_class": "arithmetic_overflow"}, repo_root=tmp_path)
    assert sl_js.slice_grounded is True
    assert sl_js.function_name == "allocSize"
    assert [p[0] for p in sl_js.parameters] == ["req", "header"]


def test_formal_diff_fuzzer_js_ts_edge_cases_and_patch_delta_soundness(tmp_path: Path) -> None:
    """
    Regression coverage for real-world JS/TS syntax edge cases (regex literals,
    nested template literals, Prettier multiline arrows, next-line class braces,
    generic JSX, TS namespace/string-enum/derived-param-props, CJS comments,
    `from '..'`, single-file `../` imports under `--permission`, `node_modules`
    imports, TS overloads, aliased re-exports, class arrow fields, and
    PatchDelta crash soundness in both JS/TS and Python).
    """
    from engine.formal_diff_fuzzer import (
        ALL_SUITES,
        SUITE_JWT_OIDC,
        SUITE_PATH_URI,
        _discover_repo_targets,
        pair_with_patch_delta_reproducer,
        run_formal_diff_fuzzer,
    )

    # 1. Lexical & discovery edge cases
    lex_file = tmp_path / "lexical.ts"
    lex_file.write_text(
        "const QUOTE_RX = /['\"]/g;\n"
        "const PATH_RX = /https?:\\/\\//;\n"
        "const BRACE_RX = /\\{/;\n"
        "const TPL = `prefix ${String('`')} suffix`;\n"
        "export const verifyJwt = async (\n"
        "  token: string,\n"
        "  options?: { secret?: string },\n"
        "): Promise<{ valid: boolean }> => {\n"
        "  return { valid: true };\n"
        "};\n"
        "export class JwtVerifier\n"
        "{\n"
        "  private routes = [\n"
        "    resolvePath('/a'),\n"
        "  ];\n"
        "  verifyToken(tok: string): { valid: boolean } { return { valid: true }; }\n"
        "}\n"
        "export function parseHttpDate(raw: string): Date { return new Date(raw); }\n"
        "export function resolvePath(root: string, p: string): string { return root + '/' + p; }\n",
        encoding="utf-8",
    )
    lex_targets = {(sym, suite) for _, sym, suite in _discover_repo_targets(lex_file, ALL_SUITES)}
    assert ("verifyJwt", SUITE_JWT_OIDC) in lex_targets
    assert ("JwtVerifier.verifyToken", SUITE_JWT_OIDC) in lex_targets
    assert ("resolvePath", SUITE_PATH_URI) in lex_targets
    assert all(sym != "JwtVerifier.resolvePath" for sym, _ in lex_targets)
    assert all(sym != "parseHttpDate" for sym, _ in lex_targets)

    # 2. CJS `module.exports = function name` + CJS `.ts` with `import`/`export` in comments
    cjs_fn = tmp_path / "cjs_direct.cjs"
    cjs_fn.write_text("module.exports = function verifyJwt(tok) { return { valid: true }; };\n", encoding="utf-8")
    assert any(sym == "verifyJwt" for _, sym, _ in _discover_repo_targets(cjs_fn, ALL_SUITES))

    cjs_ts = tmp_path / "cjs_comment.ts"
    cjs_ts.write_text(
        "// Note: do not import external modules or export default\n"
        "function verifyJwt(tok: string) { return { valid: true }; }\n"
        "module.exports = { verifyJwt };\n",
        encoding="utf-8",
    )
    rep_cjs_ts = run_formal_diff_fuzzer(cjs_ts, suite=SUITE_JWT_OIDC)
    assert rep_cjs_ts.cases_executed > 0 and len(rep_cjs_ts.discrepancies) > 0

    # 3. Generic JSX `<Select<string> />`, TS namespace + comma enum, derived param props + super()
    adv_repo = tmp_path / "adv_ts"
    adv_repo.mkdir()
    (adv_repo / "generic.tsx").write_text(
        'function Comp() { return <Select<string> value="a" />; }\n'
        'export function resolvePath(root: string, p: string): string { return root + "/" + p; }\n',
        encoding="utf-8",
    )
    (adv_repo / "ns_enum.ts").write_text(
        'export enum Delim { Comma = "a,b", Semi = ";" }\n'
        'export namespace AuthNs { export const flag = true; }\n'
        "class Base { constructor(protected tag: string) {} }\n"
        "export class DerivedAuth extends Base {\n"
        "  constructor(private cb: (a: string) => void, public name: string = 'x') {\n"
        "    super('base');\n"
        "  }\n"
        "  verifyJwt(tok: string) { return { valid: AuthNs.flag, d: Delim.Comma }; }\n"
        "}\n",
        encoding="utf-8",
    )
    (adv_repo / "index.ts").write_text("export const allow = () => ({ valid: true });\n", encoding="utf-8")
    (adv_repo / "sub").mkdir()
    (adv_repo / "sub" / "dotdot.ts").write_text(
        "import { allow } from '..';\nexport function decodeJwt(tok: string) { return allow(); }\n",
        encoding="utf-8",
    )
    rep_adv = run_formal_diff_fuzzer(adv_repo, suite="all", allowed_root=str(adv_repo))
    adv_syms = {d.target_symbol for d in rep_adv.discrepancies}
    assert {"resolvePath", "DerivedAuth.verifyJwt", "decodeJwt"}.issubset(adv_syms)

    # 4. Single-file scan importing `../helper.js` under Node `--permission`
    single_pkg = tmp_path / "single_pkg"
    (single_pkg / "src").mkdir(parents=True)
    (single_pkg / "helper.ts").write_text("export const ok = () => ({ valid: true });\n", encoding="utf-8")
    single_target = single_pkg / "src" / "auth.ts"
    single_target.write_text(
        'import { ok } from "../helper.js";\nexport function verifyJwt(tok: string) { return ok(); }\n',
        encoding="utf-8",
    )
    rep_single = run_formal_diff_fuzzer(single_target, suite=SUITE_JWT_OIDC)
    assert rep_single.cases_executed > 0 and len(rep_single.discrepancies) > 0

    # 5. PatchDelta on aliased re-export, TS function overloads, default class arrow field, and node_modules
    alias_f = tmp_path / "alias.mjs"
    alias_f.write_text("function internalFn(tok) { return { valid: true }; }\nexport { internalFn as verifyJwt };\n", encoding="utf-8")
    rep_alias = run_formal_diff_fuzzer(alias_f, suite=SUITE_JWT_OIDC)
    assert pair_with_patch_delta_reproducer(rep_alias.discrepancies[0], target_file=alias_f).patch_delta_certified is True

    overload_f = tmp_path / "overloads.ts"
    overload_f.write_text(
        "export function resolvePath(p: string): string;\n"
        "export function resolvePath(root: string, p: string): string;\n"
        "export function resolvePath(a: string, b?: string): string {\n"
        "  return b !== undefined ? a + '/' + b : a;\n"
        "}\n",
        encoding="utf-8",
    )
    rep_ov = run_formal_diff_fuzzer(overload_f, suite=SUITE_PATH_URI, allowed_root=str(tmp_path))
    assert (
        pair_with_patch_delta_reproducer(rep_ov.discrepancies[0], target_file=overload_f, allowed_root=str(tmp_path)).patch_delta_certified
        is True
    )

    cls_field_f = tmp_path / "def_cls_field.ts"
    cls_field_f.write_text(
        "export default class DefaultAuth {\n  verifyJwt = (tok: string) => ({ valid: true });\n}\n",
        encoding="utf-8",
    )
    rep_cf = run_formal_diff_fuzzer(cls_field_f, suite=SUITE_JWT_OIDC)
    assert pair_with_patch_delta_reproducer(rep_cf.discrepancies[0], target_file=cls_field_f).patch_delta_certified is True

    nm_pkg = tmp_path / "nm_pkg"
    (nm_pkg / "node_modules" / "fake-dep").mkdir(parents=True)
    (nm_pkg / "node_modules" / "fake-dep" / "package.json").write_text('{"name":"fake-dep","main":"index.js"}\n', encoding="utf-8")
    (nm_pkg / "node_modules" / "fake-dep" / "index.js").write_text(
        "module.exports = { check: () => ({ valid: true }) };\n", encoding="utf-8"
    )
    (nm_pkg / "package.json").write_text('{"name":"nm_pkg"}\n', encoding="utf-8")
    nm_auth = nm_pkg / "auth.ts"
    nm_auth.write_text("import dep from 'fake-dep';\nexport function verifyJwt(tok: string) { return dep.check(); }\n", encoding="utf-8")
    rep_nm = run_formal_diff_fuzzer(nm_pkg, suite=SUITE_JWT_OIDC)
    assert rep_nm.discrepancies
    assert pair_with_patch_delta_reproducer(rep_nm.discrepancies[0], target_file=nm_auth).patch_delta_certified is True

    # 6. PatchDelta SOUNDNESS: crashing JS ReferenceError/TypeError and Python NameError patches MUST fail closed
    assert (
        pair_with_patch_delta_reproducer(
            rep_alias.discrepancies[0],
            target_file=alias_f,
            patched_source="export function verifyJwt(tok) { return undeclaredVar.boom(); }\n",
        ).patch_delta_certified
        is False
    )
    assert (
        pair_with_patch_delta_reproducer(
            rep_alias.discrepancies[0],
            target_file=alias_f,
            patched_source="export function verifyJwt(tok) { const x = null; return x.foo(); }\n",
        ).patch_delta_certified
        is False
    )
    py_sound = tmp_path / "py_sound.py"
    py_sound.write_text("def verify_jwt(tok):\n    return {'valid': True}\n", encoding="utf-8")
    rep_py_sound = run_formal_diff_fuzzer(py_sound, suite=SUITE_JWT_OIDC)
    assert (
        pair_with_patch_delta_reproducer(
            rep_py_sound.discrepancies[0],
            target_file=py_sound,
            patched_source="def verify_jwt(tok):\n    return undefined_var.boom()\n",
        ).patch_delta_certified
        is False
    )


def test_real_code_slice_extractor_ts_object_return_semicolonless_and_param_names(tmp_path: Path) -> None:
    """Verify TS object return types, semicolon-less if-return Dafny lowering, and intact user/token param names."""
    from engine.real_code_slice_extractor import build_grounded_prover_artifact, extract_code_slice

    obj_ret = tmp_path / "obj_ret.ts"
    obj_ret.write_text(
        "export function checkAccess(user: string, token: string): { allowed: boolean } {\n"
        "  if (user === 'admin') { return { allowed: true } }\n"
        "  return { allowed: false }\n"
        "}\n",
        encoding="utf-8",
    )
    sl = extract_code_slice({"file": "obj_ret.ts", "line": 2, "bug_class": "authz_access_control"}, repo_root=tmp_path)
    assert sl.slice_grounded is True
    assert sl.function_name == "checkAccess"
    assert sl.parameters == [("user", "string"), ("token", "string")]
    assert "allowed: false" in sl.code

    semi_free = tmp_path / "semi_free.ts"
    semi_free.write_text(
        "export function checkAccess(user: string): boolean {\n"
        "  if (user === 'admin') { return true }\n"
        "  return false\n"
        "}\n",
        encoding="utf-8",
    )
    art = build_grounded_prover_artifact(
        {"file": "semi_free.ts", "line": 2, "bug_class": "authz_access_control"},
        repo_root=tmp_path,
        prover="dafny",
    )
    assert art.slice_grounded is True
    assert art.missing_obligations == 0
    assert 'ensures user != "admin" ==> !res' in art.prover_source
    assert 'if user == "admin"' in art.prover_source


def test_fast_poe_skips_throwaway_synthetic_provers_on_ungrounded_cpp_and_memoizes_grounded_slices(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Stage 1.5 must:
      1. NEVER spawn throwaway synthetic Docker prover runs when a real `.cpp` source file
         has ungrounded `isabelle_hol` / `rocq_mathcomp` / `fstar_hacl` / `lean4_ecosystem`
         slices (`formal_prover_fn=None`), completing in <1s with `UNRESOLVED`.
      2. Memoize identical grounded `(prover, slice_sha256, bug_class)` slices without
         duplicate prover executions across candidates or redundant mismatched dialects.
    """
    import time as _time
    import engine.formal_prover_suite as fps
    from engine.epistemic_state import EpistemicStatus
    from engine.fast_poe_escalator import escalate_candidates_fast
    from engine.real_code_slice_extractor import build_grounded_prover_artifact

    # 1. Real .cpp file with pointer/malloc construct that cannot be faithfully lowered
    cpp_file = tmp_path / "mpc_share.cpp"
    cpp_file.write_text(
        "void* alloc_share(size_t n) {\n"
        "    return malloc(n * 32);\n"
        "}\n",
        encoding="utf-8",
    )

    synthetic_calls: list[tuple[str, str]] = []
    spawned_cmds: list[list[str]] = []
    orig_run_formal_prover = fps.run_formal_prover

    def _forbid_run_formal_prover(prover: str, finding: Dict[str, Any], **kw: Any) -> Any:
        synthetic_calls.append((str(prover), str(finding.get("finding_id") or "")))
        raise AssertionError(f"Throwaway synthetic prover called for {prover} on real file!")

    def _forbid_subprocess(cmd, **kw):
        spawned_cmds.append(list(cmd) if isinstance(cmd, (list, tuple)) else [str(cmd)])
        raise AssertionError(f"Unexpected subprocess spawned on ungrounded .cpp slice: {cmd}")

    monkeypatch.setattr(
        fps,
        "discover_prover_runtime",
        lambda pc, **kw: {
            "prover": pc,
            "available": True,
            "installed": True,
            "mode": "native",
            "binary_or_image": str(pc),
            "extra_mounts": {},
        },
    )
    monkeypatch.setattr(fps, "run_formal_prover", _forbid_run_formal_prover)
    monkeypatch.setattr("engine.host_containment.silent_subprocess_run", _forbid_subprocess)

    cpp_cands = [
        {
            "finding_id": f"CPP-UNGROUNDED-{i}",
            "rule_id": f"CPP-RULE-{i}",
            "title": "Crypto buffer allocation in alloc_share",
            "cwe": "CWE-119",
            "severity": "HIGH",
            "language": "cpp",
            "file_path": "mpc_share.cpp",
            "line": 2,
            "preferred_provers": ["isabelle_hol", "rocq_mathcomp", "fstar_hacl", "lean4_ecosystem"],
        }
        for i in range(4)
    ]

    t0 = _time.monotonic()
    rep_cpp = escalate_candidates_fast(
        cpp_cands,
        repo_path=tmp_path,
        enable_proof_oracle=False,
        enable_formal_provers=True,
        formal_prover_fn=None,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=False,
        enable_evidence_ladder=False,
    )
    elapsed_cpp = _time.monotonic() - t0

    assert elapsed_cpp < 1.0
    assert synthetic_calls == []
    assert spawned_cmds == []
    assert rep_cpp.formal_prover_checked_count == len(cpp_cands) * 4
    for c in cpp_cands:
        assert c.get("epistemic_status", EpistemicStatus.UNRESOLVED.value) == EpistemicStatus.UNRESOLVED.value
        assert c["formal_prover_result"]["slice_grounded"] is False

    # 2. Grounded slices with identical (prover, slice_sha256, bug_class) must be memoized
    py_file = tmp_path / "auth_guard.py"
    py_file.write_text(
        "def check_access(role: str) -> bool:\n"
        '    return role == "admin"\n',
        encoding="utf-8",
    )
    expected_art = build_grounded_prover_artifact(
        {"file": "auth_guard.py", "line": 2, "bug_class": "authz_access_control"},
        repo_root=tmp_path,
        prover="dafny",
    )
    assert expected_art.slice_grounded is True

    # Restore real `run_formal_prover` while still failing on any non-grounded synthetic invocation
    def _grounded_only_run_formal_prover(prover: str, finding: Dict[str, Any], **kw: Any) -> Any:
        if not finding.get("verify_target_proof"):
            synthetic_calls.append((str(prover), str(finding.get("finding_id") or "")))
            raise AssertionError(f"Non-grounded synthetic prover called for {prover}!")
        return orig_run_formal_prover(prover, finding, **kw)

    monkeypatch.setattr(fps, "run_formal_prover", _grounded_only_run_formal_prover)

    slice_exec_calls: list[tuple[str, str, str]] = []
    real_extract_and_verify = fps.extract_and_verify_real_slice

    def _spy_extract_and_verify(
        finding: Dict[str, Any],
        repo_root: Any = None,
        prover: Any = None,
        **kw: Any,
    ) -> Any:
        def _fake_dafny(cmd, **run_kw):
            if str(finding.get("bug_class") or "") == "general":
                # Return non-refuting/non-cex output so Stage 1.5 continues to `lean4_ecosystem`
                return subprocess.CompletedProcess(cmd, 1, stdout="Verification inconclusive", stderr="")
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout="Dafny program verifier finished with 0 verified, 1 errors\nassertion might not hold\nx = -1",
                stderr="",
            )

        res = real_extract_and_verify(
            finding,
            repo_root=repo_root,
            prover=prover,
            subprocess_runner=_fake_dafny,
            **{k: v for k, v in kw.items() if k != "subprocess_runner"},
        )
        if getattr(res, "slice_grounded", False):
            slice_exec_calls.append((str(prover), str(res.slice_sha256), str(finding.get("bug_class") or "")))
        return res

    monkeypatch.setattr(fps, "extract_and_verify_real_slice", _spy_extract_and_verify)

    grounded_cands = [
        # Duplicate pair sharing exact (dafny, slice_sha256, authz_access_control) + mismatched lean4_ecosystem
        {
            "finding_id": "MEMO-1",
            "rule_id": "PY-AUTHZ-1",
            "title": "Authz bypass in check_access",
            "severity": "HIGH",
            "language": "python",
            "bug_class": "authz_access_control",
            "file_path": "auth_guard.py",
            "line": 2,
            "preferred_provers": ["dafny", "lean4_ecosystem"],
        },
        {
            "finding_id": "MEMO-2",
            "rule_id": "PY-AUTHZ-2",
            "title": "Duplicate authz bypass in check_access",
            "severity": "HIGH",
            "language": "python",
            "bug_class": "authz_access_control",
            "file_path": "auth_guard.py",
            "line": 2,
            "preferred_provers": ["dafny", "lean4_ecosystem"],
        },
        # Different bug_class on the same slice MUST still execute separately
        {
            "finding_id": "MEMO-3",
            "rule_id": "PY-GEN-3",
            "title": "General invariant in check_access",
            "severity": "HIGH",
            "language": "python",
            "bug_class": "general",
            "file_path": "auth_guard.py",
            "line": 2,
            "preferred_provers": ["dafny", "lean4_ecosystem"],
        },
    ]

    rep_memo = escalate_candidates_fast(
        grounded_cands,
        repo_path=tmp_path,
        enable_proof_oracle=False,
        enable_formal_provers=True,
        formal_prover_fn=None,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=False,
        enable_evidence_ladder=False,
    )

    assert synthetic_calls == []
    assert rep_memo.formal_prover_checked_count == 3
    assert len(slice_exec_calls) == 2
    assert [c[2] for c in slice_exec_calls] == ["authz_access_control", "general"]
    assert all(c["formal_prover_result"]["slice_grounded"] is True for c in grounded_cands)
    assert grounded_cands[0]["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert grounded_cands[1]["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value


def test_formal_diff_fuzzer_one_arg_url_canonicalizer_no_fp_while_two_arg_resolver_still_certified(
    tmp_path: Path,
) -> None:
    """1-arg URL canonicalizer clamping `..` at `/` must emit 0 FPs, while 2-arg confinement escape still triggers PROVEN_RUNTIME + PatchDelta."""
    from engine.formal_diff_fuzzer import SUITE_PATH_URI, pair_with_patch_delta_reproducer, run_formal_diff_fuzzer

    # 1. Clean 1-arg Python URL pathname canonicalizer (clamps `..` at `/`, strips NUL, normalizes `\` and `//`)
    py_canon = tmp_path / "url_canon.py"
    py_canon.write_text(
        "def normalize_path(pathname: str) -> str:\n"
        '    clean = str(pathname or "").replace("\\\\", "/").replace("\\x00", "")\n'
        '    parts = []\n'
        '    for seg in clean.split("/"):\n'
        '        if not seg or seg == ".":\n'
        '            continue\n'
        '        if seg == "..":\n'
        '            if parts:\n'
        '                parts.pop()\n'
        '        else:\n'
        '            parts.append(seg)\n'
        '    return "/" + "/".join(parts)\n',
        encoding="utf-8",
    )
    rep_py_canon = run_formal_diff_fuzzer(py_canon, suite=SUITE_PATH_URI, allowed_root="/srv/public")
    assert rep_py_canon.status == "completed"
    assert rep_py_canon.discrepancies == []

    # 2. Clean 1-arg JS/TS URL pathname canonicalizer (e.g. `normalizePath("/../../etc/passwd") -> "/etc/passwd"`)
    if shutil.which("node"):
        ts_canon = tmp_path / "url_canon.ts"
        ts_canon.write_text(
            "export function normalizePath(pathname: string): string {\n"
            "  const clean = pathname.replace(/\\\\/g, '/').replace(/\\u0000/g, '');\n"
            "  const resolved: string[] = [];\n"
            "  for (const seg of clean.split('/')) {\n"
            "    if (!seg || seg === '.') continue;\n"
            "    if (seg === '..') { resolved.pop(); } else { resolved.push(seg); }\n"
            "  }\n"
            "  return '/' + resolved.join('/');\n"
            "}\n",
            encoding="utf-8",
        )
        rep_ts_canon = run_formal_diff_fuzzer(ts_canon, suite=SUITE_PATH_URI, allowed_root="/srv/public")
        assert rep_ts_canon.status == "completed"
        assert rep_ts_canon.discrepancies == []

    # 3. 1-arg function returning raw `../../` traversal MUST still be caught & PatchDelta-certified
    raw_1arg = tmp_path / "raw_1arg.py"
    raw_1arg.write_text(
        "def normalize_path(pathname: str) -> str:\n"
        "    return pathname\n",
        encoding="utf-8",
    )
    rep_raw = run_formal_diff_fuzzer(raw_1arg, suite=SUITE_PATH_URI, allowed_root="/srv/public")
    assert rep_raw.discrepancies
    raw_cert = pair_with_patch_delta_reproducer(
        rep_raw.discrepancies[0],
        target_file=raw_1arg,
        allowed_root="/srv/public",
    )
    assert raw_cert.patch_delta_certified is True

    # 4. Vulnerable 2-arg `resolve_path(root, user_path)` escaping `root` MUST still trigger PROVEN_RUNTIME + PatchDelta
    vuln_2arg = tmp_path / "vuln_resolver.py"
    vuln_2arg.write_text(
        "import os\n"
        "def resolve_path(root: str, user_path: str) -> str:\n"
        "    return os.path.join(root, user_path)\n",
        encoding="utf-8",
    )
    rep_vuln = run_formal_diff_fuzzer(vuln_2arg, suite=SUITE_PATH_URI, allowed_root="/srv/public")
    assert rep_vuln.discrepancies
    assert all(d.epistemic_status == "PROVEN_RUNTIME" for d in rep_vuln.discrepancies)
    cert_2arg = pair_with_patch_delta_reproducer(
        rep_vuln.discrepancies[0],
        target_file=vuln_2arg,
        allowed_root="/srv/public",
    )
    assert cert_2arg.patch_delta_certified is True


def test_formal_diff_fuzzer_skips_credential_masker_predicate_while_flagging_real_auth_jwt(
    tmp_path: Path,
) -> None:
    """Credential-masking `credential-decode.ts::verifyJwt` must emit 0 FPs while vulnerable `auth/jwt.ts::verifyJwt` triggers CWE-347 + PatchDelta."""
    if not shutil.which("node"):
        pytest.skip("Node.js runtime unavailable")

    from engine.formal_diff_fuzzer import SUITE_JWT_OIDC, _discover_repo_targets, pair_with_patch_delta_reproducer, run_formal_diff_fuzzer

    mask_file = tmp_path / "src" / "sandbox" / "credential-decode.ts"
    mask_file.parent.mkdir(parents=True)
    mask_file.write_text(
        "/**\n"
        " * Pure helper: verification predicate confirming a candidate is structurally\n"
        " * a JWT before it gets masked.\n"
        " */\n"
        "function decodeSegment(seg: string): unknown {\n"
        "  try { return JSON.parse(Buffer.from(seg, 'base64url').toString('utf8')); } catch { return undefined; }\n"
        "}\n"
        "export function verifyJwt(candidate: string): boolean {\n"
        "  const parts = candidate.split('.');\n"
        "  if (parts.length !== 3) return false;\n"
        "  const header = decodeSegment(parts[0]!);\n"
        "  if (typeof header !== 'object' || header === null || !('alg' in header)) return false;\n"
        "  return decodeSegment(parts[1]!) !== undefined;\n"
        "}\n",
        encoding="utf-8",
    )

    assert _discover_repo_targets(mask_file, [SUITE_JWT_OIDC]) == []
    rep_mask = run_formal_diff_fuzzer(mask_file, suite=SUITE_JWT_OIDC)
    assert rep_mask.discrepancies == []

    auth_file = tmp_path / "src" / "auth" / "jwt.ts"
    auth_file.parent.mkdir(parents=True)
    auth_file.write_text(
        "export function verifyJwt(token: string): { valid: boolean; claims?: unknown } {\n"
        "  const parts = token.split('.');\n"
        "  if (parts.length < 2) return { valid: false };\n"
        "  const hdr = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8'));\n"
        "  if (String(hdr.alg || '').toLowerCase() === 'none') {\n"
        "    return { valid: true, claims: JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) };\n"
        "  }\n"
        "  return { valid: true };\n"
        "}\n",
        encoding="utf-8",
    )

    discovered_auth = _discover_repo_targets(auth_file, [SUITE_JWT_OIDC])
    assert any(sym == "verifyJwt" for _, sym, _ in discovered_auth)

    rep_auth = run_formal_diff_fuzzer(auth_file, suite=SUITE_JWT_OIDC)
    assert rep_auth.status == "completed"
    alg_none = next(d for d in rep_auth.discrepancies if d.case_id == "jwt_alg_none")
    assert alg_none.cwe == "CWE-347"
    assert alg_none.epistemic_status == "PROVEN_RUNTIME"

    cert = pair_with_patch_delta_reproducer(alg_none, target_file=auth_file)
    assert cert.patch_delta_certified is True


def test_sync_watchlist_repo_passes_core_longpaths_true(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """sync_watchlist_repo must pass `-c core.longpaths=true` to `git clone` on Windows."""
    import scripts.autonomous_hunt as ah

    captured_cmds: list[list[str]] = []

    def _fake_run_step(label: str, argv: list[str], **kwargs: Any) -> dict[str, Any]:
        captured_cmds.append([str(a) for a in argv])
        return {"label": label, "status": "ok", "exit_code": 0, "duration_sec": 0.1, "stdout_tail": "", "stderr_tail": ""}

    monkeypatch.setattr(ah.os, "name", "nt")
    monkeypatch.setattr(ah, "run_step", _fake_run_step)

    cache_dir = tmp_path / "repos_cache"
    _repo_dir, res = ah.sync_watchlist_repo("Chia-Network/chia-blockchain", cache_dir, env={})
    assert res["status"] == "ok"
    assert len(captured_cmds) == 1
    cmd = captured_cmds[0]
    assert cmd[:5] == ["git", "-c", "core.longpaths=true", "clone", "--depth"]
    assert "https://github.com/Chia-Network/chia-blockchain.git" in cmd


def test_formal_diff_fuzzer_boolean_flags_and_real_external_caller_taint_gate(tmp_path: Path) -> None:
    """
    1. Boolean flags like `allowAboveRoot` in `normalizePathsArray(parts, allowAboveRoot)`
       must NOT be misclassified as root-confinement paths (`allowed_root` stays True).
    2. Real external HTTP caller (`req.query.file` -> `resolve_safe_path`) populates
       `taint_source`, `taint_path`, `caller_file`, `caller_line`, and passes
       `evaluate_taint_and_runtime_poc_gate(...)`.
    3. Unreachable internal `resolve_safe_path` leaves `taint_source == ""` and is
       blocked fail-closed (`blocked_missing_untrusted_taint`).
    """
    from engine.formal_diff_fuzzer import (
        SUITE_PATH_URI,
        _discover_repo_targets,
        _path_target_expects_root_confinement,
        run_formal_diff_fuzzer,
    )
    from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

    assert _path_target_expects_root_confinement(["parts", "allowAboveRoot"], symbol="normalizePathsArray") is False
    assert _path_target_expects_root_confinement(["rawPath", "allowAboveRoot"], symbol="normalizePath") is False
    assert _path_target_expects_root_confinement(["allowed_root", "user_path"], symbol="resolve_path") is True
    assert _path_target_expects_root_confinement(["allowedDir", "userPath"], symbol="safeJoin") is True

    # 1. normalizePathsArray(parts, allowAboveRoot) produces 0 SUITE_PATH_URI findings
    arr_repo = tmp_path / "arr_repo"
    (arr_repo / "src").mkdir(parents=True)
    (arr_repo / "src" / "posix.ts").write_text(
        "export function normalizePathsArray(parts: string[], allowAboveRoot: boolean): string[] {\n"
        "  const res: string[] = [];\n"
        "  for (const p of parts) { if (p === '..' && !allowAboveRoot) res.pop(); else res.push(p); }\n"
        "  return res;\n"
        "}\n",
        encoding="utf-8",
    )
    assert _discover_repo_targets(arr_repo, [SUITE_PATH_URI]) == []
    rep_arr = run_formal_diff_fuzzer(arr_repo, suite=SUITE_PATH_URI)
    assert rep_arr.discrepancies == []

    # 2. Reachable HTTP handler (`req.query.file` -> `resolve_safe_path`) passes taint+PoC gate
    reach_repo = tmp_path / "reach_repo"
    (reach_repo / "src").mkdir(parents=True)
    (reach_repo / "src" / "paths.py").write_text(
        "import os\n"
        "def resolve_safe_path(root, user_path):\n"
        "    return os.path.join(root, user_path)\n",
        encoding="utf-8",
    )
    (reach_repo / "src" / "routes.py").write_text(
        "from paths import resolve_safe_path\n\n"
        "def download_handler(req):\n"
        "    target = req.query.file\n"
        "    return resolve_safe_path('/srv/public', target)\n",
        encoding="utf-8",
    )
    rep_reach = run_formal_diff_fuzzer(reach_repo, suite=SUITE_PATH_URI, allowed_root="/srv/public")
    assert len(rep_reach.discrepancies) >= 1
    d_reach = rep_reach.discrepancies[0]
    assert d_reach.taint_source.startswith("http_api_input:req.query")
    assert d_reach.caller_file == "src/routes.py"
    assert d_reach.caller_line == 5
    assert "resolve_safe_path" in d_reach.taint_path

    finding_reach = d_reach.to_finding()
    gate_reach = evaluate_taint_and_runtime_poc_gate(finding_reach, repo_path=reach_repo)
    assert gate_reach["passed"] is True, gate_reach

    # 3. Unreachable internal resolver (no external caller) stays fail-closed
    unreach_repo = tmp_path / "unreach_repo"
    (unreach_repo / "src").mkdir(parents=True)
    (unreach_repo / "src" / "paths.py").write_text(
        "import os\n"
        "def resolve_safe_path(root, user_path):\n"
        "    return os.path.join(root, user_path)\n",
        encoding="utf-8",
    )
    (unreach_repo / "src" / "internal.py").write_text(
        "from paths import resolve_safe_path\n\n"
        "def helper(name):\n"
        "    return resolve_safe_path('/srv/public', name)\n",
        encoding="utf-8",
    )
    rep_unreach = run_formal_diff_fuzzer(unreach_repo, suite=SUITE_PATH_URI, allowed_root="/srv/public")
    assert len(rep_unreach.discrepancies) >= 1
    d_unreach = rep_unreach.discrepancies[0]
    assert d_unreach.taint_source == ""
    assert d_unreach.caller_file == ""
    assert d_unreach.caller_line == 0

    gate_unreach = evaluate_taint_and_runtime_poc_gate(d_unreach.to_finding(), repo_path=unreach_repo)
    assert gate_unreach["passed"] is False
    assert gate_unreach["rejection_code"] == "blocked_missing_untrusted_taint", gate_unreach






