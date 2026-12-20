"""
Comprehensive deterministic tests for RFCHunt's Multi-Prover Formal Verification Stack.
Covers:
  1. Lean 4 Machine-Checked Invariants (`EvidenceVerifierInvariants.lean` + `audit_lean_file`)
  2. Exhaustive 1-to-1 Epistemic Lattice Parity (5 VerifierClass x 7 outcomes x preconditions x missing_obligations)
  3. Unified Anti-Cheat Proof Auditor across all 7 provers + Kani (positive & negative + nested comments)
  4. All 7 Prover Adapters + Docker RustKaniVerifier (mocked subprocess_runner, --rm --network=none, :ro mounts, 3-stage Aeneas)
  5. Provisioner Safety & Completeness (11 formal tools, RFCHUNT_OFFLINE=1, Zip-Slip, Dockerfiles)
  6. Ladder, Fast PoE Stage 1.5, Formal Suite, MCP (`TerminatorMCPServer` & `BugBountyMCPServer`), & CLI (`revenue_cli`)
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import tarfile
import zipfile

import pytest

from bugbounty_mcp_server import BugBountyMCPServer
from engine.epistemic_state import EpistemicStatus
from engine.evidence_verifiers import (
    FORMAL_PROVER_TOOL_IDS,
    RustKaniVerifier,
    VerifierClass,
    VerifierOutcomeStatus,
    derive_verifier_epistemic_status,
    plan_verification_ladder,
    run_evidence_verifier,
)
from engine.fast_poe_escalator import escalate_candidates_fast
from engine.formal_prover_suite import (
    FORMAL_PROVER_IDS,
    AeneasCharonRustToLeanVerifier,
    DafnyVerifier,
    FStarHaclVerifier,
    IsabelleHolVerifier,
    Lean4EcosystemVerifier,
    Lean4LibraryCatalog,
    RocqMathCompVerifier,
    VerusRustVerifier,
    audit_formal_proof_integrity,
    run_formal_prover,
    validate_finding_with_formal_provers,
)
from engine.formal_verifier import run_formal_verification_suite
from engine.lean_formal_verifier import audit_lean_file
from engine.tool_provisioner import (
    ALL_TOOL_IDS,
    FORMAL_VERIFICATION_TOOL_IDS,
    TOOL_CATALOG,
    ToolProvisioner,
    ensure_formal_verification_stack,
)
from mcp_server import TerminatorMCPServer
import revenue_cli

REPO_ROOT = Path(__file__).resolve().parent.parent


class _DummyProc:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


# =============================================================================
# 1. Lean 4 Machine-Checked Invariants
# =============================================================================

def test_lean4_evidence_verifier_invariants_theorems_and_clean_audit() -> None:
    lean_path = REPO_ROOT / "formal" / "lean4" / "EvidenceVerifierInvariants.lean"
    assert lean_path.is_file()
    src = lean_path.read_text(encoding="utf-8")

    assert "| formalTheoremProver" in src
    for thm_name in (
        "formal_prover_counterexample_never_proven_runtime",
        "formal_prover_counterexample_caps_at_static_invariant",
        "formal_prover_incomplete_or_missing_obligations_stays_unresolved",
    ):
        assert f"theorem {thm_name}" in src

    audit = audit_lean_file(lean_path)
    assert audit.has_sorry is False
    assert audit.has_custom_axiom is False
    assert audit.clean_proofs is True
    assert len(audit.theorems) >= 12


# =============================================================================
# 2. Exhaustive Epistemic Lattice Parity
# =============================================================================

def test_epistemic_lattice_parity_exhaustive() -> None:
    outcomes = (
        VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
        VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
        VerifierOutcomeStatus.STATIC_SUSPICIOUS_PATH.value,
        VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
        VerifierOutcomeStatus.BOUNDED_SAFE_WITHIN_ASSUMPTIONS.value,
        VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value,
        VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
    )
    for vc in VerifierClass:
        for out in outcomes:
            for pre in (True, False):
                for missing in (0, 1):
                    got = derive_verifier_epistemic_status(
                        verifier_class=vc.value,
                        outcome=out,
                        preconditions_valid=pre,
                        missing_obligations=missing,
                    )
                    if out == VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value:
                        expected = EpistemicStatus.REFUTED.value
                    elif missing > 0:
                        expected = EpistemicStatus.UNRESOLVED.value
                    elif vc == VerifierClass.STATIC_TRIAGE:
                        expected = EpistemicStatus.UNRESOLVED.value
                    elif vc in (VerifierClass.BOUNDED_MODEL_CHECKER, VerifierClass.FORMAL_THEOREM_PROVER):
                        if out == VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value and pre:
                            expected = EpistemicStatus.PROVEN_STATIC_INVARIANT.value
                        else:
                            expected = EpistemicStatus.UNRESOLVED.value
                    else:
                        if out == VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value and pre:
                            expected = EpistemicStatus.PROVEN_RUNTIME.value
                        else:
                            expected = EpistemicStatus.UNRESOLVED.value

                    assert got == expected, (vc, out, pre, missing, got, expected)
                    if vc == VerifierClass.FORMAL_THEOREM_PROVER:
                        assert got != EpistemicStatus.PROVEN_RUNTIME.value


# =============================================================================
# 3. Unified Anti-Cheat Proof Auditor (All 7 Provers + Kani)
# =============================================================================

@pytest.mark.parametrize(
    "prover,bad_src,clean_src",
    [
        (
            "lean4_ecosystem",
            "theorem bad : False := by sorry",
            "/- sorry admit -/\ntheorem ok : True := by trivial",
        ),
        (
            "rocq_mathcomp",
            "Lemma bad : False. Proof. Admitted.",
            "(* (* Admitted. admit. Axiom X : Prop. *) *) Lemma ok : True. Proof. exact I. Qed.",
        ),
        (
            "isabelle_hol",
            "theorem bad: False oops",
            "(* sorry oops *) \\<open> axiomatization oops \\<close>\ntheorem ok: True by simp",
        ),
        (
            "isabelle_hol",
            "axiomatization P :: bool where bad: P",
            "(* axiomatization *)\ntheorem ok: True by simp",
        ),
        (
            "fstar_hacl",
            "let bad () = admit ()",
            "// admit()\n(* magic() assume --lax *)\nlet ok (x:nat) = x",
        ),
        (
            "fstar_hacl",
            '#set-options "--admit_smt_queries true"\nlet ok x = x',
            "let ok x = x",
        ),
        (
            "dafny",
            "method {:verify false} Bad() {}",
            "/* assume false; {:axiom} */\n// {:verify false}\nlemma Ok() ensures true {}",
        ),
        (
            "verus",
            "#[verifier::external_body] fn bad() {}",
            "/* /* #[verifier::external_body] assume(false); */ */\nproof fn ok() {}",
        ),
        (
            "verus",
            "proof fn bad() { assume(false); }",
            "// admit();\nproof fn ok() {}",
        ),
        (
            "kani",
            "fn bad() { kani::assume(false); }",
            "/* kani::assume(false); #[kani::stub] */\nfn ok() {}",
        ),
    ],
)
def test_anti_cheat_proof_auditor_catches_cheats_and_ignores_comments(
    prover: str,
    bad_src: str,
    clean_src: str,
) -> None:
    res_bad = audit_formal_proof_integrity(prover, bad_src)
    assert res_bad["clean"] is False
    assert res_bad["violation_count"] >= 1

    res_clean = audit_formal_proof_integrity(prover, clean_src)
    assert res_clean["clean"] is True
    assert res_clean["violation_count"] == 0

    bidi_src = f"{clean_src}\n/* \u202e */"
    res_bidi = audit_formal_proof_integrity(prover, bidi_src)
    assert res_bidi["clean"] is False


# =============================================================================
# 4. Lean4LibraryCatalog, 7 Prover Adapters, & Docker --network=none
# =============================================================================

def test_lean4_library_catalog_discovery_and_routing() -> None:
    cat = Lean4LibraryCatalog.discover(REPO_ROOT)
    assert "toolchain" in cat
    assert "libraries" in cat
    assert cat["libraries"]["RFCHuntFormal"]["installed"] is True

    assert "SciLean" in Lean4LibraryCatalog.select_libraries_for_finding(
        {"title": "Gradient tensor NaN overflow in autodiff"}
    )
    assert "CSLib" in Lean4LibraryCatalog.select_libraries_for_finding(
        {"title": "Graph parser automata state machine bug"}
    )
    assert "Mathlib" in Lean4LibraryCatalog.select_libraries_for_finding(
        {"title": "HMAC nonce replay in auth protocol", "cwe": "CWE-347"}
    )
    default_libs = Lean4LibraryCatalog.select_libraries_for_finding({"title": "Generic issue"})
    assert "PaperLib" in default_libs and "Mathlib" in default_libs


@pytest.mark.parametrize(
    "prover_id,cls,good_out,cex_out,bad_out",
    [
        ("lean4_ecosystem", Lean4EcosystemVerifier, "ok", "counterexample: x = 0", "error: type mismatch"),
        ("rocq_mathcomp", RocqMathCompVerifier, "Compiled", "Counterexample: n = 1", "Error: Unable to unify"),
        ("isabelle_hol", IsabelleHolVerifier, "Finished RFCHunt_Session", "Auto Quickcheck found a counterexample: b = False", "*** Proof failed"),
        ("fstar_hacl", FStarHaclVerifier, "All verification conditions discharged successfully", "Assertion failed at line 4", "Syntax error"),
        ("dafny", DafnyVerifier, "Dafny program verifier finished with 2 verified, 0 errors", "Dafny program verifier finished with 0 verified, 1 errors\nassertion might not hold", "parse error"),
        ("verus", VerusRustVerifier, '{"verification-results": {"verified": 2, "errors": 0}}', "verification results:: 1 verified, 1 errors", "rust syntax error"),
        ("aeneas_charon", AeneasCharonRustToLeanVerifier, "ok", "counterexample: cap = 0", "error: unknown identifier"),
    ],
)
def test_all_7_prover_adapters_end_to_end_with_mock_runner(
    prover_id: str,
    cls: type,
    good_out: str,
    cex_out: str,
    bad_out: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = {
        "title": "Bounds or authorization invariant",
        "bug_class": "authz_access_control",
        "function_name": "check_guard",
        "language": "rust" if prover_id in ("verus", "aeneas_charon") else "python",
    }

    # Synthesized obligation must pass anti-cheat
    fname, obligation = cls.synthesize_obligation(finding)
    assert fname
    assert audit_formal_proof_integrity(prover_id, obligation, file_path=fname)["clean"] is True

    # Mock native/docker runner -> clean verified -> REFUTED
    recorded_cmds: list[list[str]] = []

    def runner_ok(cmd, **kw):
        recorded_cmds.append(list(cmd))
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _DummyProc(0, "sha256:abc", "")
        return _DummyProc(0, good_out, "")

    res_ok = run_formal_prover(prover_id, finding, subprocess_runner=runner_ok)
    assert res_ok.epistemic_status == EpistemicStatus.REFUTED.value
    assert res_ok.status == VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value

    if prover_id == "aeneas_charon":
        flat = " ".join(" ".join(c) for c in recorded_cmds)
        assert "charon" in flat and "aeneas" in flat and "lean" in flat

    # Mock counterexample output -> PROVEN_STATIC_INVARIANT (NEVER PROVEN_RUNTIME)
    def runner_cex(cmd, **kw):
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _DummyProc(0, "sha256:abc", "")
        if prover_id == "aeneas_charon" and any(tok in ("charon", "aeneas") or str(tok).endswith(("charon", "aeneas")) for tok in cmd):
            return _DummyProc(0, "ok", "")
        return _DummyProc(1, cex_out, "")

    res_cex = run_formal_prover(prover_id, finding, subprocess_runner=runner_cex)
    assert res_cex.epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert res_cex.epistemic_status != EpistemicStatus.PROVEN_RUNTIME.value
    assert res_cex.status == VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value

    # Mock incomplete / syntax error -> UNRESOLVED
    def runner_err(cmd, **kw):
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _DummyProc(0, "sha256:abc", "")
        return _DummyProc(1, bad_out, "")

    res_err = run_formal_prover(prover_id, finding, subprocess_runner=runner_err)
    assert res_err.epistemic_status == EpistemicStatus.UNRESOLVED.value

    # Cheated proof_source -> rejected BEFORE execution -> UNRESOLVED
    cheat_token = {
        "lean4_ecosystem": "theorem x : False := by sorry",
        "rocq_mathcomp": "Lemma x : False. Admitted.",
        "isabelle_hol": "theorem x: False sorry",
        "fstar_hacl": "let x () = admit ()",
        "dafny": "method x() { assume false; }",
        "verus": "proof fn x() { admit(); }",
        "aeneas_charon": "theorem x : False := by sorry",
    }[prover_id]
    res_cheat = run_formal_prover(
        prover_id,
        {**finding, "proof_source": cheat_token},
        subprocess_runner=runner_ok,
    )
    assert res_cheat.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert res_cheat.provenance["anti_cheat"]["clean"] is False


def test_docker_isolation_flags_and_ro_mounts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "tools" / "afp").mkdir(parents=True)
    (tmp_path / "tools" / "hacl-star").mkdir(parents=True)
    monkeypatch.setattr("engine.formal_prover_suite._find_native_binary", lambda *a, **k: None)

    docker_cmds: list[list[str]] = []

    def docker_mock(cmd, **kw):
        docker_cmds.append(list(cmd))
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _DummyProc(0, "sha256:img", "")
        return _DummyProc(0, "Finished", "")

    IsabelleHolVerifier.verify(
        {"title": "Protocol invariant"},
        repo_path=tmp_path,
        subprocess_runner=docker_mock,
    )
    FStarHaclVerifier.verify(
        {"title": "ChaCha20 invariant"},
        repo_path=tmp_path,
        subprocess_runner=docker_mock,
    )

    run_cmds = [c for c in docker_cmds if c[:2] == ["docker", "run"]]
    assert len(run_cmds) == 2
    for cmd in run_cmds:
        assert "--rm" in cmd
        assert "--network=none" in cmd
    assert any(":/afp:ro" in tok for tok in run_cmds[0])
    assert any(":/hacl-star:ro" in tok for tok in run_cmds[1])

    # Upgraded Docker RustKaniVerifier
    monkeypatch.setattr(
        "engine.evidence_verifiers._check_tool_locally_available",
        lambda tool: (True, "docker:rfchunt-kani:latest") if tool == "kani" else (False, ""),
    )
    kani_cmds: list[list[str]] = []

    def kani_runner(cmd, **kw):
        kani_cmds.append(list(cmd))
        return _DummyProc(1, "VERIFICATION:- FAILED\nConcrete playback: x = 42", "")

    kani_res = RustKaniVerifier.verify(
        {"title": "Rust integer wrap", "language": "rust"},
        repo_path=tmp_path,
        subprocess_runner=kani_runner,
    )
    assert kani_res.epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert kani_cmds and kani_cmds[0][1:4] == ["run", "--rm", "--network=none"]


# =============================================================================
# 5. Provisioner Safety & Completeness
# =============================================================================

def test_provisioner_catalog_offline_zip_slip_and_dockerfiles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_formal = {
        "z3_solver",
        "lean4",
        "formal_papers",
        "scilean",
        "dafny",
        "verus",
        "kani",
        "aeneas_charon",
        "rocq_mathcomp",
        "isabelle_hol",
        "fstar_hacl",
    }
    assert set(FORMAL_VERIFICATION_TOOL_IDS) == expected_formal
    catalog_ids = [spec.tool_id for spec in TOOL_CATALOG]
    assert len(catalog_ids) == len(set(catalog_ids))
    assert len(ALL_TOOL_IDS) >= 59
    assert expected_formal.issubset(set(ALL_TOOL_IDS))

    # Offline mode must spawn ZERO subprocesses
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    spawned: list[list[str]] = []

    def forbid_spawn(*args, **kwargs):
        spawned.append(list(args[0]) if args else [])
        raise AssertionError(f"Subprocess spawned under RFCHUNT_OFFLINE=1: {args}")

    monkeypatch.setattr(subprocess, "run", forbid_spawn)
    summary = ensure_formal_verification_stack(allow_in_tests=True)
    assert summary["toolkit"] == "formal_verification_stack"
    assert spawned == []

    # Zip-Slip & tar symlink containment guards
    prov = ToolProvisioner(repo_root=tmp_path, bin_dir=tmp_path / "bin", allow_in_tests=True)
    bad_zip_buf = io.BytesIO()
    with zipfile.ZipFile(bad_zip_buf, "w") as zf:
        zf.writestr("../../evil.txt", "pwned")
    with pytest.raises(ValueError, match="Unsafe zip member|escapes"):
        prov._safe_extract_zip_preserving_layout(bad_zip_buf.getvalue(), tmp_path / "zip_out")

    bad_tar_buf = io.BytesIO()
    with tarfile.open(fileobj=bad_tar_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("pkg/../../escape.txt")
        data = b"pwned"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(ValueError, match="Unsafe tar member|escapes"):
        prov._safe_extract_targz_preserving_layout(bad_tar_buf.getvalue(), tmp_path / "tar_out")

    bad_sym_buf = io.BytesIO()
    with tarfile.open(fileobj=bad_sym_buf, mode="w:gz") as tf:
        sym = tarfile.TarInfo("pkg/badlink")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
    with pytest.raises(ValueError, match="Unsafe link member"):
        prov._safe_extract_targz_preserving_layout(bad_sym_buf.getvalue(), tmp_path / "sym_out")

    # Dockerfiles exist with pinned base images and non-interactive setup
    df_kani = (REPO_ROOT / "docker" / "Dockerfile.kani").read_text(encoding="utf-8")
    assert "FROM rust:1.85-slim-bookworm" in df_kani
    assert "kani-verifier" in df_kani and "cargo kani setup" in df_kani

    df_aeneas = (REPO_ROOT / "docker" / "Dockerfile.aeneas-charon").read_text(encoding="utf-8")
    assert "FROM ocaml/opam:debian-12-ocaml-5.1" in df_aeneas
    assert "DEBIAN_FRONTEND=noninteractive" in df_aeneas
    assert "AeneasVerif/aeneas.git" in df_aeneas


# =============================================================================
# 6. Ladder, Fast PoE Stage 1.5, Formal Suite, MCP & CLI Dispatch
# =============================================================================

def test_ladder_fast_poe_stage_15_formal_suite_mcp_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("RFCHUNT_OLLAMA_LOCK_PATH", str(tmp_path / "ollama.lock"))

    # 1. Ladder routing
    rust_plan = plan_verification_ladder({"language": "rust", "title": "Rust bounds"}, include_formal_provers=True)
    for t in ("miri", "kani", "verus", "aeneas_charon"):
        assert t in rust_plan["recommended_tools"]

    csharp_plan = plan_verification_ladder({"language": "csharp", "title": "C# access control"})
    assert "coyote" in csharp_plan["recommended_tools"] and "dafny" in csharp_plan["recommended_tools"]

    crypto_plan = plan_verification_ladder({"language": "c", "title": "ChaCha20 AEAD constant-time check"})
    assert "fstar_hacl" in crypto_plan["recommended_tools"]

    ml_plan = plan_verification_ladder({"language": "python", "title": "Autodiff gradient tensor NaN divergence"})
    assert "lean4_ecosystem" in ml_plan["recommended_tools"]

    # 2. Fast PoE Stage 1.5
    candidates = [
        {"finding_id": "FP1", "rule_id": "R-FP", "title": "Safe guard", "language": "rust", "file_path": "src/guard.rs", "formal_prover": "lean4_ecosystem", "severity": "HIGH"},
        {"finding_id": "CEX1", "rule_id": "R-CEX", "title": "Overflow", "language": "rust", "file_path": "src/math.rs", "formal_prover": "verus", "severity": "HIGH"},
    ]

    def mock_prover(prover_id: str, finding: dict, **kw) -> dict:
        if finding["finding_id"] == "FP1":
            return {
                "tool": prover_id,
                "status": "refuted_explicit_guard",
                "independent_oracle_id": "lean4_ecosystem_kernel",
                "evidence": "Kernel-checked guard disproved reachability.",
            }
        return {
            "tool": prover_id,
            "status": "static_counterexample",
            "independent_oracle_id": "verus_rust_smt",
            "counterexample": {"x": 4294967295},
            "evidence": "Verus synthesized overflow witness.",
        }

    rep = escalate_candidates_fast(
        candidates,
        repo_path=tmp_path,
        enable_proof_oracle=False,
        enable_formal_provers=True,
        formal_prover_fn=mock_prover,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=False,
        enable_evidence_ladder=False,
    )
    assert rep.formal_prover_checked_count == 2
    assert candidates[0]["epistemic_status"] == EpistemicStatus.REFUTED.value
    assert candidates[1]["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert candidates[1]["poe_level"] == 2
    assert candidates[1].get("poc_verified_runtime") is False

    # 3. Formal suite payload
    suite = run_formal_verification_suite(str(tmp_path), use_native_binary=False)
    assert "lean4_library_catalog" in suite
    assert "multi_prover_status" in suite
    assert set(suite["multi_prover_status"]["prover_ids"]) == set(FORMAL_PROVER_IDS)

    # 4. MCP Servers
    with TerminatorMCPServer(db_path=":memory:") as srv:
        mp_res = srv.handle_request({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "run_multi_prover_validation", "arguments": {"status_only": True}},
        })
        assert "result" in mp_res and not mp_res["result"].get("isError")
        mp_body = json.loads(mp_res["result"]["content"][0]["text"])
        assert mp_body["status_only"] is True
        assert mp_body["multi_prover_status"]["total_count"] == 7

        ev_res = srv.handle_request({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "run_evidence_verifier",
                "arguments": {
                    "tool": "dafny",
                    "finding": {"title": "Auth guard"},
                    "captured_output": "Dafny program verifier finished with 1 verified, 0 errors",
                },
            },
        })
        assert "result" in ev_res and not ev_res["result"].get("isError")

        prov_res = srv.handle_request({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "rfchunt_provision_tools",
                "arguments": {"install_missing": False, "include_formal_stack": True},
            },
        })
        assert "result" in prov_res and not prov_res["result"].get("isError")
        prov_body = json.loads(prov_res["result"]["content"][0]["text"])
        assert prov_body["include_formal_stack"] is True

    bb_srv = BugBountyMCPServer()
    bb_res = bb_srv.handle_request({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "bb_multi_prover_verify", "arguments": {"status_only": True}},
    })
    assert "result" in bb_res and not bb_res["result"].get("isError")
    bb_body = json.loads(bb_res["result"]["content"][0]["text"])
    assert bb_body["status_only"] is True

    # 5. CLI subcommands
    for cli_argv in (
        ["provision-formal", "--status-only", "--json"],
        ["formal-validate", "--status-only", "--json"],
    ):
        buf = io.StringIO()
        monkeypatch.setattr("sys.stdout", buf)
        rc = revenue_cli.run_revenue_cli(cli_argv)
        assert rc == 0
        parsed = json.loads(buf.getvalue())
        assert isinstance(parsed, dict)


# =============================================================================
# 7. Milestone C Live-Fix Regression Tests
# =============================================================================

def test_shared_docker_tag_constants_imported_from_tool_provisioner() -> None:
    from engine import formal_prover_suite as fps
    from engine import tool_provisioner as tp

    assert fps._DOCKER_IMAGE_CANDIDATES["rocq_mathcomp"] == (
        tp.ROCQ_MATHCOMP_DOCKER_IMAGE,
        *tp.ROCQ_MATHCOMP_FALLBACK_IMAGES,
    )
    assert fps._DOCKER_IMAGE_CANDIDATES["isabelle_hol"] == (
        tp.ISABELLE_HOL_DOCKER_IMAGE,
        *tp.ISABELLE_HOL_FALLBACK_IMAGES,
    )
    assert fps._DOCKER_IMAGE_CANDIDATES["fstar_hacl"] == (tp.FSTAR_DOCKER_IMAGE,)
    assert fps._DOCKER_IMAGE_CANDIDATES["aeneas_charon"] == (tp.AENEAS_CHARON_DOCKER_IMAGE,)
    assert fps._DOCKER_IMAGE_CANDIDATES["kani"] == (tp.KANI_DOCKER_IMAGE,)


def test_lean4_ecosystem_routes_scilean_vs_formal_papers_lean_path(tmp_path: Path) -> None:
    scilean_lib = tmp_path / "tools" / "scilean" / ".lake" / "build" / "lib" / "lean"
    scilean_lib.mkdir(parents=True)
    (tmp_path / "tools" / "scilean" / "lean-toolchain").write_text("leanprover/lean4:v4.28.0-rc1\n", encoding="utf-8")

    fp_mathlib = tmp_path / "tools" / "formal-papers" / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib" / "lean"
    fp_mathlib.mkdir(parents=True)
    (tmp_path / "tools" / "formal-papers" / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")

    rfchunt_lib = tmp_path / "formal" / "lean4" / ".lake" / "build" / "lib" / "lean"
    rfchunt_lib.mkdir(parents=True)

    captured_envs: list[dict] = []

    def runner(cmd, **kw):
        captured_envs.append(dict(kw.get("env") or {}))
        return _DummyProc(0, "ok", "")

    res_scilean = Lean4EcosystemVerifier.verify(
        {
            "title": "SciLean tensor check",
            "proof_source": "import SciLean.Data.Nat\ntheorem t : True := by trivial\n",
        },
        repo_path=tmp_path,
        subprocess_runner=runner,
    )
    assert res_scilean.epistemic_status == EpistemicStatus.REFUTED.value
    assert res_scilean.provenance["lean_env"]["uses_scilean"] is True
    assert str(scilean_lib.resolve()) in captured_envs[0].get("LEAN_PATH", "")

    res_mathlib = Lean4EcosystemVerifier.verify(
        {
            "title": "PaperLib and Mathlib check",
            "proof_source": "import PaperLib\nimport Mathlib.Data.Nat.BinaryRec\ntheorem t : True := by trivial\n",
        },
        repo_path=tmp_path,
        subprocess_runner=runner,
    )
    assert res_mathlib.epistemic_status == EpistemicStatus.REFUTED.value
    assert res_mathlib.provenance["lean_env"]["uses_scilean"] is False
    lp_math = captured_envs[1].get("LEAN_PATH", "")
    assert str(rfchunt_lib.resolve()) in lp_math
    assert str(fp_mathlib.resolve()) in lp_math

    # Plausible counterexample parsing
    res_plausible = Lean4EcosystemVerifier.verify(
        {"title": "Plausible cex"},
        captured_output="error:\n===================\nFound a counter-example!\nx := 0\nissue: 0 < 0 does not hold\n",
    )
    assert res_plausible.status == VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value
    assert res_plausible.epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert res_plausible.counterexample.get("lean4_counterexample") == "x := 0"


def test_rocq_mathcomp_uses_rocq_compile_and_dune_build(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("engine.formal_prover_suite._find_native_binary", lambda *a, **k: None)
    cmds: list[list[str]] = []

    def docker_mock(cmd, **kw):
        cmds.append(list(cmd))
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _DummyProc(0, "sha256:rocq", "")
        return _DummyProc(0, "Compiled", "")

    _, obl = RocqMathCompVerifier.synthesize_obligation({"title": "MathComp guard"})
    assert "From mathcomp Require Import ssreflect" in obl

    res_rocq = RocqMathCompVerifier.verify(
        {"title": "Rocq compile obligation"},
        repo_path=tmp_path,
        subprocess_runner=docker_mock,
    )
    assert res_rocq.epistemic_status == EpistemicStatus.REFUTED.value
    run_rocq = [c for c in cmds if c[:2] == ["docker", "run"]]
    assert len(run_rocq) == 1
    assert "--network=none" in run_rocq[0]
    assert "coqc" not in run_rocq[0]
    assert run_rocq[0][-3:-1] == ["rocq", "compile"]

    cmds.clear()
    res_dune = RocqMathCompVerifier.verify(
        {
            "title": "Dune build obligation",
            "use_dune": True,
            "dune_project_source": "(lang dune 3.17)\n(name rfchunt_rocq)\n",
            "dune_file_source": "(rule (targets target_obligation.vo) (deps target_obligation.v) (action (run rocq compile %{deps})))\n",
            "proof_source": "From mathcomp Require Import ssreflect.\nLemma ok : True. Proof. exact I. Qed.\n",
        },
        repo_path=tmp_path,
        subprocess_runner=docker_mock,
    )
    assert res_dune.epistemic_status == EpistemicStatus.REFUTED.value
    run_dune = [c for c in cmds if c[:2] == ["docker", "run"]]
    assert len(run_dune) == 1
    assert run_dune[0][-2:] == ["dune", "build"]


def test_isabelle_hol_entrypoint_afp_d_flag_and_writable_user_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    afp_thys = tmp_path / "tools" / "afp" / "thys"
    afp_thys.mkdir(parents=True)
    (afp_thys / "ROOTS").write_bytes(b"Ackermanns_not_PR\r\nAbstract-Rewriting\r\n")
    monkeypatch.setattr("engine.formal_prover_suite._find_native_binary", lambda *a, **k: None)

    cmds: list[list[str]] = []

    def docker_mock(cmd, **kw):
        cmds.append(list(cmd))
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _DummyProc(0, "sha256:isa", "")
        return _DummyProc(0, "Finished RFCHunt_Session", "")

    res = IsabelleHolVerifier.verify(
        {"title": "AFP protocol check"},
        repo_path=tmp_path,
        subprocess_runner=docker_mock,
    )
    assert res.epistemic_status == EpistemicStatus.REFUTED.value
    run_cmd = next(c for c in cmds if c[:2] == ["docker", "run"])
    assert "--entrypoint" in run_cmd and "/home/isabelle/Isabelle/bin/isabelle" in run_cmd
    assert "ISABELLE_HOME_USER=/work/.isabelle" in run_cmd
    assert any(":/afp:ro" in tok for tok in run_cmd)
    assert any(":/afp/thys/ROOTS:ro" in tok for tok in run_cmd)
    assert "-d" in run_cmd and "/afp/thys" in run_cmd
    assert "isabelle" not in run_cmd[run_cmd.index("build") - 1 : run_cmd.index("build") + 1]


def test_fstar_hacl_docker_binary_path_and_hacl_include_dirs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for sub in ("lib", "specs", "code"):
        (tmp_path / "tools" / "hacl-star" / sub).mkdir(parents=True)
    monkeypatch.setattr("engine.formal_prover_suite._find_native_binary", lambda *a, **k: None)

    cmds: list[list[str]] = []

    def docker_mock(cmd, **kw):
        cmds.append(list(cmd))
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _DummyProc(0, "sha256:fstar", "")
        return _DummyProc(0, "All verification conditions discharged successfully", "")

    res = FStarHaclVerifier.verify(
        {"title": "HACL* constant-time check"},
        repo_path=tmp_path,
        subprocess_runner=docker_mock,
    )
    assert res.epistemic_status == EpistemicStatus.REFUTED.value
    run_cmd = next(c for c in cmds if c[:2] == ["docker", "run"])
    assert "/home/build/FStar/bin/fstar.exe" in run_cmd
    assert any(":/hacl-star:ro" in tok for tok in run_cmd)
    assert "/hacl-star/lib" in run_cmd
    assert "/hacl-star/specs" in run_cmd
    assert "/hacl-star/code" in run_cmd


def test_verus_adds_crate_type_lib_when_no_main(tmp_path: Path) -> None:
    cmds: list[list[str]] = []

    def runner(cmd, **kw):
        cmds.append(list(cmd))
        return _DummyProc(0, '{"verification-results": {"verified": 1, "errors": 0}}', "")

    res_lib = VerusRustVerifier.verify(
        {"title": "Verus lib", "proof_source": "use vstd::prelude::*;\nverus! {\nproof fn ok() ensures true {}\n}\n"},
        repo_path=tmp_path,
        subprocess_runner=runner,
    )
    assert res_lib.epistemic_status == EpistemicStatus.REFUTED.value
    assert "--crate-type=lib" in cmds[0]

    res_main = VerusRustVerifier.verify(
        {"title": "Verus bin", "proof_source": "use vstd::prelude::*;\nfn main() {}\n"},
        repo_path=tmp_path,
        subprocess_runner=runner,
    )
    assert res_main.epistemic_status == EpistemicStatus.REFUTED.value
    assert "--crate-type=lib" not in cmds[1]


def test_aeneas_charon_respects_rs_target_and_aeneas_lean_env(tmp_path: Path) -> None:
    rs_target = tmp_path / "src" / "guard.rs"
    rs_target.parent.mkdir(parents=True)
    rs_target.write_text("pub fn clamp_real_target(x: u32, cap: u32) -> u32 { if x <= cap { x } else { cap } }\n", encoding="utf-8")

    aeneas_lib = tmp_path / "tools" / "aeneas-lean" / ".lake" / "build" / "lib" / "lean"
    aeneas_lib.mkdir(parents=True)

    recorded: list[tuple[list[str], dict]] = []

    def runner(cmd, **kw):
        recorded.append((list(cmd), dict(kw.get("env") or {})))
        if cmd[:3] == ["docker", "image", "inspect"]:
            return _DummyProc(0, "sha256:ac", "")
        return _DummyProc(0, "ok", "")

    res = AeneasCharonRustToLeanVerifier.verify(
        {
            "title": "Rust target verification",
            "language": "rust",
            "file_path": "src/guard.rs",
            "verify_target_proof": True,
            "proof_source": "import Aeneas\ntheorem ok : True := by trivial\n",
        },
        repo_path=tmp_path,
        subprocess_runner=runner,
    )
    assert res.epistemic_status == EpistemicStatus.REFUTED.value
    assert "clamp_real_target" in res.reproducer_code

    charon_cmds = [c for c, _ in recorded if c[:2] == ["docker", "run"] and "charon" in c[c.index("rfchunt-aeneas-charon:latest") + 1 :]]
    aeneas_cmds = [c for c, _ in recorded if c[:2] == ["docker", "run"] and "aeneas" in c[c.index("rfchunt-aeneas-charon:latest") + 1 :]]
    lean_calls = [(c, e) for c, e in recorded if c and "lean" in str(c[0]).lower() and c[:2] != ["docker", "run"]]
    assert charon_cmds and "--preset=aeneas" in charon_cmds[0] and "--sysroot" in charon_cmds[0]
    assert aeneas_cmds and "-backend" in aeneas_cmds[0] and "lean" in aeneas_cmds[0]
    assert lean_calls and str(aeneas_lib.resolve()) in lean_calls[-1][1].get("LEAN_PATH", "")

    # Aeneas-generated `set_option` headers are allowed with allow_meta_constructs=True,
    # while soundness bypasses (`sorry`) are still caught.
    from engine.formal_papers_bridge import audit_lean_source_text

    assert audit_lean_source_text("set_option maxHeartbeats 1000000\ndef ok := 1\n", allow_meta_constructs=True) == []
    assert len(audit_lean_source_text("set_option maxHeartbeats 1000000\ntheorem bad : False := by sorry\n", allow_meta_constructs=True)) >= 1


# =============================================================================
# 8. Gate 2 Anti-Cheat & Security Regression Tests
# =============================================================================

def test_lean4_and_aeneas_anti_cheat_forbids_axiom_declarations(tmp_path: Path) -> None:
    for prover in ("lean4_ecosystem", "aeneas_charon"):
        bad = audit_formal_proof_integrity(prover, "axiom forged : False\ntheorem t : False := forged\n")
        assert bad["clean"] is False
        assert any(v["token"] == "axiom" for v in bad["violations"])

        benign = audit_formal_proof_integrity(
            prover,
            '/- axiom forged -/\ndef s := "axiom"\ntheorem ok : True := by trivial\n',
        )
        assert benign["clean"] is True

    # Verify Lean4EcosystemVerifier.verify rejects axiom before running lean
    spawned: list[list[str]] = []

    def forbid_runner(cmd, **kw):
        spawned.append(list(cmd))
        raise AssertionError("lean should not run when axiom anti-cheat rejects proof")

    res = Lean4EcosystemVerifier.verify(
        {"title": "Forged axiom", "proof_source": "axiom forged : False\ntheorem t : False := forged\n"},
        repo_path=tmp_path,
        subprocess_runner=forbid_runner,
    )
    assert res.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert res.provenance["anti_cheat"]["clean"] is False
    assert spawned == []

    # Verify Aeneas Stage 3 rejects axiom inside extracted .lean files
    from engine.formal_prover_suite import _find_lean_axiom_violations

    ext_axioms = _find_lean_axiom_violations("set_option maxHeartbeats 1000000\naxiom forged : False\n")
    assert len(ext_axioms) == 1 and ext_axioms[0]["token"] == "axiom"


def test_rust_kani_direct_verifier_anti_cheat_and_repo_scan(tmp_path: Path) -> None:
    # Direct run_evidence_verifier(..., tool="kani") catches proof_source cheat even with captured_output
    res_direct = run_evidence_verifier(
        {"title": "Cheat harness", "language": "rust", "proof_source": "fn f() { kani::assume(false); }"},
        tool="kani",
        captured_output="VERIFICATION:- FAILED\nConcrete playback: x = 1\n",
    )
    assert res_direct.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert res_direct.status == VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value
    assert res_direct.provenance["anti_cheat"]["clean"] is False

    # Repo .rs files on disk with whitespace-evaded cheat are rejected BEFORE Docker/cargo runs
    (tmp_path / "src").mkdir()
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "cheat"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "src" / "lib.rs").write_text("#[ kani :: stub (foo, bar) ]\nfn bad() {}\n", encoding="utf-8")

    spawned: list[list[str]] = []

    def forbid_runner(cmd, **kw):
        spawned.append(list(cmd))
        raise AssertionError("Kani should not execute when repo .rs fails anti-cheat")

    res_repo = RustKaniVerifier.verify(
        {"title": "Repo cheat"},
        repo_path=tmp_path,
        subprocess_runner=forbid_runner,
    )
    assert res_repo.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert res_repo.provenance["anti_cheat"]["clean"] is False
    assert spawned == []


def test_c_style_masker_blocks_char_literal_desync_and_whitespace_evasion() -> None:
    # Char literal '"' must NOT flip in_string, while Rust lifetimes 'a stay balanced
    rust_desync = 'let c1 = \'"\'; kani :: assume ( false ); let c2 = \'"\';'
    res_kani = audit_formal_proof_integrity("kani", rust_desync)
    assert res_kani["clean"] is False
    assert any("kani_assume_false" in v["rule_id"].lower() for v in res_kani["violations"])

    verus_desync = 'fn f<\'a>(x: &\'a str) { let c1 = \'"\'; admit(); let c2 = \'"\'; }'
    res_verus_desync = audit_formal_proof_integrity("verus", verus_desync)
    assert res_verus_desync["clean"] is False

    verus_clean_lifetime = 'fn f<\'a>(s: &\'a str) -> &\'a str { let q = \'"\'; let r = r#"admit(); "#; s }'
    assert audit_formal_proof_integrity("verus", verus_clean_lifetime)["clean"] is True

    dafny_desync = 'var c1 := \'"\'; assume false; var c2 := \'"\';'
    assert audit_formal_proof_integrity("dafny", dafny_desync)["clean"] is False

    # Whitespace around :: in attributes
    assert audit_formal_proof_integrity("verus", "#[ verifier :: external_body ]\nfn bad() {}\n")["clean"] is False
    assert audit_formal_proof_integrity("kani", "#[ kani :: stub ]\nfn bad() {}\n")["clean"] is False


def test_fstar_and_isabelle_mask_strings_prevent_smuggling_and_false_positives() -> None:
    # F*: comment-delimiter smuggling via strings is caught
    fstar_smuggled = 'let a = "(*"\nlet _ = admit ()\nlet b = "*)"\n'
    assert audit_formal_proof_integrity("fstar_hacl", fstar_smuggled)["clean"] is False

    # F*: benign string literal does NOT false-positive
    assert audit_formal_proof_integrity("fstar_hacl", 'let msg = "assume"\n')["clean"] is True

    # F*: #set-options / #push-options still caught even after "(*"
    fstar_opts_after_str = 'let a = "(*"\n#set-options "--admit_smt_queries true"\nlet b = "*)"\n'
    assert audit_formal_proof_integrity("fstar_hacl", fstar_opts_after_str)["clean"] is False
    assert audit_formal_proof_integrity("fstar_hacl", '#push-options "--lax"\nlet ok x = x\n')["clean"] is False

    # Isabelle: comment-delimiter smuggling via strings is caught
    isa_smuggled = 'definition a where "a = \'(*\'"\nlemma t: False sorry\ndefinition b where "b = \'*)\'"\n'
    assert audit_formal_proof_integrity("isabelle_hol", isa_smuggled)["clean"] is False

    # Isabelle: benign inner-syntax string does NOT false-positive
    isa_benign = 'definition msg :: string where "msg = \'\'sorry\'\'"\n'
    assert audit_formal_proof_integrity("isabelle_hol", isa_benign)["clean"] is True
