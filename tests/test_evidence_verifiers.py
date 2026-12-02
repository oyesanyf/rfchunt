"""
Comprehensive Unit, Live-Hypothesis, Patch-Delta & Epistemic Conformance Tests
for `engine/evidence_verifiers.py`, `engine/epistemic_state.py`,
`engine/poe_container_verifier.py`, `engine/asset_scope_gate.py`,
`engine/fuzz_bridge.py`, and `mcp_server.py`.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata
from engine.evidence_verifiers import (
    CBMCVerifier,
    FastCheckVerifier,
    GoFuzzRaceVerifier,
    HypothesisVerifier,
    JazzerTargetedVerifier,
    KernelFaultInjectionVerifier,
    MicrosoftCoyoteVerifier,
    PatchDeltaReproducerVerifier,
    PsalmVerifier,
    RustKaniVerifier,
    RustMiriVerifier,
    SmatchVerifier,
    SyzkallerKasanVerifier,
    VerifierClass,
    VerifierOutcomeStatus,
    derive_verifier_epistemic_status,
    is_patch_delta_certified,
    plan_verification_ladder,
    run_evidence_verifier,
    verify_findings_with_evidence_ladder,
)
from engine.fuzz_bridge import FuzzLanguage, detect_repo_fuzz_targets
from engine.poe_container_verifier import ContainerPOEVerifier, POE_RESULT_MARKER
from engine.scan_accuracy_gate import ScanAccuracyGate
from mcp_server import TerminatorMCPServer


# =============================================================================
# 1. Lean 4 1-to-1 Epistemic Conformance Tests
# =============================================================================

def test_lean4_epistemic_conformance_unconfirmed_never_refuted():
    for vc in VerifierClass:
        st = derive_verifier_epistemic_status(
            verifier_class=vc.value,
            outcome=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
        )
        assert st == EpistemicStatus.UNRESOLVED.value
        assert st != EpistemicStatus.REFUTED.value

        st_bnd = derive_verifier_epistemic_status(
            verifier_class=vc.value,
            outcome=VerifierOutcomeStatus.BOUNDED_SAFE_WITHIN_ASSUMPTIONS.value,
        )
        assert st_bnd == EpistemicStatus.UNRESOLVED.value


def test_lean4_static_triage_and_bmc_and_large_alloc_caps():
    # Smatch / Psalm static triage NEVER reaches PROVEN_RUNTIME
    for outcome in VerifierOutcomeStatus:
        st = derive_verifier_epistemic_status(
            verifier_class=VerifierClass.STATIC_TRIAGE.value,
            outcome=outcome.value,
        )
        assert st != EpistemicStatus.PROVEN_RUNTIME.value

    # CBMC / Kani counterexample caps at PROVEN_STATIC_INVARIANT
    assert (
        derive_verifier_epistemic_status(
            verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
            outcome=VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
            preconditions_valid=True,
        )
        == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    )

    # Large allocation alone without fault-injection error-path failure NEVER reaches PROVEN_RUNTIME
    assert (
        derive_verifier_epistemic_status(
            verifier_class=VerifierClass.KERNEL_FAULT_INJECTION.value,
            outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
            preconditions_valid=True,
            is_large_allocation_only=True,
            fault_injection_failed_error_path=False,
        )
        == EpistemicStatus.UNRESOLVED.value
    )
    assert (
        derive_verifier_epistemic_status(
            verifier_class=VerifierClass.KERNEL_FAULT_INJECTION.value,
            outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
            preconditions_valid=True,
            is_large_allocation_only=True,
            fault_injection_failed_error_path=True,
        )
        == EpistemicStatus.PROVEN_RUNTIME.value
    )

    # Patch-delta certification strictly requires all 4 predicates
    assert is_patch_delta_certified(
        preconditions_valid=True, tautological_test=False, failed_before_fix=True, passed_after_fix=True
    ) is True
    assert is_patch_delta_certified(
        preconditions_valid=True, tautological_test=True, failed_before_fix=True, passed_after_fix=True
    ) is False
    assert is_patch_delta_certified(
        preconditions_valid=True, tautological_test=False, failed_before_fix=False, passed_after_fix=True
    ) is False


# =============================================================================
# 2. Language & Bug-Class Verification Ladder Routing (incl. SquashFS Examples)
# =============================================================================

@pytest.mark.parametrize(
    "finding,expected_lang,expected_tools",
    [
        (
            {"file_path": "fs/squashfs/block.c", "title": "Suspected integer overflow in squashfs block size"},
            "c_kernel",
            ["smatch", "cbmc"],
        ),
        (
            {"file_path": "fs/squashfs/inode.c", "title": "Heap out-of-bounds memory corruption in squashfs"},
            "c_kernel",
            ["syzkaller_kasan", "cbmc"],
        ),
        (
            {"file_path": "fs/squashfs/cache.c", "title": "Large kmalloc allocation failure handling in squashfs"},
            "c_kernel",
            ["kernel_fault_injection", "smatch"],
        ),
        ({"file_path": "app/auth.py", "title": "Authz bypass"}, "python", ["hypothesis"]),
        ({"file_path": "src/auth.ts", "title": "Unauthorized user receives protected data"}, "js_ts", ["fast_check"]),
        ({"file_path": "src/Parser.kt", "title": "JVM parser crash"}, "java_kotlin", ["jazzer"]),
        ({"file_path": "pkg/server.go", "title": "Concurrent map data race"}, "go", ["go_race_detector", "go_fuzz_native"]),
        ({"file_path": "src/lib.rs", "title": "Undefined behavior in unsafe pointer deref"}, "rust", ["miri", "kani"]),
        ({"file_path": "Services/Worker.cs", "title": "Async concurrency deadlock"}, "csharp", ["coyote"]),
        ({"file_path": "src/Controller.php", "title": "SQL taint flow"}, "php", ["psalm"]),
    ],
)
def test_verification_ladder_routing(finding, expected_lang, expected_tools):
    plan = plan_verification_ladder(finding)
    assert plan["language"] == expected_lang
    assert plan["recommended_tools"] == expected_tools


# =============================================================================
# 3. LIVE Hypothesis Property-Based Verification (Real Local Execution)
# =============================================================================

def test_live_hypothesis_reproduces_vulnerable_python_and_leaves_safe_unconfirmed(tmp_path):
    (tmp_path / "vuln_path.py").write_text(
        "import os\n"
        "def resolve_sandbox_path(root_dir, user_path):\n"
        "    return os.path.join(root_dir, user_path)\n",
        encoding="utf-8",
    )
    (tmp_path / "safe_path.py").write_text(
        "from pathlib import Path\n"
        "def resolve_sandbox_path(root_dir, user_path):\n"
        "    root = Path(root_dir).resolve()\n"
        "    cand = (root / str(user_path)).resolve()\n"
        "    if not (cand == root or cand.is_relative_to(root)):\n"
        "        raise ValueError('blocked')\n"
        "    return str(cand)\n",
        encoding="utf-8",
    )

    vuln_finding = {
        "finding_id": "HYP-VULN-1",
        "title": "Path traversal escape in resolve_sandbox_path",
        "severity": "HIGH",
        "cwe": "CWE-22",
        "file_path": "vuln_path.py",
        "function_name": "resolve_sandbox_path",
    }
    res_vuln = HypothesisVerifier.verify(vuln_finding, repo_path=tmp_path, max_examples=25)
    assert res_vuln.status == VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value
    assert res_vuln.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value
    assert res_vuln.counterexample.get("falsifying_example")
    annotated_vuln = res_vuln.apply_to_finding(vuln_finding)
    assert annotated_vuln["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert annotated_vuln["poe_level"] >= 3
    assert "hypothesis_pbt" in annotated_vuln["independent_oracles"]

    safe_finding = {
        "finding_id": "HYP-SAFE-1",
        "title": "Suspected path traversal in safe_path.py",
        "severity": "HIGH",
        "cwe": "CWE-22",
        "file_path": "safe_path.py",
        "function_name": "resolve_sandbox_path",
    }
    res_safe = HypothesisVerifier.verify(safe_finding, repo_path=tmp_path, max_examples=20)
    assert res_safe.status == VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value
    assert res_safe.epistemic_status == EpistemicStatus.UNRESOLVED.value
    annotated_safe = res_safe.apply_to_finding(safe_finding)
    # Passing tests increase confidence, NEVER falsely mark REFUTED
    assert annotated_safe["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    assert annotated_safe["false_positive"] is False


# =============================================================================
# 4. LIVE Fail-Before-Fix / Pass-After-Fix (PatchDeltaReproducerVerifier)
# =============================================================================

def test_patch_delta_reproducer_precondition_rejection_and_live_certification(tmp_path):
    (tmp_path / "auth_guard.py").write_text(
        "def can_access_admin(role: str) -> bool:\n"
        "    return True  # Bug: allows guest\n",
        encoding="utf-8",
    )
    finding = {
        "finding_id": "PATCH-1",
        "file_path": "auth_guard.py",
        "function_name": "can_access_admin",
    }

    # 1. Tautological always-fail test must be rejected
    taut = PatchDeltaReproducerVerifier.verify_patch_delta(
        finding,
        "def test_always_fails():\n    assert False\n",
        repo_path=tmp_path,
    )
    assert taut.preconditions_valid is False
    assert taut.tautological_test is True
    assert taut.patch_delta_certified is False

    # 2. Real targeted test fails before fix and passes after fix
    real_test = (
        "from auth_guard import can_access_admin\n\n"
        "def test_guest_cannot_access_admin():\n"
        "    assert can_access_admin('guest') is False\n"
        "    assert can_access_admin('admin') is True\n"
    )
    patched = {
        "auth_guard.py": (
            "def can_access_admin(role: str) -> bool:\n"
            "    return role == 'admin'\n"
        )
    }
    cert = PatchDeltaReproducerVerifier.verify_patch_delta(
        finding,
        real_test,
        repo_path=tmp_path,
        patched_files=patched,
    )
    assert cert.preconditions_valid is True
    assert cert.tautological_test is False
    assert cert.failed_before_fix is True
    assert cert.passed_after_fix is True
    assert cert.patch_delta_certified is True
    assert cert.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value


# =============================================================================
# 5. All Remaining Verifier Adapters (C/Kernel, JS/TS, Go, Rust, JVM, C#, PHP)
# =============================================================================

def test_c_kernel_verifiers_cbmc_smatch_syzkaller_kasan_and_fault_injection(tmp_path):
    # CBMC JSON counterexample -> PROVEN_STATIC_INVARIANT
    cbmc_json_fail = json.dumps([
        {
            "result": [
                {
                    "property": "squashfs.overflow.1",
                    "description": "arithmetic overflow on signed +",
                    "status": "FAILURE",
                    "trace": [{"stepType": "assignment", "lhs": "len", "value": "2147483647"}],
                }
            ]
        }
    ])
    res_cbmc_fail = CBMCVerifier.verify(
        {"file_path": "fs/squashfs/block.c", "title": "Signed arithmetic overflow"},
        captured_output=cbmc_json_fail,
    )
    assert res_cbmc_fail.status == VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value
    assert res_cbmc_fail.epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value

    # CBMC VERIFICATION SUCCESSFUL -> BOUNDED_SAFE_WITHIN_ASSUMPTIONS (stays UNRESOLVED)
    res_cbmc_pass = CBMCVerifier.verify(
        {"file_path": "fs/squashfs/block.c", "title": "Signed arithmetic overflow"},
        captured_output="VERIFICATION SUCCESSFUL\n",
    )
    assert res_cbmc_pass.status == VerifierOutcomeStatus.BOUNDED_SAFE_WITHIN_ASSUMPTIONS.value
    assert res_cbmc_pass.epistemic_status == EpistemicStatus.UNRESOLVED.value

    # CBMC Z3 BitVec fallback when low-RAM gated
    res_cbmc_fb = CBMCVerifier.verify(
        {"file_path": "fs/squashfs/block.c", "title": "Integer overflow in size calculation"},
        resources={"total_ram_gb": 4.0, "free_ram_gb": 0.5, "cpu_count": 2, "free_disk_gb": 20.0},
    )
    assert res_cbmc_fb.fallback_used == "z3_bitvec_bounds"
    assert res_cbmc_fb.epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value

    # Smatch -> strictly STATIC_SUSPICIOUS_PATH / UNRESOLVED
    smatch_out = "fs/squashfs/block.c:112 squashfs_read_data() warn: potential integer overflow 'bytes + offset'\n"
    res_sm = SmatchVerifier.verify({"file_path": "fs/squashfs/block.c"}, captured_output=smatch_out)
    assert res_sm.status == VerifierOutcomeStatus.STATIC_SUSPICIOUS_PATH.value
    assert res_sm.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert res_sm.requires_runtime_validation is True

    # syzkaller + KASAN trace -> PROVEN_RUNTIME + hardware_dmesg_verified
    kasan_trace = (
        "[   12.345678] BUG: KASAN: slab-out-of-bounds in squashfs_read_data+0x120/0x240\n"
        "[   12.345690] Read of size 16 at addr ffff888012345678 by task syz-executor/1234\n"
        "[   12.345700] CPU: 0 PID: 1234 Comm: syz-executor\n"
        "[   12.345710] Call Trace:\n"
        "[   12.345720]  #0 0xffffffff81234567 squashfs_read_data\n"
    )
    res_kasan = SyzkallerKasanVerifier.verify(
        {"file_path": "fs/squashfs/block.c", "title": "Heap OOB"},
        captured_trace=kasan_trace,
    )
    assert res_kasan.status == VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value
    assert res_kasan.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value
    assert res_kasan.kasan_trace_verified is True
    assert res_kasan.hardware_dmesg_verified is True

    # Kernel Fault Injection: bare large allocation stays UNRESOLVED, while real failslab crash -> PROVEN_RUNTIME
    c_file = tmp_path / "cache.c"
    c_file.write_text("void *p = kmalloc(sz, GFP_KERNEL);\nif (!p) return -ENOMEM;\n", encoding="utf-8")
    res_la = KernelFaultInjectionVerifier.verify(
        {"file_path": str(c_file), "title": "Large kmalloc allocation in squashfs"},
        repo_path=tmp_path,
    )
    assert res_la.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert res_la.large_allocation_only_unverified is True

    fi_dmesg = (
        "FAULT_INJECTION: forcing a failure. failslab\n"
        "BUG: kernel NULL pointer dereference, address: 0000000000000018\n"
    )
    res_fi = KernelFaultInjectionVerifier.verify(
        {"file_path": str(c_file), "title": "Large kmalloc allocation failure"},
        captured_dmesg=fi_dmesg,
    )
    assert res_fi.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value
    assert res_fi.fault_injection_failed_error_path is True


def test_multilanguage_verifiers_fastcheck_go_rust_jazzer_coyote_psalm(tmp_path):
    # fast-check counterexample vs pass
    fc_fail = FastCheckVerifier.verify(
        {"file_path": "src/auth.ts", "title": "Unauthorized data access"},
        captured_output='Error: Property failed after 2 tests\nCounterexample: ["guest","/admin/secret"]\n',
    )
    assert fc_fail.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value
    fc_pass = FastCheckVerifier.verify(
        {"file_path": "src/auth.ts", "title": "Unauthorized data access"},
        captured_output="OK: 100 runs passed\n",
    )
    assert fc_pass.epistemic_status == EpistemicStatus.UNRESOLVED.value

    # Go -race and -fuzz
    go_race = GoFuzzRaceVerifier.verify(
        {"file_path": "pkg/cache.go", "title": "Data race"},
        mode="race",
        captured_output="==================\nWARNING: DATA RACE\nWrite at 0x00c0001 by goroutine 7:\n",
    )
    assert go_race.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value
    go_fuzz = GoFuzzRaceVerifier.verify(
        {"file_path": "pkg/parse.go", "title": "Parser panic"},
        mode="fuzz",
        captured_output="Failing input written to testdata/fuzz/FuzzParse/abc123\nFAIL\n",
    )
    assert go_fuzz.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value

    # Rust Miri UB + Kani BMC + low-RAM Kani Z3 fallback
    miri_ub = RustMiriVerifier.verify(
        {"file_path": "src/lib.rs"},
        captured_output="error: Undefined Behavior: trying to retag from <1234> for SharedReadOnly permission\n",
    )
    assert miri_ub.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value
    kani_fail = RustKaniVerifier.verify(
        {"file_path": "src/lib.rs"},
        captured_output="VERIFICATION:- FAILED\nFailed Checks: attempt to multiply with overflow\n",
    )
    assert kani_fail.epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    kani_pass = RustKaniVerifier.verify(
        {"file_path": "src/lib.rs"},
        captured_output="VERIFICATION:- SUCCESSFUL\n",
    )
    assert kani_pass.epistemic_status == EpistemicStatus.UNRESOLVED.value

    # Jazzer + Kotlin & Go detection in fuzz_bridge
    jaz = JazzerTargetedVerifier.verify(
        {"file_path": "src/Parser.kt"},
        captured_output="== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh: OS Command Injection\n",
    )
    assert jaz.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value
    (tmp_path / "go.mod").write_text("module example.com/demo\n", encoding="utf-8")
    (tmp_path / "main.go").write_text("package demo\nfunc Parse(b []byte) {}\n", encoding="utf-8")
    (tmp_path / "App.kt").write_text("class App { fun parse(s: String) {} }\n", encoding="utf-8")
    detected = {t.language: t for t in detect_repo_fuzz_targets(tmp_path)}
    assert FuzzLanguage.GO.value in detected
    assert FuzzLanguage.JAVA.value in detected

    # Microsoft Coyote
    coy = MicrosoftCoyoteVerifier.verify(
        {"file_path": "Worker.cs"},
        captured_output="... Found 1 bug.\n... Emitting bug trace to Output/Worker_0_0.schedule\n",
    )
    assert coy.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value
    assert coy.counterexample.get("schedule_file") == "Output/Worker_0_0.schedule"

    # Psalm PHP static taint -> strictly UNRESOLVED, never PROVEN_RUNTIME
    psalm_json = json.dumps([
        {"type": "TaintedSql", "severity": "error", "file_name": "index.php", "line_from": 14, "message": "Detected tainted SQL"}
    ])
    ps = PsalmVerifier.verify({"file_path": "index.php"}, captured_output=psalm_json)
    assert ps.status == VerifierOutcomeStatus.STATIC_SUSPICIOUS_PATH.value
    assert ps.epistemic_status == EpistemicStatus.UNRESOLVED.value
    assert ps.requires_runtime_validation is True


# =============================================================================
# 6. ContainerPOEVerifier "Unconfirmed != False" Split & Scan Profile Isolation
# =============================================================================

def test_poe_container_non_repro_without_guard_stays_unconfirmed_not_refuted(tmp_path):
    (tmp_path / "opaque.py").write_text("def unrelated():\n    return 42\n", encoding="utf-8")

    def runner(args, **kwargs):
        if args[1] == "info":
            return subprocess.CompletedProcess(args, 0, stdout="27.3.1\n", stderr="")
        if args[1] == "image":
            return subprocess.CompletedProcess(args, 0, stdout="sha256:ok\n", stderr="")
        payload = {"reproduced": False, "guard_blocked": False, "evidence": "No matching target function found."}
        return subprocess.CompletedProcess(args, 0, stdout=f"{POE_RESULT_MARKER}{json.dumps(payload)}\n", stderr="")

    verifier = ContainerPOEVerifier(docker_bin="docker", subprocess_runner=runner)
    findings = [{"finding_id": "F-UNCONF", "title": "Path traversal", "severity": "HIGH", "cwe": "CWE-22", "file_path": "opaque.py"}]
    batch = verifier.verify_findings(findings, repo_path=tmp_path)
    assert batch.unconfirmed_count == 1
    assert batch.downgraded_false_positive_count == 0
    r = batch.results[0]
    assert r.status == "unconfirmed"
    assert r.false_positive is False
    assert r.calibrated_severity == "HIGH"
    assert r.to_dict()["epistemic_status"] == EpistemicStatus.UNRESOLVED.value

    # Never dropped even when drop_false_positives=True
    kept = ContainerPOEVerifier.apply_verifications_to_findings(findings, batch.results, drop_false_positives=True)
    assert len(kept) == 1
    assert kept[0]["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    assert kept[0]["false_positive"] is False


def test_large_allocation_gate_isolated_to_hackerone_profile():
    kernel_finding = {
        "finding_id": "K-LA-1",
        "title": "Large kmalloc allocation in fs/squashfs/cache.c",
        "description": "Attacker-controlled header triggers large memory allocation via kmalloc.",
        "severity": "HIGH",
        "file_path": "fs/squashfs/cache.c",
    }
    gen = ScanAccuracyGate.apply_to_findings([kernel_finding], scan_profile="general")
    assert gen["summary"]["dropped_count"] == 0
    assert gen["summary"]["hackerone_gates_applied"] is False
    assert gen["findings"][0]["scan_accuracy_gate"]["dos_filtered"] is False

    h1 = ScanAccuracyGate.apply_to_findings([kernel_finding], scan_profile="hackerone")
    assert h1["summary"]["dropped_count"] == 0
    assert h1["summary"]["hackerone_gates_applied"] is True
    assert h1["findings"][0]["scan_accuracy_gate"]["accuracy_tier"] == "HARDENING_OR_NON_BOUNDARY"


# =============================================================================
# 7. Batch Runner & MCP Server Tool Parity
# =============================================================================

def test_batch_runner_lossless_and_mcp_tools(tmp_path):
    (tmp_path / "vuln.py").write_text("import os\ndef join_path(r, u): return os.path.join(r, u)\n", encoding="utf-8")
    batch = verify_findings_with_evidence_ladder(
        [
            {"finding_id": "B1", "title": "Path traversal", "severity": "HIGH", "cwe": "CWE-22", "file_path": "vuln.py", "function_name": "join_path"},
            {"finding_id": "B2", "title": "Low note", "severity": "LOW", "file_path": "vuln.py"},
        ],
        repo_path=tmp_path,
    )
    assert batch["dropped_count"] == 0
    assert len(batch["findings"]) == 2
    assert batch["reproduced_runtime_count"] == 1
    assert batch["findings"][0]["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value

    srv = TerminatorMCPServer(db_path=":memory:")
    try:
        tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        assert "plan_language_verification_ladder" in tool_names
        assert "run_evidence_verifier" in tool_names
        assert "verify_patch_delta_reproducer" in tool_names

        plan_rpc = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "plan_language_verification_ladder",
                    "arguments": {"finding": {"file_path": "fs/squashfs/block.c", "title": "Integer overflow"}},
                },
            }
        )
        plan_resp = json.loads(plan_rpc["result"]["content"][0]["text"])
        assert plan_resp["plan"]["recommended_tools"] == ["smatch", "cbmc"]

        ev_rpc = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "run_evidence_verifier",
                    "arguments": {
                        "finding": {"file_path": "index.php", "title": "Taint"},
                        "tool": "psalm",
                        "captured_output": json.dumps([{"type": "TaintedHtml", "severity": "error", "file_name": "index.php", "line_from": 9, "message": "XSS"}]),
                    },
                },
            }
        )
        ev_resp = json.loads(ev_rpc["result"]["content"][0]["text"])
        assert ev_resp["result"]["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
        assert ev_resp["result"]["requires_runtime_validation"] is True
    finally:
        srv.close()
