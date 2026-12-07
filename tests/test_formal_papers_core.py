"""
Unit tests for Milestone 2a (R2 Core): Full `google-deepmind/formal-papers`
adaptation (`formal/lean4/`, `PaperLibCatalog`, `audit_lean_sources`,
`validate_formalization_metadata`, `run_formal_papers_audits`, `Lean4FormalVerifier`,
`ScanAccuracyGate.apply_to_findings`, `validate_tool_output_with_formal_papers`,
`RESOURCE_BUDGET_PROFILES`, and `ToolProvisioner` `formal_papers`).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest

from engine.ensemble_orchestrator import RESOURCE_BUDGET_PROFILES, evaluate_resource_budget
from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata
from engine.formal_papers_bridge import (
    PAPERLIB_DOMAINS,
    PaperLibCatalog,
    RFCHUNT_CORE_LEAN_MODULES,
    STANDARD_LEAN_AXIOMS,
    audit_lean_source_text,
    audit_lean_sources,
    run_formal_papers_audits,
    validate_findings_with_formal_papers,
    validate_formalization_metadata,
)
from engine.formal_verifier import Lean4FormalVerifier, run_formal_verification_suite
from engine.scan_accuracy_gate import (
    ScanAccuracyGate,
    validate_tool_output_with_formal_papers,
)
from engine.tool_provisioner import (
    CREATE_NO_WINDOW,
    FORMAL_PAPERS_REPO_URL,
    ToolProvisioner,
)


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_paperlib_catalog_lazy_bounded_indexing() -> None:
    cat = PaperLibCatalog(repo_root=REPO_ROOT)
    summary = cat.get_catalog_summary()

    assert summary["domains_total"] == 31
    assert summary["lazy_index_entries"] < 40
    assert summary["eager_full_tree_walk"] is False
    assert set(summary["domains"]) == set(PAPERLIB_DOMAINS)
    assert len(summary["rfchunt_modules"]) == 11
    assert set(summary["rfchunt_modules"]) == set(RFCHUNT_CORE_LEAN_MODULES)

    # Bounded LRU cache (maxsize <= 128)
    assert PaperLibCatalog.resolve_domain_modules.cache_info().maxsize <= 128
    assert PaperLibCatalog.resolve_annotations.cache_info().maxsize <= 128

    mods = cat.resolve_domain_modules("Meta", limit=10)
    assert any("PaperLib.Meta." in m for m in mods)

    mapping = PaperLibCatalog.lookup_domain_for_finding({
        "rule_id": "HTTP-CL-TE-001",
        "cwe": "CWE-444",
        "title": "RFC 9112 HTTP request smuggling via Content-Length and Transfer-Encoding",
    })
    assert "HttpFramingInvariants" in mapping["rfchunt_modules"]
    assert "InformationTheory" in mapping["paperlib_domains"]


def test_formal_lean4_core_passes_source_hygiene_and_metadata_gates() -> None:
    lean4_dir = REPO_ROOT / "formal" / "lean4"
    assert (lean4_dir / "lakefile.toml").is_file()
    assert (lean4_dir / "lean-toolchain").read_text(encoding="utf-8").strip() == "leanprover/lean4:v4.36.0"
    assert (lean4_dir / "NOTICE").is_file()
    assert (lean4_dir / "RFCHunt.lean").is_file()
    assert (lean4_dir / "PaperLib.lean").is_file()

    # Zero BOM across all 11 core Lean 4 files + leading `module` keyword
    for mod in RFCHUNT_CORE_LEAN_MODULES:
        raw = (lean4_dir / f"{mod}.lean").read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"{mod}.lean must not have UTF-8 BOM"
        assert raw.decode("utf-8").lstrip().startswith("module")

    src_audit = audit_lean_sources(lean4_dir)
    assert src_audit["status"] == "passed", f"Unexpected source violations: {src_audit['violations']}"
    assert src_audit["violations_count"] == 0
    assert src_audit["files_scanned"] >= 20

    meta = validate_formalization_metadata(lean4_dir)
    assert meta["formalization_yaml"]["present"] is True
    assert meta["formalization_yaml"]["valid"] is True, meta["formalization_yaml"]["errors"]
    assert meta["annotations"]["present"] is True
    assert meta["annotations"]["valid"] is True, meta["annotations"]["errors"]


def test_audit_lean_sources_detects_bidi_and_soundness_bypasses(tmp_path: Path) -> None:
    bad_lean = tmp_path / "BadBypass.lean"
    bad_lean.write_text(
        "def fake : Nat := 1\n"
        "-- \u202e trojan bidi\n"
        "opaque sneak : Prop\n"
        "theorem t1 : False := by sorry\n"
        "@[implemented_by fake] def overrideFn : Nat := 2\n"
        "theorem t2 : 1 = 1 := by native_decide\n",
        encoding="utf-8",
    )

    res = audit_lean_sources(tmp_path)
    assert res["status"] == "violations_found"
    assert res["violations_count"] >= 4
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "LEAN4-TROJAN-SOURCE-BIDI" in rule_ids
    assert "LEAN4-SOUNDNESS-BYPASS" in rule_ids

    for f in res["findings"]:
        assert f["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
        assert "lean4_kernel" in f["status_justification"]["independent_oracles"]
        assert "formal_papers_source_audit" in f["status_justification"]["independent_oracles"]

    # Check header detection on module-level text check
    no_hdr = audit_lean_source_text("theorem x : 1 = 1 := rfl\n", check_headers=True)
    assert any(i["token"] == "missing_module_header" for i in no_hdr)


def test_validate_formalization_metadata_rejects_invalid_yaml_and_annotations(tmp_path: Path) -> None:
    (tmp_path / "formalization.yaml").write_text(
        'version: "v0.4"\nproject:\n  name: ""\n  authors: []\n  license: ""\nstatus:\n  sorry_count: 2\n',
        encoding="utf-8",
    )
    ann_dir = tmp_path / "annotations"
    ann_dir.mkdir()
    (ann_dir / "bad.jsonl").write_text(
        json.dumps({
            "subject": [{"type": "generic", "uri": "https://example.org", "identifiers": {"openalex": "BAD_ID"}, "citation": {"id": "x", "type": "article", "title": ""}}],
            "object": [{"type": "lean", "location": {"module": "NonExistentMod", "declaration": "missing_decl"}}],
        }) + "\n",
        encoding="utf-8",
    )
    res = validate_formalization_metadata(tmp_path)
    assert res["formalization_yaml"]["valid"] is False
    assert len(res["formalization_yaml"]["errors"]) >= 3
    assert res["annotations"]["valid"] is False
    assert len(res["annotations"]["errors"]) >= 3


def test_resource_budget_profiles_dynamic_gating() -> None:
    assert "formal_papers_lean_core" in RESOURCE_BUDGET_PROFILES
    assert "formal_papers_mathlib_cache" in RESOURCE_BUDGET_PROFILES

    laptop_8gb = {"total_ram_gb": 7.89, "free_ram_gb": 2.1, "cpu_count": 4, "free_disk_gb": 15.0, "docker_daemon": False}
    core_eval = evaluate_resource_budget("formal_papers_lean_core", resources=laptop_8gb)
    mathlib_eval = evaluate_resource_budget("formal_papers_mathlib_cache", resources=laptop_8gb)
    assert core_eval["eligible"] is True
    assert mathlib_eval["eligible"] is False

    workstation_32gb = {"total_ram_gb": 32.0, "free_ram_gb": 16.0, "cpu_count": 8, "free_disk_gb": 50.0, "docker_daemon": False}
    mathlib_ws = evaluate_resource_budget("formal_papers_mathlib_cache", resources=workstation_32gb)
    assert mathlib_ws["eligible"] is True


def test_formal_verifier_and_scan_accuracy_gate_preserve_epistemic_invariants(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    suite = run_formal_verification_suite(str(tmp_path), reports_dir=reports_dir, findings_count=3, use_native_binary=False)
    assert "formal_papers_audit" in suite
    assert suite["axiom_dependencies"] == list(STANDARD_LEAN_AXIOMS)
    assert suite["formalization_yaml"]["valid"] is True
    assert (reports_dir / "lean4" / "TargetInvariants.lean").is_file()

    # Validate lossless enrichment, PROVEN_STATIC_INVARIANT cap, LLM-only cap, and general vs hackerone isolation
    f_static = {
        "rule_id": "AST-AUTH-01",
        "title": "Missing RBAC check",
        "severity": "MEDIUM",
        "cwe": "CWE-863",
        "file_path": str(tmp_path / "auth.py"),
        "evidence_lane": "DETERMINISTIC_STATIC",
        "poe_level": 2,
        "independent_oracles": ["ast_invariant"],
        "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
    }
    f_llm_only = {
        "rule_id": "LLM-GUESS-01",
        "title": "Unverified LLM guess",
        "severity": "LOW",
        "file_path": str(tmp_path / "view.py"),
        "evidence_lane": "LLM_HEURISTIC",
        "llm_only": True,
        "corroborated_by_models": ["gemma4", "qwen3", "llama3"],
        "poe_level": 1,
    }
    f_runtime = {
        "rule_id": "RT-01",
        "title": "Verified runtime exploit",
        "severity": "HIGH",
        "cwe": "CWE-287",
        "file_path": str(tmp_path / "login.py"),
        "poe_level": 3,
        "runtime_poe_verified": True,
        "independent_oracles": ["runtime_poe_container"],
    }

    gated_gen = ScanAccuracyGate.apply_to_findings([f_static, f_llm_only, f_runtime], target_root=str(tmp_path))
    assert gated_gen["summary"]["scan_profile"] == "general"
    assert gated_gen["summary"]["dropped_count"] == 0
    assert "formal_papers_audit" in gated_gen["summary"]
    assert len(gated_gen["findings"]) == 3

    by_id = {f["rule_id"]: f for f in gated_gen["findings"]}
    # Static finding capped at PROVEN_STATIC_INVARIANT (never PROVEN_RUNTIME)
    assert by_id["AST-AUTH-01"]["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert by_id["AST-AUTH-01"]["formal_papers_validation"]["axiom_dependencies"] == list(STANDARD_LEAN_AXIOMS)
    assert by_id["AST-AUTH-01"]["status_justification"]["axiom_dependencies"] == list(STANDARD_LEAN_AXIOMS)
    # LLM-only finding stays UNRESOLVED even after formal-papers validation
    assert by_id["LLM-GUESS-01"]["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    # Runtime PoE=3 finding remains PROVEN_RUNTIME
    assert by_id["RT-01"]["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value

    # validate_tool_output_with_formal_papers wraps standalone tool payloads losslessly
    tool_out = validate_tool_output_with_formal_papers(
        {"tool": "aiscan", "findings": [f_static, f_llm_only]},
        target_root=str(tmp_path),
        tool_name="aiscan",
    )
    assert tool_out["dropped_count"] == 0
    assert len(tool_out["findings"]) == 2
    assert tool_out["axiom_dependencies"] == list(STANDARD_LEAN_AXIOMS)
    assert tool_out["formal_papers_audit"]["catalog_domains_total"] == 31


def test_tool_provisioner_formal_papers_offline_and_windows_safe_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root = tmp_path / "repo"
    (repo_root / "formal" / "lean4").mkdir(parents=True)
    prov = ToolProvisioner(repo_root=repo_root, raptor_root=tmp_path / "raptor")

    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    st_missing = prov.check_tool_status("formal_papers")
    assert st_missing.installed is False

    sub_calls: List[Any] = []
    with patch("engine.tool_provisioner.subprocess.run", side_effect=lambda *a, **kw: sub_calls.append((a, kw))):
        st_off = prov.ensure_tool("formal_papers", force=True)
    assert st_off.installed is False
    assert sub_calls == []

    # Simulate online workstation install -> uses git clone --depth 1 + Python lake_cache_fast_get.py (NEVER bash!)
    monkeypatch.setenv("RFCHUNT_OFFLINE", "0")
    monkeypatch.delenv("RFCHUNT_AUTO_INSTALL_TOOLS", raising=False)
    monkeypatch.delenv("CI", raising=False)
    prov_online = ToolProvisioner(repo_root=repo_root, raptor_root=tmp_path / "raptor", allow_in_tests=True)

    observed: List[Dict[str, Any]] = []

    def _fake_run(argv: List[str], **kwargs: Any) -> MagicMock:
        observed.append({"argv": list(argv), "kwargs": dict(kwargs)})
        if Path(argv[0]).name.lower().startswith("git"):
            fp_dir = repo_root / "tools" / "formal-papers"
            (fp_dir / "scripts").mkdir(parents=True, exist_ok=True)
            (fp_dir / "lakefile.toml").write_text('name = "FormalPapers"\n', encoding="utf-8")
            (fp_dir / "PaperLib.lean").write_text("module\n", encoding="utf-8")
            (fp_dir / "scripts" / "Axioms.lean").write_text("def main := pure ()\n", encoding="utf-8")
            (fp_dir / "scripts" / "lake_cache_fast_get.py").write_text("print('ok')\n", encoding="utf-8")
        return MagicMock(returncode=0, stdout="ok\n", stderr="")

    with patch("engine.tool_provisioner.shutil.which", return_value="git"), patch(
        "engine.ensemble_orchestrator.evaluate_resource_budget",
        return_value={"eligible": True, "reasons": []},
    ), patch("engine.tool_provisioner.subprocess.run", side_effect=_fake_run):
        res = prov_online._install_formal_papers()

    assert res.installed is True
    assert res.installed_now is True
    assert len(observed) == 2
    assert observed[0]["argv"][1:4] == ["clone", "--depth", "1"]
    assert observed[0]["argv"][4] == FORMAL_PAPERS_REPO_URL
    assert "lake_cache_fast_get.py" in observed[1]["argv"][1]
    for call in observed:
        assert Path(call["argv"][0]).name.lower() != "bash"
        assert call["kwargs"]["shell"] is False
        assert call["kwargs"]["stdin"] is subprocess.DEVNULL
        if os.name == "nt":
            assert call["kwargs"]["creationflags"] == CREATE_NO_WINDOW
