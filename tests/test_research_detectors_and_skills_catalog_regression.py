"""
tests/test_research_detectors_and_skills_catalog_regression.py

Dynamic, parameterized unit & regression coverage across ALL:
  - 67 synthesized/evolved ArXiv research detectors (`engine/research_detectors/*.py` & `elites/*.py`)
  - 14 zero-API security skills catalog detectors (`engine/security_skills_catalog/*/detector_*.py`)

Automatically discovers newly added detectors so future ArXiv or Last30Days harvests
immediately inherit syntax, security-guardrail, algebraic-lattice, and TP/TN regressions.
"""

from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RESEARCH_DETECTOR_DIR = REPO_ROOT / "engine" / "research_detectors"
SKILLS_CATALOG_DIR = REPO_ROOT / "engine" / "security_skills_catalog"


def _discover_research_detectors() -> list[Path]:
    found: list[Path] = []
    if RESEARCH_DETECTOR_DIR.is_dir():
        found.extend(sorted(p for p in RESEARCH_DETECTOR_DIR.glob("*.py") if p.name != "__init__.py"))
        elites_dir = RESEARCH_DETECTOR_DIR / "elites"
        if elites_dir.is_dir():
            found.extend(sorted(p for p in elites_dir.glob("*.py") if p.name != "__init__.py"))
    return found


def _discover_skill_detectors() -> list[Path]:
    if not SKILLS_CATALOG_DIR.is_dir():
        return []
    return sorted(SKILLS_CATALOG_DIR.glob("*/detector_*.py"))


def _load_module_from_path(path: Path, unique_name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Could not create spec for {path}"
    mod = importlib.util.module_from_spec(spec)
    # Register before exec_module so Python 3.14 dataclass + `from __future__ import annotations` resolves cleanly
    sys.modules[unique_name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(unique_name, None)
        raise
    return mod


RESEARCH_DETECTORS = _discover_research_detectors()
SKILL_DETECTORS = _discover_skill_detectors()


def _has_shell_true(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    return True
    return False


# ---------------------------------------------------------------------------
# 1. All ArXiv Research Detectors & Elites (67+ modules)
# ---------------------------------------------------------------------------


def test_research_detector_inventory_non_empty() -> None:
    assert len(RESEARCH_DETECTORS) >= 59, f"Expected >=59 research detectors, found {len(RESEARCH_DETECTORS)}"


@pytest.mark.parametrize(
    "detector_path",
    RESEARCH_DETECTORS,
    ids=[str(p.relative_to(RESEARCH_DETECTOR_DIR)).replace("\\", "/") for p in RESEARCH_DETECTORS],
)
def test_research_detector_ast_safety_and_algebraic_contract(detector_path: Path) -> None:
    src = detector_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(detector_path))
    assert not _has_shell_true(tree), f"Forbidden shell=True call in {detector_path}"

    mod_name = f"_rfchunt_reg_rd_{detector_path.stem.replace('-', '_').replace('.', '_')}"
    mod = _load_module_from_path(detector_path, mod_name)
    try:
        assert isinstance(getattr(mod, "ARXIV_PAPER_ID", ""), str) and mod.ARXIV_PAPER_ID
        assert isinstance(getattr(mod, "ARXIV_RULE_ID", ""), str) and mod.ARXIV_RULE_ID
        indicators = getattr(mod, "MULTI_TOKEN_TECHNICAL_INDICATORS", ())
        det_status = str(getattr(mod, "DETECTOR_STATUS", ""))
        assert isinstance(indicators, (tuple, list))
        if det_status not in ("no_detector_implemented", "behavioral_candidate_control", "llm_spec_synthesized"):
            assert len(indicators) >= 1

        # Verify DelegationScope meet-semilattice invariants (top identity, idempotence, commutativity)
        scope_cls = getattr(mod, "DelegationScope", None)
        assert scope_cls is not None, f"Missing DelegationScope in {detector_path}"
        top_scope = scope_cls(
            resources=frozenset({"*"}),
            actions=frozenset({"*"}),
            data_domains=frozenset({"*"}),
        )
        s1 = scope_cls(
            resources=frozenset({"repo_a", "repo_b"}),
            actions=frozenset({"read", "scan"}),
            data_domains=frozenset({"public"}),
            prohibited_compositions=frozenset({("read", "egress")}),
        )
        s2 = scope_cls(
            resources=frozenset({"repo_b", "repo_c"}),
            actions=frozenset({"scan"}),
            data_domains=frozenset({"public", "internal"}),
            prohibited_compositions=frozenset({("write", "egress")}),
        )

        # Wildcard top identity: * meet S == S
        assert top_scope.meet(s1) == s1
        assert s1.meet(top_scope) == s1
        # Idempotence: S meet S == S
        assert s1.meet(s1) == s1
        # Commutativity & monotonic restriction union
        m12 = s1.meet(s2)
        m21 = s2.meet(s1)
        assert m12 == m21
        assert m12.resources == frozenset({"repo_b"})
        assert m12.actions == frozenset({"scan"})
        assert m12.allows("repo_b", "scan", "public") is True
        assert m12.allows("repo_a", "scan", "public") is False
        assert m12.prohibited_compositions == frozenset({("read", "egress"), ("write", "egress")})

        # Verify deterministic benchmark entrypoint exists
        bench_fn = getattr(mod, "run_deterministic_benchmark", None)
        assert callable(bench_fn), f"Missing run_deterministic_benchmark() in {detector_path}"
    finally:
        sys.modules.pop(mod_name, None)


def test_representative_research_detector_benchmarks_pass_deterministically() -> None:
    """Executes `run_deterministic_benchmark()` on primary ArXiv detectors (fast deterministic check)."""
    primary = sorted(RESEARCH_DETECTOR_DIR.glob("arxiv_detector_*.py"))
    assert len(primary) >= 10
    for path in primary[:6]:
        mod_name = f"_rfchunt_reg_bench_{path.stem.replace('-', '_').replace('.', '_')}"
        mod = _load_module_from_path(path, mod_name)
        try:
            res = mod.run_deterministic_benchmark()
            assert isinstance(res, dict)
            assert res.get("all_invariants_satisfied") is True, f"Benchmark invariant failed for {path.name}: {res}"
            assert int(res.get("tests_total", 0)) > 0
            assert int(res.get("tests_passed", 0)) == int(res.get("tests_total", 0))
        finally:
            sys.modules.pop(mod_name, None)


# ---------------------------------------------------------------------------
# 2. All Security Skills Catalog Detectors (14+ modules)
# ---------------------------------------------------------------------------


def test_skill_catalog_detector_inventory_non_empty() -> None:
    assert len(SKILL_DETECTORS) >= 14, f"Expected >=14 skill catalog detectors, found {len(SKILL_DETECTORS)}"


@pytest.mark.parametrize(
    "detector_path",
    SKILL_DETECTORS,
    ids=[f"{p.parent.name}/{p.name}" for p in SKILL_DETECTORS],
)
def test_skill_catalog_detector_contract_tp_and_tn(detector_path: Path) -> None:
    src = detector_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(detector_path))
    assert not _has_shell_true(tree), f"Forbidden shell=True call in {detector_path}"

    detect_fn_names = [
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name.startswith("detect_")
    ]
    assert len(detect_fn_names) == 1, f"Expected exactly 1 detect_* function in {detector_path}, got {detect_fn_names}"

    mod_name = f"_rfchunt_reg_skill_{detector_path.stem.replace('-', '_')}"
    mod = _load_module_from_path(detector_path, mod_name)
    try:
        skill_id = getattr(mod, "SKILL_ID", "")
        skill_slug = getattr(mod, "SKILL_SLUG", "")
        indicators = getattr(mod, "INDICATORS", ())
        assert isinstance(skill_id, str) and skill_id.startswith("SKILL-")
        assert isinstance(skill_slug, str) and skill_slug
        assert getattr(mod, "CWE_ID", "").startswith("CWE-")
        assert getattr(mod, "SEVERITY", "") in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
        assert getattr(mod, "REQUIRES_API_KEY", None) is False
        assert isinstance(indicators, (tuple, list)) and len(indicators) >= 1

        detect_fn = getattr(mod, detect_fn_names[0])
        assert callable(detect_fn)

        # True positive on line 2 containing first indicator
        sample_ind = str(indicators[0])
        tp_content = f"# benign header line\ntrigger = '{sample_ind}'\n# trailing line\n"
        tp_hits = detect_fn(tp_content)
        assert isinstance(tp_hits, list) and len(tp_hits) >= 1
        first = tp_hits[0]
        assert first["rule_id"] == skill_id
        assert first["line"] == 2
        assert first["matched_indicator"] == sample_ind

        # True negative on clean benign code
        tn_content = "def safe_add(a: int, b: int) -> int:\n    return a + b\n"
        tn_hits = detect_fn(tn_content)
        assert tn_hits == []
    finally:
        sys.modules.pop(mod_name, None)
