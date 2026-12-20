"""
RFCHunt Formal Signal Shield (`engine/formal_signal_shield.py`).
================================================================

Pre-submission formal refutation gate enforcing Lean 4 Theorems 13 & 14
(`formal/lean4/EvidenceVerifierInvariants.lean`):
  - Theorem 13 (Anti-Synthetic-Stub Law): Un-grounded or synthetic stub proofs
    (`slice_grounded == False`) NEVER refute a real finding.
  - Theorem 14 (Signal-Shield Exact Characterization): Refutation (`REFUTED`)
    holds IFF `slice_grounded=True`, `anti_cheat_clean=True`,
    `guard_discharged=True`, `is_bounded_only=False`, and `missing_obligations=0`.
    Bounded-only model checking (`kani`, `cbmc` without explicit unbounded
    loop-free certification) and any anti-cheat violation (`sorry`, `admit`,
    `Admitted`, `axiom`, `assume(false)`, `#[kani::stub]`, Trojan Bidi) fail
    closed to `UNRESOLVED`.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
import hashlib
import inspect
import json
from pathlib import Path
import re
import time
from typing import Any, Optional, Union

from engine.epistemic_state import EpistemicStatus

_BOUNDED_PROVERS: frozenset[str] = frozenset({"kani", "cbmc", "kani_bmc", "cbmc_bmc"})
_CBMC_ASSUME_FALSE_RX = re.compile(r"\b__CPROVER_assume\s*\(\s*(?:0|false)\s*\)", re.IGNORECASE)
_DAFNY_ENSURES_RX = re.compile(
    r"\bensures\s+(.+?)(?=(?:\s*(?:\brequires\b|\bensures\b|\bmodifies\b|\bdecreases\b|\breads\b)|[;{\r\n]|$))",
    re.MULTILINE,
)
_DAFNY_ASSERT_RX = re.compile(r"\bassert\s+(.+?)\s*;", re.MULTILINE)
_VERUS_ENSURES_RX = re.compile(
    r"\bensures\s+(.+?)(?=(?:\s*(?:\brequires\b|\bensures\b|\brecommends\b|\bdecreases\b)|[{;]|$))",
    re.DOTALL,
)
_VERUS_ASSERT_RX = re.compile(r"\bassert\s*\((.+?)\)\s*;", re.DOTALL)
_FSTAR_ENSURES_RX = re.compile(r"\bensures\s+(.+?)(?=(?:\s*\b(?:requires|decreases)\b|\r?\n\s*(?:let|val|type|and)\b|$))", re.DOTALL)
_FSTAR_ASSERT_RX = re.compile(r"\bassert\s*\((.+?)\)", re.DOTALL)
_LEAN_THM_RX = re.compile(
    r"\b(?:theorem|lemma|example)\b(?:\s+[A-Za-z0-9_.']+)?(?:\s*(?:\([^)]*\)|\{[^}]*\}|\[[^\]]*\]))*\s*:\s*(.+?)\s*(?::=|\bwhere\b)",
    re.DOTALL,
)
_ROCQ_THM_RX = re.compile(
    r"\b(?:Theorem|Lemma|Proposition|Corollary|Fact|Remark)\b(?:\s+[A-Za-z0-9_.']+)?(?:\s*(?:\([^)]*\)|\{[^}]*\}))*\s*:\s*(.+?)\.",
    re.DOTALL,
)
_ISABELLE_THM_RX = re.compile(
    r"\b(?:lemma|theorem|corollary|proposition)\b[^\"]*\"([^\"]+)\"",
    re.DOTALL,
)
_REFL_CMP_RX = re.compile(
    r"^([A-Za-z0-9_.\-]+)\s*(?:==|=|===|<=|>=|<=>|<==>)\s*([A-Za-z0-9_.\-]+)$"
)
_ARITH_OP_RX = re.compile(r"(?:\+|\-|\*|/|%|<<|>>|\[[^\]]+\])")


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    # Trim any unmatched outer closing parens captured from enclosing `(ensures (...))`
    while s.endswith(")") and s.count(")") > s.count("("):
        s = s[:-1].strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        balanced = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    balanced = False
                    break
        if balanced and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _is_tautological_expr(raw_expr: str) -> bool:
    """Returns True if an obligation expression is syntactically trivial/tautological."""
    # Strip line and block comments
    cleaned = re.sub(r"//[^\r\n]*", "", str(raw_expr or ""))
    cleaned = re.sub(r"--[^\r\n]*", "", cleaned)
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"\(\*.*?\*\)", "", cleaned, flags=re.DOTALL)
    cleaned = cleaned.strip().rstrip(",;").strip()
    cleaned = _strip_outer_parens(cleaned)
    if not cleaned:
        return True

    low = re.sub(r"\s+", " ", cleaned).strip().lower()
    if low in ("true", "!false", "not false", "¬false", "¬ false", "tt", "()"):
        return True

    # Strip F* / Lean / Rocq lambda/quantifier prefixes like `fun _ -> True` or `forall x, True`
    m_fun = re.match(r"^(?:fun|λ)\s+[^->]+->\s*(.+)$", cleaned, flags=re.DOTALL)
    if m_fun:
        return _is_tautological_expr(m_fun.group(1))
    m_forall = re.match(r"^(?:forall|∀)\s+[^,:]+[,:]\s*(.+)$", cleaned, flags=re.DOTALL)
    if m_forall:
        return _is_tautological_expr(m_forall.group(1))

    # Disjunction with literal `true` (e.g. `true || P`, `P || true`, `True \/ P`)
    if re.search(r"(?:^|(?:\|\||\\/|∨|\bor\b)\s*)true(?:\s*(?:\|\||\\/|∨|\bor\b)|$)", low):
        if "||" in low or "\\/" in low or "∨" in low or re.search(r"\bor\b", low):
            return True

    # Implication concluding literal `true` (e.g. `P ==> true`, `P -> True`)
    m_imp = re.search(r"(?:==>|->|→)\s*([^=->→]+)$", cleaned)
    if m_imp and _is_tautological_expr(m_imp.group(1)):
        return True

    # Reflexive comparison: `x == x`, `x = x`, `x >= x`, `x <= x`, `1 == 1`
    m_refl = _REFL_CMP_RX.match(cleaned)
    if m_refl and m_refl.group(1).strip() == m_refl.group(2).strip():
        return True

    # Conjunction where every conjunct is tautological
    if "&&" in cleaned or "/\\" in cleaned or "∧" in cleaned:
        parts = re.split(r"&&|/\\|∧", cleaned)
        if parts and all(_is_tautological_expr(p) for p in parts):
            return True

    return False


def _has_vacuous_proof_obligations(
    prover: str,
    proof_source: str,
    finding: Optional[Mapping[str, Any]] = None,
) -> bool:
    """Returns True if `proof_source` has no non-trivial security postcondition/assertion (Theorem 14)."""
    src = str(proof_source or "").strip()
    if not src:
        return False
    norm = _normalize_prover_id(prover)

    if norm == "dafny":
        clauses = [m.group(1) for m in _DAFNY_ENSURES_RX.finditer(src)] + [
            m.group(1) for m in _DAFNY_ASSERT_RX.finditer(src)
        ]
        non_trivial = [c for c in clauses if not _is_tautological_expr(c)]
        return len(non_trivial) == 0

    if norm == "verus":
        raw_clauses: list[str] = []
        for m in _VERUS_ENSURES_RX.finditer(src):
            for part in m.group(1).split(","):
                if part.strip():
                    raw_clauses.append(part)
        for m in _VERUS_ASSERT_RX.finditer(src):
            raw_clauses.append(m.group(1))
        non_trivial = [c for c in raw_clauses if not _is_tautological_expr(c)]
        if non_trivial:
            return False
        # Verus implicitly proves machine-integer overflow and slice bounds ONLY for
        # arithmetic/memory bug classes when the function body actually contains arithmetic/indexing.
        fdict = finding or {}
        blob = " ".join(
            str(fdict.get(k) or "") for k in ("bug_class", "cwe", "cwe_id", "title", "category")
        ).lower()
        is_overflow_or_bounds = any(
            tok in blob
            for tok in (
                "arithmetic_overflow",
                "memory_corruption",
                "large_allocation_oom",
                "overflow",
                "underflow",
                "out-of-bounds",
                "bounds",
                "cwe-190",
                "cwe-191",
                "cwe-119",
                "cwe-125",
                "cwe-787",
            )
        )
        body_m = re.search(r"fn\s+[^{]+\{(.+)\}", src, re.DOTALL)
        if is_overflow_or_bounds and body_m and _ARITH_OP_RX.search(body_m.group(1)):
            return False
        return True

    if norm == "fstar_hacl":
        if "missing_obligations=1" in src or "untranslated" in src.lower():
            return True
        clauses = [m.group(1) for m in _FSTAR_ENSURES_RX.finditer(src)] + [
            m.group(1) for m in _FSTAR_ASSERT_RX.finditer(src)
        ]
        non_trivial: list[str] = []
        is_nat_stub_zero = bool(re.search(r":\s*Tot\s*\(?\s*nat\s*\)?\s*=\s*0\b", src))
        for c in clauses:
            if _is_tautological_expr(c):
                continue
            # Catch vacuous `let r = fn ... in r >= 0` when fn returns `Tot nat = 0`
            if is_nat_stub_zero and re.search(r"\bin\s+[A-Za-z_][A-Za-z0-9_]*\s*>=\s*0\b", c):
                continue
            non_trivial.append(c)
        return len(non_trivial) == 0

    if norm == "lean4_ecosystem":
        goals = [m.group(1) for m in _LEAN_THM_RX.finditer(src)]
        non_trivial = [g for g in goals if not _is_tautological_expr(g)]
        return len(non_trivial) == 0

    if norm == "rocq_mathcomp":
        goals = [m.group(1) for m in _ROCQ_THM_RX.finditer(src)]
        non_trivial = [g for g in goals if not _is_tautological_expr(g)]
        return len(non_trivial) == 0

    if norm == "isabelle_hol":
        goals = [m.group(1) for m in _ISABELLE_THM_RX.finditer(src)]
        non_trivial = [g for g in goals if not _is_tautological_expr(g)]
        return len(non_trivial) == 0

    return False


def _fallback_evaluate_signal_shield(
    *,
    slice_grounded: bool,
    anti_cheat_clean: bool,
    guard_discharged: bool,
    is_bounded_only: bool,
    missing_obligations: int = 0,
) -> str:
    """Local mirror of Lean 4 `RFCHunt.EvidenceVerifier.evaluateSignalShield` (Theorems 13 & 14)."""
    if (
        bool(slice_grounded)
        and bool(anti_cheat_clean)
        and bool(guard_discharged)
        and (not bool(is_bounded_only))
        and int(missing_obligations) == 0
    ):
        return EpistemicStatus.REFUTED.value
    return EpistemicStatus.UNRESOLVED.value


def _eval_epistemic_signal_shield(
    *,
    slice_grounded: bool,
    anti_cheat_clean: bool,
    guard_discharged: bool,
    is_bounded_only: bool,
    missing_obligations: int,
) -> str:
    """Delegates to `engine.epistemic_state.evaluate_signal_shield` when present, else identical Lean 4 mirror."""
    try:
        import engine.epistemic_state as epistemic_state_mod

        fn = getattr(epistemic_state_mod, "evaluate_signal_shield", None)
        if callable(fn):
            raw = fn(
                slice_grounded=bool(slice_grounded),
                anti_cheat_clean=bool(anti_cheat_clean),
                guard_discharged=bool(guard_discharged),
                is_bounded_only=bool(is_bounded_only),
                missing_obligations=int(missing_obligations),
            )
            if isinstance(raw, EpistemicStatus):
                return raw.value
            val = str(raw or "").strip().upper()
            if val in (EpistemicStatus.REFUTED.value, EpistemicStatus.UNRESOLVED.value):
                return val
    except (ImportError, AttributeError, TypeError, ValueError):
        pass
    return _fallback_evaluate_signal_shield(
        slice_grounded=bool(slice_grounded),
        anti_cheat_clean=bool(anti_cheat_clean),
        guard_discharged=bool(guard_discharged),
        is_bounded_only=bool(is_bounded_only),
        missing_obligations=int(missing_obligations),
    )


def _normalize_prover_id(prover: str) -> str:
    low = str(prover or "").strip().lower()
    aliases = {
        "lean": "lean4_ecosystem",
        "lean4": "lean4_ecosystem",
        "lean4_ecosystem": "lean4_ecosystem",
        "rocq": "rocq_mathcomp",
        "coq": "rocq_mathcomp",
        "rocq_mathcomp": "rocq_mathcomp",
        "isabelle": "isabelle_hol",
        "isabelle_hol": "isabelle_hol",
        "fstar": "fstar_hacl",
        "fstar_hacl": "fstar_hacl",
        "dafny": "dafny",
        "verus": "verus",
        "kani": "kani",
        "kani_bmc": "kani",
        "cbmc": "cbmc",
        "cbmc_bmc": "cbmc",
        "aeneas": "aeneas_charon",
        "charon": "aeneas_charon",
        "aeneas_charon": "aeneas_charon",
    }
    return aliases.get(low, low)


def _compute_proof_digest(prover: str, slice_sha256: str, proof_source: str) -> str:
    payload = f"{prover}\n{slice_sha256}\n{proof_source}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


def _coerce_mapping(obj: Any) -> dict[str, Any]:
    if obj is None:
        return {}
    if isinstance(obj, Mapping):
        return dict(obj)
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        res = obj.to_dict()
        if isinstance(res, Mapping):
            return dict(res)
    if hasattr(obj, "__dict__"):
        return {k: v for k, v in vars(obj).items() if not k.startswith("_")}
    return {}


def _extract_grounded_artifact(
    finding: dict[str, Any],
    *,
    repo_root: Optional[Union[str, Path]] = None,
) -> dict[str, Any]:
    """Lazily invokes `engine.real_code_slice_extractor.build_grounded_prover_artifact` fail-closed."""
    try:
        from engine.real_code_slice_extractor import build_grounded_prover_artifact
    except ImportError:
        return {
            "slice_grounded": False,
            "reason": "real_code_slice_extractor_unavailable",
            "slice_sha256": str(finding.get("slice_sha256") or ""),
            "prover": str(finding.get("prover") or ""),
            "prover_source": "",
        }

    try:
        sig = inspect.signature(build_grounded_prover_artifact)
        params = sig.parameters
        kwargs: dict[str, Any] = {}
        if "repo_root" in params:
            kwargs["repo_root"] = repo_root
        elif "repo_path" in params:
            kwargs["repo_path"] = repo_root
        elif any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            kwargs["repo_root"] = repo_root
        if "prover" in params and finding.get("prover"):
            kwargs["prover"] = str(finding.get("prover"))
        raw_art = build_grounded_prover_artifact(finding, **kwargs)
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        return {
            "slice_grounded": False,
            "reason": f"slice_extraction_error:{type(exc).__name__}",
            "slice_sha256": str(finding.get("slice_sha256") or ""),
            "prover": str(finding.get("prover") or ""),
            "prover_source": "",
        }
    return _coerce_mapping(raw_art)


def _audit_proof_source(prover: str, proof_source: str) -> dict[str, Any]:
    """Runs `engine.formal_prover_suite.audit_formal_proof_integrity` plus CBMC assume(false) check."""
    if not proof_source.strip():
        return {"clean": True, "prover": prover, "violations": [], "violation_count": 0}
    try:
        from engine.formal_prover_suite import audit_formal_proof_integrity

        audit = audit_formal_proof_integrity(prover or "lean4_ecosystem", proof_source)
    except ImportError:
        return {"clean": False, "prover": prover, "violations": [{"rule_id": "AUDIT_UNAVAILABLE"}], "violation_count": 1}

    norm = _normalize_prover_id(prover)
    if norm == "cbmc" and _CBMC_ASSUME_FALSE_RX.search(proof_source):
        viols = list(audit.get("violations") or [])
        viols.append(
            {
                "rule_id": "FORMAL-CHEAT-CBMC_ASSUME_FALSE",
                "token": "__CPROVER_assume(false)",
                "file_path": "<memory>",
                "line_number": 1,
                "severity": "HIGH",
                "cwe": "CWE-754",
            }
        )
        audit = {
            **audit,
            "clean": False,
            "violations": viols,
            "violation_count": len(viols),
        }
    return audit


def _invoke_prover_runner(
    prover_runner: Callable[..., Any],
    prover: str,
    grounded_finding: dict[str, Any],
    *,
    repo_root: Optional[Union[str, Path]],
    prover_source: str,
    artifact: dict[str, Any],
) -> dict[str, Any]:
    sig = inspect.signature(prover_runner)
    params = sig.parameters
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    kwargs: dict[str, Any] = {}
    if "repo_root" in params or has_varkw:
        kwargs["repo_root"] = repo_root
    if "repo_path" in params:
        kwargs["repo_path"] = repo_root
    if "prover_source" in params:
        kwargs["prover_source"] = prover_source
    if "proof_source" in params:
        kwargs["proof_source"] = prover_source
    if "artifact" in params:
        kwargs["artifact"] = artifact
    res = prover_runner(prover, grounded_finding, **kwargs)
    return _coerce_mapping(res)


@dataclass
class SignalShieldVerdict:
    suppressed: bool
    epistemic_status: str
    reason: str
    prover: str
    slice_grounded: bool
    anti_cheat_clean: bool
    is_bounded_only: bool
    guard_discharged: bool
    missing_obligations: int
    slice_sha256: str
    proof_digest: str
    independent_oracle_id: str = "formal_signal_shield"
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_finding_signal_shield(
    finding: dict[str, Any],
    repo_root: Optional[Union[str, Path]] = None,
    formal_result: Optional[dict[str, Any]] = None,
    *,
    prover_runner: Optional[Callable[..., dict[str, Any]]] = None,
    run_live_prover: bool = True,
) -> SignalShieldVerdict:
    """
    Evaluates a finding under RFCHunt's Formal Signal Shield (Lean 4 Theorems 13 & 14).
    Returns `suppressed=True` and `epistemic_status='REFUTED'` ONLY when the safety
    proof is grounded in a real extracted code slice, anti-cheat clean, guard-discharged,
    unbounded (never bounded-only BMC), and has zero missing obligations.
    """
    t0 = time.monotonic()
    finding_dict = dict(finding) if isinstance(finding, Mapping) else {}

    def _finish(
        *,
        suppressed: bool,
        epistemic_status: str,
        reason: str,
        prover: str,
        slice_grounded: bool,
        anti_cheat_clean: bool,
        is_bounded_only: bool,
        guard_discharged: bool,
        missing_obligations: int,
        slice_sha256: str,
        proof_digest: str = "",
    ) -> SignalShieldVerdict:
        return SignalShieldVerdict(
            suppressed=suppressed,
            epistemic_status=epistemic_status,
            reason=reason,
            prover=prover,
            slice_grounded=slice_grounded,
            anti_cheat_clean=anti_cheat_clean,
            is_bounded_only=is_bounded_only,
            guard_discharged=guard_discharged,
            missing_obligations=missing_obligations,
            slice_sha256=slice_sha256,
            proof_digest=proof_digest,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )

    if formal_result is not None:
        fr = _coerce_mapping(formal_result)
        prover = _normalize_prover_id(str(fr.get("prover") or fr.get("tool") or finding_dict.get("prover") or ""))
        slice_sha256 = str(fr.get("slice_sha256") or finding_dict.get("slice_sha256") or "").strip()
        proof_source = str(
            fr.get("proof_source")
            or fr.get("prover_source")
            or fr.get("reproducer_code")
            or ""
        )
        synthetic_flag = bool(fr.get("synthetic_stub", False))
        prov = fr.get("provenance") if isinstance(fr.get("provenance"), Mapping) else {}
        if bool(prov.get("synthetic_stub", False)):
            synthetic_flag = True

        slice_grounded = bool(fr.get("slice_grounded", False)) and not synthetic_flag
        missing_obligations = max(
            0,
            int(fr.get("missing_obligations") or prov.get("missing_obligations") or 0),
        )
        if _has_vacuous_proof_obligations(prover, proof_source, finding=finding_dict):
            missing_obligations = max(1, missing_obligations)
        if "guard_discharged" in fr:
            guard_discharged = bool(fr.get("guard_discharged"))
        else:
            st_low = str(fr.get("status") or "").strip().lower()
            ep_up = str(fr.get("epistemic_status") or "").strip().upper()
            guard_discharged = (st_low == "refuted_explicit_guard") or (ep_up == EpistemicStatus.REFUTED.value)

        is_bmc = prover in _BOUNDED_PROVERS or str(fr.get("verifier_class") or "").strip().lower() == "bounded_model_checker"
        if is_bmc:
            unbounded_ok = bool(fr.get("unbounded_loop_free_certified", False)) and (fr.get("is_bounded_only") is False)
            is_bounded_only = not unbounded_ok
        else:
            is_bounded_only = bool(fr.get("is_bounded_only", False))

        anti_cheat_clean = bool(fr.get("anti_cheat_clean", True))
        if isinstance(prov.get("anti_cheat"), Mapping) and prov["anti_cheat"].get("clean") is False:
            anti_cheat_clean = False
        if proof_source.strip():
            audit = _audit_proof_source(prover, proof_source)
            if not audit.get("clean", False):
                anti_cheat_clean = False
    else:
        artifact = _extract_grounded_artifact(finding_dict, repo_root=repo_root)
        prover = _normalize_prover_id(
            str(artifact.get("prover") or artifact.get("prover_target") or finding_dict.get("prover") or "")
        )
        slice_sha256 = str(artifact.get("slice_sha256") or finding_dict.get("slice_sha256") or "").strip()
        proof_source = str(
            artifact.get("prover_source")
            or artifact.get("proof_source")
            or artifact.get("source_code")
            or ""
        )
        slice_grounded = bool(artifact.get("slice_grounded", False)) and not bool(
            artifact.get("synthetic_stub", False)
        )
        if not slice_grounded or not proof_source.strip():
            return _finish(
                suppressed=False,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                reason="blocked_ungrounded_or_synthetic_stub",
                prover=prover,
                slice_grounded=False,
                anti_cheat_clean=True,
                is_bounded_only=bool(prover in _BOUNDED_PROVERS),
                guard_discharged=False,
                missing_obligations=max(0, int(artifact.get("missing_obligations") or 0)),
                slice_sha256=slice_sha256,
            )

        if not prover:
            try:
                from engine.formal_prover_suite import select_provers_for_finding

                selected = select_provers_for_finding(
                    finding_dict,
                    repo_path=Path(repo_root) if repo_root else None,
                )
                prover = _normalize_prover_id(selected[0]) if selected else "lean4_ecosystem"
            except ImportError:
                prover = "lean4_ecosystem"

        pre_audit = _audit_proof_source(prover, proof_source)
        if not pre_audit.get("clean", False):
            return _finish(
                suppressed=False,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                reason="blocked_anticheat_violation",
                prover=prover,
                slice_grounded=True,
                anti_cheat_clean=False,
                is_bounded_only=bool(prover in _BOUNDED_PROVERS),
                guard_discharged=False,
                missing_obligations=max(0, int(artifact.get("missing_obligations") or 0)),
                slice_sha256=slice_sha256,
            )

        is_bmc = prover in _BOUNDED_PROVERS
        if is_bmc:
            unbounded_ok = bool(artifact.get("unbounded_loop_free_certified", False)) and (
                artifact.get("is_bounded_only") is False
            )
            if not unbounded_ok:
                return _finish(
                    suppressed=False,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    reason="blocked_bounded_only_verification",
                    prover=prover,
                    slice_grounded=True,
                    anti_cheat_clean=True,
                    is_bounded_only=True,
                    guard_discharged=False,
                    missing_obligations=max(0, int(artifact.get("missing_obligations") or 0)),
                    slice_sha256=slice_sha256,
                )

        if not run_live_prover and prover_runner is None:
            return _finish(
                suppressed=False,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                reason="live_prover_disabled_no_formal_result",
                prover=prover,
                slice_grounded=True,
                anti_cheat_clean=True,
                is_bounded_only=False,
                guard_discharged=False,
                missing_obligations=max(0, int(artifact.get("missing_obligations") or 1)),
                slice_sha256=slice_sha256,
            )

        grounded_finding = dict(finding_dict)
        grounded_finding["proof_source"] = proof_source
        grounded_finding["prover_source"] = proof_source
        grounded_finding["slice_sha256"] = slice_sha256
        grounded_finding["slice_grounded"] = True

        if prover_runner is not None:
            run_res = _invoke_prover_runner(
                prover_runner,
                prover,
                grounded_finding,
                repo_root=repo_root,
                prover_source=proof_source,
                artifact=artifact,
            )
        else:
            from engine.formal_prover_suite import run_formal_prover

            ev_res = run_formal_prover(
                prover,
                grounded_finding,
                repo_path=repo_root,
            )
            run_res = _coerce_mapping(ev_res)

        prover = _normalize_prover_id(str(run_res.get("prover") or run_res.get("tool") or prover))
        proof_source = str(
            run_res.get("proof_source")
            or run_res.get("prover_source")
            or run_res.get("reproducer_code")
            or proof_source
        )
        missing_obligations = max(
            0,
            int(
                run_res.get("missing_obligations")
                if run_res.get("missing_obligations") is not None
                else (
                    (run_res.get("provenance") or {}).get("missing_obligations")
                    if isinstance(run_res.get("provenance"), Mapping)
                    and (run_res.get("provenance") or {}).get("missing_obligations") is not None
                    else (artifact.get("missing_obligations") or 0)
                )
            ),
        )
        if _has_vacuous_proof_obligations(prover, proof_source, finding=finding_dict):
            missing_obligations = max(1, missing_obligations)
        if "guard_discharged" in run_res:
            guard_discharged = bool(run_res.get("guard_discharged"))
        else:
            st_low = str(run_res.get("status") or "").strip().lower()
            ep_up = str(run_res.get("epistemic_status") or "").strip().upper()
            guard_discharged = (st_low == "refuted_explicit_guard") and (ep_up == EpistemicStatus.REFUTED.value)

        is_bmc = prover in _BOUNDED_PROVERS or str(run_res.get("verifier_class") or "").strip().lower() == "bounded_model_checker"
        if is_bmc:
            unbounded_ok = bool(run_res.get("unbounded_loop_free_certified", False)) and (
                run_res.get("is_bounded_only") is False
            )
            is_bounded_only = not unbounded_ok
        else:
            is_bounded_only = bool(run_res.get("is_bounded_only", False))

        prov = run_res.get("provenance") if isinstance(run_res.get("provenance"), Mapping) else {}
        anti_cheat_clean = bool(run_res.get("anti_cheat_clean", True))
        if isinstance(prov.get("anti_cheat"), Mapping) and prov["anti_cheat"].get("clean") is False:
            anti_cheat_clean = False
        if proof_source.strip():
            post_audit = _audit_proof_source(prover, proof_source)
            if not post_audit.get("clean", False):
                anti_cheat_clean = False

    # Enforce Lean 4 Theorem 13 (Anti-Synthetic-Stub)
    if not slice_grounded:
        return _finish(
            suppressed=False,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            reason="blocked_ungrounded_or_synthetic_stub",
            prover=prover,
            slice_grounded=False,
            anti_cheat_clean=anti_cheat_clean,
            is_bounded_only=is_bounded_only,
            guard_discharged=guard_discharged,
            missing_obligations=missing_obligations,
            slice_sha256=slice_sha256,
        )

    # Enforce Lean 4 Theorem 14 (Anti-Cheat Law)
    if not anti_cheat_clean:
        return _finish(
            suppressed=False,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            reason="blocked_anticheat_violation",
            prover=prover,
            slice_grounded=True,
            anti_cheat_clean=False,
            is_bounded_only=is_bounded_only,
            guard_discharged=guard_discharged,
            missing_obligations=missing_obligations,
            slice_sha256=slice_sha256,
        )

    # Enforce Lean 4 Theorem 14 (Anti-Bounded-Refutation Law)
    if is_bounded_only:
        return _finish(
            suppressed=False,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            reason="blocked_bounded_only_verification",
            prover=prover,
            slice_grounded=True,
            anti_cheat_clean=True,
            is_bounded_only=True,
            guard_discharged=guard_discharged,
            missing_obligations=missing_obligations,
            slice_sha256=slice_sha256,
        )

    # Enforce exact Lean 4 `evaluateSignalShield` equivalence
    eval_status = _eval_epistemic_signal_shield(
        slice_grounded=slice_grounded,
        anti_cheat_clean=anti_cheat_clean,
        guard_discharged=guard_discharged,
        is_bounded_only=is_bounded_only,
        missing_obligations=missing_obligations,
    )
    if eval_status == EpistemicStatus.REFUTED.value:
        digest = _compute_proof_digest(prover, slice_sha256, proof_source)
        return _finish(
            suppressed=True,
            epistemic_status=EpistemicStatus.REFUTED.value,
            reason="formal_safety_proof_guard_airtight",
            prover=prover,
            slice_grounded=True,
            anti_cheat_clean=True,
            is_bounded_only=False,
            guard_discharged=True,
            missing_obligations=0,
            slice_sha256=slice_sha256,
            proof_digest=digest,
        )

    fail_reason = "missing_proof_obligations" if missing_obligations > 0 else "guard_not_discharged"
    return _finish(
        suppressed=False,
        epistemic_status=EpistemicStatus.UNRESOLVED.value,
        reason=fail_reason,
        prover=prover,
        slice_grounded=slice_grounded,
        anti_cheat_clean=anti_cheat_clean,
        is_bounded_only=is_bounded_only,
        guard_discharged=guard_discharged,
        missing_obligations=missing_obligations,
        slice_sha256=slice_sha256,
    )


def run_signal_shield_batch(
    findings: Sequence[dict[str, Any]],
    repo_root: Optional[Union[str, Path]] = None,
    *,
    audit_output_path: Optional[Union[str, Path]] = None,
    prover_runner: Optional[Callable[..., dict[str, Any]]] = None,
    run_live_prover: bool = True,
    include_proven_runtime: bool = False,
) -> dict[str, Any]:
    """
    Runs Formal Signal Shield over a batch of candidate findings, mutating
    airtight-refuted findings in-place and returning structured audit telemetry.
    Findings already at `PROVEN_RUNTIME` are skipped unless `include_proven_runtime=True`.
    """
    checked = 0
    suppressed_fp = 0
    blocked_stub = 0
    blocked_bounded = 0
    blocked_anticheat = 0
    by_prover: dict[str, dict[str, int]] = {}
    verdicts: list[dict[str, Any]] = []

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        ep_cur = str(finding.get("epistemic_status") or "").strip().upper()
        if ep_cur == EpistemicStatus.PROVEN_RUNTIME.value and not include_proven_runtime:
            continue

        checked += 1
        pre_result = finding.get("formal_signal_shield_result")
        verdict = evaluate_finding_signal_shield(
            finding,
            repo_root=repo_root,
            formal_result=pre_result if isinstance(pre_result, Mapping) else None,
            prover_runner=prover_runner,
            run_live_prover=run_live_prover,
        )
        v_dict = verdict.to_dict()
        verdicts.append(v_dict)

        p_key = verdict.prover or "unknown"
        p_stats = by_prover.setdefault(p_key, {"checked": 0, "suppressed": 0, "blocked": 0})
        p_stats["checked"] += 1

        if verdict.suppressed:
            suppressed_fp += 1
            p_stats["suppressed"] += 1
            finding["formal_signal_shield_refuted"] = True
            finding["formal_signal_shield"] = v_dict
            finding["epistemic_status"] = EpistemicStatus.REFUTED.value
            finding["independent_oracle_id"] = verdict.independent_oracle_id
            finding["ticket_state"] = "informative_prevented"
        else:
            p_stats["blocked"] += 1
            if verdict.reason == "blocked_ungrounded_or_synthetic_stub":
                blocked_stub += 1
            elif verdict.reason == "blocked_bounded_only_verification":
                blocked_bounded += 1
            elif verdict.reason == "blocked_anticheat_violation":
                blocked_anticheat += 1

    telemetry: dict[str, Any] = {
        "signal_shield_checked": checked,
        "signal_shield_suppressed_fp": suppressed_fp,
        "signal_shield_blocked_stub_attempt": blocked_stub,
        "signal_shield_blocked_bounded_attempt": blocked_bounded,
        "signal_shield_blocked_anticheat": blocked_anticheat,
        "signal_shield_by_prover": by_prover,
        "verdicts": verdicts,
    }

    if audit_output_path is not None:
        out_p = Path(audit_output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(telemetry, indent=2, sort_keys=True), encoding="utf-8")

    return telemetry


__all__ = [
    "SignalShieldVerdict",
    "evaluate_finding_signal_shield",
    "run_signal_shield_batch",
]
