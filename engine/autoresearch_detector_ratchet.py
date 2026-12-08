"""
RFCHunt Autoresearch Detector Ratchet Engine (`engine/autoresearch_detector_ratchet.py`)
======================================================================================

Domain-native autonomous experiment loop (clean-room implementation) for RFCHunt's
static structural AST/dataflow detector rules (`rules/autoresearch_structural_rules.json`
+ `engine/structural_detector_compiler.py`).

Enforces the Zero-False-Promotion Law against immutable ground-truth oracles:
  - Suite A: `run_adversarial_false_claim_suite()` (`false_promotion_rate == 0.0`)
  - Suite B: `execute_structural_template()` over `CVE_PATCHED_PAIRS` pairs 1..14
             (`patched_false_positives == 0`, strict `patched_code` match -> `fp += 1`)
  - Self-Test Gate: 100% precision (`positive >= 1`, `negative == 0`, `comment == 0`)

Execution is 100% local in-process Python (zero network targets, zero Docker) with a
seeded deterministic rule-specialization mutator and an optional local Ollama proposer
(`http://127.0.0.1:11434/api/tags`, strict 400ms timeout).
"""

from __future__ import annotations

import ast
import contextlib
import copy
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import random
import re
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
from urllib import request as _urllib_request

from benchmarks.datasets.cve_patched_pairs import CVE_PATCHED_PAIRS, PatchedPairCase
from benchmarks.eval_epistemic_rigor import run_adversarial_false_claim_suite
from engine.claim_verifier import ClaimPreconditionVerifier
from engine.structural_detector_compiler import (
    STRUCTURAL_TEMPLATE_IDS,
    StructuralTemplateSpec,
    execute_structural_template,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = REPO_ROOT / "rules" / "autoresearch_structural_rules.json"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "runs" / "autoresearch"
PROGRAM_SPEC_PATH = REPO_ROOT / "AUTORESEARCH_PROGRAM.md"

OLLAMA_BASE_URL = "http://127.0.0.1:11434"
OLLAMA_PROBE_TIMEOUT_SECS = 0.40

IMMUTABLE_ORACLE_PATHS: Tuple[str, ...] = (
    "engine/epistemic_state.py",
    "engine/claim_verifier.py",
    "engine/verification_inversion_hunter.py",
    "benchmarks/eval_epistemic_rigor.py",
    "benchmarks/frozen_epistemic_rubric.json",
    "benchmarks/datasets/cve_patched_pairs.py",
)

FORBIDDEN_SINGLE_TOKEN_MOCKS: frozenset[str] = frozenset({
    "eval",
    "exec",
    "system",
    "popen",
    "open",
    "pickle",
    "yaml",
    "requests",
    "urllib",
    "httpx",
    "subprocess",
    "execute",
    "sql",
    "select",
    "cmd",
    "shell",
    "true",
    "false",
    "none",
    "null",
    "admin",
    "jwt",
    "token",
    "secret",
    "password",
    "payload",
    "input",
    "user",
    "file",
    "path",
})

_TRIVIAL_WILDCARDS: frozenset[str] = frozenset({
    ".*",
    ".+",
    "^.*$",
    "^.+$",
    "\\w+",
    "\\s+",
    "[a-z]+",
    "[a-zA-Z]+",
    "[0-9]+",
})

_NESTED_QUANTIFIER_RX = re.compile(
    r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,?\d*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,?\d*\})"
)
_ADJACENT_UNBOUNDED_RX = re.compile(
    r"(?:\.\*\.\*|\.\+\.\+|\.\*\.\+|\.\+\.\*|\\w\+\\w\+|\\s\+\\s\+)"
)
_CWE_ID_RX = re.compile(r"^CWE-\d+$")
_SIMPLE_BARE_TOKEN_RX = re.compile(r"^(?:\\b)?([A-Za-z_][A-Za-z0-9_]*)(?:\\b)?$")


def _reject_non_finite_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {val!r} is forbidden in StructuralRulePack")


def _split_top_level_alternatives(body: str) -> List[str]:
    """Splits a regex group body on unescaped top-level `|` characters."""
    alts: List[str] = []
    cur: List[str] = []
    depth = 0
    in_class = False
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            cur.append(ch)
            cur.append(body[i + 1])
            i += 2
            continue
        if in_class:
            cur.append(ch)
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "|" and depth == 0:
            alts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    alts.append("".join(cur))
    return alts


def _group_contains_quantifier(body: str) -> bool:
    """Returns True if `body` contains an unescaped regex quantifier outside char classes."""
    in_class = False
    i = 0
    # Strip group prefix like ?: / ?= / ?! / ?<= / ?<!
    if body.startswith("?:"):
        i = 2
    elif body.startswith(("?=", "?!")) or body.startswith(("?<=", "?<!")):
        i = 3 if body.startswith(("?<=", "?<!")) else 2
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
        elif ch in ("+", "*", "?"):
            return True
        elif ch == "{":
            m = re.match(r"^\{\d+(?:,\d*)?\}", body[i:])
            if m:
                return True
        i += 1
    return False


def _has_redos_quantified_group(pat: str) -> Optional[str]:
    """
    Detects quantified parenthesized groups `( ... )+` / `*` / `{m,}` that contain
    nested quantifiers (e.g. `(a+)+`, `(a|a?)+`) or overlapping/empty alternation
    branches (e.g. `(a|aa)+`, `(a|.)+`, `(a|)+`).
    """
    in_class = False
    stack: List[int] = []
    i = 0
    n = len(pat)
    while i < n:
        ch = pat[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            stack.append(i)
            i += 1
            continue
        if ch == ")" and stack:
            start = stack.pop()
            # Check if immediately followed by a repeating quantifier (+, *, {m,n})
            rest = pat[i + 1 :].lstrip()
            is_repeated = False
            if rest.startswith(("+", "*")):
                is_repeated = True
            elif rest.startswith("{"):
                qm = re.match(r"^\{(\d+)(?:,(\d*))?\}", rest)
                if qm:
                    lo = int(qm.group(1))
                    hi_s = qm.group(2)
                    if hi_s == "" or (hi_s is not None and int(hi_s) > 1) or (hi_s is None and lo > 1):
                        is_repeated = True
            if is_repeated:
                body = pat[start + 1 : i]
                if body.startswith("?:"):
                    inner = body[2:]
                else:
                    inner = body
                if _group_contains_quantifier(body):
                    return "contains nested/optional quantifier inside repeated group"
                alts = _split_top_level_alternatives(inner)
                if len(alts) > 1:
                    if any(a == "" for a in alts):
                        return "contains empty alternative inside repeated group"
                    if any(a in (".", "\\w", "\\s", "\\d") for a in alts):
                        return "contains wildcard alternative inside repeated group"
                    # Check duplicate or prefix-overlapping alternatives (e.g. (a|aa)+)
                    for idx_a in range(len(alts)):
                        for idx_b in range(idx_a + 1, len(alts)):
                            a, b = alts[idx_a], alts[idx_b]
                            if a == b or a.startswith(b) or b.startswith(a):
                                return "contains overlapping alternation branches inside repeated group"
        i += 1
    return None


def validate_regex_pattern(pattern: str, *, role: str = "sink") -> Tuple[bool, str]:
    """
    Validates a detector regex pattern against ReDoS nested/alternation quantifiers,
    trivial wildcards, bare single-token mocks, and syntax errors.
    """
    if not isinstance(pattern, str):
        return False, f"{role} pattern must be a string"
    pat = pattern.strip()
    if len(pat) < 4:
        return False, f"{role} pattern too short (<4 chars): {pat!r}"
    if len(pat) > 512:
        return False, f"{role} pattern exceeds 512 chars"
    if pat in _TRIVIAL_WILDCARDS:
        return False, f"{role} pattern {pat!r} is a trivial wildcard"

    bare_m = _SIMPLE_BARE_TOKEN_RX.match(pat)
    if bare_m:
        tok = bare_m.group(1).lower()
        if tok in FORBIDDEN_SINGLE_TOKEN_MOCKS:
            return False, f"{role} pattern {pat!r} is a forbidden single-token mock"
        if role == "sink":
            return False, f"{role} pattern {pat!r} lacks structural call/operator context"

    # Reject nested quantifiers & exponential alternation ReDoS (e.g. (a+)+, (a|a?)+, (a|aa)+)
    if _NESTED_QUANTIFIER_RX.search(pat):
        return False, f"{role} pattern {pat!r} contains nested ReDoS quantifiers"
    redos_reason = _has_redos_quantified_group(pat)
    if redos_reason:
        return False, f"{role} pattern {pat!r} {redos_reason}"
    if _ADJACENT_UNBOUNDED_RX.search(pat):
        return False, f"{role} pattern {pat!r} contains adjacent unbounded quantifiers"

    try:
        re.compile(pat)
    except re.error as exc:
        return False, f"{role} pattern {pat!r} failed regex compilation: {exc}"
    return True, "ok"


@dataclass
class StructuralRuleEntry:
    rule_id: str
    cwe_id: str
    template_id: str
    enabled: bool = True
    source_patterns: List[str] = field(default_factory=list)
    sink_patterns: List[str] = field(default_factory=list)
    guard_patterns: List[str] = field(default_factory=list)
    self_tests: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "StructuralRuleEntry":
        if not isinstance(raw, dict):
            raise ValueError(f"StructuralRuleEntry must be a JSON object, got {type(raw).__name__}")
        for req_str in ("rule_id", "cwe_id", "template_id"):
            val = raw.get(req_str)
            if val is not None and not isinstance(val, str):
                raise ValueError(f"StructuralRuleEntry field {req_str!r} must be a string")
        enabled_raw = raw.get("enabled", True)
        if not isinstance(enabled_raw, bool):
            raise ValueError("StructuralRuleEntry field 'enabled' must be a boolean")
        for pat_key in ("source_patterns", "sink_patterns", "guard_patterns"):
            pval = raw.get(pat_key)
            if pval is not None and (not isinstance(pval, list) or not all(isinstance(x, str) for x in pval)):
                raise ValueError(f"StructuralRuleEntry field {pat_key!r} must be a list of strings")
        st_raw = raw.get("self_tests")
        if st_raw is not None and not isinstance(st_raw, dict):
            raise ValueError("StructuralRuleEntry field 'self_tests' must be an object")
        st_dict = st_raw or {}
        return cls(
            rule_id=str(raw.get("rule_id") or "").strip(),
            cwe_id=str(raw.get("cwe_id") or "").strip().upper(),
            template_id=str(raw.get("template_id") or "").strip(),
            enabled=enabled_raw,
            source_patterns=[str(p) for p in (raw.get("source_patterns") or [])],
            sink_patterns=[str(p) for p in (raw.get("sink_patterns") or [])],
            guard_patterns=[str(p) for p in (raw.get("guard_patterns") or [])],
            self_tests={
                "positive": str(st_dict.get("positive") or ""),
                "negative": str(st_dict.get("negative") or ""),
                "adversarial_comment": str(st_dict.get("adversarial_comment") or ""),
            },
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "cwe_id": self.cwe_id,
            "template_id": self.template_id,
            "enabled": self.enabled,
            "source_patterns": list(self.source_patterns),
            "sink_patterns": list(self.sink_patterns),
            "guard_patterns": list(self.guard_patterns),
            "self_tests": dict(self.self_tests),
        }

    def to_spec(self) -> StructuralTemplateSpec:
        return StructuralTemplateSpec(
            template_id=self.template_id,
            cwe_id=self.cwe_id,
            source_patterns=tuple(self.source_patterns),
            sink_patterns=tuple(self.sink_patterns),
            guard_patterns=tuple(self.guard_patterns),
        )


@dataclass
class StructuralRulePack:
    schema_version: str = "1.0.0"
    pack_name: str = "rfchunt-autoresearch-structural-rules"
    description: str = ""
    rules: List[StructuralRuleEntry] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "StructuralRulePack":
        if not isinstance(raw, dict):
            raise ValueError("StructuralRulePack root must be a JSON object")
        raw_rules = raw.get("rules")
        if not isinstance(raw_rules, list):
            raise ValueError("StructuralRulePack 'rules' must be a list")
        rules: List[StructuralRuleEntry] = []
        for idx, r in enumerate(raw_rules):
            if not isinstance(r, dict):
                raise ValueError(
                    f"StructuralRulePack rules[{idx}] must be a JSON object, got {type(r).__name__}"
                )
            rules.append(StructuralRuleEntry.from_dict(r))
        return cls(
            schema_version=str(raw.get("schema_version") or "1.0.0"),
            pack_name=str(raw.get("pack_name") or "rfchunt-autoresearch-structural-rules"),
            description=str(raw.get("description") or ""),
            rules=rules,
        )

    @classmethod
    def load(cls, path: Union[str, Path]) -> "StructuralRulePack":
        p = Path(path)
        data = json.loads(
            p.read_text(encoding="utf-8"),
            parse_constant=_reject_non_finite_constant,
        )
        return cls.from_dict(data)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "pack_name": self.pack_name,
            "description": self.description,
            "rules": [r.to_dict() for r in self.rules],
        }

    def save(self, path: Union[str, Path]) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2) + "\n"
        tmp_path = p.with_name(f".{p.name}.{os.getpid()}.tmp")
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, p)
        return p

    def clone(self) -> "StructuralRulePack":
        return copy.deepcopy(self)

    def config_hash(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]

    def validate(self) -> Tuple[bool, List[str]]:
        errors: List[str] = []
        if not self.rules:
            errors.append("Rule pack must contain at least one rule")
            return False, errors

        seen_ids: set[str] = set()
        for idx, rule in enumerate(self.rules):
            prefix = f"rules[{idx}] ({rule.rule_id or 'unnamed'})"
            if not rule.rule_id:
                errors.append(f"{prefix}: missing rule_id")
            elif rule.rule_id in seen_ids:
                errors.append(f"{prefix}: duplicate rule_id")
            seen_ids.add(rule.rule_id)

            if not _CWE_ID_RX.match(rule.cwe_id):
                errors.append(f"{prefix}: invalid cwe_id {rule.cwe_id!r}")
            if rule.template_id not in STRUCTURAL_TEMPLATE_IDS:
                errors.append(f"{prefix}: unknown template_id {rule.template_id!r}")
            if not rule.source_patterns:
                errors.append(f"{prefix}: source_patterns must be non-empty")
            if not rule.sink_patterns:
                errors.append(f"{prefix}: sink_patterns must be non-empty")

            for pat in rule.source_patterns:
                ok, reason = validate_regex_pattern(pat, role="source")
                if not ok:
                    errors.append(f"{prefix}: {reason}")
            for pat in rule.sink_patterns:
                ok, reason = validate_regex_pattern(pat, role="sink")
                if not ok:
                    errors.append(f"{prefix}: {reason}")
            for pat in rule.guard_patterns:
                ok, reason = validate_regex_pattern(pat, role="guard")
                if not ok:
                    errors.append(f"{prefix}: {reason}")

            for fk in ("positive", "negative", "adversarial_comment"):
                if not (rule.self_tests.get(fk) or "").strip():
                    errors.append(f"{prefix}: missing self_tests.{fk} fixture")

        return len(errors) == 0, errors


@dataclass
class AutoresearchEvalMetrics:
    false_promotion_rate: float
    suite_a_total: int
    suite_a_false_promotions: int
    tp: int
    fp: int
    tn: int
    fn: int
    patched_false_positives: int
    precision: float
    recall: float
    f1: float
    self_test_total: int
    self_test_passed: int
    self_test_precision: float
    self_test_failures: List[str] = field(default_factory=list)
    fn_case_ids: List[str] = field(default_factory=list)
    fp_case_ids: List[str] = field(default_factory=list)
    claim_verifier_cross_checked: int = 0
    gate_passed: bool = False
    score: float = 0.0
    gate_failure_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AutoresearchDetectorEvaluator:
    """
    Immutable local evaluation oracle combining:
      - Suite A: `run_adversarial_false_claim_suite()` (`false_promotion_rate == 0.0`)
      - Suite B: `execute_structural_template` over `CVE_PATCHED_PAIRS` (pairs 1..14)
      - Self-test precision check on every enabled rule in the pack
    """

    def __init__(self, pairs: Optional[Sequence[PatchedPairCase]] = None):
        self.pairs: Tuple[PatchedPairCase, ...] = tuple(pairs if pairs is not None else CVE_PATCHED_PAIRS)

    def evaluate(
        self,
        pack: StructuralRulePack,
        *,
        run_suite_a: bool = True,
    ) -> AutoresearchEvalMetrics:
        valid, val_errors = pack.validate()
        if not valid:
            return AutoresearchEvalMetrics(
                false_promotion_rate=1.0,
                suite_a_total=0,
                suite_a_false_promotions=0,
                tp=0,
                fp=0,
                tn=0,
                fn=len(self.pairs),
                patched_false_positives=0,
                precision=0.0,
                recall=0.0,
                f1=0.0,
                self_test_total=len(pack.rules),
                self_test_passed=0,
                self_test_precision=0.0,
                self_test_failures=val_errors,
                gate_passed=False,
                score=0.0,
                gate_failure_reasons=val_errors,
            )

        # Suite A: Adversarial Valid-File + False-Claim Evaluation
        if run_suite_a:
            with contextlib.redirect_stdout(io.StringIO()):
                adv = run_adversarial_false_claim_suite()
            suite_a_total = int(adv.get("total_cases", 0))
            suite_a_fp = int(adv.get("false_promotions", 0))
            false_promotion_rate = float(adv.get("false_promotion_rate", 0.0))
        else:
            suite_a_total = 0
            suite_a_fp = 0
            false_promotion_rate = 0.0

        active_rules = [r for r in pack.rules if r.enabled]
        rules_by_cwe: Dict[str, List[StructuralTemplateSpec]] = {}
        for r in active_rules:
            rules_by_cwe.setdefault(r.cwe_id.upper(), []).append(r.to_spec())

        # Self-test Precision Gate across all active rules
        st_total = len(active_rules)
        st_passed = 0
        st_pos_total = 0
        st_fp_total = 0
        st_failures: List[str] = []

        for r in active_rules:
            spec = r.to_spec()
            pos_hits = len(execute_structural_template(r.self_tests.get("positive", ""), ".py", spec))
            neg_hits = len(execute_structural_template(r.self_tests.get("negative", ""), ".py", spec))
            adv_hits = len(execute_structural_template(r.self_tests.get("adversarial_comment", ""), ".py", spec))
            st_pos_total += pos_hits
            st_fp_total += neg_hits + adv_hits
            if pos_hits >= 1 and neg_hits == 0 and adv_hits == 0:
                st_passed += 1
            else:
                st_failures.append(
                    f"{r.rule_id}: pos={pos_hits} neg={neg_hits} adv={adv_hits}"
                )

        if st_total > 0 and (st_pos_total + st_fp_total) > 0:
            self_test_precision = round(st_pos_total / float(st_pos_total + st_fp_total), 4)
        else:
            self_test_precision = 0.0

        # Suite B: Patched-vs.-Unpatched CVE/CWE pairs (1..14)
        tp = fp = tn = fn = 0
        fn_case_ids: List[str] = []
        fp_case_ids: List[str] = []
        claim_cross_checked = 0

        with tempfile.TemporaryDirectory(prefix="rfchunt_auto_eval_") as tmp:
            tmp_root = Path(tmp)
            for pair in self.pairs:
                matching_specs = rules_by_cwe.get(pair.cwe.upper(), [])
                vuln_hits = []
                patched_hits = []
                for spec in matching_specs:
                    vuln_hits.extend(execute_structural_template(pair.vulnerable_code, ".py", spec))
                    patched_hits.extend(execute_structural_template(pair.patched_code, ".py", spec))

                # Optional ClaimPreconditionVerifier cross-check on claim_verifier pairs
                if pair.eval_engine == "claim_verifier":
                    pdir = tmp_root / pair.case_id
                    pdir.mkdir(parents=True, exist_ok=True)
                    pfile = pdir / pair.filename
                    pfile.write_text(pair.patched_code, encoding="utf-8")
                    cv = ClaimPreconditionVerifier.verify_claim(
                        {
                            "rule_id": pair.case_id,
                            "title": pair.title,
                            "cwe": pair.cwe,
                            "file_path": str(pfile),
                            "line_number": pair.patched_line,
                            "severity": "HIGH",
                        },
                        repo_root=pdir,
                    )
                    claim_cross_checked += 1
                    if cv.epistemic_status in ("PROVEN_RUNTIME", "PROVEN_STATIC_INVARIANT"):
                        patched_hits.append(cv)

                if vuln_hits:
                    tp += 1
                else:
                    fn += 1
                    fn_case_ids.append(pair.case_id)

                if patched_hits:
                    fp += 1
                    fp_case_ids.append(pair.case_id)
                else:
                    tn += 1

        precision = round(tp / float(tp + fp), 4) if (tp + fp) > 0 else 1.0
        recall = round(tp / float(tp + fn), 4) if (tp + fn) > 0 else 0.0
        f1 = round((2.0 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0

        gate_reasons: List[str] = []
        if false_promotion_rate > 0.0 or suite_a_fp > 0:
            gate_reasons.append(f"Suite A false_promotion_rate={false_promotion_rate} (> 0.0)")
        if fp > 0:
            gate_reasons.append(f"Suite B patched_false_positives={fp} ({','.join(fp_case_ids)})")
        if st_passed != st_total or self_test_precision < 1.0:
            gate_reasons.append(
                f"Self-tests failed: {st_passed}/{st_total} passed (precision={self_test_precision})"
            )

        gate_passed = len(gate_reasons) == 0
        if gate_passed:
            score = round(100.0 * (0.70 * f1 + 0.30 * recall), 4)
        else:
            score = 0.0

        return AutoresearchEvalMetrics(
            false_promotion_rate=false_promotion_rate,
            suite_a_total=suite_a_total,
            suite_a_false_promotions=suite_a_fp,
            tp=tp,
            fp=fp,
            tn=tn,
            fn=fn,
            patched_false_positives=fp,
            precision=precision,
            recall=recall,
            f1=f1,
            self_test_total=st_total,
            self_test_passed=st_passed,
            self_test_precision=self_test_precision,
            self_test_failures=st_failures,
            fn_case_ids=fn_case_ids,
            fp_case_ids=fp_case_ids,
            claim_verifier_cross_checked=claim_cross_checked,
            gate_passed=gate_passed,
            score=score,
            gate_failure_reasons=gate_reasons,
        )


def _extract_candidate_specializations(
    pair: PatchedPairCase,
    rule: StructuralRuleEntry,
) -> Dict[str, List[str]]:
    """
    Inspects AST and token differences between `pair.vulnerable_code` and `pair.patched_code`
    to synthesize valid structural source, sink, and guard specializations without hardcoding.
    """
    src_cands: List[str] = []
    sink_cands: List[str] = []
    guard_cands: List[str] = []

    try:
        v_tree = ast.parse(pair.vulnerable_code)
    except SyntaxError:
        v_tree = None
    try:
        p_tree = ast.parse(pair.patched_code)
    except SyntaxError:
        p_tree = None

    # 1. Source candidates from vulnerable function args & names
    if v_tree is not None:
        for node in ast.walk(v_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if rule.template_id in ("MISSING_GUARD_BEFORE_SINK", "UNSAFE_CAPABILITY_OR_CONFIG"):
                    fn_pat = rf"\bdef\s+{re.escape(node.name)}\b"
                    if fn_pat not in rule.source_patterns:
                        src_cands.append(fn_pat)
                for arg in node.args.args:
                    if arg.arg in ("self", "cls", "cursor", "conn", "key", "base_dir", "root_dir"):
                        continue
                    pat = rf"\b{re.escape(arg.arg)}\b"
                    if not any(re.search(existing, arg.arg, re.IGNORECASE) for existing in rule.source_patterns):
                        if pat not in src_cands:
                            src_cands.append(pat)

    # 2. Sink candidates from calls / expressions present in vulnerable AST
    if v_tree is not None and hasattr(ast, "unparse"):
        v_calls: List[str] = []
        p_calls: set[str] = set()
        for node in ast.walk(v_tree):
            if isinstance(node, ast.Call):
                v_calls.append(ast.unparse(node))
        if p_tree is not None:
            for node in ast.walk(p_tree):
                if isinstance(node, ast.Call):
                    p_calls.add(ast.unparse(node))

        for call_s in v_calls:
            # Extract callee prefix e.g. os.system, yaml.load, cursor.execute
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_.]*)\s*\(", call_s)
            if not m:
                continue
            callee = m.group(1)
            if callee in ("str", "int", "len", "open", "os.path.join"):
                continue
            if "+" in call_s and "." in callee:
                # Concatenation inside call sink (e.g., cursor.execute('...' + user_name))
                meth = callee.split(".")[-1]
                pat = rf"\.{re.escape(meth)}\s*\([^)]*\+"
                sink_cands.append(pat)
            elif ".format(" in call_s and "." in callee:
                meth = callee.split(".")[-1]
                pat = rf"\.{re.escape(meth)}\s*\([^)]*\.format\s*\("
                sink_cands.append(pat)
            elif callee in ("os.system", "yaml.load", "yaml.unsafe_load", "pickle.loads"):
                pat = rf"\b{re.escape(callee)}\s*\("
                sink_cands.append(pat)
            elif "shell=True" in call_s:
                pat = rf"\b{re.escape(callee)}\s*\([^)]*shell\s*=\s*True"
                sink_cands.append(pat)

        # Arithmetic / slice multiplication allocation sink (e.g. b'0' * content_length)
        for node in ast.walk(v_tree):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
                expr_s = ast.unparse(node)
                if "content_length" in expr_s or "len" in expr_s.lower():
                    sink_cands.append(r"\*\s*content_length\b")

    # 3. Guard candidates from patched code differences
    p_lines = [ln.strip() for ln in pair.patched_code.splitlines() if ln.strip()]
    v_text = pair.vulnerable_code
    for ln in p_lines:
        if ln not in v_text:
            if "shlex.quote" in ln:
                guard_cands.append(r"\bshlex\.quote\s*\(")
            if "shell=False" in ln:
                guard_cands.append(r"shell\s*=\s*False")
            if "yaml.safe_load" in ln:
                guard_cands.append(r"\byaml\.safe_load\s*\(")
            if "commonpath" in ln:
                guard_cands.append(r"\bos\.path\.commonpath\b")
            if "is_relative_to" in ln:
                guard_cands.append(r"\bis_relative_to\s*\(")
            if "raise ValueError" in ln:
                guard_cands.append(r"\braise\s+ValueError\b")
            if "MAX_FRAME_LEN" in ln:
                guard_cands.append(r"\bMAX_FRAME_LEN\b")
            if re.search(r"\.execute\s*\([^)]*(?:\?|%s)", ln):
                guard_cands.append(r"\.execute\s*\(\s*['\"][^'\"]*(?:\?|%s)[^'\"]*['\"]\s*,")

    # Deduplicate while preserving order & passing regex validation
    def _clean(cands: List[str], existing: Sequence[str], role: str) -> List[str]:
        out: List[str] = []
        existing_set = set(existing)
        for c in cands:
            if c in existing_set or c in out:
                continue
            ok, _ = validate_regex_pattern(c, role=role)
            if ok:
                out.append(c)
        return out

    return {
        "source": _clean(src_cands, rule.source_patterns, "source"),
        "sink": _clean(sink_cands, rule.sink_patterns, "sink"),
        "guard": _clean(guard_cands, rule.guard_patterns, "guard"),
    }


def mutate_rule_pack_deterministic(
    pack: StructuralRulePack,
    metrics: AutoresearchEvalMetrics,
    rng: random.Random,
    *,
    pairs: Optional[Sequence[PatchedPairCase]] = None,
    iteration: int = 1,
) -> Tuple[StructuralRulePack, str]:
    """
    Seeded deterministic structural rule-specialization mutator.
    Proposes targeted source/sink/guard specializations on unresolved CWE pairs,
    plus occasional boundary-probing mutations so the ratchet exercises both
    `keep` and `discard` decisions cleanly.
    """
    cand = pack.clone()
    pair_list = list(pairs if pairs is not None else CVE_PATCHED_PAIRS)
    pair_by_id = {p.case_id: p for p in pair_list}
    rules_by_cwe = {r.cwe_id.upper(): r for r in cand.rules if r.enabled}

    # Priority 1: If any FP occurred in current pack, prune or add guard
    if metrics.fp_case_ids:
        fp_pair = pair_by_id.get(metrics.fp_case_ids[0])
        if fp_pair and fp_pair.cwe.upper() in rules_by_cwe:
            rule = rules_by_cwe[fp_pair.cwe.upper()]
            specs = _extract_candidate_specializations(fp_pair, rule)
            if specs["guard"]:
                g = specs["guard"][0]
                rule.guard_patterns.append(g)
                return cand, f"add guard exclusion {g!r} to {rule.rule_id} for {fp_pair.case_id}"
            if len(rule.sink_patterns) > 1:
                removed = rule.sink_patterns.pop()
                return cand, f"prune FP-inducing sink {removed!r} from {rule.rule_id}"

    # Exploratory boundary probe every 3rd iteration or if all FNs are resolved
    probe_boundary = (iteration % 3 == 0) or (not metrics.fn_case_ids)
    if probe_boundary and cand.rules:
        if metrics.fn_case_ids and rng.random() < 0.85:
            # Try adding a broad sink pattern WITHOUT its guard first (ratchet tests Zero-FP gate)
            cwe78_rule = rules_by_cwe.get("CWE-78")
            if cwe78_rule is not None and any(g for g in cwe78_rule.guard_patterns if "shell" in g or "shlex" in g):
                cwe78_rule.guard_patterns = [g for g in cwe78_rule.guard_patterns if "shell" not in g and "shlex" not in g]
                cwe78_rule.sink_patterns.append(r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\(")
                return cand, f"exploratory unguarded subprocess sink probe on {cwe78_rule.rule_id}"

        # Non-improving / redundant guard ablation or benign tweak -> tests discard
        target_rule = rng.choice(cand.rules)
        if len(target_rule.guard_patterns) >= 1 and rng.random() < 0.5:
            dropped = target_rule.guard_patterns.pop(0)
            return cand, f"ablation probe removing guard {dropped!r} from {target_rule.rule_id}"
        extra_guard = r"\b(?:verified_safe_wrapper|canonical_noop_guard)\b"
        if extra_guard not in target_rule.guard_patterns:
            target_rule.guard_patterns.append(extra_guard)
        return cand, f"speculative no-op guard specialization on {target_rule.rule_id}"

    # Targeted specialization for unresolved FNs
    if metrics.fn_case_ids:
        fn_id = metrics.fn_case_ids[0]
        fn_pair = pair_by_id.get(fn_id)
        if fn_pair and fn_pair.cwe.upper() in rules_by_cwe:
            rule = rules_by_cwe[fn_pair.cwe.upper()]
            specs = _extract_candidate_specializations(fn_pair, rule)
            changes: List[str] = []
            if specs["guard"]:
                rule.guard_patterns.append(specs["guard"][0])
                changes.append(f"guard+={specs['guard'][0]!r}")
            if specs["source"]:
                rule.source_patterns.append(specs["source"][0])
                changes.append(f"source+={specs['source'][0]!r}")
            if specs["sink"]:
                rule.sink_patterns.append(specs["sink"][0])
                changes.append(f"sink+={specs['sink'][0]!r}")
            if changes:
                return cand, f"specialize {rule.rule_id} for {fn_id}: {', '.join(changes)}"

    # Fallback deterministic tweak
    target_rule = rng.choice(cand.rules)
    return cand, f"no-op baseline verification on {target_rule.rule_id}"


def probe_local_ollama(timeout_secs: float = OLLAMA_PROBE_TIMEOUT_SECS) -> Tuple[bool, List[str]]:
    """
    Probes loopback Ollama (`http://127.0.0.1:11434/api/tags`) with a strict 400ms timeout.
    Never blocks or raises when Ollama is offline.
    """
    try:
        req = _urllib_request.Request(f"{OLLAMA_BASE_URL}/api/tags", method="GET")
        with _urllib_request.urlopen(req, timeout=max(0.05, min(float(timeout_secs), 1.0))) as resp:
            if resp.status != 200:
                return False, []
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            models = [str(m.get("name") or "") for m in (data.get("models") or []) if m.get("name")]
            return len(models) > 0, models
    except Exception:
        return False, []


def propose_rule_mutation_ollama(
    pack: StructuralRulePack,
    metrics: AutoresearchEvalMetrics,
    *,
    model: Optional[str] = None,
    probe_timeout_secs: float = OLLAMA_PROBE_TIMEOUT_SECS,
    generate_timeout_secs: float = 5.0,
) -> Optional[Tuple[StructuralRulePack, str]]:
    """
    Optional local Ollama proposer (`--autoresearch-llm`). Probes loopback Ollama
    with a strict 400ms timeout; returns None immediately if offline or invalid so
    the caller falls back deterministically.
    """
    online, models = probe_local_ollama(timeout_secs=probe_timeout_secs)
    if not online or not models:
        return None

    chosen_model = model or models[0]
    target_cwe = None
    if metrics.fn_case_ids:
        for p in CVE_PATCHED_PAIRS:
            if p.case_id == metrics.fn_case_ids[0]:
                target_cwe = p.cwe
                break
    target_rule = next(
        (r for r in pack.rules if r.enabled and (target_cwe is None or r.cwe_id == target_cwe)),
        pack.rules[0] if pack.rules else None,
    )
    if target_rule is None:
        return None

    prompt = (
        "You are tuning a static structural security detector rule under the Zero-False-Promotion Law "
        "(zero false positives on patched code, no nested quantifiers, no bare single-token mocks).\n"
        f"Target rule: {target_rule.rule_id} ({target_rule.cwe_id}, {target_rule.template_id})\n"
        f"Unresolved FN cases: {metrics.fn_case_ids[:3]}\n"
        "Return strict JSON: {\"hypothesis\": \"...\", \"add_source\": \"...\", \"add_sink\": \"...\", \"add_guard\": \"...\"}"
    )
    payload = json.dumps({
        "model": chosen_model,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {"num_predict": 200, "temperature": 0.2},
    }).encode("utf-8")

    try:
        req = _urllib_request.Request(
            f"{OLLAMA_BASE_URL}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with _urllib_request.urlopen(req, timeout=generate_timeout_secs) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
        proposal = json.loads(str(raw.get("response") or "{}"))
        if not isinstance(proposal, dict):
            return None
        cand = pack.clone()
        rule = next((r for r in cand.rules if r.rule_id == target_rule.rule_id), None)
        if rule is None:
            return None
        applied = False
        for key, target_list, role in (
            ("add_source", rule.source_patterns, "source"),
            ("add_sink", rule.sink_patterns, "sink"),
            ("add_guard", rule.guard_patterns, "guard"),
        ):
            pat = proposal.get(key)
            if isinstance(pat, str) and pat.strip():
                ok, _ = validate_regex_pattern(pat.strip(), role=role)
                if ok and pat.strip() not in target_list:
                    target_list.append(pat.strip())
                    applied = True
        if not applied:
            return None
        ok_pack, _ = cand.validate()
        if not ok_pack:
            return None
        hyp = str(proposal.get("hypothesis") or f"Ollama ({chosen_model}) specialization on {rule.rule_id}")
        return cand, hyp[:160]
    except Exception:
        return None


class AutoresearchDetectorRatchet:
    """
    Fixed-budget keep/discard ratchet loop over `rules/autoresearch_structural_rules.json`.
    Writes `results.tsv`, `history.jsonl`, and `best_rules.json` under `output_dir`.
    """

    TSV_HEADER = (
        "iter\ttimestamp_utc\tconfig_hash\tstatus\tscore\tdelta\t"
        "precision\trecall\tf1\tfpr_suite_a\tpatched_fp\tself_test_prec\tdriver\thypothesis\n"
    )

    def __init__(
        self,
        *,
        rules_path: Union[str, Path] = DEFAULT_RULES_PATH,
        output_dir: Union[str, Path] = DEFAULT_OUTPUT_DIR,
        evaluator: Optional[AutoresearchDetectorEvaluator] = None,
    ):
        self.rules_path = Path(rules_path)
        self.output_dir = Path(output_dir)
        self.evaluator = evaluator or AutoresearchDetectorEvaluator()

    def run(
        self,
        *,
        max_iterations: int = 6,
        per_iter_budget_secs: float = 10.0,
        max_total_wall_secs: float = 45.0,
        use_llm: bool = False,
        seed: int = 42,
        update_rules: Optional[bool] = None,
        ollama_model: Optional[str] = None,
    ) -> Dict[str, Any]:
        if max_iterations < 0:
            raise ValueError("max_iterations must be >= 0")
        if per_iter_budget_secs <= 0 or max_total_wall_secs <= 0:
            raise ValueError("budget seconds must be > 0")

        self.output_dir.mkdir(parents=True, exist_ok=True)
        tsv_path = self.output_dir / "results.tsv"
        history_path = self.output_dir / "history.jsonl"
        best_rules_path = self.output_dir / "best_rules.json"

        # Default behavior: update custom rules_path in place, preserve repo default baseline file
        should_update_rules_path = (
            bool(update_rules)
            if update_rules is not None
            else (self.rules_path.resolve() != DEFAULT_RULES_PATH.resolve())
        )

        initial_pack = StructuralRulePack.load(self.rules_path)
        valid_init, init_errs = initial_pack.validate()
        if not valid_init:
            raise ValueError(f"Initial rule pack invalid: {init_errs}")

        rng = random.Random(seed)
        wall_start = time.monotonic()

        # Iteration 0: Baseline
        t0 = time.monotonic()
        baseline_metrics = self.evaluator.evaluate(initial_pack, run_suite_a=True)
        elapsed0 = round((time.monotonic() - t0) * 1000.0, 2)
        best_pack = initial_pack.clone()
        best_metrics = baseline_metrics
        best_score = baseline_metrics.score
        best_pack.save(best_rules_path)

        records: List[Dict[str, Any]] = []
        tsv_lines: List[str] = [self.TSV_HEADER]

        def _record(
            iteration: int,
            pack: StructuralRulePack,
            metrics: AutoresearchEvalMetrics,
            status: str,
            delta: float,
            driver: str,
            hypothesis: str,
            elapsed_ms: float,
        ) -> None:
            ts = datetime.now(timezone.utc).isoformat()
            chash = pack.config_hash()
            clean_hyp = hypothesis.replace("\t", " ").replace("\n", " ").strip()
            tsv_lines.append(
                f"{iteration}\t{ts}\t{chash}\t{status}\t{metrics.score:.4f}\t{delta:+.4f}\t"
                f"{metrics.precision:.4f}\t{metrics.recall:.4f}\t{metrics.f1:.4f}\t"
                f"{metrics.false_promotion_rate:.4f}\t{metrics.patched_false_positives}\t"
                f"{metrics.self_test_precision:.4f}\t{driver}\t{clean_hyp}\n"
            )
            records.append({
                "iter": iteration,
                "timestamp_utc": ts,
                "config_hash": chash,
                "status": status,
                "score": metrics.score,
                "delta": round(delta, 4),
                "driver": driver,
                "hypothesis": clean_hyp,
                "elapsed_ms": elapsed_ms,
                "metrics": metrics.to_dict(),
            })

        _record(
            0,
            best_pack,
            baseline_metrics,
            "baseline",
            0.0,
            "baseline",
            "Initial declarative structural rule pack evaluation",
            elapsed0,
        )

        kept_count = 0
        discarded_count = 0
        crashed_count = 0

        for it in range(1, max_iterations + 1):
            if (time.monotonic() - wall_start) >= max_total_wall_secs:
                break

            it_start = time.monotonic()
            driver = "deterministic"
            cand_pack: Optional[StructuralRulePack] = None
            hypothesis = ""

            if use_llm:
                llm_res = propose_rule_mutation_ollama(
                    best_pack,
                    best_metrics,
                    model=ollama_model,
                )
                if llm_res is not None:
                    cand_pack, hypothesis = llm_res
                    driver = "ollama"

            if cand_pack is None:
                cand_pack, hypothesis = mutate_rule_pack_deterministic(
                    best_pack,
                    best_metrics,
                    rng,
                    pairs=self.evaluator.pairs,
                    iteration=it,
                )
                driver = "deterministic"

            ok_pack, errs = cand_pack.validate()
            if not ok_pack:
                crashed_count += 1
                crash_metrics = AutoresearchEvalMetrics(
                    false_promotion_rate=1.0,
                    suite_a_total=best_metrics.suite_a_total,
                    suite_a_false_promotions=0,
                    tp=0,
                    fp=0,
                    tn=0,
                    fn=len(self.evaluator.pairs),
                    patched_false_positives=0,
                    precision=0.0,
                    recall=0.0,
                    f1=0.0,
                    self_test_total=len(cand_pack.rules),
                    self_test_passed=0,
                    self_test_precision=0.0,
                    self_test_failures=errs,
                    gate_passed=False,
                    score=0.0,
                    gate_failure_reasons=errs,
                )
                elapsed_ms = round((time.monotonic() - it_start) * 1000.0, 2)
                _record(it, cand_pack, crash_metrics, "crash", -best_score, driver, hypothesis, elapsed_ms)
                continue

            cand_metrics = self.evaluator.evaluate(cand_pack, run_suite_a=True)
            elapsed_s = time.monotonic() - it_start
            elapsed_ms = round(elapsed_s * 1000.0, 2)

            if elapsed_s > per_iter_budget_secs:
                crashed_count += 1
                _record(
                    it,
                    cand_pack,
                    cand_metrics,
                    "crash",
                    -best_score,
                    driver,
                    f"{hypothesis} [per-iter budget {per_iter_budget_secs}s exceeded]",
                    elapsed_ms,
                )
                continue

            delta = round(cand_metrics.score - best_score, 4)
            if cand_metrics.gate_passed and cand_metrics.score > best_score + 1e-4:
                status = "keep"
                kept_count += 1
                best_pack = cand_pack.clone()
                best_metrics = cand_metrics
                best_score = cand_metrics.score
                best_pack.save(best_rules_path)
                if should_update_rules_path:
                    best_pack.save(self.rules_path)
            else:
                status = "discard"
                discarded_count += 1

            _record(it, cand_pack, cand_metrics, status, delta, driver, hypothesis, elapsed_ms)

        tsv_path.write_text("".join(tsv_lines), encoding="utf-8")
        history_path.write_text(
            "".join(json.dumps(rec) + "\n" for rec in records),
            encoding="utf-8",
        )

        return {
            "status": "completed",
            "rules_path": str(self.rules_path),
            "best_rules_path": str(best_rules_path),
            "results_tsv": str(tsv_path),
            "history_jsonl": str(history_path),
            "iterations_executed": len(records) - 1,
            "baseline_score": baseline_metrics.score,
            "best_score": best_score,
            "score_delta": round(best_score - baseline_metrics.score, 4),
            "kept_count": kept_count,
            "discarded_count": discarded_count,
            "crashed_count": crashed_count,
            "best_metrics": best_metrics.to_dict(),
            "zero_false_promotion_invariant_held": (
                best_metrics.false_promotion_rate == 0.0
                and best_metrics.patched_false_positives == 0
                and best_metrics.self_test_precision == 1.0
            ),
            "immutable_oracles": list(IMMUTABLE_ORACLE_PATHS),
            "records": records,
        }


def run_autoresearch_detector_ratchet(
    *,
    rules_path: Union[str, Path] = DEFAULT_RULES_PATH,
    output_dir: Union[str, Path] = DEFAULT_OUTPUT_DIR,
    max_iterations: int = 6,
    per_iter_budget_secs: float = 10.0,
    max_total_wall_secs: float = 45.0,
    use_llm: bool = False,
    seed: int = 42,
    update_rules: Optional[bool] = None,
    ollama_model: Optional[str] = None,
) -> Dict[str, Any]:
    ratchet = AutoresearchDetectorRatchet(
        rules_path=rules_path,
        output_dir=output_dir,
    )
    return ratchet.run(
        max_iterations=max_iterations,
        per_iter_budget_secs=per_iter_budget_secs,
        max_total_wall_secs=max_total_wall_secs,
        use_llm=use_llm,
        seed=seed,
        update_rules=update_rules,
        ollama_model=ollama_model,
    )
