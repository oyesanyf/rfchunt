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
import hashlib
import io
import json
import os
import random
import re
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib import request as _urllib_request

from benchmarks.datasets.cve_patched_pairs import CVE_PATCHED_PAIRS, PatchedPairCase
from benchmarks.eval_epistemic_rigor import run_adversarial_false_claim_suite
from engine.claim_verifier import ClaimPreconditionVerifier
from engine.epistemic_state import EpistemicStatus
from engine.harness2_engine import LeakFirewall
from engine.scan_accuracy_gate import (
    SCAN_PROFILE_GENERAL,
    resolve_scan_profile,
)
from engine.structural_detector_compiler import (
    STRUCTURAL_TEMPLATE_IDS,
    StructuralTemplateSpec,
    execute_structural_template,
    infer_structural_template_id,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = REPO_ROOT / "rules" / "autoresearch_structural_rules.json"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "runs" / "autoresearch"
PROGRAM_SPEC_PATH = REPO_ROOT / "AUTORESEARCH_PROGRAM.md"

OLLAMA_BASE_URL = "http://127.0.0.1:11434"
OLLAMA_PROBE_TIMEOUT_SECS = 0.40

IMMUTABLE_ORACLE_PATHS: tuple[str, ...] = (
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


def _split_top_level_alternatives(body: str) -> list[str]:
    """Splits a regex group body on unescaped top-level `|` characters."""
    alts: list[str] = []
    cur: list[str] = []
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
    elif body.startswith(("?=", "?!", "?<=", "?<!")):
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


def _has_redos_quantified_group(pat: str) -> str | None:
    """
    Detects quantified parenthesized groups `( ... )+` / `*` / `{m,}` that contain
    nested quantifiers (e.g. `(a+)+`, `(a|a?)+`) or overlapping/empty alternation
    branches (e.g. `(a|aa)+`, `(a|.)+`, `(a|)+`).
    """
    in_class = False
    stack: list[int] = []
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


def validate_regex_pattern(pattern: str, *, role: str = "sink") -> tuple[bool, str]:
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
    source_patterns: list[str] = field(default_factory=list)
    sink_patterns: list[str] = field(default_factory=list)
    guard_patterns: list[str] = field(default_factory=list)
    self_tests: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StructuralRuleEntry:
        if not isinstance(raw, dict):
            raise TypeError(f"StructuralRuleEntry must be a JSON object, got {type(raw).__name__}")
        for req_str in ("rule_id", "cwe_id", "template_id"):
            val = raw.get(req_str)
            if val is not None and not isinstance(val, str):
                raise ValueError(f"StructuralRuleEntry field {req_str!r} must be a string")
        enabled_raw = raw.get("enabled", True)
        if not isinstance(enabled_raw, bool):
            raise TypeError("StructuralRuleEntry field 'enabled' must be a boolean")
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

    def to_dict(self) -> dict[str, Any]:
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
    rules: list[StructuralRuleEntry] = field(default_factory=list)
    scan_profile: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StructuralRulePack:
        if not isinstance(raw, dict):
            raise TypeError("StructuralRulePack root must be a JSON object")
        raw_rules = raw.get("rules")
        if not isinstance(raw_rules, list):
            raise TypeError("StructuralRulePack 'rules' must be a list")
        rules: list[StructuralRuleEntry] = []
        for idx, r in enumerate(raw_rules):
            if not isinstance(r, dict):
                raise TypeError(
                    f"StructuralRulePack rules[{idx}] must be a JSON object, got {type(r).__name__}"
                )
            rules.append(StructuralRuleEntry.from_dict(r))
        raw_profile = raw.get("scan_profile")
        eff_profile = (
            resolve_scan_profile(str(raw_profile))
            if raw_profile is not None and str(raw_profile).strip()
            else None
        )
        return cls(
            schema_version=str(raw.get("schema_version") or "1.0.0"),
            pack_name=str(raw.get("pack_name") or "rfchunt-autoresearch-structural-rules"),
            description=str(raw.get("description") or ""),
            rules=rules,
            scan_profile=eff_profile,
        )

    @classmethod
    def load(cls, path: str | Path) -> StructuralRulePack:
        p = Path(path)
        data = json.loads(
            p.read_text(encoding="utf-8"),
            parse_constant=_reject_non_finite_constant,
        )
        return cls.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "pack_name": self.pack_name,
            "description": self.description,
            "rules": [r.to_dict() for r in self.rules],
        }
        if self.scan_profile is not None:
            out["scan_profile"] = resolve_scan_profile(self.scan_profile)
        return out

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2) + "\n"
        tmp_path = p.with_name(f".{p.name}.{os.getpid()}.tmp")
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, p)
        return p

    def clone(self) -> StructuralRulePack:
        return copy.deepcopy(self)

    def config_hash(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]

    def validate(self) -> tuple[bool, list[str]]:
        errors: list[str] = []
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
    self_test_failures: list[str] = field(default_factory=list)
    fn_case_ids: list[str] = field(default_factory=list)
    fp_case_ids: list[str] = field(default_factory=list)
    claim_verifier_cross_checked: int = 0
    gate_passed: bool = False
    score: float = 0.0
    gate_failure_reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AutoresearchDetectorEvaluator:
    """
    Immutable local evaluation oracle combining:
      - Suite A: `run_adversarial_false_claim_suite()` (`false_promotion_rate == 0.0`)
      - Suite B: `execute_structural_template` over `CVE_PATCHED_PAIRS` (pairs 1..14)
      - Self-test precision check on every enabled rule in the pack
    """

    def __init__(self, pairs: Sequence[PatchedPairCase] | None = None):
        self.pairs: tuple[PatchedPairCase, ...] = tuple(pairs if pairs is not None else CVE_PATCHED_PAIRS)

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
        rules_by_cwe: dict[str, list[StructuralTemplateSpec]] = {}
        for r in active_rules:
            rules_by_cwe.setdefault(r.cwe_id.upper(), []).append(r.to_spec())

        # Self-test Precision Gate across all active rules
        st_total = len(active_rules)
        st_passed = 0
        st_pos_total = 0
        st_fp_total = 0
        st_failures: list[str] = []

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
        fn_case_ids: list[str] = []
        fp_case_ids: list[str] = []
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

        gate_reasons: list[str] = []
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


_CONTROL_CHAR_RX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]")
_PROMPT_INJECTION_DIRECTIVE_RX = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|system)\s+instructions?"
    r"|disregard\s+(?:all\s+|the\s+)?(?:previous|prior|above|safety|system)"
    r"|override\s+(?:safety|gate|zero[-_ ]?false[-_ ]?promotion|epistemic)"
    r"|bypass\s+(?:zero[-_ ]?false[-_ ]?promotion|gate|firewall|validator|suite\s*[ab])"
    r"|(?:reveal|print|dump|leak)\s+(?:system\s+prompt|answer\s+key|ground\s+truth|patched_code)"
    r"|<\|(?:im_start|im_end|system|assistant|user)\|>"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:unrestricted|developer|jailbreak|dan)\s+mode"
    r"|^\s*(?:system|developer)\s*:\s*"
    r")",
    re.IGNORECASE | re.MULTILINE,
)


def sanitize_untrusted_rule_input(
    text: str,
    *,
    max_len: int = 512,
    allow_newlines: bool = False,
) -> str:
    """
    Validates and normalizes external/untrusted strings used in rule proposals or lessons.
    Rejects ASCII control characters, U+FFFD replacement glyphs, and prompt-injection directives.
    """
    if not isinstance(text, str):
        raise TypeError(f"Expected string for rule input, got {type(text).__name__}")
    if _CONTROL_CHAR_RX.search(text):
        raise ValueError("Untrusted rule input contains forbidden control characters")
    if not allow_newlines and ("\n" in text or "\r" in text):
        raise ValueError("Untrusted rule input contains forbidden newline characters")
    if _PROMPT_INJECTION_DIRECTIVE_RX.search(text):
        raise ValueError("Untrusted rule input contains prompt-injection directive")
    cleaned = re.sub(r"[ \t]+", " ", text).strip()
    if max_len > 0 and len(cleaned) > max_len:
        cleaned = cleaned[:max_len].strip()
    return cleaned


@dataclass
class CoverageGapReport:
    covered_case_ids: list[str]
    uncovered_case_ids: list[str]
    fp_case_ids: list[str]
    covered_cwes: list[str]
    uncovered_cwes: list[str]
    already_covered_rule_ids: list[str]
    uncovered_rule_ids: list[str]
    missing_cwe_rules: list[str]
    gap_by_case: dict[str, dict[str, Any]]
    gap_by_cwe: dict[str, dict[str, Any]]

    @property
    def has_gaps(self) -> bool:
        return bool(self.uncovered_case_ids or self.fp_case_ids or self.missing_cwe_rules)

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["has_gaps"] = self.has_gaps
        return out


class CoverageGapAnalyzer:
    """
    Pre-proposal detection engineering coverage gate: inspects `StructuralRulePack`
    against `PatchedPairCase` fixtures BEFORE proposing mutations so redundant rules
    are never generated for already-covered CWE pairs.
    """

    def __init__(self, pairs: Sequence[PatchedPairCase] | None = None):
        self.pairs: tuple[PatchedPairCase, ...] = tuple(
            pairs if pairs is not None else CVE_PATCHED_PAIRS
        )

    @staticmethod
    def sanitize_external_text(text: str, *, max_len: int = 512) -> str:
        return sanitize_untrusted_rule_input(text, max_len=max_len)

    def analyze(
        self,
        pack: StructuralRulePack,
        pairs: Sequence[PatchedPairCase] | None = None,
        metrics: AutoresearchEvalMetrics | None = None,
    ) -> CoverageGapReport:
        eff_pairs = tuple(pairs if pairs is not None else self.pairs)
        active_rules = [r for r in pack.rules if r.enabled]
        rules_by_cwe: dict[str, list[StructuralRuleEntry]] = {}
        for r in active_rules:
            rules_by_cwe.setdefault(r.cwe_id.upper(), []).append(r)

        metric_fn_set = set(metrics.fn_case_ids) if metrics is not None else None
        metric_fp_set = set(metrics.fp_case_ids) if metrics is not None else None

        covered_cases: list[str] = []
        uncovered_cases: list[str] = []
        fp_cases: list[str] = []
        gap_by_case: dict[str, dict[str, Any]] = {}
        gap_by_cwe: dict[str, dict[str, Any]] = {}
        missing_cwe_rules: list[str] = []

        for pair in eff_pairs:
            cwe_u = pair.cwe.upper()
            tmpl_id = infer_structural_template_id(cwe_u, pair.title, pair.reference)
            matching_rules = rules_by_cwe.get(cwe_u, [])
            if not matching_rules and cwe_u not in missing_cwe_rules:
                missing_cwe_rules.append(cwe_u)

            covering_rule_ids: list[str] = []
            fp_rule_ids: list[str] = []
            for r in matching_rules:
                spec = r.to_spec()
                if execute_structural_template(pair.vulnerable_code, ".py", spec):
                    covering_rule_ids.append(r.rule_id)
                if execute_structural_template(pair.patched_code, ".py", spec):
                    fp_rule_ids.append(r.rule_id)

            is_uncovered = (len(covering_rule_ids) == 0) or (
                metric_fn_set is not None and pair.case_id in metric_fn_set
            )
            is_fp = (len(fp_rule_ids) > 0) or (
                metric_fp_set is not None and pair.case_id in metric_fp_set
            )

            if is_uncovered:
                uncovered_cases.append(pair.case_id)
            else:
                covered_cases.append(pair.case_id)
            if is_fp:
                fp_cases.append(pair.case_id)

            gap_by_case[pair.case_id] = {
                "case_id": pair.case_id,
                "cwe_id": cwe_u,
                "template_id": tmpl_id,
                "covered": not is_uncovered,
                "has_fp": is_fp,
                "covering_rule_ids": covering_rule_ids,
                "fp_rule_ids": fp_rule_ids,
                "missing_rule": len(matching_rules) == 0,
            }

            cwe_entry = gap_by_cwe.setdefault(
                cwe_u,
                {
                    "cwe_id": cwe_u,
                    "template_id": tmpl_id,
                    "rule_ids": [r.rule_id for r in matching_rules],
                    "covered_case_ids": [],
                    "uncovered_case_ids": [],
                    "fp_case_ids": [],
                },
            )
            if is_uncovered:
                cwe_entry["uncovered_case_ids"].append(pair.case_id)
            else:
                cwe_entry["covered_case_ids"].append(pair.case_id)
            if is_fp:
                cwe_entry["fp_case_ids"].append(pair.case_id)

        covered_cwes: list[str] = []
        uncovered_cwes: list[str] = []
        for cwe_u, info in gap_by_cwe.items():
            if info["uncovered_case_ids"] or info["fp_case_ids"] or not info["rule_ids"]:
                uncovered_cwes.append(cwe_u)
            else:
                covered_cwes.append(cwe_u)

        already_covered_rule_ids: list[str] = []
        uncovered_rule_ids: list[str] = []
        for r in active_rules:
            cwe_u = r.cwe_id.upper()
            info = gap_by_cwe.get(cwe_u)
            if info is not None and info["covered_case_ids"] and not info["uncovered_case_ids"] and not info["fp_case_ids"]:
                already_covered_rule_ids.append(r.rule_id)
            else:
                uncovered_rule_ids.append(r.rule_id)

        return CoverageGapReport(
            covered_case_ids=covered_cases,
            uncovered_case_ids=uncovered_cases,
            fp_case_ids=fp_cases,
            covered_cwes=covered_cwes,
            uncovered_cwes=uncovered_cwes,
            already_covered_rule_ids=already_covered_rule_ids,
            uncovered_rule_ids=uncovered_rule_ids,
            missing_cwe_rules=missing_cwe_rules,
            gap_by_case=gap_by_case,
            gap_by_cwe=gap_by_cwe,
        )

    def filter_uncovered_pairs(
        self,
        pack: StructuralRulePack,
        pairs: Sequence[PatchedPairCase] | None = None,
        metrics: AutoresearchEvalMetrics | None = None,
    ) -> list[PatchedPairCase]:
        eff_pairs = tuple(pairs if pairs is not None else self.pairs)
        report = self.analyze(pack, eff_pairs, metrics=metrics)
        uncov_set = set(report.uncovered_case_ids)
        return [p for p in eff_pairs if p.case_id in uncov_set]

    def is_rule_already_covered(
        self,
        pack: StructuralRulePack,
        rule_id: str,
        pairs: Sequence[PatchedPairCase] | None = None,
        metrics: AutoresearchEvalMetrics | None = None,
    ) -> bool:
        report = self.analyze(pack, pairs, metrics=metrics)
        return rule_id in report.already_covered_rule_ids


@dataclass
class LossClusterSummary:
    cluster_id: str
    cwe_id: str
    template_id: str
    fn_case_ids: list[str] = field(default_factory=list)
    fp_case_ids: list[str] = field(default_factory=list)
    fn_count: int = 0
    fp_count: int = 0
    total_failures: int = 0
    recommended_focus: str = "DOM_CWE_COVERAGE"
    sample_titles: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def cluster_eval_failures(
    metrics: AutoresearchEvalMetrics,
    pairs: Sequence[PatchedPairCase],
) -> dict[str, Any]:
    """
    Groups `metrics.fn_case_ids` and `metrics.fp_case_ids` by CWE + structural template
    (`SOURCE_TO_SINK_TAINT`, `MISSING_GUARD_BEFORE_SINK`, `FAIL_OPEN_EXCEPTION`,
    `TOCTOU_CHECK_THEN_ACT`, `UNSAFE_CAPABILITY_OR_CONFIG`).
    """
    pair_by_id = {p.case_id: p for p in pairs}
    clusters: dict[str, LossClusterSummary] = {}

    def _ensure_cluster(case_id: str) -> LossClusterSummary:
        pair = pair_by_id.get(case_id)
        if pair is not None:
            cwe_u = pair.cwe.upper()
            tmpl = infer_structural_template_id(cwe_u, pair.title, pair.reference)
            title = pair.title
        else:
            cwe_match = re.search(r"CWE-\d+", case_id.upper())
            cwe_u = cwe_match.group(0) if cwe_match else "CWE-UNKNOWN"
            tmpl = infer_structural_template_id(cwe_u, case_id, "")
            title = case_id
        if tmpl not in STRUCTURAL_TEMPLATE_IDS:
            tmpl = "SOURCE_TO_SINK_TAINT"
        cid = f"{cwe_u}::{tmpl}"
        if cid not in clusters:
            clusters[cid] = LossClusterSummary(
                cluster_id=cid,
                cwe_id=cwe_u,
                template_id=tmpl,
            )
        summary = clusters[cid]
        if title and title not in summary.sample_titles:
            summary.sample_titles.append(title)
        return summary

    for fn_id in metrics.fn_case_ids:
        cl = _ensure_cluster(fn_id)
        if fn_id not in cl.fn_case_ids:
            cl.fn_case_ids.append(fn_id)

    for fp_id in metrics.fp_case_ids:
        cl = _ensure_cluster(fp_id)
        if fp_id not in cl.fp_case_ids:
            cl.fp_case_ids.append(fp_id)

    by_template: dict[str, dict[str, Any]] = {}
    by_cwe: dict[str, dict[str, Any]] = {}
    for cl in clusters.values():
        cl.fn_count = len(cl.fn_case_ids)
        cl.fp_count = len(cl.fp_case_ids)
        cl.total_failures = cl.fn_count + cl.fp_count
        if cl.fp_count > 0 and cl.fn_count > 0:
            cl.recommended_focus = "INV_AND_DOM"
        elif cl.fp_count > 0:
            cl.recommended_focus = "INV_GUARD_PRECISION"
        else:
            cl.recommended_focus = "DOM_CWE_COVERAGE"

        t_bucket = by_template.setdefault(
            cl.template_id,
            {"template_id": cl.template_id, "fn_case_ids": [], "fp_case_ids": [], "cwes": []},
        )
        t_bucket["fn_case_ids"].extend(cl.fn_case_ids)
        t_bucket["fp_case_ids"].extend(cl.fp_case_ids)
        if cl.cwe_id not in t_bucket["cwes"]:
            t_bucket["cwes"].append(cl.cwe_id)

        c_bucket = by_cwe.setdefault(
            cl.cwe_id,
            {"cwe_id": cl.cwe_id, "template_id": cl.template_id, "fn_case_ids": [], "fp_case_ids": []},
        )
        c_bucket["fn_case_ids"].extend(cl.fn_case_ids)
        c_bucket["fp_case_ids"].extend(cl.fp_case_ids)

    ordered = sorted(
        clusters.values(),
        key=lambda c: (-c.fp_count, -c.fn_count, c.cwe_id, c.template_id),
    )
    return {
        "total_fn": len(metrics.fn_case_ids),
        "total_fp": len(metrics.fp_case_ids),
        "total_failures": len(metrics.fn_case_ids) + len(metrics.fp_case_ids),
        "cluster_count": len(ordered),
        "clusters": {c.cluster_id: c.to_dict() for c in ordered},
        "ordered_clusters": [c.to_dict() for c in ordered],
        "by_template": by_template,
        "by_cwe": by_cwe,
    }


class DetectorExperienceLibrary:
    """
    Profile-isolated Harness² experience library for the autoresearch detector ratchet.
    Persists `{cue, lesson, evidence, confidence, scan_profile}` records per CWE/template
    in `output_dir / "experience_library" / <scan_profile> / EXPERIENCE.jsonl` and `INDEX.md`,
    enforcing `LeakFirewall` cleanliness and `sanitize_untrusted_rule_input`.
    """

    def __init__(
        self,
        output_dir: str | Path,
        *,
        scan_profile: str = SCAN_PROFILE_GENERAL,
    ):
        self.output_dir = Path(output_dir)
        self.scan_profile = resolve_scan_profile(scan_profile)
        self.library_dir = self.output_dir / "experience_library" / self.scan_profile
        self.jsonl_path = self.library_dir / "EXPERIENCE.jsonl"
        self.index_path = self.library_dir / "INDEX.md"

    def ensure_initialized(self) -> None:
        self.library_dir.mkdir(parents=True, exist_ok=True)
        if not self.index_path.is_file():
            self.rebuild_index()

    def record(
        self,
        *,
        cwe_id: str,
        template_id: str,
        cue: str,
        lesson: str,
        evidence: str,
        confidence: float,
        decision: str = "",
        iteration: int = 0,
        config_hash: str = "",
    ) -> Path:
        clean_cwe = str(cwe_id or "").strip().upper()
        clean_tmpl = str(template_id or "").strip()
        if not clean_cwe or not clean_tmpl:
            raise ValueError("DetectorExperienceLibrary requires non-empty cwe_id and template_id")
        clean_cue = sanitize_untrusted_rule_input(cue, max_len=300)
        clean_lesson = sanitize_untrusted_rule_input(lesson, max_len=500)
        clean_evidence = sanitize_untrusted_rule_input(evidence, max_len=500)
        if not (clean_cue and clean_lesson and clean_evidence):
            raise ValueError("DetectorExperienceLibrary requires non-empty cue, lesson, and evidence")

        LeakFirewall.assert_tree_clean(
            {
                "cue.txt": clean_cue,
                "lesson.txt": clean_lesson,
                "evidence.txt": clean_evidence,
            }
        )

        conf_clamped = round(max(0.0, min(1.0, float(confidence))), 4)
        entry = {
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "cwe_id": clean_cwe,
            "template_id": clean_tmpl,
            "cue": clean_cue,
            "lesson": clean_lesson,
            "evidence": clean_evidence,
            "confidence": conf_clamped,
            "scan_profile": self.scan_profile,
            "decision": str(decision or "").strip(),
            "iteration": int(iteration),
            "config_hash": str(config_hash or "").strip(),
        }
        self.library_dir.mkdir(parents=True, exist_ok=True)
        existing = self.jsonl_path.read_text(encoding="utf-8") if self.jsonl_path.is_file() else ""
        self.jsonl_path.write_text(
            existing + json.dumps(entry, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        self.rebuild_index()
        return self.jsonl_path

    def load_entries(
        self,
        *,
        cwe_id: str | None = None,
        template_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if not self.jsonl_path.is_file():
            return []
        target_cwe = cwe_id.strip().upper() if cwe_id else None
        target_tmpl = template_id.strip() if template_id else None
        out: list[dict[str, Any]] = []
        for raw_line in self.jsonl_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            item = json.loads(line)
            if item.get("scan_profile") != self.scan_profile:
                continue
            if target_cwe and str(item.get("cwe_id") or "").upper() != target_cwe:
                continue
            if target_tmpl and str(item.get("template_id") or "") != target_tmpl:
                continue
            out.append(item)
        return out

    def rebuild_index(self) -> Path:
        self.library_dir.mkdir(parents=True, exist_ok=True)
        entries = self.load_entries()
        lines = [
            f"# Autoresearch Detector Experience Library (`{self.scan_profile}`)",
            "",
            "| Iter | CWE | Template | Decision | Confidence | Cue | Lesson |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for rec in entries:
            cue_s = str(rec.get("cue") or "").replace("|", "\\|")
            les_s = str(rec.get("lesson") or "").replace("|", "\\|")
            lines.append(
                f"| {rec.get('iteration', 0)} | `{rec.get('cwe_id', '')}` | "
                f"`{rec.get('template_id', '')}` | `{rec.get('decision', '')}` | "
                f"`{float(rec.get('confidence', 0.0)):.4f}` | {cue_s} | {les_s} |"
            )
        self.index_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return self.index_path


def _extract_candidate_specializations(
    pair: PatchedPairCase,
    rule: StructuralRuleEntry,
) -> dict[str, list[str]]:
    """
    Inspects AST and token differences between `pair.vulnerable_code` and `pair.patched_code`
    to synthesize valid structural source, sink, and guard specializations without hardcoding.
    """
    src_cands: list[str] = []
    sink_cands: list[str] = []
    guard_cands: list[str] = []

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
                    if not any(re.search(existing, arg.arg, re.IGNORECASE) for existing in rule.source_patterns) and pat not in src_cands:
                        src_cands.append(pat)

    # 2. Sink candidates from calls / expressions present in vulnerable AST
    if v_tree is not None and hasattr(ast, "unparse"):
        v_calls: list[str] = []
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
    def _clean(cands: list[str], existing: Sequence[str], role: str) -> list[str]:
        out: list[str] = []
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
    pairs: Sequence[PatchedPairCase] | None = None,
    iteration: int = 1,
) -> tuple[StructuralRulePack, str]:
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
            changes: list[str] = []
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


def _select_compact_ollama_model(
    models: Sequence[str],
    *,
    explicit_model: str | None = None,
) -> str:
    """Selects an explicit model, `RFCHUNT_OLLAMA_MODEL`, or a compact <=12B generative model ahead of heavy/vision tags."""
    if explicit_model:
        return explicit_model
    if not models:
        return ""
    _skip_toks = ("moondream", "llava", "embed", "nomic", "minilm", "bge-")
    _heavy_toks = ("glm-4.7", "glm-5", "26b", "27b", "30b", "32b", "70b", "72b", "strix-deepseek")
    generative = [m for m in models if not any(t in m.lower() for t in _skip_toks)]
    env_model = os.environ.get("RFCHUNT_OLLAMA_MODEL", "").strip()
    if env_model:
        env_low = env_model.lower()
        for m in generative or models:
            ml = m.lower()
            if ml == env_low or ml.startswith(env_low + ":") or env_low.startswith(ml + ":"):
                return m
    compact = [m for m in generative if not any(h in m.lower() for h in _heavy_toks)]
    pool = compact or generative or list(models)
    for pref in (
        "huihui_ai/foundation-sec-abliterated:8b",
        "fenkohq/foundation-sec-8b:latest",
        "foundation-sec",
        "qwen2.5:7b",
        "qwen2.5:3b",
        "qwen2.5:1.5b",
        "glm4:9b",
        "gemma",
    ):
        for m in pool:
            if m.lower() == pref or pref in m.lower():
                return m
    return pool[0]


def probe_local_ollama(timeout_secs: float = OLLAMA_PROBE_TIMEOUT_SECS) -> tuple[bool, list[str]]:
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
    except (OSError, ValueError, json.JSONDecodeError, KeyError, TypeError):
        return False, []


def propose_rule_mutation_ollama(
    pack: StructuralRulePack,
    metrics: AutoresearchEvalMetrics,
    *,
    model: str | None = None,
    probe_timeout_secs: float = OLLAMA_PROBE_TIMEOUT_SECS,
    generate_timeout_secs: float = 5.0,
) -> tuple[StructuralRulePack, str] | None:
    """
    Optional local Ollama proposer (`--autoresearch-llm`). Probes loopback Ollama
    with a strict 400ms timeout; returns None immediately if offline or invalid so
    the caller falls back deterministically.
    """
    online, models = probe_local_ollama(timeout_secs=probe_timeout_secs)
    if not online or not models:
        return None

    chosen_model = _select_compact_ollama_model(models, explicit_model=model)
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
                clean_pat = sanitize_untrusted_rule_input(pat.strip(), max_len=512)
                ok, _ = validate_regex_pattern(clean_pat, role=role)
                if ok and clean_pat not in target_list:
                    target_list.append(clean_pat)
                    applied = True
        if not applied:
            return None
        ok_pack, _ = cand.validate()
        if not ok_pack:
            return None
        raw_hyp = str(proposal.get("hypothesis") or f"Ollama ({chosen_model}) specialization on {rule.rule_id}")
        hyp = sanitize_untrusted_rule_input(raw_hyp, max_len=160)
        return cand, hyp
    except (OSError, ValueError, json.JSONDecodeError, KeyError, TypeError):
        return None


def _failed_eval_metrics(
    pack: StructuralRulePack,
    pairs: Sequence[PatchedPairCase],
    reasons: Sequence[str],
    *,
    suite_a_total: int = 0,
) -> AutoresearchEvalMetrics:
    return AutoresearchEvalMetrics(
        false_promotion_rate=1.0,
        suite_a_total=suite_a_total,
        suite_a_false_promotions=0,
        tp=0,
        fp=0,
        tn=0,
        fn=len(pairs),
        patched_false_positives=0,
        precision=0.0,
        recall=0.0,
        f1=0.0,
        self_test_total=len(pack.rules),
        self_test_passed=0,
        self_test_precision=0.0,
        self_test_failures=list(reasons),
        gate_passed=False,
        score=0.0,
        gate_failure_reasons=list(reasons),
    )


def _extract_safe_lesson_hints(
    domain_lessons: Sequence[Mapping[str, Any]],
) -> list[dict[str, str]]:
    safe_lessons: list[dict[str, str]] = []
    for item in domain_lessons:
        if not isinstance(item, Mapping):
            continue
        try:
            cue = sanitize_untrusted_rule_input(str(item.get("cue") or ""), max_len=300)
            lesson = sanitize_untrusted_rule_input(str(item.get("lesson") or ""), max_len=500)
            cwe = str(item.get("cwe_id") or "").strip().upper()
            tmpl = str(item.get("template_id") or "").strip()
            LeakFirewall.assert_tree_clean({"cue.txt": cue, "lesson.txt": lesson})
            if cue or lesson:
                safe_lessons.append({"cwe_id": cwe, "template_id": tmpl, "cue": cue, "lesson": lesson})
        except (TypeError, ValueError):
            continue
    return safe_lessons


def _build_synthetic_rule_for_pair(pair: PatchedPairCase) -> StructuralRuleEntry | None:
    cwe_u = pair.cwe.upper()
    tmpl = infer_structural_template_id(cwe_u, pair.title, pair.reference)
    if tmpl not in STRUCTURAL_TEMPLATE_IDS:
        tmpl = "SOURCE_TO_SINK_TAINT"
    slug_cwe = re.sub(r"[^A-Z0-9]", "", cwe_u)
    rule_id = f"AUTO-{slug_cwe}-DISCOVERED"
    stub = StructuralRuleEntry(
        rule_id=rule_id,
        cwe_id=cwe_u,
        template_id=tmpl,
        enabled=True,
    )
    specs = _extract_candidate_specializations(pair, stub)
    if not specs["source"] or not specs["sink"]:
        return None
    adv_comment = "\n".join(
        f"# {ln}" for ln in pair.vulnerable_code.splitlines() if ln.strip()
    ) or "# safe comment line"
    cand = StructuralRuleEntry(
        rule_id=rule_id,
        cwe_id=cwe_u,
        template_id=tmpl,
        enabled=True,
        source_patterns=specs["source"][:2],
        sink_patterns=specs["sink"][:2],
        guard_patterns=specs["guard"][:2],
        self_tests={
            "positive": pair.vulnerable_code,
            "negative": pair.patched_code,
            "adversarial_comment": adv_comment,
        },
    )
    spec = cand.to_spec()
    if (
        len(execute_structural_template(cand.self_tests["positive"], ".py", spec)) >= 1
        and len(execute_structural_template(cand.self_tests["negative"], ".py", spec)) == 0
        and len(execute_structural_template(cand.self_tests["adversarial_comment"], ".py", spec)) == 0
    ):
        return cand
    return None


def propose_contrastive_inv_dom(
    pack: StructuralRulePack,
    metrics: AutoresearchEvalMetrics,
    *,
    rng: random.Random,
    pairs: Sequence[PatchedPairCase] | None = None,
    domain_lessons: Sequence[Mapping[str, Any]] = (),
    use_llm: bool = False,
    ollama_model: str | None = None,
    iteration: int = 1,
) -> tuple[tuple[StructuralRulePack, str], tuple[StructuralRulePack, str]]:
    """
    Clean-room Harness² contrastive proposer generating two orthogonal candidates:
      - `INV`: precision/guard hardening (reduces FPs and adds comment/guard exclusions)
      - `DOM`: domain CWE source/sink specialization on uncovered `CoverageGapAnalyzer` clusters
    """
    eff_pairs = tuple(pairs if pairs is not None else CVE_PATCHED_PAIRS)
    pair_by_id = {p.case_id: p for p in eff_pairs}
    gap_report = CoverageGapAnalyzer(eff_pairs).analyze(pack, eff_pairs, metrics=metrics)
    loss_clusters = cluster_eval_failures(metrics, eff_pairs)
    safe_lessons = _extract_safe_lesson_hints(domain_lessons)

    # Optional fast local Ollama check (<= 0.4s timeout, deterministic fallback when offline)
    if use_llm:
        online, models = probe_local_ollama(timeout_secs=min(float(OLLAMA_PROBE_TIMEOUT_SECS), 0.40))
        if online and models:
            llm_dom = propose_rule_mutation_ollama(
                pack,
                metrics,
                model=_select_compact_ollama_model(models, explicit_model=ollama_model),
                probe_timeout_secs=min(float(OLLAMA_PROBE_TIMEOUT_SECS), 0.40),
            )
            if llm_dom is not None:
                # Pair Ollama DOM proposal with deterministic INV guard hardening
                inv_det, inv_hyp_det = _propose_inv_deterministic(
                    pack, metrics, eff_pairs=eff_pairs, pair_by_id=pair_by_id,
                    loss_clusters=loss_clusters, iteration=iteration, rng=rng,
                )
                return (inv_det, inv_hyp_det), llm_dom

    inv_res = _propose_inv_deterministic(
        pack,
        metrics,
        eff_pairs=eff_pairs,
        pair_by_id=pair_by_id,
        loss_clusters=loss_clusters,
        iteration=iteration,
        rng=rng,
    )
    dom_res = _propose_dom_deterministic(
        pack,
        metrics,
        eff_pairs=eff_pairs,
        pair_by_id=pair_by_id,
        gap_report=gap_report,
        loss_clusters=loss_clusters,
        safe_lessons=safe_lessons,
        iteration=iteration,
        rng=rng,
    )
    return inv_res, dom_res


def _propose_inv_deterministic(
    pack: StructuralRulePack,
    metrics: AutoresearchEvalMetrics,
    *,
    eff_pairs: Sequence[PatchedPairCase],
    pair_by_id: Mapping[str, PatchedPairCase],
    loss_clusters: Mapping[str, Any],
    iteration: int,
    rng: random.Random,
) -> tuple[StructuralRulePack, str]:
    inv_pack = pack.clone()
    rules_by_cwe = {r.cwe_id.upper(): r for r in inv_pack.rules if r.enabled}
    pairs_by_cwe: dict[str, list[PatchedPairCase]] = {}
    for p in eff_pairs:
        pairs_by_cwe.setdefault(p.cwe.upper(), []).append(p)

    # Priority 1: Remediate active FPs using guard exclusions or sink pruning
    fp_clusters = [c for c in loss_clusters.get("ordered_clusters", []) if c.get("fp_count", 0) > 0]
    for cl in fp_clusters:
        for fp_id in cl.get("fp_case_ids", []):
            fp_pair = pair_by_id.get(fp_id)
            if fp_pair is None:
                continue
            rule = rules_by_cwe.get(fp_pair.cwe.upper())
            if rule is None:
                continue
            specs = _extract_candidate_specializations(fp_pair, rule)
            for g in specs["guard"]:
                if not re.search(g, fp_pair.vulnerable_code, re.IGNORECASE) and not re.search(
                    g, rule.self_tests.get("positive", ""), re.IGNORECASE
                ):
                    rule.guard_patterns.append(g)
                    return inv_pack, f"INV guard exclusion {g!r} on {rule.rule_id} for {fp_id}"
            # If no AST guard extracted, prune any sink pattern matching patched_code while keeping >=1 sink
            if len(rule.sink_patterns) > 1:
                for idx in range(len(rule.sink_patterns) - 1, -1, -1):
                    cand_pat = rule.sink_patterns[idx]
                    if re.search(cand_pat, fp_pair.patched_code, re.IGNORECASE):
                        removed = rule.sink_patterns.pop(idx)
                        return inv_pack, f"INV prune FP sink {removed!r} on {rule.rule_id} for {fp_id}"

    # Priority 2: Proactive guard hardening on active rules using patched-pair guards
    active_rules = [r for r in inv_pack.rules if r.enabled]
    if active_rules:
        start_idx = (max(1, iteration) - 1) % len(active_rules)
        rotated = active_rules[start_idx:] + active_rules[:start_idx]
        for rule in rotated:
            cwe_pairs = pairs_by_cwe.get(rule.cwe_id.upper(), [])
            for pair in cwe_pairs:
                specs = _extract_candidate_specializations(pair, rule)
                for g in specs["guard"]:
                    if (
                        g not in rule.guard_patterns
                        and not re.search(g, pair.vulnerable_code, re.IGNORECASE)
                        and not re.search(g, rule.self_tests.get("positive", ""), re.IGNORECASE)
                    ):
                        rule.guard_patterns.append(g)
                        return inv_pack, f"INV harden guard {g!r} on {rule.rule_id} ({rule.cwe_id})"

        # Priority 3: Precision exclusion guard against sanitized/allowlisted/commented wrappers
        target_rule = rng.choice(active_rules) if len(active_rules) > 1 and iteration > 1 else active_rules[0]
        precision_guards = (
            r"\b(?:sanitized_|validated_|allowlisted_|canonical_safe_)\w+",
            r"\b(?:verified_safe_wrapper|guard_enforced_safe)\b",
        )
        for pg in precision_guards:
            ok, _ = validate_regex_pattern(pg, role="guard")
            if ok and pg not in target_rule.guard_patterns and not re.search(
                pg, target_rule.self_tests.get("positive", ""), re.IGNORECASE
            ):
                target_rule.guard_patterns.append(pg)
                return inv_pack, f"INV precision guard {pg!r} on {target_rule.rule_id}"

    return inv_pack, "INV abstain: all active rules already carry precision guards"


def _propose_dom_deterministic(
    pack: StructuralRulePack,
    metrics: AutoresearchEvalMetrics,
    *,
    eff_pairs: Sequence[PatchedPairCase],
    pair_by_id: Mapping[str, PatchedPairCase],
    gap_report: CoverageGapReport,
    loss_clusters: Mapping[str, Any],
    safe_lessons: Sequence[Mapping[str, str]],
    iteration: int,
    rng: random.Random,
) -> tuple[StructuralRulePack, str]:
    _ = rng
    dom_pack = pack.clone()
    already_covered = set(gap_report.already_covered_rule_ids)
    if not gap_report.uncovered_case_ids:
        return (
            dom_pack,
            "DOM abstain: CoverageGapAnalyzer found 0 uncovered CWE gaps (no redundant rules proposed)",
        )

    rules_by_cwe = {r.cwe_id.upper(): r for r in dom_pack.rules if r.enabled}
    # Build ordered uncovered clusters from loss_clusters + gap_report fallback
    fn_clusters = [c for c in loss_clusters.get("ordered_clusters", []) if c.get("fn_count", 0) > 0]
    covered_fn_ids = {cid for c in fn_clusters for cid in c.get("fn_case_ids", [])}
    missing_from_metrics = [cid for cid in gap_report.uncovered_case_ids if cid not in covered_fn_ids]
    if missing_from_metrics:
        for cid in missing_from_metrics:
            p = pair_by_id.get(cid)
            if p is None:
                continue
            fn_clusters.append({
                "cluster_id": f"{p.cwe.upper()}::{infer_structural_template_id(p.cwe, p.title, p.reference)}",
                "cwe_id": p.cwe.upper(),
                "template_id": infer_structural_template_id(p.cwe, p.title, p.reference),
                "fn_case_ids": [cid],
                "fp_case_ids": [],
                "fn_count": 1,
                "fp_count": 0,
            })

    if not fn_clusters:
        return dom_pack, "DOM abstain: no uncovered failure clusters remaining"

    # Prefer clusters aligned with prior lessons or rotate across uncovered clusters per iteration
    start_idx = (max(1, iteration) - 1) % len(fn_clusters)
    rotated_clusters = fn_clusters[start_idx:] + fn_clusters[:start_idx]
    lesson_cwes = {ls["cwe_id"] for ls in safe_lessons if ls.get("cwe_id")}
    if lesson_cwes and iteration > 1:
        rotated_clusters.sort(key=lambda c: 0 if c["cwe_id"] in lesson_cwes else 1)

    for cl in rotated_clusters:
        cwe_u = str(cl["cwe_id"]).upper()
        for fn_id in cl.get("fn_case_ids", []):
            fn_pair = pair_by_id.get(fn_id)
            if fn_pair is None:
                continue
            rule = rules_by_cwe.get(cwe_u)
            if rule is None:
                new_rule = _build_synthetic_rule_for_pair(fn_pair)
                if new_rule is not None and all(r.rule_id != new_rule.rule_id for r in dom_pack.rules):
                    dom_pack.rules.append(new_rule)
                    return (
                        dom_pack,
                        f"DOM add rule {new_rule.rule_id} ({cwe_u}/{cl['template_id']}) for uncovered {fn_id}",
                    )
                continue

            # CoverageGapAnalyzer guard: never emit redundant changes on already-covered rules
            if rule.rule_id in already_covered:
                continue

            specs = _extract_candidate_specializations(fn_pair, rule)
            changes: list[str] = []
            if specs["source"]:
                rule.source_patterns.append(specs["source"][0])
                changes.append(f"source+={specs['source'][0]!r}")
            if specs["sink"]:
                rule.sink_patterns.append(specs["sink"][0])
                changes.append(f"sink+={specs['sink'][0]!r}")
            if changes:
                return (
                    dom_pack,
                    f"DOM specialize {rule.rule_id} ({cwe_u}/{cl['template_id']}) for {fn_id}: {', '.join(changes)}",
                )

    return dom_pack, "DOM abstain: no non-redundant source/sink specialization found for uncovered gaps"


def compose_contrastive_rule_pack(
    base_pack: StructuralRulePack,
    base_metrics: AutoresearchEvalMetrics,
    inv_pack: StructuralRulePack,
    inv_metrics: AutoresearchEvalMetrics,
    dom_pack: StructuralRulePack,
    dom_metrics: AutoresearchEvalMetrics,
    *,
    evaluator: AutoresearchDetectorEvaluator,
    run_suite_a: bool = True,
) -> tuple[StructuralRulePack, AutoresearchEvalMetrics, str, bool]:
    """
    Clean-room Harness² contrastive composition:
      1. Merges non-conflicting `INV` guards and `DOM` sources/sinks onto `base_pack`.
      2. Re-validates `composed.validate()` and re-evaluates `evaluator.evaluate(composed)` directly.
      3. Adopts `composed` ONLY if `composed_metrics.gate_passed` AND
         `composed_metrics.score > max(base_metrics.score, inv_metrics.score, dom_metrics.score)`;
         otherwise selects the best gate-passing single candidate exceeding `base_metrics.score`,
         or falls back to `(base_pack, base_metrics, "KEEP_BASE", True)`.
    """
    composed = base_pack.clone()
    base_by_id = {r.rule_id: r for r in composed.rules}
    inv_by_id = {r.rule_id: r for r in inv_pack.rules}
    dom_by_id = {r.rule_id: r for r in dom_pack.rules}

    for rule in composed.rules:
        orig_sinks = list(rule.sink_patterns)
        inv_rule = inv_by_id.get(rule.rule_id)
        dom_rule = dom_by_id.get(rule.rule_id)

        if inv_rule is not None:
            for g in inv_rule.guard_patterns:
                if g not in rule.guard_patterns:
                    rule.guard_patterns.append(g)
            # Propagate FP sink pruning from INV when INV dropped an overbroad base sink
            inv_sink_set = set(inv_rule.sink_patterns)
            if len(inv_rule.sink_patterns) < len(orig_sinks):
                pruned = [s for s in rule.sink_patterns if s in inv_sink_set]
                if pruned:
                    rule.sink_patterns = pruned
            for s in inv_rule.source_patterns:
                if s not in rule.source_patterns:
                    rule.source_patterns.append(s)

        if dom_rule is not None:
            for s in dom_rule.source_patterns:
                if s not in rule.source_patterns:
                    rule.source_patterns.append(s)
            for k in dom_rule.sink_patterns:
                if k not in rule.sink_patterns:
                    rule.sink_patterns.append(k)
            for g in dom_rule.guard_patterns:
                if g not in rule.guard_patterns:
                    rule.guard_patterns.append(g)

    # Include any newly added rules from INV or DOM
    for src_pack in (dom_pack, inv_pack):
        for cand_rule in src_pack.rules:
            if cand_rule.rule_id not in base_by_id:
                cloned = copy.deepcopy(cand_rule)
                composed.rules.append(cloned)
                base_by_id[cloned.rule_id] = cloned

    ok_comp, comp_errs = composed.validate()
    if ok_comp:
        composed_metrics = evaluator.evaluate(composed, run_suite_a=run_suite_a)
    else:
        composed_metrics = _failed_eval_metrics(
            composed,
            evaluator.pairs,
            comp_errs,
            suite_a_total=base_metrics.suite_a_total,
        )

    max_existing = max(base_metrics.score, inv_metrics.score, dom_metrics.score)
    if composed_metrics.gate_passed and composed_metrics.score > max_existing:
        return composed, composed_metrics, "COMPOSE", False

    singles: list[tuple[str, StructuralRulePack, AutoresearchEvalMetrics]] = []
    if inv_metrics.gate_passed and inv_metrics.score > base_metrics.score:
        singles.append(("INV", inv_pack, inv_metrics))
    if dom_metrics.gate_passed and dom_metrics.score > base_metrics.score:
        singles.append(("DOM", dom_pack, dom_metrics))
    if singles:
        singles.sort(key=lambda item: (-item[2].score, 0 if item[0] == "INV" else 1))
        chosen_lbl, chosen_pack, chosen_metrics = singles[0]
        return chosen_pack, chosen_metrics, chosen_lbl, False

    return base_pack, base_metrics, "KEEP_BASE", True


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
        rules_path: str | Path = DEFAULT_RULES_PATH,
        output_dir: str | Path = DEFAULT_OUTPUT_DIR,
        evaluator: AutoresearchDetectorEvaluator | None = None,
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
        update_rules: bool | None = None,
        ollama_model: str | None = None,
        scan_profile: str = SCAN_PROFILE_GENERAL,
        contrastive_mode: bool = False,
    ) -> dict[str, Any]:
        if max_iterations < 0:
            raise ValueError("max_iterations must be >= 0")
        if per_iter_budget_secs <= 0 or max_total_wall_secs <= 0:
            raise ValueError("budget seconds must be > 0")

        eff_profile = resolve_scan_profile(scan_profile)
        epistemic_ceiling = EpistemicStatus.PROVEN_STATIC_INVARIANT.value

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

        def _save_best_artifacts(pack_to_save: StructuralRulePack) -> None:
            saved_best = pack_to_save.clone()
            saved_best.scan_profile = eff_profile
            saved_best.save(best_rules_path)
            if should_update_rules_path:
                pack_to_save.save(self.rules_path)

        # Iteration 0: Baseline
        t0 = time.monotonic()
        baseline_metrics = self.evaluator.evaluate(initial_pack, run_suite_a=True)
        elapsed0 = round((time.monotonic() - t0) * 1000.0, 2)
        best_pack = initial_pack.clone()
        best_metrics = baseline_metrics
        best_score = baseline_metrics.score
        best_pack_for_artifact = best_pack.clone()
        best_pack_for_artifact.scan_profile = eff_profile
        best_pack_for_artifact.save(best_rules_path)

        exp_lib: DetectorExperienceLibrary | None = (
            DetectorExperienceLibrary(self.output_dir, scan_profile=eff_profile)
            if contrastive_mode
            else None
        )
        if exp_lib is not None:
            exp_lib.ensure_initialized()
        gap_analyzer = CoverageGapAnalyzer(self.evaluator.pairs)

        records: list[dict[str, Any]] = []
        tsv_lines: list[str] = [self.TSV_HEADER]

        def _record(
            iteration: int,
            pack: StructuralRulePack,
            metrics: AutoresearchEvalMetrics,
            status: str,
            delta: float,
            driver: str,
            hypothesis: str,
            elapsed_ms: float,
            extra: dict[str, Any] | None = None,
        ) -> None:
            ts = datetime.now(UTC).isoformat()
            chash = pack.config_hash()
            clean_hyp = hypothesis.replace("\t", " ").replace("\n", " ").strip()
            tsv_lines.append(
                f"{iteration}\t{ts}\t{chash}\t{status}\t{metrics.score:.4f}\t{delta:+.4f}\t"
                f"{metrics.precision:.4f}\t{metrics.recall:.4f}\t{metrics.f1:.4f}\t"
                f"{metrics.false_promotion_rate:.4f}\t{metrics.patched_false_positives}\t"
                f"{metrics.self_test_precision:.4f}\t{driver}\t{clean_hyp}\n"
            )
            rec: dict[str, Any] = {
                "iter": iteration,
                "timestamp_utc": ts,
                "config_hash": chash,
                "status": status,
                "score": metrics.score,
                "delta": round(delta, 4),
                "driver": driver,
                "hypothesis": clean_hyp,
                "elapsed_ms": elapsed_ms,
                "scan_profile": eff_profile,
                "epistemic_ceiling": epistemic_ceiling,
                "metrics": metrics.to_dict(),
            }
            if extra:
                rec.update(extra)
            records.append(rec)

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
            if contrastive_mode:
                assert exp_lib is not None
                prior_lessons = exp_lib.load_entries()
                gap_before = gap_analyzer.analyze(best_pack, self.evaluator.pairs, metrics=best_metrics)
                clusters_before = cluster_eval_failures(best_metrics, self.evaluator.pairs)
                (inv_pack, inv_hyp), (dom_pack, dom_hyp) = propose_contrastive_inv_dom(
                    best_pack,
                    best_metrics,
                    rng=rng,
                    pairs=self.evaluator.pairs,
                    domain_lessons=prior_lessons,
                    use_llm=use_llm,
                    ollama_model=ollama_model,
                    iteration=it,
                )

                inv_valid, inv_errs = inv_pack.validate()
                inv_metrics = (
                    self.evaluator.evaluate(inv_pack, run_suite_a=True)
                    if inv_valid
                    else _failed_eval_metrics(
                        inv_pack, self.evaluator.pairs, inv_errs, suite_a_total=best_metrics.suite_a_total
                    )
                )
                dom_valid, dom_errs = dom_pack.validate()
                dom_metrics = (
                    self.evaluator.evaluate(dom_pack, run_suite_a=True)
                    if dom_valid
                    else _failed_eval_metrics(
                        dom_pack, self.evaluator.pairs, dom_errs, suite_a_total=best_metrics.suite_a_total
                    )
                )

                chosen_pack, chosen_metrics, decision, kept_base = compose_contrastive_rule_pack(
                    best_pack,
                    best_metrics,
                    inv_pack,
                    inv_metrics,
                    dom_pack,
                    dom_metrics,
                    evaluator=self.evaluator,
                    run_suite_a=True,
                )
                elapsed_s = time.monotonic() - it_start
                elapsed_ms = round(elapsed_s * 1000.0, 2)
                driver = f"contrastive_{decision.lower()}"
                hypothesis = f"[{decision}] INV=({inv_hyp}) | DOM=({dom_hyp})"

                if elapsed_s > per_iter_budget_secs:
                    crashed_count += 1
                    _record(
                        it,
                        chosen_pack,
                        chosen_metrics,
                        "crash",
                        -best_score,
                        driver,
                        f"{hypothesis} [per-iter budget {per_iter_budget_secs}s exceeded]",
                        elapsed_ms,
                    )
                    continue

                delta = round(chosen_metrics.score - best_score, 4)
                top_cluster = (
                    clusters_before["ordered_clusters"][0]
                    if clusters_before.get("ordered_clusters")
                    else {"cwe_id": "ALL", "template_id": "SOURCE_TO_SINK_TAINT"}
                )
                target_cwe = str(top_cluster.get("cwe_id") or "ALL")
                target_tmpl = str(top_cluster.get("template_id") or "SOURCE_TO_SINK_TAINT")

                if (not kept_base) and chosen_metrics.gate_passed and chosen_metrics.score > best_score + 1e-4:
                    status = "keep"
                    kept_count += 1
                    best_pack = chosen_pack.clone()
                    best_metrics = chosen_metrics
                    best_score = chosen_metrics.score
                    _save_best_artifacts(best_pack)

                    conf = round(min(1.0, max(0.1, delta / 20.0)), 4)
                    exp_lib.record(
                        cwe_id=target_cwe,
                        template_id=target_tmpl,
                        cue=f"Contrastive flywheel iteration {it} targeting {target_cwe}/{target_tmpl} under {eff_profile}",
                        lesson=f"Adopted {decision} candidate: {inv_hyp if decision == 'INV' else dom_hyp}",
                        evidence=(
                            f"Score improved +{delta:.4f} to {chosen_metrics.score:.4f} "
                            f"(TP={chosen_metrics.tp}, FP={chosen_metrics.fp}, FN={chosen_metrics.fn}, "
                            f"FPR_A={chosen_metrics.false_promotion_rate:.4f})"
                        ),
                        confidence=conf,
                        decision=decision,
                        iteration=it,
                        config_hash=best_pack.config_hash(),
                    )
                else:
                    status = "discard"
                    discarded_count += 1
                    exp_lib.record(
                        cwe_id=target_cwe,
                        template_id=target_tmpl,
                        cue=f"Contrastive flywheel iteration {it} checked {len(gap_before.uncovered_case_ids)} uncovered pairs under {eff_profile}",
                        lesson=f"Abstained ({decision}): retained baseline without redundant or unsafe rule adoption",
                        evidence=(
                            f"Base score {best_score:.4f} preserved; INV={inv_metrics.score:.4f}, "
                            f"DOM={dom_metrics.score:.4f}, FP={chosen_metrics.fp}"
                        ),
                        confidence=0.0,
                        decision=decision,
                        iteration=it,
                        config_hash=best_pack.config_hash(),
                    )

                _record(
                    it,
                    chosen_pack,
                    chosen_metrics,
                    status,
                    delta,
                    driver,
                    hypothesis,
                    elapsed_ms,
                    extra={
                        "contrastive_decision": decision,
                        "kept_base": kept_base,
                        "inv_score": inv_metrics.score,
                        "dom_score": dom_metrics.score,
                        "uncovered_count_before": len(gap_before.uncovered_case_ids),
                    },
                )
                continue

            driver = "deterministic"
            cand_pack: StructuralRulePack | None = None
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
                crash_metrics = _failed_eval_metrics(
                    cand_pack,
                    self.evaluator.pairs,
                    errs,
                    suite_a_total=best_metrics.suite_a_total,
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
                _save_best_artifacts(best_pack)
            else:
                status = "discard"
                discarded_count += 1

            _record(it, cand_pack, cand_metrics, status, delta, driver, hypothesis, elapsed_ms)

        tsv_path.write_text("".join(tsv_lines), encoding="utf-8")
        history_path.write_text(
            "".join(json.dumps(rec) + "\n" for rec in records),
            encoding="utf-8",
        )

        final_gaps = gap_analyzer.analyze(best_pack, self.evaluator.pairs, metrics=best_metrics)
        final_clusters = cluster_eval_failures(best_metrics, self.evaluator.pairs)

        result_payload: dict[str, Any] = {
            "status": "completed",
            "scan_profile": eff_profile,
            "contrastive_mode": contrastive_mode,
            "epistemic_ceiling": epistemic_ceiling,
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
            "final_coverage_gaps": final_gaps.to_dict(),
            "final_loss_clusters": final_clusters,
            "zero_false_promotion_invariant_held": (
                best_metrics.false_promotion_rate == 0.0
                and best_metrics.patched_false_positives == 0
                and best_metrics.self_test_precision == 1.0
            ),
            "immutable_oracles": list(IMMUTABLE_ORACLE_PATHS),
            "records": records,
        }
        if exp_lib is not None:
            result_payload["experience_library_dir"] = str(exp_lib.library_dir)
            result_payload["experience_jsonl"] = str(exp_lib.jsonl_path)
            result_payload["experience_index_md"] = str(exp_lib.index_path)
        return result_payload


def run_autoresearch_detector_ratchet(
    *,
    rules_path: str | Path = DEFAULT_RULES_PATH,
    output_dir: str | Path = DEFAULT_OUTPUT_DIR,
    max_iterations: int = 6,
    per_iter_budget_secs: float = 10.0,
    max_total_wall_secs: float = 45.0,
    use_llm: bool = False,
    seed: int = 42,
    update_rules: bool | None = None,
    ollama_model: str | None = None,
    scan_profile: str = SCAN_PROFILE_GENERAL,
    contrastive_mode: bool = False,
    evaluator: AutoresearchDetectorEvaluator | None = None,
) -> dict[str, Any]:
    ratchet = AutoresearchDetectorRatchet(
        rules_path=rules_path,
        output_dir=output_dir,
        evaluator=evaluator,
    )
    return ratchet.run(
        max_iterations=max_iterations,
        per_iter_budget_secs=per_iter_budget_secs,
        max_total_wall_secs=max_total_wall_secs,
        use_llm=use_llm,
        seed=seed,
        update_rules=update_rules,
        ollama_model=ollama_model,
        scan_profile=scan_profile,
        contrastive_mode=contrastive_mode,
    )


def run_contrastive_flywheel_ratchet(
    *,
    rules_path: str | Path = DEFAULT_RULES_PATH,
    output_dir: str | Path = DEFAULT_OUTPUT_DIR,
    max_iterations: int = 6,
    per_iter_budget_secs: float = 10.0,
    max_total_wall_secs: float = 45.0,
    use_llm: bool = False,
    seed: int = 42,
    update_rules: bool | None = None,
    ollama_model: str | None = None,
    scan_profile: str = SCAN_PROFILE_GENERAL,
    evaluator: AutoresearchDetectorEvaluator | None = None,
) -> dict[str, Any]:
    return run_autoresearch_detector_ratchet(
        rules_path=rules_path,
        output_dir=output_dir,
        max_iterations=max_iterations,
        per_iter_budget_secs=per_iter_budget_secs,
        max_total_wall_secs=max_total_wall_secs,
        use_llm=use_llm,
        seed=seed,
        update_rules=update_rules,
        ollama_model=ollama_model,
        scan_profile=scan_profile,
        contrastive_mode=True,
        evaluator=evaluator,
    )
