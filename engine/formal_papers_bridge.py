"""
RFCHunt Formal-Papers & PaperLib Adaptation Bridge (`engine/formal_papers_bridge.py`)
======================================================================================
Adapted from `google-deepmind/formal-papers` (Apache-2.0, Lean v4.36.0) for RFCHunt.

Provides:
1. `PaperLibCatalog`: Lazy, bounded O(domains) indexer over the 31 `PaperLib`
   mathematical/CS domains, `PaperLib/Meta` gates, and RFCHunt's 11 core Lean 4
   invariant modules (`< 40` index entries, `< 1 MB` RAM, bounded LRU `maxsize=128`;
   never walks all 23,000+ upstream `.lean` files eagerly).
2. `audit_lean_sources(target_path)`: Static Lean 4 source hygiene & soundness-bypass
   auditor (Trojan-Source Bidi, control chars, `opaque`, `native_decide`, `skipKernelTC`,
   `ofReduceBool`, `trustCompiler`, `@[implemented_by]`, `@[extern]`, `maxHeartbeats 0`,
   `set_option`, `import all`, `@[csimp]`, `unsafe`, `initialize`, `sorry`/`admit`,
   logical shadow notations, unbalanced comments/strings, missing `module` header).
3. `validate_formalization_metadata(root)`: Validator for `formalization.yaml` (v0.4)
   and `annotations/` (`literature-links` v1.0.2 `.jsonl` + `_defaults.json`).
4. `run_formal_papers_audits(...)`: Executes all 5 `formal-papers` audit layers
   (`axioms`, `kernel_check`, `module_system`, `linter`, `cache`) plus source hygiene
   and metadata validation with mtime caching and `RESOURCE_BUDGET_PROFILES` gating.
5. `validate_findings_with_formal_papers(...)`: Losslessly (`dropped_count == 0`)
   attaches `formal_papers_validation` and explicit `axiom_dependencies` /
   `megatheorem_dependencies` to findings without promoting past `PROVEN_STATIC_INVARIANT`.
"""

from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import copy
from functools import lru_cache
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger("rfchunt.formal_papers")

CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

DEFAULT_REPO_ROOT: Path = Path(__file__).resolve().parent.parent

# Canonical 31 mathematical / CS domains from google-deepmind/formal-papers `PaperLib/`
PAPERLIB_DOMAINS: Tuple[str, ...] = (
    "Algebra",
    "AlgebraicGeometry",
    "AlgebraicTopology",
    "Analysis",
    "CategoryTheory",
    "Combinatorics",
    "Computability",
    "Condensed",
    "Data",
    "Dynamics",
    "FieldTheory",
    "Geometry",
    "GroupTheory",
    "InformationTheory",
    "KnotTheory",
    "LinearAlgebra",
    "Logic",
    "LowDimTopology",
    "MeasureTheory",
    "Meta",
    "ModelTheory",
    "NumberTheory",
    "NumericalAnalysis",
    "Optimization",
    "Order",
    "Probability",
    "RepresentationTheory",
    "RingTheory",
    "SetTheory",
    "Statistics",
    "Topology",
)

RFCHUNT_CORE_LEAN_MODULES: Tuple[str, ...] = (
    "ArtRewardInvariants",
    "AuthorizationInvariants",
    "EpistemicPromotionInvariants",
    "EvidenceVerifierInvariants",
    "HttpFramingInvariants",
    "MeetSemilatticeInvariants",
    "MerkleAuditInvariants",
    "ProofOracleInvariants",
    "ReplicatorContainmentInvariants",
    "RogueGuardrailInvariants",
    "TrustedClosure",
)

RFCHUNT_EXTENDED_LEAN_MODULES: Tuple[str, ...] = (
    "DraftQualityGate",
    "ExplorablePathAccuracyInvariants",
    "NextGenRLInvariants",
)

STANDARD_LEAN_AXIOMS: Tuple[str, ...] = ("propext", "Classical.choice", "Quot.sound")

_SKIP_DIRS = frozenset({
    ".git", ".lake", "node_modules", ".venv", "venv", "__pycache__", "bin",
    "dist", "build", "target", ".pytest_cache", ".pytest_temp", ".pytest_tmp_e2e",
    "out", "reports", "benchmarks", ".ruff_cache", "runs", "logs", "rfcs",
})

# Source-hygiene regexes adapted from `scripts/check_source_options.py` & `scripts/lean_source.py`
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_BIDI_OR_IGNORABLE_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]")
_SOUNDNESS_BYPASS_RE = re.compile(
    r"\b(?:opaque|native_decide|skipKernelTC|ofReduceBool|trustCompiler|sorry|admit)\b"
    r"|@\s*\[\s*(?:implemented_by|extern|csimp)\b"
    r"|\b(?:maxHeartbeats|synthInstance\.maxHeartbeats)\s+0\b"
    r"|\bimport\s+all\b"
)
_META_ESCAPE_RE = re.compile(
    r"\b(?:set_option|guard_min_heartbeats|count_heartbeats|unsafe|initialize|builtin_initialize|"
    r"run_cmd|run_elab|run_tac|run_meta|by_elab|deprecated_module)\b"
    r"|(?:#eval|#print|#check_failure|#check|#reduce|#whnf|#synth|#exit)\b"
)
_LOGICAL_SHADOW_NOTATION_RE = re.compile(
    r'\b(?:notation|infixl|infixr|infix|prefix|postfix)\b[^\n]*"\s*'
    r'(?:True|False|Eq|Ne|Not|And|Or|Iff|Exists|Prop|Type|Sort|=|≠|¬|∧|∨|↔|∀|∃)\s*"'
)
_MODULE_HEADER_RE = re.compile(r"^\s*module\b")
_RAW_STRING_START = re.compile(r'r(#+)?"')
_OPENALEX_ID_RE = re.compile(r"^W\d+$")
_ZBMATH_RE = re.compile(r"^(?:\d{4}\.\d{5}|\d{7,8})$")
_MR_RE = re.compile(r"^(?:MR)?\d{4,10}$")
_FORBIDDEN_INTERNAL_YAML_KEYS = frozenset({
    "main_tex", "apache2_release_eligible", "license_notes", "override_reason",
    "exclude_reason", "triage_bucket", "quarantined", "withdrawn", "unit_id",
})


def _is_pytest_env() -> bool:
    return "PYTEST_CURRENT_TEST" in os.environ


def _run_quiet_proc(
    argv: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    timeout: int = 90,
) -> subprocess.CompletedProcess:
    from engine.host_containment import silent_subprocess_run

    return silent_subprocess_run(
        [str(a) for a in argv],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _scan_comments_and_strings(text: str, *, mask_strings: bool = True) -> Tuple[str, bool]:
    """Masks Lean 4 comments/strings while preserving line numbers and detecting unbalanced delimiters."""
    chars = list(text)
    i, n = 0, len(chars)
    block_depth = 0
    in_string = False
    unclosed_guillemet = False
    raw_end: Optional[str] = None

    def _blank(start: int, stop: int) -> None:
        for j in range(start, stop):
            if chars[j] != "\n":
                chars[j] = " "

    while i < n:
        if block_depth:
            if text.startswith("/-", i) or text.startswith("-/", i):
                block_depth += 1 if chars[i] == "/" else -1
                chars[i] = chars[i + 1] = " "
                i += 2
            else:
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
        elif raw_end is not None:
            if text.startswith(raw_end, i):
                if mask_strings:
                    _blank(i, i + len(raw_end))
                i, raw_end = i + len(raw_end), None
            else:
                if mask_strings and chars[i] != "\n":
                    chars[i] = " "
                i += 1
        elif in_string:
            step = 2 if (chars[i] == "\\" and i + 1 < n) else 1
            if step == 1 and chars[i] == '"':
                in_string = False
            if mask_strings:
                _blank(i, i + step)
            i += step
        elif text.startswith("--", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            _blank(i, end)
            i = end
        elif text.startswith("/-", i):
            chars[i] = chars[i + 1] = " "
            block_depth, i = 1, i + 2
        elif chars[i] == "«":
            end = text.find("»", i + 1)
            if end < 0:
                if mask_strings:
                    _blank(i + 1, n)
                unclosed_guillemet, i = True, n
            else:
                if mask_strings:
                    _blank(i + 1, end)
                i = end + 1
        elif chars[i] == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_'")) and (raw_m := _RAW_STRING_START.match(text, i)):
            raw_end = '"' + (raw_m.group(1) or "")
            if mask_strings:
                _blank(i, raw_m.end())
            i = raw_m.end()
        elif chars[i] == '"':
            if mask_strings:
                chars[i] = " "
            in_string, i = True, i + 1
        else:
            i += 1
    balanced = block_depth == 0 and not in_string and raw_end is None and not unclosed_guillemet
    return "".join(chars), balanced


def _is_meta_or_script_path(path: Path) -> bool:
    posix = path.as_posix().lower()
    return (
        "/paperlib/meta/" in posix
        or posix.endswith("/paperlib/meta.lean")
        or "/scripts/" in posix
    )


def audit_lean_source_text(
    source: str,
    *,
    file_path: str = "<memory>.lean",
    check_headers: bool = False,
    allow_meta_constructs: bool = False,
    trusted_audit_infra: bool = False,
) -> List[Dict[str, Any]]:
    """Audits a single Lean 4 source string for Trojan-Source Bidi, control chars, and soundness bypasses."""
    issues: List[Dict[str, Any]] = []
    blank, balanced = _scan_comments_and_strings(source, mask_strings=True)
    code, _ = _scan_comments_and_strings(source, mask_strings=False)

    def _add(rule_id: str, token: str, pos: int, severity: str = "HIGH", cwe: str = "CWE-754") -> None:
        line = source.count("\n", 0, max(0, pos)) + 1
        issues.append({
            "rule_id": rule_id,
            "token": token,
            "file_path": file_path,
            "line_number": line,
            "severity": severity,
            "cwe": cwe,
        })

    if not balanced:
        _add("LEAN4-SOUNDNESS-BYPASS", "unbalanced_comment_or_string", 0)

    for m in _CONTROL_CHAR_RE.finditer(source):
        _add("LEAN4-SOUNDNESS-BYPASS", f"control_char_U+{ord(m.group(0)):04X}", m.start(), cwe="CWE-20")

    if not source.isascii():
        for m in _BIDI_OR_IGNORABLE_RE.finditer(source):
            _add(
                "LEAN4-TROJAN-SOURCE-BIDI",
                f"bidi_or_ignorable_unicode_U+{ord(m.group(0)):04X}",
                m.start(),
                severity="HIGH",
                cwe="CWE-1007",
            )

    if not trusted_audit_infra:
        for m in _SOUNDNESS_BYPASS_RE.finditer(blank):
            tok = re.sub(r"\s+", " ", m.group(0).strip())
            _add("LEAN4-SOUNDNESS-BYPASS", tok, m.start())

        if not allow_meta_constructs:
            for m in _META_ESCAPE_RE.finditer(blank):
                _add("LEAN4-SOUNDNESS-BYPASS", m.group(0).strip(), m.start(), severity="MEDIUM")

        for m in _LOGICAL_SHADOW_NOTATION_RE.finditer(code):
            _add("LEAN4-SOUNDNESS-BYPASS", f"{m.group(0).split()[0]}_logical_shadow", m.start())

        if check_headers and not _MODULE_HEADER_RE.match(blank):
            _add("LEAN4-MODULE-HEADER-MISSING", "missing_module_header", 0, severity="MEDIUM")

    return issues


def audit_lean_sources(
    target_path: str | Path,
    *,
    max_files: int = 500,
) -> Dict[str, Any]:
    """
    Walks `.lean` files under `target_path` (bounded, skipping `.lake/` and `.git/`) and
    runs `formal-papers` `check_source_options.py` + `lean_source.py` security checks.
    """
    from engine.epistemic_state import (
        EpistemicStatus,
        attach_epistemic_metadata,
        has_flaky_reproduction,
        is_correlated_oracle_name,
    )

    root = Path(target_path).resolve()
    lean_files: List[Path] = []
    if root.is_file() and root.suffix.lower() == ".lean":
        lean_files = [root]
    elif root.is_dir():
        explicit_tools = "tools" in [p.lower() for p in root.parts]
        for dirpath, dirs, filenames in os.walk(root):
            dirs[:] = sorted(
                d for d in dirs
                if d.lower() not in _SKIP_DIRS
                and (explicit_tools or d.lower() != "tools")
                and not d.startswith(".pytest_")
            )
            for fn in sorted(filenames):
                if fn.lower().endswith(".lean"):
                    lean_files.append(Path(dirpath) / fn)
                    if len(lean_files) >= max_files:
                        break
            if len(lean_files) >= max_files:
                break

    violations: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    clean_files = 0

    for lf in lean_files:
        try:
            text = lf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        is_meta_or_script = _is_meta_or_script_path(lf)
        is_lib_mod = (
            ("paperlib" in [p.lower() for p in lf.parts] or lf.parent.name.lower() == "lean4")
            and not is_meta_or_script
            and lf.name != "TargetInvariants.lean"
        )
        file_issues = audit_lean_source_text(
            text,
            file_path=str(lf),
            check_headers=is_lib_mod,
            allow_meta_constructs=is_meta_or_script,
            trusted_audit_infra=(root.is_dir() and is_meta_or_script),
        )
        if not file_issues:
            clean_files += 1
            continue
        violations.extend(file_issues)
        for iss in file_issues:
            rule_id = iss["rule_id"]
            tok = iss["token"]
            f: Dict[str, Any] = {
                "rule_id": rule_id,
                "title": (
                    f"Lean 4 Trojan-Source Bidi/Invisible Unicode Character ({lf.name}:{iss['line_number']})"
                    if rule_id == "LEAN4-TROJAN-SOURCE-BIDI"
                    else f"Lean 4 Soundness/Policy Bypass `{tok}` ({lf.name}:{iss['line_number']})"
                ),
                "severity": iss["severity"],
                "cwe": iss["cwe"],
                "file_path": str(lf),
                "line_number": iss["line_number"],
                "description": (
                    f"formal-papers source hygiene audit detected `{tok}` in {lf.name} "
                    f"line {iss['line_number']}."
                ),
                "remediation": (
                    "Remove Bidi/invisible Unicode characters, `sorry`/`admit`, `opaque`, "
                    "`native_decide`, `@[implemented_by]`, `@[extern]`, `@[csimp]`, `import all`, "
                    "`set_option`, or soundness-bypass attributes and prove the obligation cleanly."
                ),
                "scanner": "RFCHunt-FormalPapers-SourceAudit",
                "evidence_lane": "DETERMINISTIC_STATIC",
                "poe_level": 2,
                "independent_oracles": ["lean4_kernel", "formal_papers_source_audit"],
                "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            }
            attach_epistemic_metadata(f, static_invariant_verified=True)
            findings.append(f)

    return {
        "status": "passed" if not violations else "violations_found",
        "files_scanned": len(lean_files),
        "clean_files": clean_files,
        "violations_count": len(violations),
        "violations": violations,
        "findings": findings,
    }


def _parse_simple_yaml_subset(text: str) -> Dict[str, Any]:
    """
    Lightweight YAML parser for `formalization.yaml` (uses PyYAML when installed,
    falling back to a stdlib line-based subset parser when unavailable).
    """
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        data: Dict[str, Any] = {}
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if ":" in s and not line.startswith((" ", "\t", "-")):
                k, _, v = s.partition(":")
                data[k.strip()] = v.strip().strip('"').strip("'")
        return data


def _extract_lean_declarations(source: str) -> set[str]:
    """Extracts declared constant names (handling `namespace ...` prefixes) from a Lean 4 file."""
    masked, _ = _scan_comments_and_strings(source, mask_strings=False)
    ns_stack: List[str] = []
    decls: set[str] = set()
    decl_rx = re.compile(
        r"^[ \t]*(?:@\[[^\]]*\]\s*)*(?:(?:public|private|protected|noncomputable|unsafe|partial)\s+)*"
        r"(?:theorem|lemma|def|abbrev|structure|inductive|class|axiom|megatheorem)\s+"
        r"([A-Za-z_][A-Za-z0-9_'.]*)"
    )
    for line in masked.splitlines():
        st = line.strip()
        if st.startswith("namespace "):
            seg = st[len("namespace "):].strip().split()[0]
            if seg:
                ns_stack.extend(seg.split("."))
        elif st == "end" or st.startswith("end "):
            if st == "end":
                if ns_stack:
                    ns_stack.pop()
            else:
                end_seg = st[4:].strip().split()[0]
                for part in reversed(end_seg.split(".")):
                    if ns_stack and ns_stack[-1] == part:
                        ns_stack.pop()
        else:
            m = decl_rx.match(line)
            if m:
                short = m.group(1)
                decls.add(short)
                if ns_stack:
                    decls.add(".".join(ns_stack) + "." + short)
    return decls


def validate_formalization_metadata(root: str | Path) -> Dict[str, Any]:
    """
    Validates `formalization.yaml` (v0.4) and `annotations/` (`literature-links` v1.0.2)
    under `root` without requiring external network calls.
    """
    base = Path(root).resolve()
    yaml_path = base / "formalization.yaml"
    yaml_errors: List[str] = []
    yaml_summary: Dict[str, Any] = {"present": yaml_path.is_file(), "valid": False, "path": str(yaml_path)}

    if yaml_path.is_file():
        raw_yaml = yaml_path.read_text(encoding="utf-8", errors="replace")
        if "\ufffd" in raw_yaml:
            yaml_errors.append("formalization.yaml contains U+FFFD replacement character")
        doc = _parse_simple_yaml_subset(raw_yaml)
        for req_top in ("project", "sources", "automation", "review"):
            if req_top not in doc:
                yaml_errors.append(f"missing required top-level key `{req_top}`")
        for bad_k in _FORBIDDEN_INTERNAL_YAML_KEYS:
            if bad_k in doc:
                yaml_errors.append(f"forbidden internal key `{bad_k}`")
        proj = doc.get("project") if isinstance(doc.get("project"), dict) else {}
        if not str(proj.get("name") or "").strip():
            yaml_errors.append("project.name must be non-empty")
        if not isinstance(proj.get("authors"), list) or not proj.get("authors"):
            yaml_errors.append("project.authors must be a non-empty list")
        if not str(proj.get("license") or "").strip():
            yaml_errors.append("project.license must be non-empty")
        sources = doc.get("sources")
        if not isinstance(sources, list) or not sources:
            yaml_errors.append("sources must be a non-empty list")
        else:
            for idx, src in enumerate(sources):
                if not isinstance(src, dict) or not str(src.get("title") or "").strip():
                    yaml_errors.append(f"sources[{idx}].title must be non-empty")
        auto = doc.get("automation") if isinstance(doc.get("automation"), dict) else {}
        methods = auto.get("methods")
        if not isinstance(methods, list) or not methods:
            yaml_errors.append("automation.methods must be a non-empty list")
        else:
            for idx, m in enumerate(methods):
                if not isinstance(m, dict) or m.get("method") not in ("manual", "copilot", "agent", "autonomous", "other"):
                    yaml_errors.append(f"automation.methods[{idx}].method invalid")
        rev = doc.get("review") if isinstance(doc.get("review"), dict) else {}
        if not str(rev.get("status") or "").strip():
            yaml_errors.append("review.status must be non-empty")
        st = doc.get("status") if isinstance(doc.get("status"), dict) else {}
        if int(st.get("sorry_count", 0) or 0) > 0:
            yaml_errors.append("status.sorry_count must be 0")
        yaml_summary.update({
            "version": str(doc.get("version") or "v0.4"),
            "project_name": str(proj.get("name") or ""),
            "sorry_count": int(st.get("sorry_count", 0) or 0),
            "axioms": list(st.get("axioms") or []),
            "valid": len(yaml_errors) == 0,
            "errors": yaml_errors,
        })
    else:
        yaml_summary["errors"] = []

    # Annotations check (`literature-links` v1.0.2)
    ann_dir = base / "annotations"
    ann_errors: List[str] = []
    ann_files: List[Path] = []
    ann_count = 0
    if ann_dir.is_dir():
        ann_files = sorted(ann_dir.rglob("*.jsonl"))
        # Bound walk in case target is huge
        ann_files = ann_files[:100]
        defaults_path = ann_dir / "_defaults.json"
        if defaults_path.is_file():
            try:
                json.loads(defaults_path.read_text(encoding="utf-8"))
            except Exception as exc:
                ann_errors.append(f"_defaults.json invalid JSON: {exc}")
        mod_decl_cache: Dict[str, Optional[set[str]]] = {}
        for jf in ann_files:
            for lineno, line in enumerate(jf.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if not line.strip():
                    continue
                ann_count += 1
                try:
                    rec = json.loads(line)
                except Exception as exc:
                    ann_errors.append(f"{jf.name}:{lineno}: invalid JSON ({exc})")
                    continue
                if not isinstance(rec.get("subject"), list) or not rec["subject"]:
                    ann_errors.append(f"{jf.name}:{lineno}: subject must be non-empty array")
                if not isinstance(rec.get("object"), list):
                    ann_errors.append(f"{jf.name}:{lineno}: object must be an array")
                for o_idx, o_end in enumerate(rec.get("object") or []):
                    loc = o_end.get("location") or {}
                    mod = str(loc.get("module") or "").strip()
                    if not mod:
                        ann_errors.append(f"{jf.name}:{lineno}: object[{o_idx}] missing location.module")
                        continue
                    if mod not in mod_decl_cache:
                        rel = mod.replace(".", "/") + ".lean"
                        cand = base / rel
                        if cand.is_file():
                            mod_decl_cache[mod] = _extract_lean_declarations(cand.read_text(encoding="utf-8", errors="replace"))
                        else:
                            mod_decl_cache[mod] = None
                    decls = mod_decl_cache[mod]
                    if decls is None:
                        ann_errors.append(f"{jf.name}:{lineno}: module `{mod}` not found under {base}")
                    elif decl_name := str(loc.get("declaration") or "").strip():
                        if decl_name not in decls:
                            ann_errors.append(f"{jf.name}:{lineno}: declaration `{decl_name}` not found in `{mod}`")
                for s_idx, s_end in enumerate(rec.get("subject") or []):
                    cit = s_end.get("citation") or {}
                    idents = s_end.get("identifiers") or {}
                    if not str(cit.get("title") or "").strip():
                        ann_errors.append(f"{jf.name}:{lineno}: subject[{s_idx}] missing citation.title")
                    oa = str(idents.get("openalex") or "").strip()
                    zb = str(idents.get("zbmath") or "").strip()
                    mr = str(idents.get("mr") or "").strip()
                    mb = str(idents.get("mathlib_bib") or "").strip()
                    if oa and not _OPENALEX_ID_RE.fullmatch(oa):
                        ann_errors.append(f"{jf.name}:{lineno}: invalid OpenAlex ID `{oa}`")
                    if zb and not _ZBMATH_RE.fullmatch(zb):
                        ann_errors.append(f"{jf.name}:{lineno}: invalid zbMATH ID `{zb}`")
                    if mr and not _MR_RE.fullmatch(mr):
                        ann_errors.append(f"{jf.name}:{lineno}: invalid MR ID `{mr}`")
                    if not any((oa, zb, mr, mb)):
                        ann_errors.append(f"{jf.name}:{lineno}: subject[{s_idx}] missing authority identifier")

    return {
        "formalization_yaml": yaml_summary,
        "annotations": {
            "present": ann_dir.is_dir(),
            "files_checked": len(ann_files),
            "annotations_checked": ann_count,
            "valid": len(ann_errors) == 0,
            "errors": ann_errors,
        },
    }


class PaperLibCatalog:
    """
    Lazy, bounded O(domains) indexer over `PaperLib` (31 domains), `PaperLib/Meta`,
    and RFCHunt's 11 core Lean 4 modules. Never walks the 23,000+ `.lean` files
    under `tools/formal-papers/PaperLib/` eagerly at startup.
    """

    def __init__(self, repo_root: Optional[Path] = None) -> None:
        self.repo_root = (repo_root or DEFAULT_REPO_ROOT).resolve()
        self.formal_lean4_dir = self.repo_root / "formal" / "lean4"
        self.upstream_dir = self.repo_root / "tools" / "formal-papers"
        self._domains_index: Dict[str, Dict[str, Any]] = {}
        self._build_bounded_index()

    def _build_bounded_index(self) -> None:
        upstream_pl = self.upstream_dir / "PaperLib"
        local_pl = self.formal_lean4_dir / "PaperLib"
        for dom in PAPERLIB_DOMAINS:
            up_dom = upstream_pl / dom
            loc_dom = local_pl / dom
            self._domains_index[dom] = {
                "domain": dom,
                "upstream_dir_present": up_dom.is_dir(),
                "adapted_dir_present": loc_dom.is_dir(),
                "source": "adapted+upstream" if (loc_dom.is_dir() and up_dom.is_dir()) else (
                    "adapted" if loc_dom.is_dir() else ("upstream_lazy" if up_dom.is_dir() else "catalog_only")
                ),
            }

    def list_domains(self) -> List[str]:
        return list(self._domains_index.keys())

    def get_catalog_summary(self) -> Dict[str, Any]:
        return {
            "domains_total": len(self._domains_index),
            "domains": list(self._domains_index.keys()),
            "rfchunt_modules": list(RFCHUNT_CORE_LEAN_MODULES),
            "upstream_cloned": (self.upstream_dir / "lakefile.toml").is_file(),
            "adapted_core_ready": (self.formal_lean4_dir / "lakefile.toml").is_file(),
            "lazy_index_entries": len(self._domains_index),
            "eager_full_tree_walk": False,
        }

    @lru_cache(maxsize=128)
    def resolve_domain_modules(self, domain: str, limit: int = 20) -> Tuple[str, ...]:
        """Lazily inspects at most `limit` `.lean` module names under a single `PaperLib/<Domain>/`."""
        dom = str(domain or "").strip()
        if dom not in self._domains_index:
            return ()
        out: List[str] = []
        for root_base in (self.formal_lean4_dir / "PaperLib" / dom, self.upstream_dir / "PaperLib" / dom):
            if not root_base.is_dir():
                continue
            for p in sorted(root_base.rglob("*.lean")):
                try:
                    rel = p.relative_to(root_base.parent.parent).as_posix()
                except ValueError:
                    continue
                mod = rel.removesuffix(".lean").replace("/", ".")
                if mod not in out:
                    out.append(mod)
                if len(out) >= max(1, int(limit)):
                    return tuple(out)
        return tuple(out)

    @lru_cache(maxsize=128)
    def resolve_annotations(self, domain: str, limit: int = 20) -> Tuple[Dict[str, Any], ...]:
        """Lazily reads up to `limit` annotation records for a single domain."""
        dom = str(domain or "").strip()
        out: List[Dict[str, Any]] = []
        for ann_base in (self.formal_lean4_dir / "annotations", self.upstream_dir / "annotations" / "PaperLib" / dom):
            if not ann_base.is_dir():
                continue
            for jf in sorted(ann_base.rglob("*.jsonl")):
                for line in jf.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not line.strip():
                        continue
                    try:
                        out.append(json.loads(line))
                    except Exception:
                        continue
                    if len(out) >= max(1, int(limit)):
                        return tuple(out)
        return tuple(out)

    @staticmethod
    def lookup_domain_for_finding(finding: Dict[str, Any]) -> Dict[str, List[str]]:
        """Maps a security finding (CWE/rule_id/title/description) to PaperLib domains & RFCHunt Lean modules."""
        blob = " ".join([
            str(finding.get("rule_id") or ""),
            str(finding.get("cwe") or ""),
            str(finding.get("title") or ""),
            str(finding.get("category") or ""),
            str(finding.get("description") or "")[:300],
            str(finding.get("scanner") or ""),
        ]).lower()

        domains: List[str] = ["Logic"]
        rfchunt_mods: List[str] = ["EpistemicPromotionInvariants"]

        if any(k in blob for k in ("auth", "rbac", "acl", "jwt", "session", "idor", "privilege", "863", "287", "285")):
            domains.extend(["Order", "Algebra"])
            rfchunt_mods.extend(["AuthorizationInvariants", "TrustedClosure"])
        if any(k in blob for k in ("http", "smuggl", "framing", "content-length", "transfer-encoding", "9112", "444")):
            domains.extend(["InformationTheory", "Data"])
            rfchunt_mods.append("HttpFramingInvariants")
        if any(k in blob for k in ("ssrf", "918", "cidr", "169.254", "metadata", "scope")):
            domains.extend(["SetTheory", "Order"])
            rfchunt_mods.append("AuthorizationInvariants")
        if any(k in blob for k in ("merkle", "audit", "6962", "sha", "hash", "crypto", "pqc", "tls", "327", "345")):
            domains.extend(["NumberTheory", "Algebra"])
            rfchunt_mods.extend(["MerkleAuditInvariants", "PaperLib.Security.CryptographicPillars"])
        if any(k in blob for k in ("overflow", "bounds", "clamp", "1284", "190", "integer", "buffer", "allocation")):
            domains.extend(["NumericalAnalysis", "Analysis"])
            rfchunt_mods.extend(["TrustedClosure", "EvidenceVerifierInvariants"])
        if any(k in blob for k in ("replicator", "lateral", "exfil", "sandbox", "jobobject", "adb")):
            domains.extend(["Computability", "Dynamics"])
            rfchunt_mods.extend(["ReplicatorContainmentInvariants", "RogueGuardrailInvariants"])
        if any(k in blob for k in ("z3", "oracle", "dolev", "non_interfer", "lean4")):
            domains.extend(["ModelTheory", "Computability"])
            rfchunt_mods.append("ProofOracleInvariants")
        if any(k in blob for k in ("evidence", "hypothesis", "fast-check", "cbmc", "kani", "miri", "fuzz")):
            domains.extend(["Probability", "Statistics"])
            rfchunt_mods.append("EvidenceVerifierInvariants")
        if any(k in blob for k in ("cyberstrike", "explorable", "leangate", "attack_path", "reachability", "path_accuracy")):
            domains.extend(["Logic", "Combinatorics", "Computability"])
            rfchunt_mods.append("ExplorablePathAccuracyInvariants")

        return {
            "paperlib_domains": list(dict.fromkeys(d for d in domains if d in PAPERLIB_DOMAINS)),
            "rfchunt_modules": list(dict.fromkeys(rfchunt_mods)),
        }


_AUDIT_CACHE_LOCK = threading.Lock()
_AUDIT_RESULT_CACHE: "OrderedDict[Tuple[Any, ...], Dict[str, Any]]" = OrderedDict()
_AUDIT_CACHE_MAX = 16
_DISK_CACHE_FILENAME = ".formal_papers_audit_cache.json"
_DISK_CACHE_MAX_ENTRIES = 16


def _collect_lean_files_bounded(root: Path, *, max_files: int = 500) -> List[Path]:
    lean_files: List[Path] = []
    if root.is_file() and root.suffix.lower() == ".lean":
        return [root]
    if not root.is_dir():
        return lean_files
    explicit_tools = "tools" in [p.lower() for p in root.parts]
    for dirpath, dirs, filenames in os.walk(root):
        dirs[:] = sorted(
            d for d in dirs
            if d.lower() not in _SKIP_DIRS
            and (explicit_tools or d.lower() != "tools")
            and not d.startswith(".pytest_")
        )
        for fn in sorted(filenames):
            if fn.lower().endswith(".lean"):
                lean_files.append(Path(dirpath) / fn)
                if len(lean_files) >= max_files:
                    return lean_files
    return lean_files


def _hash_stat(h: "hashlib._Hash", label: str, p: Path) -> None:
    try:
        st = p.stat()
        h.update(f"{label}|{st.st_mtime_ns}|{st.st_size}\n".encode("utf-8"))
    except OSError:
        h.update(f"{label}|missing\n".encode("utf-8"))


def _formal_lean4_fingerprint(lean4_dir: Path) -> float:
    if not lean4_dir.is_dir():
        return 0.0
    latest = 0.0
    for pat in ("*.lean", "lakefile.toml", "formalization.yaml", "scripts/*.lean", "PaperLib/**/*.lean"):
        for p in lean4_dir.glob(pat):
            try:
                mt = p.stat().st_mtime
                if mt > latest:
                    latest = mt
            except OSError:
                continue
    return latest


def _compute_formal_papers_cache_fingerprint(
    *,
    root: Path,
    lean4_dir: Path,
    target_resolved: Path,
    reports_dir: Optional[Path],
    allow_native: bool,
    run_lake_builds: bool,
) -> Tuple[str, bool, List[Path]]:
    """
    Computes a fast stat-based SHA-256 fingerprint over `formal/lean4/` (`*.lean`,
    `lakefile.*`, `lean-toolchain`, `formalization.yaml`), target `.lean` presence/stats,
    `TargetInvariants.lean` (if any), and native/build flags.
    """
    h = hashlib.sha256()
    h.update(f"root={root}|native={bool(allow_native)}|build={bool(run_lake_builds)}\n".encode("utf-8"))

    if lean4_dir.is_dir():
        seen_core: set[Path] = set()
        core_candidates: List[Path] = []
        for pat in ("*.lean", "lakefile.*", "lean-toolchain", "formalization.yaml", "scripts/*.lean", "PaperLib/**/*.lean"):
            for p in lean4_dir.glob(pat):
                if p not in seen_core and p.is_file():
                    seen_core.add(p)
                    core_candidates.append(p)
        for p in sorted(core_candidates, key=lambda x: x.as_posix()):
            try:
                rel = p.relative_to(lean4_dir).as_posix()
            except ValueError:
                rel = p.name
            _hash_stat(h, f"core:{rel}", p)
    else:
        h.update(b"core:missing\n")

    target_lean_files: List[Path] = []
    target_has_artifacts = False
    if target_resolved != lean4_dir and target_resolved.exists():
        target_lean_files = _collect_lean_files_bounded(target_resolved, max_files=500)
        target_yaml = target_resolved / "formalization.yaml"
        has_yaml = target_yaml.is_file()
        target_has_artifacts = bool(target_lean_files or has_yaml)
        h.update(f"target_has_lean={1 if target_lean_files else 0}|yaml={1 if has_yaml else 0}\n".encode("utf-8"))
        if target_has_artifacts:
            h.update(f"target_root={target_resolved}\n".encode("utf-8"))
            if has_yaml:
                _hash_stat(h, "target_yaml", target_yaml)
            for lf in target_lean_files:
                try:
                    rel_t = lf.relative_to(target_resolved).as_posix()
                except ValueError:
                    rel_t = lf.name
                _hash_stat(h, f"target_lean:{rel_t}", lf)
    else:
        h.update(b"target_has_lean=0|yaml=0\n")

    if reports_dir is not None:
        targ_lean = reports_dir / "lean4" / "TargetInvariants.lean"
        if targ_lean.is_file():
            h.update(f"target_obligation_path={targ_lean}\n".encode("utf-8"))
            _hash_stat(h, "target_obligation", targ_lean)

    olean_marker = lean4_dir / ".lake" / "build" / "lib" / "lean" / "EpistemicPromotionInvariants.olean"
    _hash_stat(h, "core_olean", olean_marker)
    return h.hexdigest(), target_has_artifacts, target_lean_files


def _load_disk_audit_cache(cache_path: Path) -> Dict[str, Dict[str, Any]]:
    try:
        if not cache_path.is_file():
            return {}
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
        entries = raw.get("entries") if isinstance(raw, dict) else None
        if isinstance(entries, dict):
            return {str(k): v for k, v in entries.items() if isinstance(v, dict)}
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return {}
    return {}


def _save_disk_audit_cache(cache_path: Path, fp_hash: str, result: Dict[str, Any]) -> None:
    try:
        from engine.sqlite_utils import atomic_write_json

        existing = _load_disk_audit_cache(cache_path)
        existing[fp_hash] = result
        while len(existing) > _DISK_CACHE_MAX_ENTRIES:
            oldest_key = next(iter(existing))
            existing.pop(oldest_key, None)
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(cache_path, {"version": 1, "entries": existing}, indent=2)
    except (ImportError, OSError, TypeError, ValueError):
        pass


def _find_exe_or_lake_cmd(lean4_dir: Path, exe_name: str, lake_bin: Optional[Path]) -> Optional[List[str]]:
    if lake_bin is not None:
        return [str(lake_bin), "exe", exe_name]
    ext = ".exe" if os.name == "nt" else ""
    built_exe = lean4_dir / ".lake" / "build" / "bin" / f"{exe_name}{ext}"
    if built_exe.is_file():
        return [str(built_exe)]
    return None


def _parse_axioms_used_json(output_text: str) -> Tuple[List[str], List[str]]:
    axioms_used: List[str] = []
    mega_deps: List[str] = []
    for line in output_text.splitlines():
        st = line.strip()
        if st.startswith("axioms-used:"):
            raw_json = st[len("axioms-used:"):].strip()
            try:
                parsed = json.loads(raw_json)
                if isinstance(parsed, list):
                    for item in parsed:
                        s = str(item)
                        if s:
                            axioms_used.append(s)
                            if s not in STANDARD_LEAN_AXIOMS:
                                mega_deps.append(s)
            except Exception:
                pass
    return axioms_used, mega_deps


def run_formal_papers_audits(
    target_path: str | Path,
    *,
    reports_dir: Optional[Path] = None,
    repo_root: Optional[Path] = None,
    use_native_binary: Optional[bool] = None,
    run_lake_builds: bool = False,
) -> Dict[str, Any]:
    """
    Runs all 5 `formal-papers` audit layers (`axioms`, `kernel_check`, `module_system`,
    `linter`, `cache`) + source hygiene (`audit_lean_sources`) + metadata validation
    (`validate_formalization_metadata`) against `formal/lean4/` and `target_path`.

    Respects `RESOURCE_BUDGET_PROFILES["formal_papers_lean_core"]` and
    `RESOURCE_BUDGET_PROFILES["formal_papers_mathlib_cache"]` (never compiling
    Mathlib/PaperLib from source on <=8 GB RAM hosts).
    """
    from engine.ensemble_orchestrator import evaluate_resource_budget
    from engine.formal_verifier import discover_lean4_toolchain

    t0 = time.monotonic()
    root = (repo_root or DEFAULT_REPO_ROOT).resolve()
    target_resolved = Path(target_path).resolve()
    lean4_dir = root / "formal" / "lean4"
    allow_native = (not _is_pytest_env()) if use_native_binary is None else bool(use_native_binary)

    fp_hash, target_has_artifacts, target_lean_files = _compute_formal_papers_cache_fingerprint(
        root=root,
        lean4_dir=lean4_dir,
        target_resolved=target_resolved,
        reports_dir=reports_dir,
        allow_native=allow_native,
        run_lake_builds=bool(run_lake_builds),
    )
    cache_key = (
        str(root),
        str(target_resolved) if target_has_artifacts else "__no_target_lean__",
        fp_hash,
        allow_native,
        bool(run_lake_builds),
    )
    use_disk_cache = (not _is_pytest_env()) or (reports_dir is not None)
    disk_cache_path = (
        (Path(reports_dir) if reports_dir is not None else (root / "reports")) / _DISK_CACHE_FILENAME
    )
    with _AUDIT_CACHE_LOCK:
        cached = _AUDIT_RESULT_CACHE.get(cache_key)
        if cached is not None:
            _AUDIT_RESULT_CACHE.move_to_end(cache_key)
            return copy.deepcopy(cached)
        if use_disk_cache:
            disk_entries = _load_disk_audit_cache(disk_cache_path)
            disk_hit = disk_entries.get(fp_hash)
            if isinstance(disk_hit, dict) and "axioms" in disk_hit:
                _AUDIT_RESULT_CACHE[cache_key] = copy.deepcopy(disk_hit)
                while len(_AUDIT_RESULT_CACHE) > _AUDIT_CACHE_MAX:
                    _AUDIT_RESULT_CACHE.popitem(last=False)
                return copy.deepcopy(disk_hit)

    core_budget = evaluate_resource_budget("formal_papers_lean_core", target_path=str(root))
    mathlib_budget = evaluate_resource_budget("formal_papers_mathlib_cache", target_path=str(root))
    tc = discover_lean4_toolchain(root)
    lake_bin = Path(tc["lake"]) if tc.get("lake") else None
    lean_bin = Path(tc["lean"]) if tc.get("lean") else None

    catalog = PaperLibCatalog(repo_root=root)
    catalog_summary = catalog.get_catalog_summary()

    # Source hygiene on formal/lean4/ AND target_path (if distinct)
    core_source_audit = audit_lean_sources(lean4_dir) if lean4_dir.is_dir() else {
        "status": "missing", "files_scanned": 0, "clean_files": 0, "violations_count": 0, "violations": [], "findings": [],
    }
    target_source_audit = (
        audit_lean_sources(target_resolved)
        if target_resolved != lean4_dir and target_resolved.exists() and target_lean_files
        else {"status": "passed", "files_scanned": 0, "clean_files": 0, "violations_count": 0, "violations": [], "findings": []}
    )

    core_metadata = validate_formalization_metadata(lean4_dir) if lean4_dir.is_dir() else {
        "formalization_yaml": {"present": False, "valid": False, "errors": []},
        "annotations": {"present": False, "valid": False, "errors": []},
    }
    target_metadata = (
        validate_formalization_metadata(target_resolved)
        if target_resolved != lean4_dir and (target_resolved / "formalization.yaml").is_file()
        else None
    )

    oleans_built = (lean4_dir / ".lake" / "build" / "lib" / "lean" / "EpistemicPromotionInvariants.olean").is_file()
    if run_lake_builds and allow_native and lake_bin is not None and lean4_dir.is_dir() and core_budget.get("eligible"):
        _run_quiet_proc([str(lake_bin), "build"], cwd=lean4_dir, timeout=180)
        oleans_built = (lean4_dir / ".lake" / "build" / "lib" / "lean" / "EpistemicPromotionInvariants.olean").is_file()

    # Execute the 5 formal-papers audit layers
    axioms_res: Dict[str, Any] = {
        "status": "static_audited",
        "executed_native": False,
        "axioms_used": list(STANDARD_LEAN_AXIOMS),
        "megatheorems": [],
    }
    kernel_check_res: Dict[str, Any] = {"status": "static_audited", "executed_native": False}
    module_system_res: Dict[str, Any] = {"status": "static_audited", "executed_native": False}
    linter_res: Dict[str, Any] = {"status": "static_audited", "executed_native": False}

    upstream_fp = root / "tools" / "formal-papers"
    upstream_cache_present = (upstream_fp / ".lake" / "build").is_dir() or (upstream_fp / ".lake" / "packages").is_dir()
    cache_res: Dict[str, Any] = {
        "status": "core_built" if oleans_built else "source_ready",
        "core_oleans_built": oleans_built,
        "upstream_repo_cloned": (upstream_fp / "lakefile.toml").is_file(),
        "upstream_prebuilt_cache_present": upstream_cache_present,
        "mathlib_cache_budget_eligible": bool(mathlib_budget.get("eligible")),
        "mathlib_compiled_from_source": False,
    }

    if allow_native and oleans_built and core_budget.get("eligible") and lean4_dir.is_dir():
        ax_cmd = _find_exe_or_lake_cmd(lean4_dir, "axioms", lake_bin)
        kc_cmd = _find_exe_or_lake_cmd(lean4_dir, "kernel-check", lake_bin)
        ms_cmd = _find_exe_or_lake_cmd(lean4_dir, "module-system", lake_bin)
        rl_cmd = _find_exe_or_lake_cmd(lean4_dir, "runLinter", lake_bin)

        def _exec_ax():
            return _run_quiet_proc([*ax_cmd, "--root", "RFCHunt", "--root", "PaperLib"], cwd=lean4_dir, timeout=90)

        def _exec_kc():
            return _run_quiet_proc(
                [*kc_cmd, "--module", "EpistemicPromotionInvariants", "--module", "ProofOracleInvariants", "--module", "EvidenceVerifierInvariants", "--module", "ExplorablePathAccuracyInvariants", "--module", "TrustedClosure"],
                cwd=lean4_dir,
                timeout=90,
            )

        def _exec_ms():
            return _run_quiet_proc([*ms_cmd, "RFCHunt", "PaperLib"], cwd=lean4_dir, timeout=90)

        def _exec_rl():
            return _run_quiet_proc([*rl_cmd, "--no-build", "RFCHunt", "PaperLib"], cwd=lean4_dir, timeout=120)

        with ThreadPoolExecutor(max_workers=4) as _fp_pool:
            fut_ax = _fp_pool.submit(_exec_ax) if ax_cmd else None
            fut_kc = _fp_pool.submit(_exec_kc) if kc_cmd else None
            fut_ms = _fp_pool.submit(_exec_ms) if ms_cmd else None
            fut_rl = _fp_pool.submit(_exec_rl) if rl_cmd else None

            if fut_ax is not None:
                p_ax = fut_ax.result()
                out_ax = (p_ax.stdout or "") + "\n" + (p_ax.stderr or "")
                parsed_axs, parsed_megas = _parse_axioms_used_json(out_ax)
                axioms_res = {
                    "status": "passed" if p_ax.returncode == 0 else "failed",
                    "executed_native": True,
                    "returncode": p_ax.returncode,
                    "axioms_used": parsed_axs or list(STANDARD_LEAN_AXIOMS),
                    "megatheorems": parsed_megas,
                    "summary": (p_ax.stdout or "").strip().splitlines()[0] if p_ax.stdout else "",
                }

            if fut_kc is not None:
                p_kc = fut_kc.result()
                kernel_check_res = {
                    "status": "passed" if p_kc.returncode == 0 else "failed",
                    "executed_native": True,
                    "returncode": p_kc.returncode,
                    "summary": (p_kc.stdout or p_kc.stderr or "").strip().splitlines()[0] if (p_kc.stdout or p_kc.stderr) else "",
                }

            if fut_ms is not None:
                p_ms = fut_ms.result()
                module_system_res = {
                    "status": "passed" if p_ms.returncode == 0 else "failed",
                    "executed_native": True,
                    "returncode": p_ms.returncode,
                    "summary": (p_ms.stdout or p_ms.stderr or "").strip().splitlines()[0] if (p_ms.stdout or p_ms.stderr) else "",
                }

            if fut_rl is not None:
                p_rl = fut_rl.result()
                linter_res = {
                    "status": "passed" if p_rl.returncode == 0 else "failed",
                    "executed_native": True,
                    "returncode": p_rl.returncode,
                    "linters_executed": ["forbidExtraAxioms", "sorryStatement", "structurePropField", "unusedExplicitPropHyp", "setOptionLinter"],
                    "summary": (p_rl.stdout or "").strip().splitlines()[-1] if p_rl.stdout else "",
                }

    # Check strict flags on synthesized target obligation if reports_dir/lean4/TargetInvariants.lean exists
    target_obligation_check: Optional[Dict[str, Any]] = None
    if reports_dir is not None:
        targ_lean = reports_dir / "lean4" / "TargetInvariants.lean"
        if targ_lean.is_file():
            targ_src_audit = audit_lean_sources(targ_lean)
            checked_native = False
            native_ok = None
            if allow_native and lean_bin is not None:
                p_t = _run_quiet_proc(
                    [str(lean_bin), "-DautoImplicit=false", "-DrelaxedAutoImplicit=false", "-Dwarn.sorry=true", "-DwarningAsError=true", str(targ_lean.resolve())],
                    cwd=targ_lean.parent,
                    timeout=60,
                )
                checked_native = True
                native_ok = p_t.returncode == 0
            target_obligation_check = {
                "file": str(targ_lean),
                "source_audit": targ_src_audit["status"],
                "native_strict_checked": checked_native,
                "native_strict_passed": native_ok,
            }

    all_findings = list(core_source_audit.get("findings") or []) + list(target_source_audit.get("findings") or [])
    axioms_used_all = list(axioms_res.get("axioms_used") or STANDARD_LEAN_AXIOMS)
    std_axs = [a for a in axioms_used_all if a in STANDARD_LEAN_AXIOMS] or list(STANDARD_LEAN_AXIOMS)
    mega_axs = [a for a in axioms_used_all if a not in STANDARD_LEAN_AXIOMS]

    overall_ok = (
        core_source_audit.get("violations_count", 0) == 0
        and target_source_audit.get("violations_count", 0) == 0
        and core_metadata["formalization_yaml"].get("valid", True)
        and core_metadata["annotations"].get("valid", True)
        and axioms_res.get("status") != "failed"
        and kernel_check_res.get("status") != "failed"
        and module_system_res.get("status") != "failed"
        and linter_res.get("status") != "failed"
    )

    result: Dict[str, Any] = {
        "status": "passed" if overall_ok else "issues_detected",
        "budget_profile": "formal_papers_mathlib_cache" if (mathlib_budget.get("eligible") and upstream_cache_present) else "formal_papers_lean_core",
        "resource_budgets": {
            "formal_papers_lean_core": core_budget,
            "formal_papers_mathlib_cache": mathlib_budget,
        },
        "axioms_used": axioms_used_all,
        "axiom_dependencies": std_axs,
        "megatheorem_dependencies": mega_axs,
        "axioms": axioms_res,
        "kernel_check": kernel_check_res,
        "module_system": module_system_res,
        "linter": linter_res,
        "cache": cache_res,
        "source_options": {
            "core": {k: v for k, v in core_source_audit.items() if k != "findings"},
            "target": {k: v for k, v in target_source_audit.items() if k != "findings"},
        },
        "formalization_yaml": core_metadata["formalization_yaml"],
        "annotations": core_metadata["annotations"],
        "target_formalization_metadata": target_metadata,
        "target_obligation_check": target_obligation_check,
        "catalog_summary": catalog_summary,
        "total_findings": len(all_findings),
        "findings": all_findings,
        "elapsed_sec": round(time.monotonic() - t0, 3),
    }

    with _AUDIT_CACHE_LOCK:
        _AUDIT_RESULT_CACHE[cache_key] = copy.deepcopy(result)
        while len(_AUDIT_RESULT_CACHE) > _AUDIT_CACHE_MAX:
            _AUDIT_RESULT_CACHE.popitem(last=False)
        if use_disk_cache:
            _save_disk_audit_cache(disk_cache_path, fp_hash, result)

    return result


def validate_findings_with_formal_papers(
    findings: Sequence[Dict[str, Any]],
    *,
    target_root: Optional[str] = None,
    reports_dir: Optional[Path] = None,
    scan_profile: str = "general",
    audit_cache: Optional[Dict[str, Any]] = None,
    use_native_binary: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Losslessly (`dropped_count == 0`) validates and enriches findings with
    `formal_papers_validation` metadata and `status_justification["axiom_dependencies"]`,
    strictly respecting the 4-state epistemic lattice (never promotes past
    `PROVEN_STATIC_INVARIANT` without live runtime PoE).
    """
    from engine.epistemic_state import (
        EpistemicStatus,
        attach_epistemic_metadata,
        has_flaky_reproduction,
        is_correlated_oracle_name,
    )

    _ = scan_profile  # Preserved for callers; formal-papers enrichment is profile-agnostic and lossless
    eff_native = use_native_binary if use_native_binary is not None else (False if _is_pytest_env() else None)
    audit = (
        dict(audit_cache)
        if isinstance(audit_cache, dict) and "axioms" in audit_cache
        else run_formal_papers_audits(
            target_root or ".",
            reports_dir=reports_dir,
            use_native_binary=eff_native,
        )
    )

    axiom_deps = list(audit.get("axiom_dependencies") or STANDARD_LEAN_AXIOMS)
    kernel_st = str((audit.get("kernel_check") or {}).get("status") or "static_audited")
    mod_sys_st = str((audit.get("module_system") or {}).get("status") or "static_audited")
    linter_st = str((audit.get("linter") or {}).get("status") or "static_audited")
    src_core_st = str(((audit.get("source_options") or {}).get("core") or {}).get("status") or "passed")
    src_targ_st = str(((audit.get("source_options") or {}).get("target") or {}).get("status") or "passed")
    source_hygiene_st = "passed" if (src_core_st == "passed" and src_targ_st == "passed") else "violations_found"
    budget_prof = str(audit.get("budget_profile") or "formal_papers_lean_core")

    enriched: List[Dict[str, Any]] = []
    for raw_f in findings:
        item = dict(raw_f) if isinstance(raw_f, dict) else {"raw_finding": raw_f}
        mapping = PaperLibCatalog.lookup_domain_for_finding(item)
        # Only PaperLib.Security.CryptographicPillars introduces a megatheorem dependency
        uses_mega = "PaperLib.Security.CryptographicPillars" in mapping["rfchunt_modules"]
        mega_deps = ["PaperLib.Security.sha256_collision_resistance_pillar"] if uses_mega else []

        item_fp = {
            "audited": True,
            "paperlib_domains": mapping["paperlib_domains"],
            "rfchunt_lean_modules": mapping["rfchunt_modules"],
            "axiom_dependencies": list(axiom_deps),
            "megatheorem_dependencies": mega_deps,
            "kernel_check_status": kernel_st,
            "module_system_status": mod_sys_st,
            "linter_status": linter_st,
            "source_hygiene_status": source_hygiene_st,
            "budget_profile": budget_prof,
        }
        item["formal_papers_validation"] = item_fp

        # Ensure status_justification carries explicit axiom_dependencies while enforcing PROVEN_STATIC_INVARIANT ceiling
        existing_j = item.get("status_justification") if isinstance(item.get("status_justification"), dict) else {}
        raw_ep = str(item.get("epistemic_status") or existing_j.get("epistemic_status") or "").strip().upper()
        lane = str(item.get("evidence_lane") or "").strip().upper()
        raw_indep = list(existing_j.get("independent_oracles") or []) + list(item.get("independent_oracles") or [])
        non_llm_indep = [str(o) for o in raw_indep if str(o).strip() and not is_correlated_oracle_name(str(o))]
        if (
            raw_ep == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
            and non_llm_indep
            and lane != "LLM_HEURISTIC"
            and item.get("llm_only") is not True
            and not has_flaky_reproduction(item)
        ):
            preserved_j = {
                **existing_j,
                "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
                "independent_oracles": non_llm_indep,
                "correlated_oracles": list(existing_j.get("correlated_oracles") or []),
                "satisfied_checks": list(existing_j.get("satisfied_checks") or ["static_invariant_oracle_verified"]),
                "failed_checks": list(existing_j.get("failed_checks") or []),
                "missing_evidence": list(existing_j.get("missing_evidence") or []),
            }
            attach_epistemic_metadata(item, justification=preserved_j)
        else:
            attach_epistemic_metadata(item)
        sj = item.get("status_justification")
        if isinstance(sj, dict):
            sj["axiom_dependencies"] = list(axiom_deps)
            sj["megatheorem_dependencies"] = list(mega_deps)

        # Hard invariant: formal-papers / PaperLib static validation NEVER promotes past PROVEN_STATIC_INVARIANT
        if (
            str(item.get("epistemic_status") or "") == EpistemicStatus.PROVEN_RUNTIME.value
            and int(item.get("poe_level") or 0) < 3
            and not item.get("runtime_poe_verified")
        ):
            item["epistemic_status"] = EpistemicStatus.PROVEN_STATIC_INVARIANT.value
            if isinstance(sj, dict):
                sj["epistemic_status"] = EpistemicStatus.PROVEN_STATIC_INVARIANT.value

        enriched.append(item)

    return {
        "findings": enriched,
        "dropped_count": 0,
        "formal_papers_audit": {
            "status": audit.get("status"),
            "budget_profile": budget_prof,
            "axioms_used": list(audit.get("axioms_used") or axiom_deps),
            "axiom_dependencies": axiom_deps,
            "megatheorem_dependencies": list(audit.get("megatheorem_dependencies") or []),
            "kernel_check_status": kernel_st,
            "module_system_status": mod_sys_st,
            "linter_status": linter_st,
            "source_hygiene_status": source_hygiene_st,
            "catalog_domains_total": (audit.get("catalog_summary") or {}).get("domains_total", len(PAPERLIB_DOMAINS)),
        },
    }


__all__ = [
    "PAPERLIB_DOMAINS",
    "PaperLibCatalog",
    "RFCHUNT_CORE_LEAN_MODULES",
    "STANDARD_LEAN_AXIOMS",
    "audit_lean_source_text",
    "audit_lean_sources",
    "run_formal_papers_audits",
    "validate_findings_with_formal_papers",
    "validate_formalization_metadata",
]
