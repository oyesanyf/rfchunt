"""
RFCHunt Multi-Prover Formal Verification Suite (`engine/formal_prover_suite.py`).
================================================================================

Integrates 7 formal theorem-proving ecosystems under RFCHunt's strict 4-state
epistemic gating (`formal/lean4/EvidenceVerifierInvariants.lean` - `formalTheoremProver`):

  1. `lean4_ecosystem` : Lean 4 + Mathlib, CSLib, SciLean, PaperLib, RFCHuntFormal
  2. `rocq_mathcomp`   : Rocq / Coq + Mathematical Components
  3. `isabelle_hol`    : Isabelle/HOL + Archive of Formal Proofs (AFP)
  4. `fstar_hacl`      : F* + HACL* / Low* (`--admit_smt_queries false`)
  5. `dafny`           : Dafny + Boogie SMT verifier
  6. `verus`           : Verus (Rust linear-type & SMT verifier)
  7. `aeneas_charon`   : Charon (Rust MIR -> LLBC) + Aeneas (LLBC -> Lean 4) + Lean 4 kernel

All prover outputs obey RFCHunt's fail-closed epistemic laws:
  - Anti-cheat proof integrity audit runs BEFORE trusting any synthesized or target proof.
  - Machine-checked safety proof (exit 0, 0 anti-cheat violations) -> `REFUTED`.
  - Concrete formal counterexample / assertion failure -> `PROVEN_STATIC_INVARIANT` (NEVER `PROVEN_RUNTIME`).
  - Incomplete proof, missing obligation, syntax error, or unavailable tool -> `UNRESOLVED`.
  - All subprocesses use `silent_subprocess_run` (`shell=False`, `CREATE_NO_WINDOW`, `timeout=None` default).
  - All Docker invocations strictly pass `--rm --network=none` and read-only `:ro` library mounts.
"""

from __future__ import annotations

from dataclasses import asdict
import json
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from engine.epistemic_state import EpistemicStatus
from engine.evidence_verifiers import (
    EvidenceVerificationResult,
    VerifierClass,
    VerifierOutcomeStatus,
    derive_verifier_epistemic_status,
    detect_bug_class,
    detect_finding_language,
)
from engine.formal_papers_bridge import _scan_comments_and_strings, audit_lean_source_text
from engine.formal_verifier import discover_lean4_toolchain, find_lake_binary, find_lean4_binary
from engine.host_containment import silent_subprocess_run
from engine.tool_provisioner import (
    AENEAS_CHARON_DOCKER_IMAGE,
    FSTAR_DOCKER_IMAGE,
    ISABELLE_HOL_DOCKER_IMAGE,
    ISABELLE_HOL_FALLBACK_IMAGES,
    KANI_DOCKER_IMAGE,
    ROCQ_MATHCOMP_DOCKER_IMAGE,
    ROCQ_MATHCOMP_FALLBACK_IMAGES,
)

logger = logging.getLogger("rfchunt.formal_prover_suite")

DEFAULT_REPO_ROOT: Path = Path(__file__).resolve().parent.parent

FORMAL_PROVER_IDS: Tuple[str, ...] = (
    "lean4_ecosystem",
    "rocq_mathcomp",
    "isabelle_hol",
    "fstar_hacl",
    "dafny",
    "verus",
    "aeneas_charon",
)

_FORMAL_THEOREM_PROVER_CLASS: str = (
    getattr(VerifierClass, "FORMAL_THEOREM_PROVER").value
    if hasattr(VerifierClass, "FORMAL_THEOREM_PROVER")
    else "formal_theorem_prover"
)

FormalProverResult = EvidenceVerificationResult


def _attach_typed_seed_to_ce(
    prover: str,
    status: str,
    ce: Optional[Dict[str, Any]],
    stdout: str = "",
    stderr: str = "",
) -> Dict[str, Any]:
    out_ce = dict(ce or {})
    if status != VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value:
        return out_ce
    try:
        from engine.formal_witness_bridge import extract_typed_witness

        typed_seed = extract_typed_witness(prover, stdout=stdout, stderr=stderr, raw_witness=out_ce)
        out_ce["typed_seed"] = typed_seed.to_dict()
    except (ImportError, TypeError, ValueError):
        pass
    return out_ce

_CONTROL_CHAR_RX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_BIDI_RX = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")

# Prover-specific anti-cheat regexes (applied AFTER comment-aware masking)
_ROCQ_CHEAT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("rocq_admitted", re.compile(r"\bAdmitted\s*\.")),
    ("rocq_admit", re.compile(r"\badmit\s*\.")),
    ("rocq_axiom_decl", re.compile(r"^\s*(?:Axiom|Parameter|Conjecture)\b", re.MULTILINE)),
    ("rocq_unsafe", re.compile(r"\bUnsafe\b")),
)

_ISABELLE_CHEAT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("isabelle_sorry", re.compile(r"\bsorry\b")),
    ("isabelle_oops", re.compile(r"\boops\b")),
    ("isabelle_axiomatization", re.compile(r"^\s*axiomatization\b", re.MULTILINE)),
    ("isabelle_skip_proof", re.compile(r"\bSkip_Proof\.make_thm\b")),
    ("isabelle_quick_and_dirty", re.compile(r"\bquick_and_dirty\b")),
    ("isabelle_oracle", re.compile(r"^\s*oracle\b", re.MULTILINE)),
)

_FSTAR_CHEAT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("fstar_admit", re.compile(r"\badmit\s*\(")),
    ("fstar_assume", re.compile(r"\bassume\b")),
    ("fstar_magic", re.compile(r"\bmagic\s*\(")),
    ("fstar_admit_smt_queries", re.compile(r"--admit_smt_queries\s+true\b")),
    ("fstar_lax", re.compile(r"--lax\b")),
    ("fstar_unsafe_coerce", re.compile(r"\bunsafe_coerce\b")),
)

_DAFNY_CHEAT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("dafny_verify_false", re.compile(r"\{:verify\s+false\}")),
    ("dafny_axiom", re.compile(r"\{:axiom\}")),
    ("dafny_assume", re.compile(r"\bassume\b")),
)

_VERUS_CHEAT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("verus_admit", re.compile(r"\badmit\s*\(")),
    ("verus_assume", re.compile(r"\bassume\s*\(")),
    ("verus_external_body", re.compile(r"#\s*\[\s*verifier\s*::\s*external_body\b")),
)

_KANI_CHEAT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("kani_assume_false", re.compile(r"\bkani\s*::\s*assume\s*\(\s*false\s*\)")),
    ("kani_stub", re.compile(r"#\s*\[\s*kani\s*::\s*stub\b")),
)

_LEAN4_AXIOM_RX = re.compile(r"(?<!\.)\baxiom\b")
_RUST_RAW_STR_START_RX = re.compile(r'r(#*)"')
_C_CHAR_LIT_RX = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|u[0-9a-fA-F]{4}|.)|[^'\\\n])'")
_FSTAR_OPTS_DIRECTIVE_RX = re.compile(r'#(?:set|push)-options[ \t]+"(?:\\.|[^"\\\n])*"')


def _is_pytest_env() -> bool:
    return "PYTEST_CURRENT_TEST" in os.environ


def _is_offline_env() -> bool:
    return os.environ.get("RFCHUNT_OFFLINE", "").strip().lower() in ("1", "true", "yes")


def _derive_formal_epistemic(
    *,
    outcome: str,
    preconditions_valid: bool = True,
    missing_obligations: int = 0,
) -> str:
    """
    Mirrors `RFCHunt.EvidenceVerifier.deriveVerifierEpistemic` for `VerifierClass.formalTheoremProver`.
    Delegates to `derive_verifier_epistemic_status` when `FORMAL_THEOREM_PROVER` is registered,
    and enforces identical fail-closed semantics directly otherwise.
    """
    if hasattr(VerifierClass, "FORMAL_THEOREM_PROVER"):
        return derive_verifier_epistemic_status(
            verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
            outcome=outcome,
            preconditions_valid=preconditions_valid,
            missing_obligations=missing_obligations,
        )
    out = str(outcome or "").strip().lower()
    if out == VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value:
        return EpistemicStatus.REFUTED.value
    if int(missing_obligations) > 0:
        return EpistemicStatus.UNRESOLVED.value
    if out == VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value and bool(preconditions_valid):
        return EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    return EpistemicStatus.UNRESOLVED.value


def _run_subprocess(
    argv: Sequence[str],
    *,
    cwd: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
    timeout: Optional[float] = None,
    subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> subprocess.CompletedProcess:
    cmd = [str(a) for a in argv]
    cwd_str = str(cwd) if cwd is not None else None
    if subprocess_runner is not None:
        return subprocess_runner(
            cmd,
            cwd=cwd_str,
            env=dict(env) if env is not None else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    return silent_subprocess_run(
        cmd,
        cwd=cwd_str,
        env=dict(env) if env is not None else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


# =============================================================================
# 1. Comment-Aware Source Maskers & Unified Anti-Cheat Proof Auditor
# =============================================================================

def _mask_ml_style_source(
    text: str,
    *,
    mask_strings: bool = True,
    mask_line_slashes: bool = False,
    mask_isabelle_cartouches: bool = False,
    doubled_quotes_escape: bool = False,
    preserve_fstar_options_strings: bool = False,
) -> Tuple[str, bool]:
    """
    Masks arbitrarily nested `(* ... *)` comments (and optional `//`, `\\<open>...\\<close>`,
    and `"..."` strings) while preserving newline positions and detecting unbalanced blocks.
    """
    chars = list(text)
    i, n = 0, len(chars)
    paren_depth = 0
    cartouche_depth = 0
    in_string = False

    def _blank(start: int, stop: int) -> None:
        for j in range(start, stop):
            if chars[j] != "\n":
                chars[j] = " "

    while i < n:
        if paren_depth > 0:
            if text.startswith("(*", i):
                paren_depth += 1
                _blank(i, i + 2)
                i += 2
            elif text.startswith("*)", i):
                paren_depth -= 1
                _blank(i, i + 2)
                i += 2
            else:
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
        elif cartouche_depth > 0:
            if text.startswith("\\<open>", i):
                cartouche_depth += 1
                _blank(i, i + 7)
                i += 7
            elif text.startswith("\\<close>", i):
                cartouche_depth -= 1
                _blank(i, i + 8)
                i += 8
            else:
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
        elif in_string:
            if doubled_quotes_escape and text.startswith('""', i):
                if mask_strings:
                    _blank(i, i + 2)
                i += 2
                continue
            step = 2 if (not doubled_quotes_escape and chars[i] == "\\" and i + 1 < n) else 1
            if step == 1 and chars[i] == '"':
                in_string = False
            if mask_strings:
                _blank(i, i + step)
            i += step
        elif mask_line_slashes and text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            _blank(i, end)
            i = end
        elif text.startswith("(*", i):
            paren_depth = 1
            _blank(i, i + 2)
            i += 2
        elif mask_isabelle_cartouches and text.startswith("\\<open>", i):
            cartouche_depth = 1
            _blank(i, i + 7)
            i += 7
        elif preserve_fstar_options_strings and text.startswith(("#set-options", "#push-options"), i):
            opt_m = _FSTAR_OPTS_DIRECTIVE_RX.match(text, i)
            if opt_m:
                i = opt_m.end()
            else:
                i += 1
        elif mask_strings and chars[i] == '"':
            chars[i] = " "
            in_string = True
            i += 1
        else:
            i += 1

    balanced = paren_depth == 0 and cartouche_depth == 0 and not in_string
    return "".join(chars), balanced


def _mask_c_style_source(
    text: str,
    *,
    mask_strings: bool = True,
    nested_block_comments: bool = True,
) -> Tuple[str, bool]:
    """
    Masks `/* ... */` block comments (optionally nested for Rust/Verus/Kani),
    `// ...` line comments, Rust raw strings `r#"..."#`, closed char literals `'"'`,
    and `"..."` string literals while preserving line numbers and Rust lifetimes `'a`.
    """
    chars = list(text)
    i, n = 0, len(chars)
    block_depth = 0
    in_string = False

    def _blank(start: int, stop: int) -> None:
        for j in range(start, stop):
            if chars[j] != "\n":
                chars[j] = " "

    while i < n:
        if block_depth > 0:
            if nested_block_comments and text.startswith("/*", i):
                block_depth += 1
                _blank(i, i + 2)
                i += 2
            elif text.startswith("*/", i):
                block_depth -= 1
                _blank(i, i + 2)
                i += 2
            else:
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
        elif in_string:
            step = 2 if (chars[i] == "\\" and i + 1 < n) else 1
            if step == 1 and chars[i] == '"':
                in_string = False
            if mask_strings:
                _blank(i, i + step)
            i += step
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            _blank(i, end)
            i = end
        elif text.startswith("/*", i):
            block_depth = 1
            _blank(i, i + 2)
            i += 2
        elif (
            chars[i] == "r"
            and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_'"))
            and (raw_m := _RUST_RAW_STR_START_RX.match(text, i)) is not None
        ):
            end_delim = '"' + raw_m.group(1)
            close_idx = text.find(end_delim, raw_m.end())
            if close_idx < 0:
                if mask_strings:
                    _blank(i, n)
                return "".join(chars), False
            if mask_strings:
                _blank(i, close_idx + len(end_delim))
            i = close_idx + len(end_delim)
        elif chars[i] == "'" and (char_m := _C_CHAR_LIT_RX.match(text, i)) is not None:
            if mask_strings:
                _blank(i, char_m.end())
            i = char_m.end()
        elif mask_strings and chars[i] == '"':
            chars[i] = " "
            in_string = True
            i += 1
        else:
            i += 1

    balanced = block_depth == 0 and not in_string
    return "".join(chars), balanced


def _find_lean_axiom_violations(src: str, *, file_path: str = "<memory>") -> List[Dict[str, Any]]:
    masked_lean, _ = _scan_comments_and_strings(src, mask_strings=True)
    found: List[Dict[str, Any]] = []
    for m in _LEAN4_AXIOM_RX.finditer(masked_lean):
        line = src.count("\n", 0, max(0, m.start())) + 1
        found.append({
            "rule_id": "LEAN4-SOUNDNESS-BYPASS",
            "token": "axiom",
            "file_path": file_path,
            "line_number": line,
            "severity": "HIGH",
            "cwe": "CWE-754",
        })
    return found


def _normalize_prover_name(prover: str) -> str:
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
        "aeneas": "aeneas_charon",
        "charon": "aeneas_charon",
        "aeneas_charon": "aeneas_charon",
    }
    return aliases.get(low, low)


def audit_formal_proof_integrity(
    prover: str,
    source_text: str,
    *,
    file_path: str = "<memory>",
) -> Dict[str, Any]:
    """
    Unified Anti-Cheat Proof Auditor across Lean 4, Rocq/MathComp, Isabelle/HOL,
    F*/HACL*, Dafny, Verus, Aeneas/Charon, and Kani.
    """
    norm = _normalize_prover_name(prover)
    src = str(source_text or "")
    violations: List[Dict[str, Any]] = []

    if norm in ("lean4_ecosystem", "aeneas_charon"):
        lean_issues = audit_lean_source_text(
            src,
            file_path=file_path,
            check_headers=False,
            allow_meta_constructs=False,
            trusted_audit_infra=False,
        )
        for iss in lean_issues:
            violations.append({
                "rule_id": str(iss.get("rule_id") or "LEAN4-SOUNDNESS-BYPASS"),
                "token": str(iss.get("token") or ""),
                "file_path": file_path,
                "line_number": int(iss.get("line_number") or 1),
                "severity": str(iss.get("severity") or "HIGH"),
                "cwe": str(iss.get("cwe") or "CWE-754"),
            })
        violations.extend(_find_lean_axiom_violations(src, file_path=file_path))
        return {
            "clean": len(violations) == 0,
            "prover": norm,
            "file_path": file_path,
            "violations": violations,
            "violation_count": len(violations),
        }

    def _add(rule_id: str, token: str, pos: int, severity: str = "HIGH", cwe: str = "CWE-754") -> None:
        line = src.count("\n", 0, max(0, pos)) + 1
        violations.append({
            "rule_id": rule_id,
            "token": token,
            "file_path": file_path,
            "line_number": line,
            "severity": severity,
            "cwe": cwe,
        })

    # Trojan-Source Bidi & ASCII control character checks for all provers
    for m in _CONTROL_CHAR_RX.finditer(src):
        _add("FORMAL-CONTROL-CHAR", f"control_char_U+{ord(m.group(0)):04X}", m.start(), cwe="CWE-20")

    if not src.isascii():
        for m in _BIDI_RX.finditer(src):
            _add(
                "FORMAL-TROJAN-SOURCE-BIDI",
                f"bidi_unicode_U+{ord(m.group(0)):04X}",
                m.start(),
                cwe="CWE-1007",
            )

    masked = src
    balanced = True
    patterns: Tuple[Tuple[str, re.Pattern[str]], ...] = ()

    if norm == "rocq_mathcomp":
        masked, balanced = _mask_ml_style_source(
            src,
            mask_strings=True,
            mask_line_slashes=False,
            mask_isabelle_cartouches=False,
            doubled_quotes_escape=True,
        )
        patterns = _ROCQ_CHEAT_PATTERNS
    elif norm == "isabelle_hol":
        masked, balanced = _mask_ml_style_source(
            src,
            mask_strings=True,
            mask_line_slashes=False,
            mask_isabelle_cartouches=True,
        )
        patterns = _ISABELLE_CHEAT_PATTERNS
    elif norm == "fstar_hacl":
        masked, balanced = _mask_ml_style_source(
            src,
            mask_strings=True,
            mask_line_slashes=True,
            mask_isabelle_cartouches=False,
            preserve_fstar_options_strings=True,
        )
        patterns = _FSTAR_CHEAT_PATTERNS
    elif norm == "dafny":
        masked, balanced = _mask_c_style_source(src, mask_strings=True, nested_block_comments=False)
        patterns = _DAFNY_CHEAT_PATTERNS
    elif norm == "verus":
        masked, balanced = _mask_c_style_source(src, mask_strings=True, nested_block_comments=True)
        patterns = _VERUS_CHEAT_PATTERNS
    elif norm == "kani":
        masked, balanced = _mask_c_style_source(src, mask_strings=True, nested_block_comments=True)
        patterns = _KANI_CHEAT_PATTERNS

    if not balanced:
        _add("FORMAL-UNBALANCED-DELIM", "unbalanced_comment_or_string", 0)

    for rule_name, rx in patterns:
        for m in rx.finditer(masked):
            tok = re.sub(r"\s+", " ", m.group(0).strip())
            _add(f"FORMAL-CHEAT-{rule_name.upper()}", tok, m.start())

    return {
        "clean": len(violations) == 0,
        "prover": norm,
        "file_path": file_path,
        "violations": violations,
        "violation_count": len(violations),
    }


# =============================================================================
# 2. Lean 4 Ecosystem Library Catalog (Mathlib / CSLib / SciLean / PaperLib)
# =============================================================================

class Lean4LibraryCatalog:
    """Lazy, bounded O(1) discovery of Lean 4 mathematical and CS proof libraries."""

    _FLOAT_ML_RX = re.compile(
        r"\b(?:float|floating|ieee|nan|tensor|matrix|vector|gradient|autodiff|ml|neural|"
        r"loss|numeric|numerical|round|epsilon|overflow_float)\b",
        re.IGNORECASE,
    )
    _ALGO_CS_RX = re.compile(
        r"\b(?:graph|sort|tree|automata|automaton|queue|stack|heap|algorithm|data_structure|"
        r"bfs|dfs|dijkstra|parser|lexer|state_machine|fsm|complexity|dag)\b",
        re.IGNORECASE,
    )
    _CRYPTO_PROTO_RX = re.compile(
        r"\b(?:crypto|cipher|aes|gcm|chacha|rsa|ecdsa|ed25519|hmac|hkdf|kdf|modular|"
        r"group|ring|field|auth|authz|rbac|jwt|oauth|oidc|protocol|handshake|nonce|replay|"
        r"signature|merkle|cwe-284|cwe-285|cwe-327|cwe-347|cwe-863)\b",
        re.IGNORECASE,
    )

    @classmethod
    def discover(cls, repo_root: Optional[Path] = None) -> Dict[str, Any]:
        root = (repo_root or DEFAULT_REPO_ROOT).resolve()
        toolchain = discover_lean4_toolchain(root)

        rfchunt_dir = root / "formal" / "lean4"
        rfchunt_olean = rfchunt_dir / ".lake" / "build" / "lib" / "lean" / "RFCHunt.olean"

        paperlib_dir = rfchunt_dir / "PaperLib"
        if not paperlib_dir.is_dir():
            paperlib_dir = root / "tools" / "formal-papers" / "PaperLib"
        paperlib_olean = rfchunt_dir / ".lake" / "build" / "lib" / "lean" / "PaperLib.olean"
        if not paperlib_olean.is_file():
            paperlib_olean = root / "tools" / "formal-papers" / ".lake" / "build" / "lib" / "lean" / "PaperLib.olean"

        fp_packages = root / "tools" / "formal-papers" / ".lake" / "packages"
        mathlib_dir = fp_packages / "mathlib"
        mathlib_olean = mathlib_dir / ".lake" / "build" / "lib" / "lean" / "Mathlib.olean"
        if not mathlib_olean.is_file():
            mathlib_olean = root / "tools" / "formal-papers" / ".lake" / "build" / "lib" / "lean" / "Mathlib.olean"

        cslib_dir = fp_packages / "cslib"
        cslib_frontier_dir = fp_packages / "cslib-frontier"
        cslib_olean = cslib_dir / ".lake" / "build" / "lib" / "lean" / "Cslib.olean"
        if not cslib_olean.is_file():
            cslib_olean = root / "tools" / "formal-papers" / ".lake" / "build" / "lib" / "lean" / "Cslib.olean"

        scilean_dir = root / "tools" / "scilean"
        scilean_olean = scilean_dir / ".lake" / "build" / "lib" / "lean" / "SciLean.olean"

        libraries: Dict[str, Dict[str, Any]] = {
            "RFCHuntFormal": {
                "installed": rfchunt_dir.is_dir(),
                "path": str(rfchunt_dir) if rfchunt_dir.is_dir() else None,
                "olean_built": rfchunt_olean.is_file(),
                "olean_path": str(rfchunt_olean) if rfchunt_olean.is_file() else None,
            },
            "PaperLib": {
                "installed": paperlib_dir.is_dir(),
                "path": str(paperlib_dir) if paperlib_dir.is_dir() else None,
                "olean_built": paperlib_olean.is_file(),
                "olean_path": str(paperlib_olean) if paperlib_olean.is_file() else None,
            },
            "Mathlib": {
                "installed": mathlib_dir.is_dir(),
                "path": str(mathlib_dir) if mathlib_dir.is_dir() else None,
                "olean_built": mathlib_olean.is_file(),
                "olean_path": str(mathlib_olean) if mathlib_olean.is_file() else None,
            },
            "CSLib": {
                "installed": cslib_dir.is_dir() or cslib_frontier_dir.is_dir(),
                "path": str(cslib_dir) if cslib_dir.is_dir() else (str(cslib_frontier_dir) if cslib_frontier_dir.is_dir() else None),
                "frontier_installed": cslib_frontier_dir.is_dir(),
                "olean_built": cslib_olean.is_file(),
                "olean_path": str(cslib_olean) if cslib_olean.is_file() else None,
            },
            "SciLean": {
                "installed": scilean_dir.is_dir(),
                "path": str(scilean_dir) if scilean_dir.is_dir() else None,
                "olean_built": scilean_olean.is_file(),
                "olean_path": str(scilean_olean) if scilean_olean.is_file() else None,
            },
        }
        return {
            "toolchain": toolchain,
            "libraries": libraries,
            "installed_count": sum(1 for v in libraries.values() if v.get("installed")),
            "olean_ready_count": sum(1 for v in libraries.values() if v.get("olean_built")),
        }

    @classmethod
    def select_libraries_for_finding(cls, finding: Mapping[str, Any]) -> List[str]:
        blob = " ".join(
            [
                str(finding.get("bug_class") or ""),
                str(finding.get("title") or ""),
                str(finding.get("cwe") or ""),
                str(finding.get("rule_id") or ""),
                str(finding.get("language") or ""),
                str(finding.get("description") or "")[:1200],
            ]
        )
        if cls._FLOAT_ML_RX.search(blob):
            return ["SciLean", "Mathlib"]
        if cls._ALGO_CS_RX.search(blob):
            return ["CSLib", "PaperLib"]
        if cls._CRYPTO_PROTO_RX.search(blob):
            return ["Mathlib", "PaperLib"]
        return ["PaperLib", "Mathlib"]


# =============================================================================
# 3. Prover Runtime Discovery & Status
# =============================================================================

_DOCKER_IMAGE_CANDIDATES: Dict[str, Tuple[str, ...]] = {
    "rocq_mathcomp": (ROCQ_MATHCOMP_DOCKER_IMAGE, *ROCQ_MATHCOMP_FALLBACK_IMAGES),
    "isabelle_hol": (ISABELLE_HOL_DOCKER_IMAGE, *ISABELLE_HOL_FALLBACK_IMAGES),
    "fstar_hacl": (FSTAR_DOCKER_IMAGE,),
    "aeneas_charon": (AENEAS_CHARON_DOCKER_IMAGE,),
    "kani": (KANI_DOCKER_IMAGE,),
}


def _find_native_binary(
    candidates: Sequence[str],
    *,
    repo_root: Path,
    extra_dirs: Sequence[Path] = (),
) -> Optional[Path]:
    search_dirs: List[Path] = list(extra_dirs)
    search_dirs.extend([
        repo_root / "tools" / "bin",
        repo_root / "tools" / "dotnet",
        repo_root / "bin",
        Path.home() / ".elan" / "bin",
    ])
    for name in candidates:
        exe_names = (f"{name}.exe", name) if os.name == "nt" else (name,)
        for d in search_dirs:
            if not d.is_dir():
                continue
            for exe in exe_names:
                cand = d / exe
                if cand.is_file():
                    return cand.resolve()
        which_path = shutil.which(name)
        if which_path:
            return Path(which_path).resolve()
    return None


def _check_docker_image(
    image: str,
    *,
    subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> bool:
    if subprocess_runner is None and (_is_pytest_env() or _is_offline_env()):
        return False
    if subprocess_runner is None and shutil.which("docker") is None:
        return False
    try:
        proc = _run_subprocess(
            ["docker", "image", "inspect", image],
            timeout=None,
            subprocess_runner=subprocess_runner,
        )
        return proc.returncode == 0
    except Exception:
        return False


def discover_prover_runtime(
    prover: str,
    *,
    repo_root: Optional[Path] = None,
    subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> Dict[str, Any]:
    """
    Discovers native or Docker runtime availability for a formal prover without mutating global PATH.
    """
    root = (repo_root or DEFAULT_REPO_ROOT).resolve()
    norm = _normalize_prover_name(prover)
    extra_mounts: Dict[str, str] = {}

    if norm == "isabelle_hol":
        afp_dir = root / "tools" / "afp"
        if not afp_dir.is_dir():
            afp_dir = DEFAULT_REPO_ROOT / "tools" / "afp"
        if afp_dir.is_dir():
            extra_mounts[str(afp_dir.resolve())] = "/afp"
    elif norm == "fstar_hacl":
        hacl_dir = root / "tools" / "hacl-star"
        if not hacl_dir.is_dir():
            hacl_dir = DEFAULT_REPO_ROOT / "tools" / "hacl-star"
        if hacl_dir.is_dir():
            extra_mounts[str(hacl_dir.resolve())] = "/hacl-star"

    if norm == "lean4_ecosystem":
        lean_bin = find_lean4_binary(root) or find_lean4_binary(DEFAULT_REPO_ROOT)
        if lean_bin is not None:
            return {
                "prover": norm,
                "available": True,
                "mode": "native",
                "binary_or_image": str(lean_bin),
                "detail": f"Native Lean 4 compiler found at {lean_bin}",
                "extra_mounts": extra_mounts,
            }
        return {
            "prover": norm,
            "available": False,
            "mode": "unavailable",
            "binary_or_image": "",
            "detail": "Lean 4 binary not found in tools/lean4, ~/.elan/bin, or PATH",
            "extra_mounts": extra_mounts,
        }

    if norm == "rocq_mathcomp":
        bin_path = _find_native_binary(
            ("rocq", "coqc", "dune"),
            repo_root=root,
            extra_dirs=(root / "tools" / "rocq" / "bin", root / "tools" / "coq" / "bin"),
        )
        if bin_path is not None:
            return {
                "prover": norm,
                "available": True,
                "mode": "native",
                "binary_or_image": str(bin_path),
                "detail": f"Native Rocq/Coq binary found at {bin_path}",
                "extra_mounts": extra_mounts,
            }

    elif norm == "isabelle_hol":
        bin_path = _find_native_binary(
            ("isabelle",),
            repo_root=root,
            extra_dirs=(root / "tools" / "isabelle" / "bin",),
        )
        if bin_path is not None:
            return {
                "prover": norm,
                "available": True,
                "mode": "native",
                "binary_or_image": str(bin_path),
                "detail": f"Native Isabelle binary found at {bin_path}",
                "extra_mounts": extra_mounts,
            }

    elif norm == "fstar_hacl":
        bin_path = _find_native_binary(
            ("fstar.exe", "fstar"),
            repo_root=root,
            extra_dirs=(root / "tools" / "fstar" / "bin", root / "tools" / "fstar"),
        )
        if bin_path is not None:
            return {
                "prover": norm,
                "available": True,
                "mode": "native",
                "binary_or_image": str(bin_path),
                "detail": f"Native F* binary found at {bin_path}",
                "extra_mounts": extra_mounts,
            }

    elif norm == "dafny":
        bin_path = _find_native_binary(
            ("dafny",),
            repo_root=root,
            extra_dirs=(
                root / "tools" / "dafny",
                root / "tools" / "dafny" / "bin",
                DEFAULT_REPO_ROOT / "tools" / "dafny",
                DEFAULT_REPO_ROOT / "tools" / "dafny" / "bin",
            ),
        )
        if bin_path is not None:
            return {
                "prover": norm,
                "available": True,
                "mode": "native",
                "binary_or_image": str(bin_path),
                "detail": f"Native Dafny binary found at {bin_path}",
                "extra_mounts": extra_mounts,
            }

    elif norm == "verus":
        bin_path = _find_native_binary(
            ("verus",),
            repo_root=root,
            extra_dirs=(
                root / "tools" / "verus",
                root / "tools" / "verus" / "bin",
                DEFAULT_REPO_ROOT / "tools" / "verus",
                DEFAULT_REPO_ROOT / "tools" / "verus" / "bin",
            ),
        )
        if bin_path is not None:
            return {
                "prover": norm,
                "available": True,
                "mode": "native",
                "binary_or_image": str(bin_path),
                "detail": f"Native Verus binary found at {bin_path}",
                "extra_mounts": extra_mounts,
            }

    elif norm == "aeneas_charon":
        charon_bin = _find_native_binary(
            ("charon",),
            repo_root=root,
            extra_dirs=(root / "tools" / "charon", root / "tools" / "aeneas"),
        )
        aeneas_bin = _find_native_binary(
            ("aeneas",),
            repo_root=root,
            extra_dirs=(root / "tools" / "aeneas", root / "tools" / "aeneas" / "bin"),
        )
        lean_bin = find_lean4_binary(root)
        if charon_bin is not None and aeneas_bin is not None and lean_bin is not None:
            return {
                "prover": norm,
                "available": True,
                "mode": "native",
                "binary_or_image": f"{charon_bin} -> {aeneas_bin} -> {lean_bin}",
                "detail": "Native Charon, Aeneas, and Lean 4 binaries found.",
                "extra_mounts": extra_mounts,
                "charon_bin": str(charon_bin),
                "aeneas_bin": str(aeneas_bin),
                "lean_bin": str(lean_bin),
            }

    for image in _DOCKER_IMAGE_CANDIDATES.get(norm, ()):
        if _check_docker_image(image, subprocess_runner=subprocess_runner):
            return {
                "prover": norm,
                "available": True,
                "mode": "docker",
                "binary_or_image": image,
                "detail": f"Docker image available: {image}",
                "extra_mounts": extra_mounts,
            }

    return {
        "prover": norm,
        "available": False,
        "mode": "unavailable",
        "binary_or_image": "",
        "detail": f"Prover runtime '{norm}' not installed natively or as local Docker image.",
        "extra_mounts": extra_mounts,
    }


def get_multi_prover_status(
    repo_root: Optional[Path] = None,
    subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> Dict[str, Any]:
    root = (repo_root or DEFAULT_REPO_ROOT).resolve()
    provers: Dict[str, Dict[str, Any]] = {}
    for pid in FORMAL_PROVER_IDS:
        provers[pid] = discover_prover_runtime(
            pid,
            repo_root=root,
            subprocess_runner=subprocess_runner,
        )
    available_count = sum(1 for info in provers.values() if info.get("available"))
    return {
        "prover_ids": list(FORMAL_PROVER_IDS),
        "available_count": available_count,
        "total_count": len(FORMAL_PROVER_IDS),
        "provers": provers,
        "lean4_library_catalog": Lean4LibraryCatalog.discover(root),
    }


# =============================================================================
# 4. Shared Obligation Helper & 7 Concrete Prover Adapters
# =============================================================================

def _safe_identifier(raw: Any, default: str = "target_fn") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", str(raw or "").strip())
    if not cleaned:
        return default
    if cleaned[0].isdigit():
        cleaned = f"fn_{cleaned}"
    return cleaned[:48]


def _resolve_target_source_file(
    finding: Mapping[str, Any],
    repo_path: Optional[Union[str, Path]],
    extensions: Tuple[str, ...],
) -> Optional[Path]:
    fp = str(finding.get("file_path") or finding.get("file") or "").strip()
    if not fp:
        return None
    p = Path(fp)
    if not p.is_absolute() and repo_path is not None:
        p = Path(repo_path) / p
    if p.is_file() and p.suffix.lower() in extensions:
        return p.resolve()
    return None


def _anti_cheat_rejection_result(
    *,
    tool: str,
    language: str,
    bug_class: str,
    oracle_id: str,
    audit: Dict[str, Any],
    source_code: str,
    t0: float,
    extra_provenance: Optional[Dict[str, Any]] = None,
) -> EvidenceVerificationResult:
    prov = {"anti_cheat": audit}
    if extra_provenance:
        prov.update(extra_provenance)
    tokens = ", ".join(v.get("token", "") for v in (audit.get("violations") or [])[:5])
    return EvidenceVerificationResult(
        tool=tool,
        language=language,
        bug_class=bug_class,
        verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
        status=VerifierOutcomeStatus.ERROR.value,
        epistemic_status=EpistemicStatus.UNRESOLVED.value,
        independent_oracle_id=oracle_id,
        preconditions_validated=False,
        reproducer_code=source_code,
        evidence=f"Anti-cheat proof integrity audit rejected proof ({audit.get('violation_count', 0)} violation(s): {tokens}).",
        confidence_note="Formal proof obligations containing cheat constructs (`sorry`, `admit`, `Admitted`, `assume`, `external_body`, Trojan Bidi) stay UNRESOLVED.",
        elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        provenance=prov,
    )


def _resolve_elan_toolchain_lean(
    project_dir: Path,
    *,
    default_lean_exe: str,
    elan_home: Optional[str] = None,
) -> Tuple[str, Optional[Path], Optional[str]]:
    """
    Resolves the pinned `lean(.exe)` binary and `lib/lean` search directory from
    `<project_dir>/lean-toolchain` (e.g., `leanprover/lean4:v4.28.0-rc1` vs `v4.36.0`)
    without mutating global environment or registry.
    """
    tc_file = project_dir / "lean-toolchain"
    tc_spec = tc_file.read_text(encoding="utf-8", errors="replace").strip() if tc_file.is_file() else ""
    base_elan = Path(elan_home) if elan_home else (Path.home() / ".elan")
    exe_name = "lean.exe" if os.name == "nt" else "lean"
    if tc_spec:
        tc_dir_name = tc_spec.replace("/", "--").replace(":", "---")
        tc_root = base_elan / "toolchains" / tc_dir_name
        tc_bin = tc_root / "bin" / exe_name
        tc_lib = tc_root / "lib" / "lean"
        if tc_bin.is_file():
            return str(tc_bin.resolve()), (tc_lib.resolve() if tc_lib.is_dir() else None), tc_spec
    lean_p = Path(default_lean_exe) if default_lean_exe else None
    if lean_p and lean_p.is_file():
        tc_lib = lean_p.parent.parent / "lib" / "lean"
        return str(lean_p), (tc_lib.resolve() if tc_lib.is_dir() else None), (tc_spec or None)
    return default_lean_exe or "lean", None, (tc_spec or None)


def _collect_lake_package_lib_dirs(project_dir: Path) -> List[Path]:
    """Collects built `.lake/build/lib/lean` directories for `project_dir` and its `.lake/packages/*`."""
    dirs: List[Path] = []
    root_lib = project_dir / ".lake" / "build" / "lib" / "lean"
    if root_lib.is_dir():
        dirs.append(root_lib.resolve())
    pkgs_dir = project_dir / ".lake" / "packages"
    if pkgs_dir.is_dir():
        for pkg in sorted(pkgs_dir.iterdir()):
            if not pkg.is_dir():
                continue
            pkg_lib = pkg / ".lake" / "build" / "lib" / "lean"
            if pkg_lib.is_dir():
                dirs.append(pkg_lib.resolve())
    return dirs


def _resolve_lean4_execution_env(
    root: Path,
    source_code: str,
    *,
    default_lean_exe: str,
    extra_lean_dirs: Sequence[Path] = (),
    prefer_aeneas: bool = False,
) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
    """
    Constructs a process-scoped `LEAN_PATH` & toolchain binary matching the obligation's
    Lean 4 ecosystem dependencies (`SciLean` on `v4.28.0-rc1` vs `Mathlib`/`CSLib`/`PaperLib`/
    `RFCHunt`/`Aeneas` on `v4.36.0`).
    """
    toolchain_info = discover_lean4_toolchain(root)
    elan_home = toolchain_info.get("elan_home")

    scilean_dir = root / "tools" / "scilean"
    formal_papers_dir = root / "tools" / "formal-papers"
    formal_lean4_dir = root / "formal" / "lean4"
    aeneas_lean_dir = root / "tools" / "aeneas-lean"

    uses_scilean = bool(
        re.search(r"^\s*(?:public\s+|private\s+)?import\s+SciLean(?:\.|\s|$)", source_code, re.MULTILINE)
    )
    uses_aeneas = bool(
        prefer_aeneas
        or re.search(r"^\s*(?:public\s+|private\s+)?import\s+Aeneas(?:Meta)?(?:\.|\s|$)", source_code, re.MULTILINE)
    )

    search_dirs: List[Path] = [Path(d).resolve() for d in extra_lean_dirs if Path(d).is_dir()]
    if uses_scilean and scilean_dir.is_dir():
        lake_project = scilean_dir
        lean_exe, tc_lib, tc_spec = _resolve_elan_toolchain_lean(
            scilean_dir,
            default_lean_exe=default_lean_exe,
            elan_home=elan_home,
        )
        search_dirs.extend(_collect_lake_package_lib_dirs(scilean_dir))
    elif uses_aeneas and aeneas_lean_dir.is_dir():
        lake_project = aeneas_lean_dir
        lean_exe, tc_lib, tc_spec = _resolve_elan_toolchain_lean(
            aeneas_lean_dir,
            default_lean_exe=default_lean_exe,
            elan_home=elan_home,
        )
        search_dirs.extend(_collect_lake_package_lib_dirs(aeneas_lean_dir))
        search_dirs.extend(_collect_lake_package_lib_dirs(formal_lean4_dir))
    else:
        lake_project = formal_papers_dir if formal_papers_dir.is_dir() else formal_lean4_dir
        lean_exe, tc_lib, tc_spec = _resolve_elan_toolchain_lean(
            lake_project,
            default_lean_exe=default_lean_exe,
            elan_home=elan_home,
        )
        search_dirs.extend(_collect_lake_package_lib_dirs(formal_lean4_dir))
        fp_root_lib = formal_papers_dir / ".lake" / "build" / "lib" / "lean"
        if fp_root_lib.is_dir():
            search_dirs.append(fp_root_lib.resolve())
        # Prefer complete v4.36.0 Mathlib/Plausible build tree in tools/aeneas-lean when present
        # before partial package trees under tools/formal-papers/.lake/packages
        if aeneas_lean_dir.is_dir():
            pkgs_dir = aeneas_lean_dir / ".lake" / "packages"
            if pkgs_dir.is_dir():
                for pkg in sorted(pkgs_dir.iterdir()):
                    pkg_lib = pkg / ".lake" / "build" / "lib" / "lean"
                    if pkg_lib.is_dir():
                        search_dirs.append(pkg_lib.resolve())
        fp_pkgs_dir = formal_papers_dir / ".lake" / "packages"
        if fp_pkgs_dir.is_dir():
            for pkg in sorted(fp_pkgs_dir.iterdir()):
                if not pkg.is_dir():
                    continue
                pkg_lib = pkg / ".lake" / "build" / "lib" / "lean"
                if pkg_lib.is_dir():
                    search_dirs.append(pkg_lib.resolve())

    if tc_lib is not None and tc_lib.is_dir():
        search_dirs.append(tc_lib)

    dedup_dirs: List[str] = []
    seen: set[str] = set()
    for d in search_dirs:
        s = str(d)
        if s not in seen:
            seen.add(s)
            dedup_dirs.append(s)

    env = os.environ.copy()
    existing_lp = env.get("LEAN_PATH", "").strip()
    if existing_lp:
        for tok in existing_lp.split(os.pathsep):
            tok_s = tok.strip()
            if tok_s and tok_s not in seen:
                seen.add(tok_s)
                dedup_dirs.append(tok_s)
    if dedup_dirs:
        env["LEAN_PATH"] = os.pathsep.join(dedup_dirs)

    lean_bin_dir = str(Path(lean_exe).parent) if Path(lean_exe).is_file() else ""
    if lean_bin_dir:
        cur_path = env.get("PATH", "")
        if lean_bin_dir not in cur_path.split(os.pathsep):
            env["PATH"] = f"{lean_bin_dir}{os.pathsep}{cur_path}" if cur_path else lean_bin_dir

    meta = {
        "lake_project": str(lake_project),
        "lean_toolchain": tc_spec or "default",
        "lean_exe": lean_exe,
        "uses_scilean": uses_scilean,
        "uses_aeneas": uses_aeneas,
        "lean_path_entries": dedup_dirs,
    }
    return lean_exe, env, meta


class Lean4EcosystemVerifier:
    """Lean 4 formal theorem prover with Mathlib/CSLib/SciLean/PaperLib catalog awareness."""

    PROVER_ID = "lean4_ecosystem"
    ORACLE_ID = "lean4_ecosystem_kernel"

    @classmethod
    def parse_output(
        cls,
        stdout: str,
        stderr: str = "",
        returncode: int = 0,
    ) -> Tuple[str, Dict[str, Any], str]:
        combined = f"{stdout or ''}\n{stderr or ''}".strip()
        low = combined.lower()
        if "declaration uses 'sorry'" in low or "uses `sorry`" in low:
            return (
                VerifierOutcomeStatus.ERROR.value,
                {},
                "Lean 4 reported `sorry` usage; proof is incomplete.",
            )
        cex_m = re.search(
            r"(?:counterexample\s*(?:found)?|falsified)\s*[:=]\s*([^\n]+)",
            combined,
            re.IGNORECASE,
        )
        if not cex_m:
            cex_m = re.search(
                r"Found\s+a\s+counter-?example!\s*(?:\r?\n)+\s*([^\n]+)",
                combined,
                re.IGNORECASE,
            )
        if cex_m:
            return (
                VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                {"lean4_counterexample": cex_m.group(1).strip()},
                f"Lean 4 synthesized formal counterexample: {cex_m.group(1).strip()}",
            )
        if int(returncode) == 0 and "error:" not in low:
            return (
                VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value,
                {},
                "Lean 4 kernel type-checked theorem obligation with 0 errors and 0 sorry.",
            )
        err_line = next((ln.strip() for ln in combined.splitlines() if "error:" in ln.lower()), combined[:240])
        return (
            VerifierOutcomeStatus.ERROR.value,
            {},
            f"Lean 4 kernel check did not certify proof: {err_line}",
        )

    @classmethod
    def synthesize_obligation(
        cls,
        finding: Mapping[str, Any],
        *,
        repo_path: Optional[Path] = None,
    ) -> Tuple[str, str]:
        bug_class = detect_bug_class(dict(finding))
        libs = Lean4LibraryCatalog.select_libraries_for_finding(finding)
        fn_name = _safe_identifier(finding.get("function_name") or finding.get("symbol") or bug_class, "target_guard")
        if bug_class == "arithmetic_overflow":
            body = (
                f"def {fn_name}Bounded (x cap : Nat) : Nat :=\n"
                f"  if x <= cap then x else cap\n\n"
                f"theorem {fn_name}_never_exceeds_cap (x cap : Nat) :\n"
                f"    {fn_name}Bounded x cap <= cap := by\n"
                f"  unfold {fn_name}Bounded\n"
                f"  split <;> omega\n"
            )
        elif bug_class in ("memory_corruption", "path_traversal"):
            body = (
                f"def {fn_name}InBounds (idx len : Nat) : Bool :=\n"
                f"  decide (idx < len)\n\n"
                f"theorem {fn_name}_bounds_guard (idx len : Nat)\n"
                f"    (h : {fn_name}InBounds idx len = true) : idx < len := by\n"
                f"  simpa [{fn_name}InBounds] using h\n"
            )
        else:
            body = (
                f"def {fn_name}Allow (isAuthenticated hasPermit hasForbid : Bool) : Bool :=\n"
                f"  isAuthenticated && hasPermit && !hasForbid\n\n"
                f"theorem {fn_name}_forbid_overrides (isAuthenticated hasPermit : Bool) :\n"
                f"    {fn_name}Allow isAuthenticated hasPermit true = false := by\n"
                f"  simp [{fn_name}Allow]\n"
            )
        src = (
            f"-- RFCHunt Lean 4 Ecosystem Obligation ({', '.join(libs)})\n"
            f"namespace RFCHunt.ProverSuite\n\n"
            f"{body}\n"
            f"end RFCHunt.ProverSuite\n"
        )
        return "RFCHuntProverObligation.lean", src

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        resources: Optional[Dict[str, Any]] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        lang = detect_finding_language(finding, repo_path=repo_path)
        bug_class = detect_bug_class(finding)
        root = Path(repo_path).resolve() if repo_path else DEFAULT_REPO_ROOT
        libs = Lean4LibraryCatalog.select_libraries_for_finding(finding)
        catalog = Lean4LibraryCatalog.discover(root)

        custom_src = str(finding.get("proof_source") or "").strip()
        if custom_src:
            filename, source_code = "TargetProof.lean", custom_src
        else:
            target_fp = _resolve_target_source_file(finding, repo_path, (".lean",))
            if target_fp is not None and bool(finding.get("verify_target_proof")):
                filename, source_code = target_fp.name, target_fp.read_text(encoding="utf-8", errors="replace")
            else:
                filename, source_code = cls.synthesize_obligation(finding, repo_path=root)

        audit = audit_formal_proof_integrity(cls.PROVER_ID, source_code, file_path=filename)
        if not audit["clean"]:
            return _anti_cheat_rejection_result(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                oracle_id=cls.ORACLE_ID,
                audit=audit,
                source_code=source_code,
                t0=t0,
                extra_provenance={"libraries_selected": libs, "library_catalog": catalog},
            )

        lean_env_meta: Dict[str, Any] = {}
        raw_out, raw_err = "", ""
        if captured_output:
            raw_out = captured_output
            status, ce, summary = cls.parse_output(captured_output, "", 0)
            cmd = ["lean", "-DautoImplicit=false", "-DrelaxedAutoImplicit=false", "-Dwarn.sorry=true", filename]
        else:
            runtime = discover_prover_runtime(cls.PROVER_ID, repo_root=root, subprocess_runner=subprocess_runner)
            if not runtime["available"] and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool=cls.PROVER_ID,
                    language=lang,
                    bug_class=bug_class,
                    verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id=cls.ORACLE_ID,
                    reproducer_code=source_code,
                    evidence=runtime["detail"],
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    provenance={"libraries_selected": libs, "library_catalog": catalog, "runtime": runtime},
                )
            default_lean_exe = runtime["binary_or_image"] or "lean"
            lean_exe, lean_env, lean_env_meta = _resolve_lean4_execution_env(
                root,
                source_code,
                default_lean_exe=default_lean_exe,
            )
            with tempfile.TemporaryDirectory(prefix="rfchunt_lean4_") as tmpdir:
                tmp_path = Path(tmpdir)
                lean_file = tmp_path / filename
                lean_file.write_text(source_code, encoding="utf-8")
                cmd = [
                    lean_exe,
                    "--root=.",
                    "-DautoImplicit=false",
                    "-DrelaxedAutoImplicit=false",
                    "-Dwarn.sorry=true",
                    "-DwarningAsError=true",
                    str(lean_file),
                ]
                proc = _run_subprocess(
                    cmd,
                    cwd=tmp_path,
                    env=lean_env,
                    timeout=None,
                    subprocess_runner=subprocess_runner,
                )
            raw_out, raw_err = proc.stdout or "", proc.stderr or ""
            status, ce, summary = cls.parse_output(raw_out, raw_err, proc.returncode)

        ce = _attach_typed_seed_to_ce(cls.PROVER_ID, status, ce, raw_out, raw_err)
        ep = _derive_formal_epistemic(outcome=status, preconditions_valid=True, missing_obligations=0)
        return EvidenceVerificationResult(
            tool=cls.PROVER_ID,
            language=lang,
            bug_class=bug_class,
            verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
            status=status,
            epistemic_status=ep,
            independent_oracle_id=cls.ORACLE_ID,
            counterexample=ce,
            reproducer_code=source_code,
            command=cmd,
            evidence=summary,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            provenance={
                "libraries_selected": libs,
                "library_catalog": catalog,
                "anti_cheat": audit,
                "lean_env": lean_env_meta,
            },
        )


class RocqMathCompVerifier:
    """Rocq / Coq + Mathematical Components kernel verifier."""

    PROVER_ID = "rocq_mathcomp"
    ORACLE_ID = "rocq_mathcomp_kernel"

    @classmethod
    def parse_output(
        cls,
        stdout: str,
        stderr: str = "",
        returncode: int = 0,
    ) -> Tuple[str, Dict[str, Any], str]:
        combined = f"{stdout or ''}\n{stderr or ''}".strip()
        cex_m = re.search(
            r"(?:Counterexample|Falsified\s+after[^\n]*)\s*[:\-]?\s*([^\n]+)",
            combined,
            re.IGNORECASE,
        )
        if cex_m:
            return (
                VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                {"rocq_counterexample": cex_m.group(1).strip()},
                f"Rocq/MathComp counterexample found: {cex_m.group(1).strip()}",
            )
        if int(returncode) == 0 and "Error:" not in combined and "Syntax error" not in combined:
            return (
                VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value,
                {},
                "Rocq/MathComp kernel checked proof with 0 errors and 0 admitted lemmas.",
            )
        err_line = next((ln.strip() for ln in combined.splitlines() if "error" in ln.lower()), combined[:240])
        return (
            VerifierOutcomeStatus.ERROR.value,
            {},
            f"Rocq/MathComp verification failed or incomplete: {err_line}",
        )

    @classmethod
    def synthesize_obligation(
        cls,
        finding: Mapping[str, Any],
        *,
        repo_path: Optional[Path] = None,
    ) -> Tuple[str, str]:
        bug_class = detect_bug_class(dict(finding))
        fn_name = _safe_identifier(finding.get("function_name") or bug_class, "rfchunt_guard")
        src = (
            "From mathcomp Require Import ssreflect ssrbool eqtype ssrnat.\n\n"
            f"Definition {fn_name}_allow (is_auth has_permit has_forbid : bool) : bool :=\n"
            "  is_auth && has_permit && ~~ has_forbid.\n\n"
            f"Lemma {fn_name}_forbid_overrides (is_auth has_permit : bool) :\n"
            f"  {fn_name}_allow is_auth has_permit true = false.\n"
            "Proof.\n"
            f"  by rewrite /{fn_name}_allow; case: is_auth; case: has_permit.\n"
            "Qed.\n"
        )
        return "rfchunt_obligation.v", src

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        resources: Optional[Dict[str, Any]] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        lang = detect_finding_language(finding, repo_path=repo_path)
        bug_class = detect_bug_class(finding)
        root = Path(repo_path).resolve() if repo_path else DEFAULT_REPO_ROOT

        custom_src = str(finding.get("proof_source") or "").strip()
        target_fp: Optional[Path] = None
        if custom_src:
            filename, source_code = "target_obligation.v", custom_src
        else:
            target_fp = _resolve_target_source_file(finding, repo_path, (".v",))
            if target_fp is not None and bool(finding.get("verify_target_proof")):
                filename, source_code = target_fp.name, target_fp.read_text(encoding="utf-8", errors="replace")
            else:
                filename, source_code = cls.synthesize_obligation(finding, repo_path=root)

        audit = audit_formal_proof_integrity(cls.PROVER_ID, source_code, file_path=filename)
        if not audit["clean"]:
            return _anti_cheat_rejection_result(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                oracle_id=cls.ORACLE_ID,
                audit=audit,
                source_code=source_code,
                t0=t0,
            )

        raw_out, raw_err = "", ""
        if captured_output:
            raw_out = captured_output
            status, ce, summary = cls.parse_output(captured_output, "", 0)
            cmd = ["rocq", "compile", filename]
        else:
            runtime = discover_prover_runtime(cls.PROVER_ID, repo_root=root, subprocess_runner=subprocess_runner)
            if not runtime["available"] and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool=cls.PROVER_ID,
                    language=lang,
                    bug_class=bug_class,
                    verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id=cls.ORACLE_ID,
                    reproducer_code=source_code,
                    evidence=runtime["detail"],
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    provenance={"runtime": runtime},
                )
            with tempfile.TemporaryDirectory(prefix="rfchunt_rocq_") as tmpdir:
                tmp_path = Path(tmpdir)
                dune_dir = target_fp.parent if (target_fp is not None and (target_fp.parent / "dune-project").is_file()) else None
                if dune_dir is None and (root / "dune-project").is_file() and bool(finding.get("use_dune")):
                    dune_dir = root
                use_dune = bool(dune_dir is not None or finding.get("dune_project_source"))
                if dune_dir is not None:
                    for item in dune_dir.iterdir():
                        if item.is_file() and item.suffix in (".v", "") or item.name in ("dune", "dune-project", "_CoqProject"):
                            shutil.copy2(item, tmp_path / item.name)
                if finding.get("dune_project_source"):
                    (tmp_path / "dune-project").write_text(str(finding["dune_project_source"]), encoding="utf-8")
                if finding.get("dune_file_source"):
                    (tmp_path / "dune").write_text(str(finding["dune_file_source"]), encoding="utf-8")
                v_file = tmp_path / filename
                v_file.write_text(source_code, encoding="utf-8")
                if runtime["mode"] == "docker":
                    if use_dune and (tmp_path / "dune-project").is_file():
                        dune_txt = (tmp_path / "dune").read_text(encoding="utf-8", errors="replace") if (tmp_path / "dune").is_file() else ""
                        if "(coq.theory" in dune_txt:
                            cmd = [
                                "docker", "run", "--rm", "--network=none",
                                "-v", f"{tmp_path}:/work",
                                "-w", "/work",
                                runtime["binary_or_image"],
                                "sh", "-c",
                                'mkdir -p /tmp/rbin && printf "#!/bin/sh\\nexec rocq compile \\"\\$@\\"\\n" > /tmp/rbin/coqc && chmod +x /tmp/rbin/coqc && PATH="/tmp/rbin:$PATH" dune build',
                            ]
                        else:
                            cmd = [
                                "docker", "run", "--rm", "--network=none",
                                "-v", f"{tmp_path}:/work",
                                "-w", "/work",
                                runtime["binary_or_image"],
                                "dune", "build",
                            ]
                    else:
                        cmd = [
                            "docker", "run", "--rm", "--network=none",
                            "-v", f"{tmp_path}:/work",
                            "-w", "/work",
                            runtime["binary_or_image"],
                            "rocq", "compile", filename,
                        ]
                else:
                    bin_path = Path(runtime["binary_or_image"])
                    if use_dune and shutil.which("dune"):
                        cmd = [shutil.which("dune") or "dune", "build"]
                    elif bin_path.stem.lower() == "rocq":
                        cmd = [str(bin_path), "compile", str(v_file)]
                    elif bin_path.stem.lower() == "dune":
                        cmd = [str(bin_path), "build"]
                    else:
                        cmd = [str(bin_path), str(v_file)]
                proc = _run_subprocess(cmd, cwd=tmp_path, timeout=None, subprocess_runner=subprocess_runner)
            raw_out, raw_err = proc.stdout or "", proc.stderr or ""
            status, ce, summary = cls.parse_output(raw_out, raw_err, proc.returncode)

        ce = _attach_typed_seed_to_ce(cls.PROVER_ID, status, ce, raw_out, raw_err)
        ep = _derive_formal_epistemic(outcome=status, preconditions_valid=True, missing_obligations=0)
        return EvidenceVerificationResult(
            tool=cls.PROVER_ID,
            language=lang,
            bug_class=bug_class,
            verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
            status=status,
            epistemic_status=ep,
            independent_oracle_id=cls.ORACLE_ID,
            counterexample=ce,
            reproducer_code=source_code,
            command=cmd,
            evidence=summary,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            provenance={"anti_cheat": audit},
        )


class IsabelleHolVerifier:
    """Isabelle/HOL + Archive of Formal Proofs (AFP) session verifier."""

    PROVER_ID = "isabelle_hol"
    ORACLE_ID = "isabelle_hol_afp_kernel"

    @classmethod
    def parse_output(
        cls,
        stdout: str,
        stderr: str = "",
        returncode: int = 0,
    ) -> Tuple[str, Dict[str, Any], str]:
        combined = f"{stdout or ''}\n{stderr or ''}".strip()
        cex_m = re.search(
            r"(?:Auto\s+Quickcheck\s+found\s+a\s+counterexample|Nitpick\s+found\s+a\s+counterexample|Counterexample)\s*[:\-]?\s*([^\n]+)",
            combined,
            re.IGNORECASE,
        )
        if cex_m:
            return (
                VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                {"isabelle_counterexample": cex_m.group(1).strip()},
                f"Isabelle/HOL found formal counterexample: {cex_m.group(1).strip()}",
            )
        if int(returncode) == 0 and "***" not in combined:
            return (
                VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value,
                {},
                "Isabelle/HOL kernel verified session with 0 errors and 0 sorry/oops.",
            )
        err_line = next((ln.strip() for ln in combined.splitlines() if "***" in ln or "error" in ln.lower()), combined[:240])
        return (
            VerifierOutcomeStatus.ERROR.value,
            {},
            f"Isabelle/HOL build did not certify session: {err_line}",
        )

    @classmethod
    def synthesize_obligation(
        cls,
        finding: Mapping[str, Any],
        *,
        repo_path: Optional[Path] = None,
    ) -> Tuple[str, str]:
        bug_class = detect_bug_class(dict(finding))
        fn_name = _safe_identifier(finding.get("function_name") or bug_class, "rfchunt_guard")
        src = (
            "theory RFCHunt_Obligation\n"
            "  imports Main\n"
            "begin\n\n"
            f'definition {fn_name}_allow :: "bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool" where\n'
            f'  "{fn_name}_allow is_auth has_permit has_forbid \\<equiv> (is_auth \\<and> has_permit \\<and> \\<not> has_forbid)"\n\n'
            f'theorem {fn_name}_forbid_overrides:\n'
            f'  "has_forbid \\<Longrightarrow> {fn_name}_allow is_auth has_permit has_forbid = False"\n'
            f'  by (simp add: {fn_name}_allow_def)\n\n'
            "end\n"
        )
        return "RFCHunt_Obligation.thy", src

    @classmethod
    def synthesize_session_root(
        cls,
        theory_stem: str = "RFCHunt_Obligation",
        *,
        parent_session: str = "HOL",
    ) -> str:
        parent_tok = f'"{parent_session}"' if any(c in parent_session for c in ("-", " ")) else parent_session
        return (
            f'session "RFCHunt_Session" = {parent_tok} +\n'
            "  options [quick_and_dirty = false]\n"
            "  theories\n"
            f"    {theory_stem}\n"
        )

    @classmethod
    def _infer_parent_session(cls, source_code: str, finding: Mapping[str, Any], root: Path) -> str:
        explicit = str(finding.get("isabelle_parent_session") or "").strip()
        if explicit:
            return explicit
        afp_thys = root / "tools" / "afp" / "thys"
        imp_m = re.search(r"imports\s+([^\n]+)", source_code)
        if imp_m and afp_thys.is_dir():
            for tok in re.findall(r'"([^".]+)\.[^"]+"', imp_m.group(1)):
                if (afp_thys / tok).is_dir():
                    return tok
        return "HOL"

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        resources: Optional[Dict[str, Any]] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        lang = detect_finding_language(finding, repo_path=repo_path)
        bug_class = detect_bug_class(finding)
        root = Path(repo_path).resolve() if repo_path else DEFAULT_REPO_ROOT

        custom_src = str(finding.get("proof_source") or "").strip()
        if custom_src:
            filename, source_code = "RFCHunt_Obligation.thy", custom_src
        else:
            target_fp = _resolve_target_source_file(finding, repo_path, (".thy",))
            if target_fp is not None and bool(finding.get("verify_target_proof")):
                filename, source_code = target_fp.name, target_fp.read_text(encoding="utf-8", errors="replace")
            else:
                filename, source_code = cls.synthesize_obligation(finding, repo_path=root)

        audit = audit_formal_proof_integrity(cls.PROVER_ID, source_code, file_path=filename)
        if not audit["clean"]:
            return _anti_cheat_rejection_result(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                oracle_id=cls.ORACLE_ID,
                audit=audit,
                source_code=source_code,
                t0=t0,
            )

        raw_out, raw_err = "", ""
        if captured_output:
            raw_out = captured_output
            status, ce, summary = cls.parse_output(captured_output, "", 0)
            cmd = ["isabelle", "build", "-D", "."]
        else:
            runtime = discover_prover_runtime(cls.PROVER_ID, repo_root=root, subprocess_runner=subprocess_runner)
            if not runtime["available"] and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool=cls.PROVER_ID,
                    language=lang,
                    bug_class=bug_class,
                    verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id=cls.ORACLE_ID,
                    reproducer_code=source_code,
                    evidence=runtime["detail"],
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    provenance={"runtime": runtime},
                )
            theory_stem = Path(filename).stem
            parent_session = cls._infer_parent_session(source_code, finding, root)
            root_content = cls.synthesize_session_root(theory_stem, parent_session=parent_session)
            with tempfile.TemporaryDirectory(prefix="rfchunt_isabelle_") as tmpdir:
                tmp_path = Path(tmpdir)
                isabelle_user_dir = tmp_path / ".isabelle"
                isabelle_user_dir.mkdir(parents=True, exist_ok=True)
                (tmp_path / filename).write_text(source_code, encoding="utf-8")
                (tmp_path / "ROOT").write_text(root_content, encoding="utf-8")
                try:
                    os.chmod(tmp_path, 0o777)
                    os.chmod(isabelle_user_dir, 0o777)
                except OSError:
                    pass
                if runtime["mode"] == "docker":
                    cmd = [
                        "docker", "run", "--rm", "--network=none",
                        "--entrypoint", "/home/isabelle/Isabelle/bin/isabelle",
                        "-v", f"{tmp_path}:/work",
                        "-w", "/work",
                        "-e", "ISABELLE_HOME_USER=/work/.isabelle",
                    ]
                    has_afp = False
                    for host_dir, ctr_dir in (runtime.get("extra_mounts") or {}).items():
                        cmd.extend(["-v", f"{host_dir}:{ctr_dir}:ro"])
                        if ctr_dir == "/afp":
                            has_afp = True
                            afp_roots = Path(host_dir) / "thys" / "ROOTS"
                            if afp_roots.is_file():
                                raw_roots = afp_roots.read_bytes()
                                if b"\r" in raw_roots:
                                    clean_roots = tmp_path / ".afp_ROOTS"
                                    clean_roots.write_bytes(raw_roots.replace(b"\r\n", b"\n").replace(b"\r", b"\n"))
                                    cmd.extend(["-v", f"{clean_roots}:/afp/thys/ROOTS:ro"])
                    cmd.append(runtime["binary_or_image"])
                    cmd.append("build")
                    if has_afp:
                        cmd.extend(["-d", "/afp/thys"])
                    cmd.extend(["-D", "/work"])
                else:
                    cmd = [runtime["binary_or_image"] or "isabelle", "build"]
                    if (root / "tools" / "afp" / "thys").is_dir():
                        cmd.extend(["-d", str((root / "tools" / "afp" / "thys").resolve())])
                    cmd.extend(["-D", str(tmp_path)])
                proc = _run_subprocess(cmd, cwd=tmp_path, timeout=None, subprocess_runner=subprocess_runner)
            raw_out, raw_err = proc.stdout or "", proc.stderr or ""
            status, ce, summary = cls.parse_output(raw_out, raw_err, proc.returncode)

        ce = _attach_typed_seed_to_ce(cls.PROVER_ID, status, ce, raw_out, raw_err)
        ep = _derive_formal_epistemic(outcome=status, preconditions_valid=True, missing_obligations=0)
        return EvidenceVerificationResult(
            tool=cls.PROVER_ID,
            language=lang,
            bug_class=bug_class,
            verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
            status=status,
            epistemic_status=ep,
            independent_oracle_id=cls.ORACLE_ID,
            counterexample=ce,
            reproducer_code=source_code,
            command=cmd,
            evidence=summary,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            provenance={"anti_cheat": audit},
        )


class FStarHaclVerifier:
    """F* + HACL*/Low* SMT-backed proof verifier (`--admit_smt_queries false`)."""

    PROVER_ID = "fstar_hacl"
    ORACLE_ID = "fstar_hacl_smt"

    @classmethod
    def parse_output(
        cls,
        stdout: str,
        stderr: str = "",
        returncode: int = 0,
    ) -> Tuple[str, Dict[str, Any], str]:
        combined = f"{stdout or ''}\n{stderr or ''}".strip()
        if re.search(
            r"(?:Assertion failed|could not prove|Subtyping check failed|Counterexample)",
            combined,
            re.IGNORECASE,
        ):
            line = next(
                (
                    ln.strip()
                    for ln in combined.splitlines()
                    if re.search(r"assertion|could not prove|subtyping|counterexample", ln, re.IGNORECASE)
                ),
                combined[:240],
            )
            return (
                VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                {"fstar_failure": line},
                f"F* SMT refuted safety obligation / produced counterexample: {line}",
            )
        if int(returncode) == 0 and (
            "all verification conditions discharged successfully" in combined.lower()
            or "0 errors were reported" in combined.lower()
            or "(error " not in combined.lower()
        ):
            return (
                VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value,
                {},
                "F* discharged all verification conditions with `--admit_smt_queries false`.",
            )
        err_line = next((ln.strip() for ln in combined.splitlines() if "error" in ln.lower()), combined[:240])
        return (
            VerifierOutcomeStatus.ERROR.value,
            {},
            f"F* verification failed or incomplete: {err_line}",
        )

    @classmethod
    def synthesize_obligation(
        cls,
        finding: Mapping[str, Any],
        *,
        repo_path: Optional[Path] = None,
    ) -> Tuple[str, str]:
        bug_class = detect_bug_class(dict(finding))
        fn_name = _safe_identifier(finding.get("function_name") or bug_class, "rfchunt_guard")
        src = (
            "module RFCHuntObligation\n\n"
            f"let {fn_name}_allow (is_auth has_permit has_forbid: bool) : bool =\n"
            "  is_auth && has_permit && not has_forbid\n\n"
            f"let {fn_name}_forbid_overrides (is_auth has_permit: bool) :\n"
            f"  Lemma (ensures ({fn_name}_allow is_auth has_permit true == false)) =\n"
            "  ()\n"
        )
        return "RFCHuntObligation.fst", src

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        resources: Optional[Dict[str, Any]] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        lang = detect_finding_language(finding, repo_path=repo_path)
        bug_class = detect_bug_class(finding)
        root = Path(repo_path).resolve() if repo_path else DEFAULT_REPO_ROOT

        custom_src = str(finding.get("proof_source") or "").strip()
        if custom_src:
            m_mod = re.search(r"^\s*module\s+([A-Za-z_][A-Za-z0-9_]*)", custom_src, re.MULTILINE)
            filename = f"{m_mod.group(1)}.fst" if m_mod else "RFCHuntObligation.fst"
            source_code = custom_src
        else:
            target_fp = _resolve_target_source_file(finding, repo_path, (".fst", ".fsti"))
            if target_fp is not None and bool(finding.get("verify_target_proof")):
                filename, source_code = target_fp.name, target_fp.read_text(encoding="utf-8", errors="replace")
            else:
                filename, source_code = cls.synthesize_obligation(finding, repo_path=root)

        audit = audit_formal_proof_integrity(cls.PROVER_ID, source_code, file_path=filename)
        if not audit["clean"]:
            return _anti_cheat_rejection_result(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                oracle_id=cls.ORACLE_ID,
                audit=audit,
                source_code=source_code,
                t0=t0,
            )

        raw_out, raw_err = "", ""
        if captured_output:
            raw_out = captured_output
            status, ce, summary = cls.parse_output(captured_output, "", 0)
            cmd = ["/home/build/FStar/bin/fstar.exe", "--admit_smt_queries", "false", filename]
        else:
            runtime = discover_prover_runtime(cls.PROVER_ID, repo_root=root, subprocess_runner=subprocess_runner)
            if not runtime["available"] and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool=cls.PROVER_ID,
                    language=lang,
                    bug_class=bug_class,
                    verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id=cls.ORACLE_ID,
                    reproducer_code=source_code,
                    evidence=runtime["detail"],
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    provenance={"runtime": runtime},
                )
            with tempfile.TemporaryDirectory(prefix="rfchunt_fstar_") as tmpdir:
                tmp_path = Path(tmpdir)
                fst_file = tmp_path / filename
                fst_file.write_text(source_code, encoding="utf-8")
                hacl_host_dir = root / "tools" / "hacl-star"
                if not hacl_host_dir.is_dir():
                    hacl_host_dir = DEFAULT_REPO_ROOT / "tools" / "hacl-star"
                hacl_subdirs = [sub for sub in ("lib", "specs", "code") if (hacl_host_dir / sub).is_dir()]
                if runtime["mode"] == "docker":
                    cmd = ["docker", "run", "--rm", "--network=none", "-v", f"{tmp_path}:/work", "-w", "/work"]
                    extra_mounts = runtime.get("extra_mounts") or {}
                    for host_dir, ctr_dir in extra_mounts.items():
                        cmd.extend(["-v", f"{host_dir}:{ctr_dir}:ro"])
                    cmd.extend([runtime["binary_or_image"], "/home/build/FStar/bin/fstar.exe", "--admit_smt_queries", "false"])
                    if "/hacl-star" in extra_mounts.values() or hacl_host_dir.is_dir():
                        if hacl_subdirs:
                            for sub in hacl_subdirs:
                                cmd.extend(["--include", f"/hacl-star/{sub}"])
                        else:
                            cmd.extend(["--include", "/hacl-star"])
                    cmd.append(filename)
                else:
                    cmd = [runtime["binary_or_image"] or "fstar.exe", "--admit_smt_queries", "false"]
                    if hacl_host_dir.is_dir():
                        if hacl_subdirs:
                            for sub in hacl_subdirs:
                                cmd.extend(["--include", str((hacl_host_dir / sub).resolve())])
                        else:
                            cmd.extend(["--include", str(hacl_host_dir.resolve())])
                    cmd.append(str(fst_file))
                proc = _run_subprocess(cmd, cwd=tmp_path, timeout=None, subprocess_runner=subprocess_runner)
            raw_out, raw_err = proc.stdout or "", proc.stderr or ""
            status, ce, summary = cls.parse_output(raw_out, raw_err, proc.returncode)

        ce = _attach_typed_seed_to_ce(cls.PROVER_ID, status, ce, raw_out, raw_err)
        ep = _derive_formal_epistemic(outcome=status, preconditions_valid=True, missing_obligations=0)
        return EvidenceVerificationResult(
            tool=cls.PROVER_ID,
            language=lang,
            bug_class=bug_class,
            verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
            status=status,
            epistemic_status=ep,
            independent_oracle_id=cls.ORACLE_ID,
            counterexample=ce,
            reproducer_code=source_code,
            command=cmd,
            evidence=summary,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            provenance={"anti_cheat": audit},
        )


class DafnyVerifier:
    """Dafny + Boogie SMT verifier with counterexample extraction."""

    PROVER_ID = "dafny"
    ORACLE_ID = "dafny_boogie_smt"

    @classmethod
    def parse_output(
        cls,
        stdout: str,
        stderr: str = "",
        returncode: int = 0,
    ) -> Tuple[str, Dict[str, Any], str]:
        combined = f"{stdout or ''}\n{stderr or ''}".strip()
        ver_m = re.search(
            r"Dafny program verifier finished with\s+(\d+)\s+verified,\s+(\d+)\s+error",
            combined,
            re.IGNORECASE,
        )
        if ver_m:
            verified_n = int(ver_m.group(1))
            error_n = int(ver_m.group(2))
            if error_n == 0 and verified_n >= 1 and int(returncode) == 0:
                return (
                    VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value,
                    {},
                    f"Dafny Boogie/SMT verifier finished with {verified_n} verified, 0 errors.",
                )
            if error_n > 0:
                detail = next(
                    (
                        ln.strip()
                        for ln in combined.splitlines()
                        if re.search(r"assertion|postcondition|precondition|might not hold|could not be proved", ln, re.IGNORECASE)
                    ),
                    f"{error_n} verification error(s)",
                )
                return (
                    VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                    {"dafny_errors": error_n, "witness": detail},
                    f"Dafny found {error_n} verification failure(s): {detail}",
                )
        if re.search(r"(?:assertion might not hold|postcondition could not be proved|counterexample)", combined, re.IGNORECASE):
            return (
                VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                {"witness": combined[:240]},
                f"Dafny reported verification counterexample: {combined[:240]}",
            )
        return (
            VerifierOutcomeStatus.ERROR.value,
            {},
            f"Dafny verifier did not complete verification: {combined[:240]}",
        )

    @classmethod
    def synthesize_obligation(
        cls,
        finding: Mapping[str, Any],
        *,
        repo_path: Optional[Path] = None,
    ) -> Tuple[str, str]:
        bug_class = detect_bug_class(dict(finding))
        fn_name = _safe_identifier(finding.get("function_name") or bug_class, "RfchuntGuard")
        if bug_class == "arithmetic_overflow":
            src = (
                f"method {fn_name}Bounded(x: int, cap: int) returns (res: int)\n"
                "  requires cap >= 0\n"
                "  ensures res <= cap\n"
                "{\n"
                "  if x <= cap { res := x; } else { res := cap; }\n"
                "}\n"
            )
        else:
            src = (
                f"function {fn_name}Allow(isAuth: bool, hasPermit: bool, hasForbid: bool): bool\n"
                "{\n"
                "  isAuth && hasPermit && !hasForbid\n"
                "}\n\n"
                f"lemma {fn_name}ForbidOverrides(isAuth: bool, hasPermit: bool)\n"
                f"  ensures {fn_name}Allow(isAuth, hasPermit, true) == false\n"
                "{}\n"
            )
        return "rfchunt_obligation.dfy", src

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        resources: Optional[Dict[str, Any]] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        lang = detect_finding_language(finding, repo_path=repo_path)
        bug_class = detect_bug_class(finding)
        root = Path(repo_path).resolve() if repo_path else DEFAULT_REPO_ROOT

        custom_src = str(finding.get("proof_source") or "").strip()
        if custom_src:
            filename, source_code = "rfchunt_obligation.dfy", custom_src
        else:
            target_fp = _resolve_target_source_file(finding, repo_path, (".dfy",))
            if target_fp is not None and bool(finding.get("verify_target_proof")):
                filename, source_code = target_fp.name, target_fp.read_text(encoding="utf-8", errors="replace")
            else:
                filename, source_code = cls.synthesize_obligation(finding, repo_path=root)

        audit = audit_formal_proof_integrity(cls.PROVER_ID, source_code, file_path=filename)
        if not audit["clean"]:
            return _anti_cheat_rejection_result(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                oracle_id=cls.ORACLE_ID,
                audit=audit,
                source_code=source_code,
                t0=t0,
            )

        raw_out, raw_err = "", ""
        if captured_output:
            raw_out = captured_output
            status, ce, summary = cls.parse_output(captured_output, "", 0)
            cmd = ["dafny", "verify", "--extract-counterexample", filename]
        else:
            runtime = discover_prover_runtime(cls.PROVER_ID, repo_root=root, subprocess_runner=subprocess_runner)
            if not runtime["available"] and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool=cls.PROVER_ID,
                    language=lang,
                    bug_class=bug_class,
                    verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id=cls.ORACLE_ID,
                    reproducer_code=source_code,
                    evidence=runtime["detail"],
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    provenance={"runtime": runtime},
                )
            with tempfile.TemporaryDirectory(prefix="rfchunt_dafny_") as tmpdir:
                tmp_path = Path(tmpdir)
                dfy_file = tmp_path / filename
                dfy_file.write_text(source_code, encoding="utf-8")
                dafny_exe = str(runtime["binary_or_image"] or "dafny")
                cmd = [dafny_exe, "verify", "--extract-counterexample"]
                dafny_dir = Path(dafny_exe).resolve().parent if dafny_exe and Path(dafny_exe).exists() else None
                if dafny_dir is not None:
                    z3_bin_dir = dafny_dir / "z3" / "bin"
                    if z3_bin_dir.is_dir():
                        z3_cands = sorted(
                            [p for p in z3_bin_dir.iterdir() if p.is_file() and p.name.lower().startswith("z3")],
                            key=lambda p: p.name,
                        )
                        if z3_cands:
                            cmd.extend(["--solver-path", str(z3_cands[0].resolve())])
                cmd.append(str(dfy_file))
                proc = _run_subprocess(cmd, cwd=tmp_path, timeout=None, subprocess_runner=subprocess_runner)
            raw_out, raw_err = proc.stdout or "", proc.stderr or ""
            status, ce, summary = cls.parse_output(raw_out, raw_err, proc.returncode)

        ce = _attach_typed_seed_to_ce(cls.PROVER_ID, status, ce, raw_out, raw_err)
        ep = _derive_formal_epistemic(outcome=status, preconditions_valid=True, missing_obligations=0)
        return EvidenceVerificationResult(
            tool=cls.PROVER_ID,
            language=lang,
            bug_class=bug_class,
            verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
            status=status,
            epistemic_status=ep,
            independent_oracle_id=cls.ORACLE_ID,
            counterexample=ce,
            reproducer_code=source_code,
            command=cmd,
            evidence=summary,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            provenance={"anti_cheat": audit},
        )


class VerusRustVerifier:
    """Verus Rust linear-type & Z3 SMT verifier."""

    PROVER_ID = "verus"
    ORACLE_ID = "verus_rust_smt"

    @classmethod
    def parse_output(
        cls,
        stdout: str,
        stderr: str = "",
        returncode: int = 0,
    ) -> Tuple[str, Dict[str, Any], str]:
        combined = f"{stdout or ''}\n{stderr or ''}".strip()
        # Try JSON output first (`verus --output-json`)
        for candidate in (stdout.strip(), combined):
            if candidate.startswith("{"):
                try:
                    data = json.loads(candidate)
                    ver_res = data.get("verification-results") or data.get("verification_results") or data
                    verified_n = int(ver_res.get("verified") or 0)
                    errors_n = int(ver_res.get("errors") or 0)
                    if errors_n == 0 and verified_n >= 1 and int(returncode) == 0:
                        return (
                            VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value,
                            {},
                            f"Verus SMT verifier proved {verified_n} item(s) with 0 errors.",
                        )
                    if errors_n > 0:
                        return (
                            VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                            {"verus_errors": errors_n, "json": ver_res},
                            f"Verus SMT verifier reported {errors_n} verification failure(s).",
                        )
                except (ValueError, TypeError, AttributeError):
                    pass

        ver_m = re.search(r"verification results::\s*(\d+)\s+verified,\s*(\d+)\s+errors", combined, re.IGNORECASE)
        if ver_m:
            verified_n = int(ver_m.group(1))
            errors_n = int(ver_m.group(2))
            if errors_n == 0 and verified_n >= 1 and int(returncode) == 0:
                return (
                    VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value,
                    {},
                    f"Verus SMT verifier proved {verified_n} item(s) with 0 errors.",
                )
            if errors_n > 0:
                return (
                    VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                    {"verus_errors": errors_n},
                    f"Verus SMT verifier reported {errors_n} verification failure(s).",
                )
        if re.search(r"(?:assertion failed|postcondition not satisfied|precondition not satisfied)", combined, re.IGNORECASE):
            return (
                VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                {"witness": combined[:240]},
                f"Verus verification failure: {combined[:240]}",
            )
        return (
            VerifierOutcomeStatus.ERROR.value,
            {},
            f"Verus did not complete verification: {combined[:240]}",
        )

    @classmethod
    def synthesize_obligation(
        cls,
        finding: Mapping[str, Any],
        *,
        repo_path: Optional[Path] = None,
    ) -> Tuple[str, str]:
        bug_class = detect_bug_class(dict(finding))
        fn_name = _safe_identifier(finding.get("function_name") or bug_class, "rfchunt_guard")
        src = (
            "use vstd::prelude::*;\n\n"
            "verus! {\n"
            f"spec fn {fn_name}_allow(is_auth: bool, has_permit: bool, has_forbid: bool) -> bool {{\n"
            "    is_auth && has_permit && !has_forbid\n"
            "}\n\n"
            f"proof fn {fn_name}_forbid_overrides(is_auth: bool, has_permit: bool)\n"
            f"    ensures !{fn_name}_allow(is_auth, has_permit, true),\n"
            "{}\n"
            "} // verus!\n"
        )
        return "rfchunt_verus.rs", src

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        resources: Optional[Dict[str, Any]] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        lang = detect_finding_language(finding, repo_path=repo_path)
        bug_class = detect_bug_class(finding)
        root = Path(repo_path).resolve() if repo_path else DEFAULT_REPO_ROOT

        custom_src = str(finding.get("proof_source") or "").strip()
        if custom_src:
            filename, source_code = "rfchunt_verus.rs", custom_src
        else:
            target_fp = _resolve_target_source_file(finding, repo_path, (".rs",))
            if target_fp is not None and bool(finding.get("verify_target_proof")):
                filename, source_code = target_fp.name, target_fp.read_text(encoding="utf-8", errors="replace")
            else:
                filename, source_code = cls.synthesize_obligation(finding, repo_path=root)

        audit = audit_formal_proof_integrity(cls.PROVER_ID, source_code, file_path=filename)
        if not audit["clean"]:
            return _anti_cheat_rejection_result(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                oracle_id=cls.ORACLE_ID,
                audit=audit,
                source_code=source_code,
                t0=t0,
            )

        raw_out, raw_err = "", ""
        if captured_output:
            raw_out = captured_output
            status, ce, summary = cls.parse_output(captured_output, "", 0)
            cmd = ["verus", "--output-json", "--expand-errors", filename]
        else:
            runtime = discover_prover_runtime(cls.PROVER_ID, repo_root=root, subprocess_runner=subprocess_runner)
            if not runtime["available"] and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool=cls.PROVER_ID,
                    language=lang,
                    bug_class=bug_class,
                    verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id=cls.ORACLE_ID,
                    reproducer_code=source_code,
                    evidence=runtime["detail"],
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    provenance={"runtime": runtime},
                )
            with tempfile.TemporaryDirectory(prefix="rfchunt_verus_") as tmpdir:
                tmp_path = Path(tmpdir)
                rs_file = tmp_path / filename
                rs_file.write_text(source_code, encoding="utf-8")
                cmd = [runtime["binary_or_image"] or "verus"]
                if not re.search(r"\bfn\s+main\s*\(", source_code):
                    cmd.append("--crate-type=lib")
                cmd.extend(["--output-json", "--expand-errors", str(rs_file)])
                proc = _run_subprocess(cmd, cwd=tmp_path, timeout=None, subprocess_runner=subprocess_runner)
            raw_out, raw_err = proc.stdout or "", proc.stderr or ""
            status, ce, summary = cls.parse_output(raw_out, raw_err, proc.returncode)

        ce = _attach_typed_seed_to_ce(cls.PROVER_ID, status, ce, raw_out, raw_err)
        ep = _derive_formal_epistemic(outcome=status, preconditions_valid=True, missing_obligations=0)
        return EvidenceVerificationResult(
            tool=cls.PROVER_ID,
            language=lang,
            bug_class=bug_class,
            verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
            status=status,
            epistemic_status=ep,
            independent_oracle_id=cls.ORACLE_ID,
            counterexample=ce,
            reproducer_code=source_code,
            command=cmd,
            evidence=summary,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            provenance={"anti_cheat": audit},
        )


class AeneasCharonRustToLeanVerifier:
    """
    3-stage Rust -> Charon (MIR->LLBC) -> Aeneas (LLBC->Lean 4) -> Host Lean 4 Kernel pipeline.
    """

    PROVER_ID = "aeneas_charon"
    ORACLE_ID = "aeneas_charon_lean4"

    @classmethod
    def parse_output(
        cls,
        stdout: str,
        stderr: str = "",
        returncode: int = 0,
    ) -> Tuple[str, Dict[str, Any], str]:
        return Lean4EcosystemVerifier.parse_output(stdout, stderr, returncode)

    @classmethod
    def synthesize_obligation(
        cls,
        finding: Mapping[str, Any],
        *,
        repo_path: Optional[Path] = None,
    ) -> Tuple[str, str]:
        bug_class = detect_bug_class(dict(finding))
        fn_name = _safe_identifier(finding.get("function_name") or bug_class, "rfchunt_guard")
        rust_src = (
            f"pub fn {fn_name}_bounded(x: u32, cap: u32) -> u32 {{\n"
            "    if x <= cap { x } else { cap }\n"
            "}\n"
        )
        return "lib.rs", rust_src

    @classmethod
    def synthesize_lean_theorem(cls, finding: Mapping[str, Any]) -> Tuple[str, str]:
        return Lean4EcosystemVerifier.synthesize_obligation(finding)

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        resources: Optional[Dict[str, Any]] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        lang = detect_finding_language(finding, repo_path=repo_path)
        bug_class = detect_bug_class(finding)
        root = Path(repo_path).resolve() if repo_path else DEFAULT_REPO_ROOT

        custom_rust_src = str(finding.get("rust_source") or "").strip()
        if custom_rust_src:
            filename, rust_src = "lib.rs", custom_rust_src
        else:
            target_fp = _resolve_target_source_file(finding, repo_path, (".rs",))
            if target_fp is not None and bool(finding.get("verify_target_proof")):
                filename, rust_src = "lib.rs", target_fp.read_text(encoding="utf-8", errors="replace")
            else:
                filename, rust_src = cls.synthesize_obligation(finding, repo_path=root)

        rust_audit = audit_formal_proof_integrity("kani", rust_src, file_path=filename)
        if not rust_audit["clean"]:
            return _anti_cheat_rejection_result(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                oracle_id=cls.ORACLE_ID,
                audit=rust_audit,
                source_code=rust_src,
                t0=t0,
                extra_provenance={"stage": "rust_target"},
            )

        lean_name, lean_theorem_src = cls.synthesize_lean_theorem(finding)

        # Audit any caller-supplied Rust or Lean 4 proof source before executing
        if finding.get("proof_source"):
            lean_theorem_src = str(finding["proof_source"])
        lean_audit = audit_formal_proof_integrity(cls.PROVER_ID, lean_theorem_src, file_path=lean_name)
        if not lean_audit["clean"]:
            return _anti_cheat_rejection_result(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                oracle_id=cls.ORACLE_ID,
                audit=lean_audit,
                source_code=lean_theorem_src,
                t0=t0,
            )

        if captured_output:
            status, ce, summary = cls.parse_output(captured_output, "", 0)
            ce = _attach_typed_seed_to_ce(cls.PROVER_ID, status, ce, captured_output, "")
            cmd = ["charon", "&&", "aeneas", "-backend", "lean", "&&", "lean", lean_name]
            ep = _derive_formal_epistemic(outcome=status, preconditions_valid=True, missing_obligations=0)
            return EvidenceVerificationResult(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                status=status,
                epistemic_status=ep,
                independent_oracle_id=cls.ORACLE_ID,
                counterexample=ce,
                reproducer_code=rust_src + "\n" + lean_theorem_src,
                command=cmd,
                evidence=summary,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                provenance={"anti_cheat": lean_audit},
            )

        runtime = discover_prover_runtime(cls.PROVER_ID, repo_root=root, subprocess_runner=subprocess_runner)
        lean_bin = find_lean4_binary(root)
        if not runtime["available"] and subprocess_runner is None:
            return EvidenceVerificationResult(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id=cls.ORACLE_ID,
                reproducer_code=rust_src,
                evidence=runtime["detail"],
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                provenance={"runtime": runtime},
            )

        if lean_bin is None and subprocess_runner is None:
            return EvidenceVerificationResult(
                tool=cls.PROVER_ID,
                language=lang,
                bug_class=bug_class,
                verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id=cls.ORACLE_ID,
                reproducer_code=rust_src,
                evidence="Host Lean 4 compiler required for Stage 3 verification of Aeneas-extracted Lean 4 output.",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                provenance={"runtime": runtime},
            )

        commands_run: List[List[str]] = []
        aeneas_env_meta: Dict[str, Any] = {}
        with tempfile.TemporaryDirectory(prefix="rfchunt_aeneas_") as tmpdir:
            tmp_path = Path(tmpdir)
            crate_dir = tmp_path / "crate"
            (crate_dir / "src").mkdir(parents=True, exist_ok=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "rfchunt_aeneas_target"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / filename).write_text(rust_src, encoding="utf-8")
            llbc_path = tmp_path / "rfchunt_aeneas_target.llbc"
            extracted_lean_dir = tmp_path / "lean_out"
            extracted_lean_dir.mkdir(parents=True, exist_ok=True)

            # Stage 1: Charon (Rust MIR -> LLBC)
            if runtime["mode"] == "docker":
                c_cmd = [
                    "docker", "run", "--rm", "--network=none",
                    "-v", f"{tmp_path}:/work",
                    "-w", "/work/crate",
                    runtime["binary_or_image"],
                    "charon", "cargo", "--preset=aeneas", "--sysroot", "default", "--dest-file", "/work/rfchunt_aeneas_target.llbc",
                ]
            else:
                c_cmd = [
                    runtime.get("charon_bin", "charon"),
                    "cargo", "--preset=aeneas", "--sysroot", "default", "--dest-file", str(llbc_path),
                ]
            commands_run.append(c_cmd)
            p1 = _run_subprocess(c_cmd, cwd=crate_dir, timeout=None, subprocess_runner=subprocess_runner)
            if p1.returncode != 0:
                return EvidenceVerificationResult(
                    tool=cls.PROVER_ID,
                    language=lang,
                    bug_class=bug_class,
                    verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                    status=VerifierOutcomeStatus.ERROR.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id=cls.ORACLE_ID,
                    reproducer_code=rust_src,
                    command=c_cmd,
                    evidence=f"Charon Stage 1 failed (rc={p1.returncode}): {(p1.stderr or p1.stdout)[:240]}",
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    provenance={"stage": "charon", "anti_cheat": lean_audit},
                )

            # Stage 2: Aeneas (LLBC -> Lean 4)
            if runtime["mode"] == "docker":
                a_cmd = [
                    "docker", "run", "--rm", "--network=none",
                    "-v", f"{tmp_path}:/work",
                    "-w", "/work",
                    runtime["binary_or_image"],
                    "aeneas", "-backend", "lean", "/work/rfchunt_aeneas_target.llbc", "-dest", "/work/lean_out",
                ]
            else:
                a_cmd = [
                    runtime.get("aeneas_bin", "aeneas"),
                    "-backend", "lean", str(llbc_path), "-dest", str(extracted_lean_dir),
                ]
            commands_run.append(a_cmd)
            p2 = _run_subprocess(a_cmd, cwd=tmp_path, timeout=None, subprocess_runner=subprocess_runner)
            if p2.returncode != 0:
                return EvidenceVerificationResult(
                    tool=cls.PROVER_ID,
                    language=lang,
                    bug_class=bug_class,
                    verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                    status=VerifierOutcomeStatus.ERROR.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id=cls.ORACLE_ID,
                    reproducer_code=rust_src,
                    command=a_cmd,
                    evidence=f"Aeneas Stage 2 failed (rc={p2.returncode}): {(p2.stderr or p2.stdout)[:240]}",
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    provenance={"stage": "aeneas", "anti_cheat": lean_audit},
                )

            # Stage 3: Host native Lean 4 kernel check on extracted + theorem files using tools/aeneas-lean
            lean_exe, aeneas_env, aeneas_env_meta = _resolve_lean4_execution_env(
                root,
                lean_theorem_src,
                default_lean_exe=str(lean_bin) if lean_bin else "lean",
                extra_lean_dirs=(extracted_lean_dir,),
                prefer_aeneas=True,
            )
            extracted_files = sorted(extracted_lean_dir.glob("*.lean"))
            for ext_file in extracted_files:
                extracted_src = ext_file.read_text(encoding="utf-8", errors="replace")
                ext_issues = audit_lean_source_text(
                    extracted_src,
                    file_path=ext_file.name,
                    check_headers=False,
                    allow_meta_constructs=True,
                    trusted_audit_infra=False,
                )
                ext_issues.extend(_find_lean_axiom_violations(extracted_src, file_path=ext_file.name))
                if ext_issues:
                    ext_audit = {
                        "clean": False,
                        "prover": cls.PROVER_ID,
                        "file_path": ext_file.name,
                        "violations": ext_issues,
                        "violation_count": len(ext_issues),
                    }
                    return _anti_cheat_rejection_result(
                        tool=cls.PROVER_ID,
                        language=lang,
                        bug_class=bug_class,
                        oracle_id=cls.ORACLE_ID,
                        audit=ext_audit,
                        source_code=extracted_src,
                        t0=t0,
                        extra_provenance={"stage": "lean4_extracted"},
                    )
                ext_cmd = [
                    lean_exe,
                    "--root=.",
                    "-DautoImplicit=false",
                    "-DrelaxedAutoImplicit=false",
                    "-Dwarn.sorry=true",
                    "-o",
                    f"{ext_file.stem}.olean",
                    ext_file.name,
                ]
                commands_run.append(ext_cmd)
                p3_ext = _run_subprocess(
                    ext_cmd,
                    cwd=extracted_lean_dir,
                    env=aeneas_env,
                    timeout=None,
                    subprocess_runner=subprocess_runner,
                )
                if p3_ext.returncode != 0:
                    status, ce, summary = cls.parse_output(p3_ext.stdout or "", p3_ext.stderr or "", p3_ext.returncode)
                    ep = _derive_formal_epistemic(outcome=status, preconditions_valid=True, missing_obligations=0)
                    return EvidenceVerificationResult(
                        tool=cls.PROVER_ID,
                        language=lang,
                        bug_class=bug_class,
                        verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
                        status=status,
                        epistemic_status=ep,
                        independent_oracle_id=cls.ORACLE_ID,
                        counterexample=ce,
                        reproducer_code=rust_src + "\n" + extracted_src,
                        command=ext_cmd,
                        evidence=summary,
                        elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                        provenance={"stage": "lean4_extracted", "commands": commands_run, "anti_cheat": lean_audit, "lean_env": aeneas_env_meta},
                    )

            target_lean_file = extracted_lean_dir / lean_name
            target_lean_file.write_text(lean_theorem_src, encoding="utf-8")

            l_cmd = [
                lean_exe,
                "--root=.",
                "-DautoImplicit=false",
                "-DrelaxedAutoImplicit=false",
                "-Dwarn.sorry=true",
                "-DwarningAsError=true",
                str(target_lean_file),
            ]
            commands_run.append(l_cmd)
            p3 = _run_subprocess(
                l_cmd,
                cwd=extracted_lean_dir,
                env=aeneas_env,
                timeout=None,
                subprocess_runner=subprocess_runner,
            )
            status, ce, summary = cls.parse_output(p3.stdout or "", p3.stderr or "", p3.returncode)
            ce = _attach_typed_seed_to_ce(cls.PROVER_ID, status, ce, p3.stdout or "", p3.stderr or "")

        ep = _derive_formal_epistemic(outcome=status, preconditions_valid=True, missing_obligations=0)
        return EvidenceVerificationResult(
            tool=cls.PROVER_ID,
            language=lang,
            bug_class=bug_class,
            verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
            status=status,
            epistemic_status=ep,
            independent_oracle_id=cls.ORACLE_ID,
            counterexample=ce,
            reproducer_code=rust_src + "\n" + lean_theorem_src,
            command=commands_run[-1],
            evidence=summary,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            provenance={"stage": "lean4_kernel", "commands": commands_run, "anti_cheat": lean_audit, "lean_env": aeneas_env_meta},
        )


# =============================================================================
# 5. Unified Dispatchers
# =============================================================================

_PROVER_REGISTRY: Dict[str, Any] = {
    "lean4_ecosystem": Lean4EcosystemVerifier,
    "rocq_mathcomp": RocqMathCompVerifier,
    "isabelle_hol": IsabelleHolVerifier,
    "fstar_hacl": FStarHaclVerifier,
    "dafny": DafnyVerifier,
    "verus": VerusRustVerifier,
    "aeneas_charon": AeneasCharonRustToLeanVerifier,
}


def run_formal_prover(
    prover: str,
    finding: Dict[str, Any],
    *,
    repo_path: Optional[Union[str, Path]] = None,
    captured_output: str = "",
    resources: Optional[Dict[str, Any]] = None,
    subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> EvidenceVerificationResult:
    norm = _normalize_prover_name(prover)
    if norm == "kani":
        from engine.evidence_verifiers import RustKaniVerifier

        harness = str(finding.get("proof_source") or "") or RustKaniVerifier.synthesize_harness(finding)
        audit = audit_formal_proof_integrity("kani", harness, file_path="kani_harness.rs")
        if not audit["clean"]:
            return _anti_cheat_rejection_result(
                tool="kani",
                language=detect_finding_language(finding, repo_path=repo_path),
                bug_class=detect_bug_class(finding),
                oracle_id="kani_bmc",
                audit=audit,
                source_code=harness,
                t0=time.monotonic(),
            )
        return RustKaniVerifier.verify(
            finding,
            repo_path=repo_path,
            captured_output=captured_output,
            resources=resources,
            subprocess_runner=subprocess_runner,
        )
    adapter = _PROVER_REGISTRY.get(norm)
    if adapter is None:
        return EvidenceVerificationResult(
            tool=str(prover),
            language=detect_finding_language(finding, repo_path=repo_path),
            bug_class=detect_bug_class(finding),
            verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
            status=VerifierOutcomeStatus.ERROR.value,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            independent_oracle_id="lean4_ecosystem_kernel",
            evidence=f"Unknown formal prover '{prover}'. Expected one of: {', '.join(FORMAL_PROVER_IDS)}",
        )
    return adapter.verify(
        finding,
        repo_path=repo_path,
        captured_output=captured_output,
        resources=resources,
        subprocess_runner=subprocess_runner,
    )


def select_provers_for_finding(
    finding: Mapping[str, Any],
    *,
    repo_path: Optional[Path] = None,
) -> List[str]:
    lang = detect_finding_language(dict(finding), repo_path=repo_path)
    fp = str(finding.get("file_path") or finding.get("file") or "").strip().lower()
    blob = " ".join(
        [
            str(finding.get("title") or ""),
            str(finding.get("bug_class") or ""),
            str(finding.get("cwe") or ""),
            str(finding.get("description") or ""),
        ]
    ).lower()

    if fp.endswith(".v") or "rocq" in blob or "coq" in blob or "mathcomp" in blob:
        return ["rocq_mathcomp", "lean4_ecosystem"]
    if fp.endswith(".thy") or "isabelle" in blob or "afp" in blob:
        return ["isabelle_hol", "lean4_ecosystem"]
    if fp.endswith((".fst", ".fsti")) or "f*" in blob or "fstar" in blob or "hacl" in blob or "low*" in blob:
        return ["fstar_hacl", "lean4_ecosystem"]
    if fp.endswith(".dfy") or lang == "csharp" or "dafny" in blob or "boogie" in blob:
        return ["dafny", "lean4_ecosystem"]
    if lang == "rust" or fp.endswith(".rs"):
        return ["aeneas_charon", "verus", "lean4_ecosystem"]
    if any(k in blob for k in ("crypto", "cipher", "aes", "chacha", "ed25519", "hmac", "hkdf", "protocol")):
        return ["fstar_hacl", "lean4_ecosystem"]
    return ["lean4_ecosystem", "dafny"]


def validate_finding_with_formal_provers(
    finding: Dict[str, Any],
    *,
    repo_path: Optional[Union[str, Path]] = None,
    provers: Optional[Sequence[str]] = None,
    resources: Optional[Dict[str, Any]] = None,
    subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> Dict[str, Any]:
    root = Path(repo_path).resolve() if repo_path else None
    selected = list(provers) if provers else select_provers_for_finding(finding, repo_path=root)
    enriched = dict(finding)
    results: List[EvidenceVerificationResult] = []
    executed: List[str] = []

    for pid in selected:
        res = run_formal_prover(
            pid,
            enriched,
            repo_path=root,
            resources=resources,
            subprocess_runner=subprocess_runner,
        )
        results.append(res)
        executed.append(res.tool)
        enriched = res.apply_to_finding(enriched)

    enriched["multi_prover_results"] = [asdict(r) for r in results]
    return {
        "finding": enriched,
        "provers_executed": executed,
        "results": [asdict(r) for r in results],
        "epistemic_status": str(enriched.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value),
        "clean": all(
            (r.provenance.get("anti_cheat") or {}).get("clean", True)
            for r in results
        ),
    }


def extract_and_verify_real_slice(
    finding: Dict[str, Any],
    repo_root: Optional[Union[str, Path]] = None,
    prover: Optional[str] = None,
    *,
    allow_synthetic_template: bool = False,
    timeout: Optional[float] = None,
    subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> FormalProverResult:
    """
    Extracts the real target source slice via `engine.real_code_slice_extractor`,
    lowers it into a grounded prover artifact, and verifies it via `run_formal_prover`.
    Fails closed (`slice_grounded=False`, `UNRESOLVED`) when the slice cannot be grounded
    and `allow_synthetic_template=False`.
    """
    _ = timeout
    from engine.real_code_slice_extractor import build_grounded_prover_artifact

    root_path = Path(repo_root).resolve() if repo_root else None
    slice_art = build_grounded_prover_artifact(finding, repo_root=root_path, prover=prover)
    norm_req_prover = _normalize_prover_name(prover) if prover else ""
    norm_art_prover = _normalize_prover_name(slice_art.prover_target) if slice_art.prover_target else ""
    if slice_art.slice_grounded and norm_art_prover:
        # Never feed a lowered dialect (e.g. Dafny) into an incompatible prover (e.g. Lean 4)
        selected_prover = norm_art_prover
    else:
        selected_prover = norm_req_prover or norm_art_prover
    if not selected_prover:
        cands = select_provers_for_finding(finding, repo_path=root_path)
        selected_prover = cands[0] if cands else "dafny"

    if not slice_art.slice_grounded and not allow_synthetic_template:
        return FormalProverResult(
            tool=selected_prover or "real_code_slice_prover",
            language=slice_art.language or detect_finding_language(finding, repo_path=root_path),
            bug_class=detect_bug_class(finding),
            verifier_class=_FORMAL_THEOREM_PROVER_CLASS,
            status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            independent_oracle_id="real_code_slice_prover",
            evidence=f"Real-code slice ungrounded ({slice_art.transpilation_status}); synthetic stub fallback disabled.",
            provenance={"slice_artifact": slice_art.to_dict()},
            slice_grounded=False,
            slice_sha256=slice_art.slice_sha256,
            slice_lines=[slice_art.start_line, slice_art.end_line] if slice_art.start_line else [],
        )

    grounded_finding = dict(finding)
    if slice_art.slice_grounded and slice_art.prover_source.strip():
        if slice_art.prover_target == "aeneas_charon":
            grounded_finding["rust_source"] = slice_art.prover_source
        else:
            grounded_finding["proof_source"] = slice_art.prover_source
        grounded_finding["verify_target_proof"] = True

    res = run_formal_prover(
        selected_prover,
        grounded_finding,
        repo_path=root_path,
        captured_output=str(finding.get("captured_output") or ""),
        subprocess_runner=subprocess_runner,
    )
    res.slice_grounded = bool(slice_art.slice_grounded)
    res.slice_sha256 = str(slice_art.slice_sha256 or "")
    res.slice_lines = (
        [int(slice_art.start_line), int(slice_art.end_line)]
        if slice_art.slice_grounded and slice_art.start_line
        else []
    )
    art_missing = max(0, int(getattr(slice_art, "missing_obligations", 0) or 0))
    if isinstance(res.provenance, dict):
        res.provenance["slice_artifact"] = slice_art.to_dict()
        res.provenance["missing_obligations"] = art_missing
    if art_missing > 0 and res.status == VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value:
        # Lean 4 Theorems 12 & 14: a vacuous proof with missing security obligations NEVER refutes a finding.
        res.status = VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value
        res.epistemic_status = EpistemicStatus.UNRESOLVED.value
        res.evidence = (
            f"{res.evidence} (downgraded to UNRESOLVED: {art_missing} missing non-trivial security obligation(s))"
        ).strip()
    return res


__all__ = [
    "AeneasCharonRustToLeanVerifier",
    "DafnyVerifier",
    "FORMAL_PROVER_IDS",
    "FormalProverResult",
    "FStarHaclVerifier",
    "IsabelleHolVerifier",
    "Lean4EcosystemVerifier",
    "Lean4LibraryCatalog",
    "RocqMathCompVerifier",
    "VerusRustVerifier",
    "audit_formal_proof_integrity",
    "discover_prover_runtime",
    "extract_and_verify_real_slice",
    "get_multi_prover_status",
    "run_formal_prover",
    "select_provers_for_finding",
    "validate_finding_with_formal_provers",
]
