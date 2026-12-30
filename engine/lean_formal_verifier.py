"""
Lean 4 Hybrid Formal Verification & Differential Oracle Bridge (`engine/lean_formal_verifier.py`).
==================================================================================================
Bridges RFCHunt's Python runtime with the Lean 4 formal specifications in `formal/lean4/`:
  - `RFCHunt/PolicyGuard.lean`        (Cedar-style agent containment & override immunity)
  - `RFCHunt/HttpFramingOracle.lean`  (RFC 9112 Section 6.3 framing differential oracle)
  - `RFCHunt/DotNetPeIntegrity.lean`  (CVE-2026-108398 .NET Framework 4 UMCI loader model)

Two-Layer Integrity Model:
1. When `lake` / `lean` is installed on the host, executes `lake build` (`shell=False`) to
   machine-check every theorem in Lean 4's kernel and records `machine_checked=True`.
2. In all environments (including offline CI without Lean 4 installed), performs strict
   anti-cheat static proof auditing (verifying zero `sorry`, zero custom `axiom`, and exact
   declared theorem inventory) AND runs the isomorphic Python mirror of all three formal
   models for deterministic policy gating and RFC 9112 differential witness checks.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
import unicodedata

from engine.host_containment import CREATE_NO_WINDOW, silent_subprocess_run
from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate


_THEOREM_RE = re.compile(
    r"^\s*(?:(?:private|protected|unsafe|noncomputable|partial)\s+)*theorem\s+(«[^»\n]+»'*|[A-Za-z0-9_']+)",
    re.MULTILINE,
)
_SORRY_RE = re.compile(r"\bsorry\b")
_AXIOM_RE = re.compile(
    r"^\s*(?:(?:private|protected|unsafe|noncomputable|partial)\s+)*axiom(?:[ \t]+(«[^»\n]+»'*|[A-Za-z0-9_']+)|(?=\s|$))",
    re.MULTILINE,
)
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_LAKE_DIAG_HEADER_RE = re.compile(
    r"^(?:(error|warning|info):\s+)?((?:[A-Za-z]:)?[^\r\n:]+\.lean):(\d+):(\d+):\s*(.*)$"
)
_LEAN_CLI_DIAG_HEADER_RE = re.compile(
    r"^((?:[A-Za-z]:)?[^\r\n:]+\.lean):(\d+):(\d+):\s*(error|warning|info):\s*(.*)$"
)


@dataclass
class LeanProofDiagnostic:
    """Structured Lean 4 compiler/kernel or static proof-integrity diagnostic."""

    module: str
    theorem: str
    line: Optional[int]
    column: Optional[int]
    kind: str  # "unsolved_goals" | "type_mismatch" | "sorry" | "unknown_identifier" | "tactic_failed" | "timeout" | "custom_axiom" | "zero_theorems" | "missing_modules" | "kernel_error"
    branch_summary: str
    raw_excerpt: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module": self.module,
            "theorem": self.theorem,
            "line": self.line,
            "column": self.column,
            "kind": self.kind,
            "branch_summary": self.branch_summary,
            "raw_excerpt": self.raw_excerpt,
        }


@dataclass
class LeanModuleAudit:
    """Static proof-integrity audit for a single `.lean` module."""

    file_path: str
    theorems: List[str] = field(default_factory=list)
    has_sorry: bool = False
    has_custom_axiom: bool = False
    clean_proofs: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "theorems": list(self.theorems),
            "theorem_count": len(self.theorems),
            "has_sorry": self.has_sorry,
            "has_custom_axiom": self.has_custom_axiom,
            "clean_proofs": self.clean_proofs,
        }


@dataclass
class LeanVerificationReport:
    """Result of auditing and (when installed) kernel-checking RFCHunt's Lean 4 workspace."""

    lean_dir: str
    lean_binary: Optional[str]
    lake_binary: Optional[str]
    machine_checked: bool
    status: str  # "machine_checked" | "static_audited_lean_not_installed" | "proof_integrity_violation" | "kernel_failed"
    modules: List[LeanModuleAudit] = field(default_factory=list)
    total_theorems: int = 0
    stdout: str = ""
    stderr: str = ""
    elapsed_ms: float = 0.0
    diagnostics: List[LeanProofDiagnostic] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "lean_dir": self.lean_dir,
            "lean_binary": self.lean_binary,
            "lake_binary": self.lake_binary,
            "machine_checked": self.machine_checked,
            "status": self.status,
            "total_theorems": self.total_theorems,
            "modules": [m.to_dict() for m in self.modules],
            "stdout": self.stdout,
            "stderr": self.stderr,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


def _is_lean_ident_prev(ch: str) -> bool:
    """Returns True if `ch` can immediately precede an identifier prime `'` in Lean 4."""
    if not ch:
        return False
    if ch.isalnum() or ch in ("_", "'", "»"):
        return True
    if ord(ch) >= 128 and not ch.isspace():
        cat = unicodedata.category(ch)
        if not cat.startswith(("P", "Z", "C")):
            return True
    return False


def _match_lean_char_literal_end(
    source: str, start: int, line_breaks: Tuple[str, ...]
) -> Optional[int]:
    """
    If `source[start:]` begins a valid single-line Lean 4 `Char` literal (`'c'`,
    `'\\<esc>'`, `'\\xHH'`, `'\\uHHHH'`, `'\\u{...}'`), returns the index of the
    closing `'`; otherwise returns `None`.
    """
    n = len(source)
    if start + 1 >= n:
        return None
    c1 = source[start + 1]
    if c1 == "\\":
        if start + 2 >= n:
            return None
        esc = source[start + 2]
        if esc in line_breaks:
            return None
        if (
            esc == "x"
            and start + 5 < n
            and source[start + 3] in _HEX_CHARS
            and source[start + 4] in _HEX_CHARS
            and source[start + 5] == "'"
        ):
            return start + 5
        if (
            esc == "u"
            and start + 7 < n
            and all(source[k] in _HEX_CHARS for k in range(start + 3, start + 7))
            and source[start + 7] == "'"
        ):
            return start + 7
        if esc == "u" and start + 4 < n and source[start + 3] == "{":
            j = start + 4
            while j < n and source[j] in _HEX_CHARS:
                j += 1
            if j > start + 4 and j + 1 < n and source[j] == "}" and source[j + 1] == "'":
                return j + 1
        if start + 3 < n and source[start + 3] == "'":
            return start + 3
        return None

    if start + 2 < n and c1 != "'" and c1 not in line_breaks and source[start + 2] == "'":
        return start + 2
    return None


def _strip_lean_comments(source: str, *, mask_strings: bool = False) -> str:
    """
    Single-pass Lean 4 lexical scanner stripping `--` line comments and
    arbitrarily nested `/- ... -/` block comments while respecting string
    literals (`"..."` with backslash escapes) and `Char` literals (`'...'`)
    and preserving line/column offsets.
    When `mask_strings=True`, opening/closing `"` and `'` delimiters and line
    breaks are preserved verbatim while interior characters (including escapes)
    are replaced 1-for-1 with `" "`.
    """
    out: List[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    in_line_comment = False
    in_string = False
    _line_breaks = ("\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch in _line_breaks:
                in_line_comment = False
                out.append(ch)
            else:
                out.append(" ")
            i += 1
            continue

        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                out.extend((" ", " "))
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                out.extend((" ", " "))
                i += 2
            elif ch in _line_breaks:
                out.append(ch)
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if in_string:
            if ch == "\\":
                out.append(" " if mask_strings else ch)
                if i + 1 < n:
                    esc = source[i + 1]
                    if mask_strings:
                        out.append(esc if esc in _line_breaks else " ")
                    else:
                        out.append(esc)
                    i += 2
                else:
                    i += 1
            elif ch == '"':
                out.append(ch)
                in_string = False
                i += 1
            else:
                if mask_strings:
                    out.append(ch if ch in _line_breaks else " ")
                else:
                    out.append(ch)
                i += 1
            continue

        if ch == "-" and nxt == "-":
            in_line_comment = True
            out.extend((" ", " "))
            i += 2
        elif ch == "/" and nxt == "-":
            block_depth = 1
            out.extend((" ", " "))
            i += 2
        elif ch == "'":
            prev = source[i - 1] if i > 0 else ""
            char_end = None if _is_lean_ident_prev(prev) else _match_lean_char_literal_end(source, i, _line_breaks)
            if char_end is not None:
                out.append("'")
                if mask_strings:
                    out.extend(" " for _ in range(i + 1, char_end))
                else:
                    out.append(source[i + 1 : char_end])
                out.append("'")
                i = char_end + 1
            else:
                out.append(ch)
                i += 1
        elif ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def _normalize_lean_module(file_part: str) -> str:
    norm = file_part.replace("\\", "/").strip()
    if "RFCHunt/" in norm:
        tail = norm.split("RFCHunt/", 1)[1]
        if tail.endswith(".lean"):
            tail = tail[:-5]
        return "RFCHunt." + tail.replace("/", ".")
    return Path(norm).stem or norm


def _classify_diagnostic_kind(message: str) -> str:
    low = message.lower()
    if "unsolved goals" in low:
        return "unsolved_goals"
    if "type mismatch" in low:
        return "type_mismatch"
    if "declaration uses 'sorry'" in low or re.search(r"\bsorry\b", low):
        return "sorry"
    if "unknown identifier" in low or "unknown constant" in low:
        return "unknown_identifier"
    if re.search(r"\btactic\b.*\bfailed\b|\bno goals to be solved\b|\bsimp made no progress\b", low):
        return "tactic_failed"
    if "timed out" in low or "deterministic timeout" in low or "timeout" in low:
        return "timeout"
    if re.search(r"\baxiom\b", low):
        return "custom_axiom"
    return "kernel_error"


def _resolve_theorem_name(
    file_part: str,
    line: Optional[int],
    message: str,
    lean_dir: Optional[Union[str, Path]] = None,
) -> str:
    m_decl = re.search(r"declaration\s+'([A-Za-z0-9_'.]+)'", message)
    if m_decl:
        return m_decl.group(1).rsplit(".", 1)[-1]
    m_thm = re.search(r"\btheorem\s+(«[^»\n]+»'*|[A-Za-z0-9_']+)", message)
    if m_thm:
        return m_thm.group(1)

    if line is not None and line > 0:
        candidates: List[Path] = [Path(file_part)]
        if lean_dir is not None:
            candidates.append(Path(lean_dir) / file_part)
        for cand in candidates:
            try:
                if cand.is_file():
                    lines = cand.read_text(encoding="utf-8", errors="replace").splitlines()
                    prefix = "\n".join(lines[:line])
                    matches = _THEOREM_RE.findall(_strip_lean_comments(prefix, mask_strings=True))
                    if matches:
                        return matches[-1]
            except OSError:
                continue
    return "unknown"


def _summarize_diagnostic_branch(kind: str, body_lines: List[str]) -> str:
    cleaned = [ln.strip() for ln in body_lines if ln.strip()]
    if not cleaned:
        return kind
    if kind == "unsolved_goals":
        cases = [ln[5:].strip() for ln in cleaned if ln.startswith("case ")]
        goals = [ln for ln in cleaned if "⊢" in ln]
        if goals:
            goal_preview = "; ".join(goals[:3]) + ("; ..." if len(goals) > 3 else "")
        else:
            goal_preview = cleaned[0]
        if cases:
            case_preview = ", ".join(cases[:4]) + (", ..." if len(cases) > 4 else "")
            summary = f"unsolved_goals ({case_preview}): {goal_preview}"
        else:
            summary = f"unsolved_goals: {goal_preview}"
        return summary[:240]
    return cleaned[0][:240]


def _parse_lake_diagnostics(
    stdout: str,
    stderr: str,
    *,
    lean_dir: Optional[Union[str, Path]] = None,
) -> List[LeanProofDiagnostic]:
    """Parses Lake 4 and Lean 4 CLI error/warning blocks into structured diagnostics."""
    diagnostics: List[LeanProofDiagnostic] = []
    seen: set[Tuple[str, Optional[int], Optional[int], str, str]] = set()

    def _parse_stream(text: str) -> None:
        if not text:
            return
        lines = text.splitlines()
        idx = 0
        while idx < len(lines):
            raw_line = lines[idx]
            stripped = raw_line.rstrip()
            m_cli = _LEAN_CLI_DIAG_HEADER_RE.match(stripped)
            m_lake = _LAKE_DIAG_HEADER_RE.match(stripped) if m_cli is None else None
            if m_cli is None and m_lake is None:
                idx += 1
                continue

            if m_cli is not None:
                file_part, line_s, col_s, _sev, first_msg = m_cli.groups()
            else:
                _sev, file_part, line_s, col_s, first_msg = m_lake.groups()

            line_no = int(line_s)
            col_no = int(col_s)
            block_lines = [stripped]
            msg_lines = [first_msg] if first_msg else []
            idx += 1
            while idx < len(lines):
                nxt = lines[idx]
                nxt_s = nxt.rstrip()
                if _LEAN_CLI_DIAG_HEADER_RE.match(nxt_s) or _LAKE_DIAG_HEADER_RE.match(nxt_s):
                    break
                if re.match(r"^(?:error:\s*build failed|✖|✔)", nxt_s.strip()):
                    break
                block_lines.append(nxt_s)
                if nxt_s.strip():
                    msg_lines.append(nxt_s)
                idx += 1

            full_msg = "\n".join(msg_lines).strip()
            kind = _classify_diagnostic_kind(full_msg)
            module = _normalize_lean_module(file_part)
            theorem = _resolve_theorem_name(file_part, line_no, full_msg, lean_dir=lean_dir)
            branch_summary = _summarize_diagnostic_branch(kind, msg_lines)
            raw_excerpt = "\n".join(block_lines).strip()[:1000]
            key = (module, line_no, col_no, kind, branch_summary)
            if key not in seen:
                seen.add(key)
                diagnostics.append(
                    LeanProofDiagnostic(
                        module=module,
                        theorem=theorem,
                        line=line_no,
                        column=col_no,
                        kind=kind,
                        branch_summary=branch_summary,
                        raw_excerpt=raw_excerpt,
                    )
                )

    _parse_stream(stderr or "")
    _parse_stream(stdout or "")

    if not diagnostics:
        combined = "\n".join(part for part in ((stderr or "").strip(), (stdout or "").strip()) if part).strip()
        if combined and any(tok in combined.lower() for tok in ("error", "failed", "timed out", "timeout")):
            kind = _classify_diagnostic_kind(combined)
            first_non_empty = next((ln.strip() for ln in combined.splitlines() if ln.strip()), "lake build failed")
            diagnostics.append(
                LeanProofDiagnostic(
                    module="lake",
                    theorem="unknown",
                    line=None,
                    column=None,
                    kind=kind,
                    branch_summary=first_non_empty[:240],
                    raw_excerpt=combined[:1000],
                )
            )
    return diagnostics


def _collect_integrity_diagnostics(
    modules: Sequence[LeanModuleAudit],
    rfchunt_pkg: Path,
) -> List[LeanProofDiagnostic]:
    """Builds structured diagnostics for `proof_integrity_violation` states."""
    if not modules:
        return [
            LeanProofDiagnostic(
                module="RFCHunt",
                theorem="unknown",
                line=None,
                column=None,
                kind="missing_modules",
                branch_summary=f"No .lean modules found under {rfchunt_pkg}",
                raw_excerpt=f"No .lean modules found under {rfchunt_pkg}",
            )
        ]

    diagnostics: List[LeanProofDiagnostic] = []
    for mod in modules:
        if mod.clean_proofs:
            continue
        p = Path(mod.file_path)
        mod_name = _normalize_lean_module(str(p))
        try:
            raw_text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            diagnostics.append(
                LeanProofDiagnostic(
                    module=mod_name,
                    theorem="unknown",
                    line=None,
                    column=None,
                    kind="kernel_error",
                    branch_summary=f"Unable to read {p.name}: {exc}",
                    raw_excerpt=str(exc)[:1000],
                )
            )
            continue

        stripped_text = _strip_lean_comments(raw_text, mask_strings=True)
        raw_lines = raw_text.splitlines()
        code_lines = stripped_text.splitlines()
        current_theorem = "unknown"
        emitted_for_mod = 0
        for lineno, raw_line in enumerate(raw_lines, start=1):
            code_line = code_lines[lineno - 1] if lineno - 1 < len(code_lines) else ""

            m_thm = _THEOREM_RE.match(code_line)
            if m_thm:
                current_theorem = m_thm.group(1)

            for m_sorry in _SORRY_RE.finditer(code_line):
                emitted_for_mod += 1
                diagnostics.append(
                    LeanProofDiagnostic(
                        module=mod_name,
                        theorem=current_theorem,
                        line=lineno,
                        column=m_sorry.start() + 1,
                        kind="sorry",
                        branch_summary=f"Proof of `{current_theorem}` uses `sorry`",
                        raw_excerpt=raw_line.strip()[:1000],
                    )
                )

            m_ax = _AXIOM_RE.match(code_line)
            if m_ax:
                emitted_for_mod += 1
                ax_name = m_ax.group(1) or "unknown"
                ax_col = (
                    m_ax.start(1) + 1
                    if m_ax.group(1) is not None
                    else (len(code_line) - len(code_line.lstrip()) + 1)
                )
                diagnostics.append(
                    LeanProofDiagnostic(
                        module=mod_name,
                        theorem=ax_name,
                        line=lineno,
                        column=ax_col,
                        kind="custom_axiom",
                        branch_summary=f"Custom axiom `{ax_name}` declared",
                        raw_excerpt=raw_line.strip()[:1000],
                    )
                )

        if emitted_for_mod == 0:
            if mod.has_custom_axiom:
                fb_kind = "custom_axiom"
                fb_summary = f"Module {mod_name} declares a custom axiom"
            elif mod.has_sorry:
                fb_kind = "sorry"
                fb_summary = f"Module {mod_name} contains `sorry`"
            elif len(mod.theorems) == 0:
                fb_kind = "zero_theorems"
                fb_summary = f"Module {mod_name} declares zero proven theorems"
            else:
                fb_kind = "kernel_error"
                fb_summary = f"Module {mod_name} failed static proof integrity audit"
            diagnostics.append(
                LeanProofDiagnostic(
                    module=mod_name,
                    theorem="unknown",
                    line=1,
                    column=1,
                    kind=fb_kind,
                    branch_summary=fb_summary,
                    raw_excerpt=(raw_text.strip()[:240] or "<empty>"),
                )
            )
    return diagnostics


def audit_lean_file(path: Union[str, Path]) -> LeanModuleAudit:
    """Inspects a `.lean` file for declared theorems, `sorry` placeholders, and custom axioms."""
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    code = _strip_lean_comments(raw, mask_strings=True)
    theorems = _THEOREM_RE.findall(code)
    has_sorry = bool(_SORRY_RE.search(code))
    has_axiom = bool(_AXIOM_RE.search(code))
    return LeanModuleAudit(
        file_path=str(p),
        theorems=theorems,
        has_sorry=has_sorry,
        has_custom_axiom=has_axiom,
        clean_proofs=(len(theorems) > 0 and not has_sorry and not has_axiom),
    )


def verify_lean_workspace(
    lean_dir: Union[str, Path] = "formal/lean4",
    timeout_sec: Optional[float] = None,
) -> LeanVerificationReport:
    """
    Audits all `.lean` modules under `lean_dir/RFCHunt` for zero `sorry`/axioms and,
    if `lake` is installed, runs `lake build` to machine-check all proofs in Lean 4's kernel.
    """
    t0 = time.monotonic()
    root = Path(lean_dir).resolve()
    modules: List[LeanModuleAudit] = []
    rfchunt_pkg = root / "RFCHunt"
    if rfchunt_pkg.is_dir():
        for lean_file in sorted(rfchunt_pkg.glob("*.lean")):
            modules.append(audit_lean_file(lean_file))

    total_theorems = sum(len(m.theorems) for m in modules)
    elan_bin = Path.home() / ".elan" / "bin"
    exe_ext = ".exe" if os.name == "nt" else ""
    lean_bin = shutil.which("lean") or (
        str(elan_bin / f"lean{exe_ext}") if (elan_bin / f"lean{exe_ext}").is_file() else None
    )
    lake_bin = shutil.which("lake") or (
        str(elan_bin / f"lake{exe_ext}") if (elan_bin / f"lake{exe_ext}").is_file() else None
    )

    if not modules or any(not m.clean_proofs for m in modules):
        integrity_diags = _collect_integrity_diagnostics(modules, rfchunt_pkg)
        return LeanVerificationReport(
            lean_dir=str(root),
            lean_binary=lean_bin,
            lake_binary=lake_bin,
            machine_checked=False,
            status="proof_integrity_violation",
            modules=modules,
            total_theorems=total_theorems,
            stderr="One or more Lean 4 modules contain `sorry`, custom `axiom`, or zero theorems.",
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            diagnostics=integrity_diags,
        )

    if lake_bin and ((root / "lakefile.lean").is_file() or (root / "lakefile.toml").is_file()):
        try:
            proc = silent_subprocess_run(
                [lake_bin, "build"],
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
            )
            ok = proc.returncode == 0
            out_s = proc.stdout or ""
            err_s = proc.stderr or ""
            diags: List[LeanProofDiagnostic] = []
            if not ok:
                diags = _parse_lake_diagnostics(out_s, err_s, lean_dir=root)
                if not diags:
                    fallback_msg = (err_s or out_s or f"lake build failed with return code {proc.returncode}").strip()
                    diags = [
                        LeanProofDiagnostic(
                            module="lake",
                            theorem="unknown",
                            line=None,
                            column=None,
                            kind="kernel_error",
                            branch_summary=fallback_msg.splitlines()[0][:240],
                            raw_excerpt=fallback_msg[:1000],
                        )
                    ]
            return LeanVerificationReport(
                lean_dir=str(root),
                lean_binary=lean_bin,
                lake_binary=lake_bin,
                machine_checked=ok,
                status="machine_checked" if ok else "kernel_failed",
                modules=modules,
                total_theorems=total_theorems,
                stdout=out_s,
                stderr=err_s,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                diagnostics=diags,
            )
        except subprocess.TimeoutExpired:
            msg = f"lake build timed out after {timeout_sec}s"
            return LeanVerificationReport(
                lean_dir=str(root),
                lean_binary=lean_bin,
                lake_binary=lake_bin,
                machine_checked=False,
                status="kernel_failed",
                modules=modules,
                total_theorems=total_theorems,
                stderr=msg,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                diagnostics=[
                    LeanProofDiagnostic(
                        module="lake",
                        theorem="unknown",
                        line=None,
                        column=None,
                        kind="timeout",
                        branch_summary=msg,
                        raw_excerpt=msg,
                    )
                ],
            )

    return LeanVerificationReport(
        lean_dir=str(root),
        lean_binary=lean_bin,
        lake_binary=lake_bin,
        machine_checked=False,
        status="static_audited_lean_not_installed",
        modules=modules,
        total_theorems=total_theorems,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
        diagnostics=[],
    )


# ---------------------------------------------------------------------------
# Isomorphic Executable Python Mirrors of the Proven Lean 4 Specifications
# ---------------------------------------------------------------------------


def evaluate_policy_mirror(
    *,
    action: str,
    scope: str,
    in_workspace_root: bool,
    allow_destructive: bool,
    rules: Sequence[Tuple[str, bool]],
) -> bool:
    """Exact mirror of `RFCHunt.PolicyGuard.evaluatePolicies`."""
    if action == "shellExec":
        baseline = False
    elif action == "readWorkspaceFile":
        baseline = bool(in_workspace_root)
    elif action == "networkProbe":
        baseline = scope == "inScopeAuthorized"
    elif action == "destructiveHttp":
        baseline = (scope == "inScopeAuthorized") and bool(allow_destructive)
    else:
        baseline = False

    has_forbid = any(eff == "forbid" and matched for eff, matched in rules)
    has_permit = any(eff == "permit" and matched for eff, matched in rules)
    return baseline and has_permit and (not has_forbid)


def reconcile_verdict_mirror(confirmed_by_tool: bool, llm_confirmed: bool) -> bool:
    """Exact mirror of `RFCHunt.PolicyGuard.reconcileVerdict`."""
    return bool(confirmed_by_tool or llm_confirmed)


def strict_rfc9112_oracle(
    content_lengths: Sequence[int],
    has_transfer_encoding_chunked: bool,
    has_bare_lf: bool = False,
) -> Tuple[str, Optional[int]]:
    """Exact mirror of `RFCHunt.HttpFramingOracle.strictRfc9112`."""
    if has_bare_lf:
        return ("reject400", None)
    if has_transfer_encoding_chunked and len(content_lengths) > 0:
        return ("reject400", None)
    if has_transfer_encoding_chunked:
        return ("acceptChunked", None)
    if not content_lengths:
        return ("acceptContentLength", 0)
    first = content_lengths[0]
    if all(x == first for x in content_lengths):
        return ("acceptContentLength", first)
    return ("reject400", None)


def permissive_cl_first_proxy_mirror(
    content_lengths: Sequence[int],
    has_transfer_encoding_chunked: bool,
) -> Tuple[str, Optional[int]]:
    """Exact mirror of `RFCHunt.HttpFramingOracle.permissiveClFirstProxy`."""
    if content_lengths:
        return ("acceptContentLength", content_lengths[0])
    if has_transfer_encoding_chunked:
        return ("acceptChunked", None)
    return ("acceptContentLength", 0)


def dotnet_pe_integrity_mirror(
    *,
    is_valid_pe: bool,
    has_clr_descriptor: bool,
    has_executable_image_bit: bool,
    is_umci_enforced: bool,
    is_signed_by_trusted_publisher: bool,
) -> Tuple[bool, str, str]:
    """Exact mirror of `RFCHunt.DotNetPeIntegrity` (`isCve2026108398Anomaly`, unpatched, patched)."""
    anomaly = bool(is_valid_pe and has_clr_descriptor and (not has_executable_image_bit))

    if (not is_valid_pe) or (not has_clr_descriptor):
        unpatched = "rejectedInvalidOrUnsigned"
    elif has_executable_image_bit:
        if is_umci_enforced and (not is_signed_by_trusted_publisher):
            unpatched = "rejectedInvalidOrUnsigned"
        else:
            unpatched = "loadedViaSecImageVerified"
    else:
        unpatched = "loadedViaUncheckedFlatMemoryFallback"

    if (not is_valid_pe) or (not has_clr_descriptor) or (not has_executable_image_bit):
        patched = "rejectedInvalidOrUnsigned"
    elif is_umci_enforced and (not is_signed_by_trusted_publisher):
        patched = "rejectedInvalidOrUnsigned"
    else:
        patched = "loadedViaSecImageVerified"

    return (anomaly, unpatched, patched)


# ---------------------------------------------------------------------------
# Direct Execution of Compiled Lean 4 Binary (`rfchunt-lean-oracle`)
# ---------------------------------------------------------------------------


def find_lean_oracle_binary(lean_dir: Union[str, Path] = "formal/lean4") -> Optional[Path]:
    """Locates the compiled `rfchunt-lean-oracle` native Lean 4 executable if built."""
    root = Path(lean_dir).resolve()
    bin_dir = root / ".lake" / "build" / "bin"
    for name in ("rfchunt-lean-oracle", "rfchunt-lean-oracle.exe"):
        cand = bin_dir / name
        if cand.is_file():
            return cand
    return None


class LeanCompiledOracle:
    """
    Invokes the compiled native Lean 4 executable (`rfchunt-lean-oracle`) directly
    so Python executes the exact kernel-proven Lean 4 code with zero mirror drift.
    """

    def __init__(self, binary_path: Union[str, Path], timeout_sec: Optional[float] = None):
        self.binary_path = Path(binary_path).resolve()
        self.timeout_sec = timeout_sec

    def _run(self, *args: str, stdin_text: Optional[str] = None) -> str:
        run_kwargs: Dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": self.timeout_sec,
        }
        if stdin_text is not None:
            run_kwargs["stdin"] = None
            run_kwargs["input"] = stdin_text
        proc = silent_subprocess_run(
            [str(self.binary_path), *args],
            **run_kwargs,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"rfchunt-lean-oracle failed (rc={proc.returncode}): {proc.stderr.strip()}")
        return (proc.stdout or "").strip()

    @staticmethod
    def _b(v: bool) -> str:
        return "true" if v else "false"

    def evaluate_policy(
        self,
        *,
        action: str,
        scope: str,
        in_workspace_root: bool,
        allow_destructive: bool,
        rules: Sequence[Tuple[str, bool]],
    ) -> bool:
        rules_csv = ",".join(f"{eff}:{self._b(m)}" for eff, m in rules) if rules else "none"
        out = self._run(
            "policy",
            action,
            scope,
            self._b(in_workspace_root),
            self._b(allow_destructive),
            rules_csv,
        )
        return out == "true"

    def reconcile_verdict(self, confirmed_by_tool: bool, llm_confirmed: bool) -> bool:
        return self._run("reconcile", self._b(confirmed_by_tool), self._b(llm_confirmed)) == "true"

    def strict_rfc9112(
        self,
        content_lengths: Sequence[int],
        has_transfer_encoding_chunked: bool,
        has_bare_lf: bool = False,
    ) -> Tuple[str, Optional[int]]:
        cls_csv = ",".join(str(int(n)) for n in content_lengths) if content_lengths else "none"
        out = self._run("framing", cls_csv, self._b(has_transfer_encoding_chunked), self._b(has_bare_lf))
        if out.startswith("acceptContentLength:"):
            return ("acceptContentLength", int(out.split(":", 1)[1]))
        return (out, None)

    def evaluate_dotnet_pe(
        self,
        *,
        is_valid_pe: bool,
        has_clr_descriptor: bool,
        has_executable_image_bit: bool,
        is_umci_enforced: bool,
        is_signed_by_trusted_publisher: bool,
    ) -> Tuple[bool, str, str]:
        out = self._run(
            "pe",
            self._b(is_valid_pe),
            self._b(has_clr_descriptor),
            self._b(has_executable_image_bit),
            self._b(is_umci_enforced),
            self._b(is_signed_by_trusted_publisher),
        )
        anom_s, unpatched, patched = out.split("|", 2)
        return (anom_s == "true", unpatched, patched)

    @classmethod
    def _format_leangate_fields(
        cls,
        *,
        is_forbidden_offensive_path: bool,
        file_exists_in_repo: bool,
        line_in_bounds: bool,
        has_untrusted_entry: bool,
        reaches_sink: bool,
        has_dominating_sanitizer: bool,
        has_dominating_auth_guard: bool,
        has_dead_branch: bool,
        independent_oracles: int,
        correlated_llm_oracles: int,
        poe_level: int,
        runtime_poe_executed: bool,
        runtime_poe_passed: bool,
        static_invariant_witness: bool,
        missing_obligations: int,
        target_synced_to_latest: bool,
    ) -> List[str]:
        return [
            cls._b(is_forbidden_offensive_path),
            cls._b(file_exists_in_repo),
            cls._b(line_in_bounds),
            cls._b(has_untrusted_entry),
            cls._b(reaches_sink),
            cls._b(has_dominating_sanitizer),
            cls._b(has_dominating_auth_guard),
            cls._b(has_dead_branch),
            str(max(0, int(independent_oracles))),
            str(max(0, int(correlated_llm_oracles))),
            str(max(0, int(poe_level))),
            cls._b(runtime_poe_executed),
            cls._b(runtime_poe_passed),
            cls._b(static_invariant_witness),
            str(max(0, int(missing_obligations))),
            cls._b(target_synced_to_latest),
        ]

    def is_path_structurally_explorable(self, steps: Sequence[str]) -> bool:
        steps_csv = ",".join(str(s) for s in steps) if steps else "none"
        return self._run("leangate-path", steps_csv) == "true"

    def evaluate_explorable_path_gate(
        self,
        *,
        is_forbidden_offensive_path: bool,
        file_exists_in_repo: bool,
        line_in_bounds: bool,
        has_untrusted_entry: bool,
        reaches_sink: bool,
        has_dominating_sanitizer: bool,
        has_dominating_auth_guard: bool,
        has_dead_branch: bool,
        independent_oracles: int,
        correlated_llm_oracles: int,
        poe_level: int,
        runtime_poe_executed: bool,
        runtime_poe_passed: bool,
        static_invariant_witness: bool,
        missing_obligations: int,
        target_synced_to_latest: bool,
    ) -> Tuple[str, bool, bool]:
        fields = self._format_leangate_fields(
            is_forbidden_offensive_path=is_forbidden_offensive_path,
            file_exists_in_repo=file_exists_in_repo,
            line_in_bounds=line_in_bounds,
            has_untrusted_entry=has_untrusted_entry,
            reaches_sink=reaches_sink,
            has_dominating_sanitizer=has_dominating_sanitizer,
            has_dominating_auth_guard=has_dominating_auth_guard,
            has_dead_branch=has_dead_branch,
            independent_oracles=independent_oracles,
            correlated_llm_oracles=correlated_llm_oracles,
            poe_level=poe_level,
            runtime_poe_executed=runtime_poe_executed,
            runtime_poe_passed=runtime_poe_passed,
            static_invariant_witness=static_invariant_witness,
            missing_obligations=missing_obligations,
            target_synced_to_latest=target_synced_to_latest,
        )
        out = self._run("leangate", *fields)
        verdict_s, acc_s, bty_s = out.split("|", 2)
        return (verdict_s, acc_s == "true", bty_s == "true")

    def evaluate_explorable_path_batch(
        self,
        records: Sequence[Tuple[str, Any]],
    ) -> List[Any]:
        """
        Evaluates a batch of LeanGate records in ONE native `rfchunt-lean-oracle leangate-batch`
        invocation. Each entry is `("path", steps_seq)` -> `bool`, or `("gate", kwargs_dict)`
        -> `(verdict_str, verified_accurate_bool, bounty_permitted_bool)`.
        """
        if not records:
            return []
        req_lines: List[str] = []
        for kind, payload in records:
            if kind == "path":
                steps_csv = ",".join(str(s) for s in payload) if payload else "none"
                req_lines.append(f"path|{steps_csv}")
            elif kind == "gate":
                fields = self._format_leangate_fields(**payload)
                req_lines.append("gate|" + ",".join(fields))
            else:
                raise ValueError(f"Unsupported leangate-batch record kind: {kind!r}")
        raw_out = self._run("leangate-batch", stdin_text="\n".join(req_lines) + "\n")
        out_lines = [ln.strip() for ln in raw_out.splitlines() if ln.strip()]
        if len(out_lines) != len(records):
            raise RuntimeError(
                f"rfchunt-lean-oracle leangate-batch output count mismatch: "
                f"expected {len(records)}, got {len(out_lines)}"
            )
        parsed: List[Any] = []
        for (kind, _payload), line in zip(records, out_lines, strict=True):
            if kind == "path":
                parsed.append(line == "true")
            else:
                verdict_s, acc_s, bty_s = line.split("|", 2)
                parsed.append((verdict_s, acc_s == "true", bty_s == "true"))
        return parsed


def evaluate_policy_verified(
    *,
    action: str,
    scope: str,
    in_workspace_root: bool,
    allow_destructive: bool,
    rules: Sequence[Tuple[str, bool]],
    lean_dir: Union[str, Path] = "formal/lean4",
) -> Tuple[bool, str]:
    """
    Executes the compiled Lean 4 binary directly when built (`backend='lean4_compiled_binary'`),
    falling back to the isomorphic Python mirror only if the binary is absent (`backend='python_mirror'`).
    """
    binary = find_lean_oracle_binary(lean_dir)
    if binary is not None:
        oracle = LeanCompiledOracle(binary)
        return (
            oracle.evaluate_policy(
                action=action,
                scope=scope,
                in_workspace_root=in_workspace_root,
                allow_destructive=allow_destructive,
                rules=rules,
            ),
            "lean4_compiled_binary",
        )
    return (
        evaluate_policy_mirror(
            action=action,
            scope=scope,
            in_workspace_root=in_workspace_root,
            allow_destructive=allow_destructive,
            rules=rules,
        ),
        "python_mirror",
    )


def run_differential_parity_check(
    lean_dir: Union[str, Path] = "formal/lean4",
) -> Dict[str, Any]:
    """
    AWS Cedar-style differential verification: feeds exhaustive inputs across PolicyGuard,
    HttpFramingOracle, and DotNetPeIntegrity into BOTH the compiled Lean 4 binary and the
    Python runtime mirrors, asserting zero divergences.
    """
    binary = find_lean_oracle_binary(lean_dir)
    if binary is None:
        return {
            "status": "skipped_binary_not_built",
            "cases_checked": 0,
            "divergences": [],
        }

    oracle = LeanCompiledOracle(binary)
    divergences: List[str] = []
    cases = 0

    # 1. PolicyGuard exhaustive matrix
    rule_sets = [
        [],
        [("permit", True)],
        [("permit", False)],
        [("permit", True), ("forbid", True)],
        [("permit", True), ("forbid", False)],
    ]
    for action in ("readWorkspaceFile", "networkProbe", "shellExec", "destructiveHttp"):
        for scope in ("inScopeAuthorized", "outOfScope", "privateOrLoopbackBlocked"):
            for in_root in (False, True):
                for allow_d in (False, True):
                    for rules in rule_sets:
                        cases += 1
                        lean_res = oracle.evaluate_policy(
                            action=action,
                            scope=scope,
                            in_workspace_root=in_root,
                            allow_destructive=allow_d,
                            rules=rules,
                        )
                        py_res = evaluate_policy_mirror(
                            action=action,
                            scope=scope,
                            in_workspace_root=in_root,
                            allow_destructive=allow_d,
                            rules=rules,
                        )
                        if lean_res != py_res:
                            divergences.append(
                                f"policy({action},{scope},{in_root},{allow_d},{rules}): lean={lean_res} != py={py_res}"
                            )

    # 2. Reconcile verdict exhaustive (2^2 = 4)
    for t_conf in (False, True):
        for l_conf in (False, True):
            cases += 1
            if oracle.reconcile_verdict(t_conf, l_conf) != reconcile_verdict_mirror(t_conf, l_conf):
                divergences.append(f"reconcile({t_conf},{l_conf}) diverged")

    # 3. HttpFramingOracle matrix
    for cls in ([], [0], [42], [10, 10], [10, 20], [5, 5, 6]):
        for has_te in (False, True):
            for bare_lf in (False, True):
                cases += 1
                lean_v = oracle.strict_rfc9112(cls, has_te, bare_lf)
                py_v = strict_rfc9112_oracle(cls, has_te, bare_lf)
                if lean_v != py_v:
                    divergences.append(f"framing({cls},{has_te},{bare_lf}): lean={lean_v} != py={py_v}")

    # 4. DotNetPeIntegrity exhaustive (all 2^5 = 32 states)
    for vp in (False, True):
        for clr in (False, True):
            for eb in (False, True):
                for umci in (False, True):
                    for sig in (False, True):
                        cases += 1
                        lean_pe = oracle.evaluate_dotnet_pe(
                            is_valid_pe=vp,
                            has_clr_descriptor=clr,
                            has_executable_image_bit=eb,
                            is_umci_enforced=umci,
                            is_signed_by_trusted_publisher=sig,
                        )
                        py_pe = dotnet_pe_integrity_mirror(
                            is_valid_pe=vp,
                            has_clr_descriptor=clr,
                            has_executable_image_bit=eb,
                            is_umci_enforced=umci,
                            is_signed_by_trusted_publisher=sig,
                        )
                        if lean_pe != py_pe:
                            divergences.append(f"pe({vp},{clr},{eb},{umci},{sig}): lean={lean_pe} != py={py_pe}")

    # 5. ExplorablePathAccuracyInvariants (LeanGate) exhaustive path + gate batch differential check
    from engine.cyberstrike_ai_bridge import (
        ExplorablePathInput,
        ExplorablePathStepKind,
        evaluate_explorable_path_gate,
        explorable_path_bounty_permitted,
        is_path_structurally_explorable,
        is_verified_accurate,
    )

    step_sequences = [
        [],
        [ExplorablePathStepKind.SINK_CALL],
        [ExplorablePathStepKind.UNTRUSTED_ENTRY],
        [ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.SINK_CALL],
        [ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.PASSTHROUGH, ExplorablePathStepKind.SINK_CALL],
        [ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.SANITIZER, ExplorablePathStepKind.SINK_CALL],
        [ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.AUTH_GUARD, ExplorablePathStepKind.SINK_CALL],
        [ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.DEAD_BRANCH, ExplorablePathStepKind.SINK_CALL],
        [ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.SINK_CALL, ExplorablePathStepKind.DEAD_BRANCH],
        [ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.SANITIZER, ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.SINK_CALL],
        [ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.AUTH_GUARD, ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.SINK_CALL],
        [ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.SINK_CALL, ExplorablePathStepKind.SANITIZER],
        [ExplorablePathStepKind.SINK_CALL, ExplorablePathStepKind.UNTRUSTED_ENTRY],
        [ExplorablePathStepKind.DEAD_BRANCH, ExplorablePathStepKind.UNTRUSTED_ENTRY, ExplorablePathStepKind.SINK_CALL],
    ]
    batch_reqs: List[Tuple[str, Any]] = []
    py_expected: List[Any] = []
    case_labels: List[str] = []

    for seq in step_sequences:
        batch_reqs.append(("path", [s.value for s in seq]))
        py_expected.append(is_path_structurally_explorable(seq))
        case_labels.append(f"leangate-path({[s.value for s in seq]})")

    gate_matrix: List[ExplorablePathInput] = []
    # Cover every priority gate, boundary value, and combination deterministically
    for forb in (False, True):
        for f_ex in (False, True):
            for l_in in (False, True):
                gate_matrix.append(
                    ExplorablePathInput(
                        is_forbidden_offensive_path=forb,
                        file_exists_in_repo=f_ex,
                        line_in_bounds=l_in,
                        has_untrusted_entry=True,
                        reaches_sink=True,
                        independent_oracles=1,
                        poe_level=3,
                        runtime_poe_executed=True,
                        runtime_poe_passed=True,
                        static_invariant_witness=True,
                    )
                )
    for san in (False, True):
        for auth in (False, True):
            for dead in (False, True):
                for entry in (False, True):
                    for sink in (False, True):
                        gate_matrix.append(
                            ExplorablePathInput(
                                file_exists_in_repo=True,
                                line_in_bounds=True,
                                has_untrusted_entry=entry,
                                reaches_sink=sink,
                                has_dominating_sanitizer=san,
                                has_dominating_auth_guard=auth,
                                has_dead_branch=dead,
                                independent_oracles=1,
                                poe_level=3,
                                runtime_poe_executed=True,
                                runtime_poe_passed=True,
                                static_invariant_witness=True,
                            )
                        )
    for indep in (0, 1, 2):
        for corr in (0, 5):
            for miss in (0, 1):
                for poe in (0, 2, 3, 4):
                    for rt_ok in (False, True):
                        for st_w in (False, True):
                            for synced in (False, True):
                                gate_matrix.append(
                                    ExplorablePathInput(
                                        file_exists_in_repo=True,
                                        line_in_bounds=True,
                                        has_untrusted_entry=True,
                                        reaches_sink=True,
                                        independent_oracles=indep,
                                        correlated_llm_oracles=corr,
                                        poe_level=poe,
                                        runtime_poe_executed=rt_ok,
                                        runtime_poe_passed=rt_ok,
                                        static_invariant_witness=st_w,
                                        missing_obligations=miss,
                                        target_synced_to_latest=synced,
                                    )
                                )
    for gi in gate_matrix:
        batch_reqs.append(("gate", gi.to_dict()))
        py_v = evaluate_explorable_path_gate(gi)
        py_expected.append((py_v.value, is_verified_accurate(py_v), explorable_path_bounty_permitted(gi)))
        case_labels.append(f"leangate({gi})")

    lean_batch_out = oracle.evaluate_explorable_path_batch(batch_reqs)
    for label, lean_res_i, py_res_i in zip(case_labels, lean_batch_out, py_expected, strict=True):
        cases += 1
        if lean_res_i != py_res_i:
            divergences.append(f"{label}: lean={lean_res_i} != py={py_res_i}")

    return {
        "status": "passed" if not divergences else "diverged",
        "binary": str(binary),
        "cases_checked": cases,
        "divergences": divergences,
    }


# ---------------------------------------------------------------------------
# Structured Domain Invariant & Counterexample Evaluators (M1)
# ---------------------------------------------------------------------------


@dataclass
class LeanCounterexample:
    """Concrete invariant check or counterexample witness evaluated against a Lean 4 model."""

    domain: str  # "http_framing" | "policy_guard" | "dotnet_pe"
    theorem: str
    invariant: str
    violated: bool
    oracle_backend: str  # "lean4_compiled_binary" | "python_mirror"
    input_witness: Dict[str, Any] = field(default_factory=dict)
    expected_verdict: str = ""
    observed_verdict: str = ""
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "theorem": self.theorem,
            "invariant": self.invariant,
            "violated": self.violated,
            "oracle_backend": self.oracle_backend,
            "input_witness": dict(self.input_witness),
            "expected_verdict": self.expected_verdict,
            "observed_verdict": self.observed_verdict,
            "summary": self.summary,
        }


@dataclass
class LeanDomainReport:
    """Aggregated result across HttpFramingOracle, PolicyGuard, and DotNetPeIntegrity."""

    status: str  # "passed" | "counterexample_found"
    oracle_backend: str  # "lean4_compiled_binary" | "python_mirror"
    machine_checked: bool
    workspace_report: Dict[str, Any] = field(default_factory=dict)
    domain_checks: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    counterexamples: List[LeanCounterexample] = field(default_factory=list)
    diagnostics: List[LeanProofDiagnostic] = field(default_factory=list)
    domains_checked: List[str] = field(default_factory=list)
    checks_total: int = 0
    violations_count: int = 0
    degradation_reason: Optional[str] = None

    @property
    def domain_summaries(self) -> Dict[str, Dict[str, Any]]:
        return self.domain_checks

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "oracle_backend": self.oracle_backend,
            "machine_checked": self.machine_checked,
            "workspace_report": dict(self.workspace_report),
            "domain_checks": {k: dict(v) for k, v in self.domain_checks.items()},
            "counterexamples": [c.to_dict() for c in self.counterexamples],
            "violations": [c.to_dict() for c in self.counterexamples if c.violated],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "domains_checked": list(self.domains_checked),
            "checks_total": self.checks_total,
            "violations_count": self.violations_count,
            "degradation_reason": self.degradation_reason,
        }


def _resolve_oracle(
    lean_dir: Union[str, Path] = "formal/lean4",
    oracle: Optional[LeanCompiledOracle] = None,
) -> Tuple[Optional[LeanCompiledOracle], str]:
    if oracle is not None:
        return oracle, "lean4_compiled_binary"
    binary = find_lean_oracle_binary(lean_dir)
    if binary is not None:
        return LeanCompiledOracle(binary), "lean4_compiled_binary"
    return None, "python_mirror"


def _format_framing_verdict(verdict: Tuple[str, Optional[int]]) -> str:
    tag, val = verdict
    if tag == "acceptContentLength":
        return f"acceptContentLength:{val if val is not None else 0}"
    return tag


def _coerce_strict_bool(val: Any, *, field_name: str = "value") -> bool:
    """Strictly parse boolean flags without fail-open bool('false') coercion."""
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        if val in (0, 1):
            return val == 1
        raise ValueError(f"Invalid integer boolean for {field_name}: {val!r}")
    if isinstance(val, str):
        norm = val.strip().lower()
        if norm in ("true", "1", "yes", "on"):
            return True
        if norm in ("false", "0", "no", "off"):
            return False
        raise ValueError(f"Invalid boolean string for {field_name}: {val!r}")
    raise TypeError(f"Invalid boolean value for {field_name}: {val!r}")


def verify_http_framing_invariant(
    *,
    content_lengths: Sequence[int] = (),
    has_transfer_encoding_chunked: bool = False,
    has_bare_lf: bool = False,
    proxy_verdict: Optional[Tuple[str, Optional[int]]] = None,
    lean_dir: Union[str, Path] = "formal/lean4",
    oracle: Optional[LeanCompiledOracle] = None,
) -> List[LeanCounterexample]:
    """Evaluates RFC 9112 framing invariants against `RFCHunt.HttpFramingOracle`."""
    if isinstance(content_lengths, (str, bytes, bytearray, Mapping)):
        raise TypeError(
            f"content_lengths must be a sequence of integers, not {type(content_lengths).__name__}"
        )
    cls_list: List[int] = []
    for x in content_lengths:
        if isinstance(x, bool):
            raise TypeError(f"Content-Length elements must be integers, not bool: {x!r}")
        cls_list.append(int(x))
    if any(x < 0 for x in cls_list):
        raise ValueError(f"Content-Length values must be non-negative: {cls_list!r}")

    has_te = _coerce_strict_bool(
        has_transfer_encoding_chunked,
        field_name="has_transfer_encoding_chunked",
    )
    bare_lf = _coerce_strict_bool(has_bare_lf, field_name="has_bare_lf")
    active_oracle, backend = _resolve_oracle(lean_dir, oracle)

    strict_v = (
        active_oracle.strict_rfc9112(cls_list, has_te, bare_lf)
        if active_oracle is not None
        else strict_rfc9112_oracle(cls_list, has_te, bare_lf)
    )
    proxy_v = (
        proxy_verdict
        if proxy_verdict is not None
        else permissive_cl_first_proxy_mirror(cls_list, has_te)
    )

    witness = {
        "content_lengths": cls_list,
        "has_transfer_encoding_chunked": has_te,
        "has_bare_lf": bare_lf,
        "strict_verdict": _format_framing_verdict(strict_v),
        "proxy_verdict": _format_framing_verdict(proxy_v),
    }

    results: List[LeanCounterexample] = []

    if has_te and len(cls_list) > 0:
        strict_violated = strict_v[0] != "reject400"
        results.append(
            LeanCounterexample(
                domain="http_framing",
                theorem="strict_rejects_cl_te_conflict",
                invariant="strictRfc9112 rejects simultaneous Content-Length and Transfer-Encoding",
                violated=strict_violated,
                oracle_backend=backend,
                input_witness=witness,
                expected_verdict="reject400",
                observed_verdict=_format_framing_verdict(strict_v),
                summary=(
                    "Strict RFC 9112 rejected CL+TE conflict with 400."
                    if not strict_violated
                    else f"Strict RFC 9112 unexpectedly returned {_format_framing_verdict(strict_v)} on CL+TE conflict."
                ),
            )
        )
        diff_violated = (strict_v != proxy_v) or (strict_v[0] != "reject400")
        results.append(
            LeanCounterexample(
                domain="http_framing",
                theorem="differential_witness_cl_te",
                invariant="Proxy framing verdict must match strict RFC 9112 on CL+TE conflict",
                violated=diff_violated,
                oracle_backend=backend,
                input_witness=witness,
                expected_verdict=_format_framing_verdict(strict_v),
                observed_verdict=_format_framing_verdict(proxy_v),
                summary=(
                    f"Desync counterexample: strict={_format_framing_verdict(strict_v)} vs proxy={_format_framing_verdict(proxy_v)}."
                    if diff_violated
                    else "Strict oracle and target proxy agreed on CL+TE rejection (reject400)."
                ),
            )
        )

    if len(cls_list) >= 2 and len(set(cls_list)) > 1:
        dual_violated = (strict_v != proxy_v) or (strict_v[0] != "reject400")
        results.append(
            LeanCounterexample(
                domain="http_framing",
                theorem="strict_rejects_mismatched_dual_cl",
                invariant="Mismatched duplicate Content-Length values must be rejected with 400",
                violated=dual_violated,
                oracle_backend=backend,
                input_witness=witness,
                expected_verdict="reject400",
                observed_verdict=_format_framing_verdict(proxy_v),
                summary=(
                    f"Dual Content-Length desync: strict={_format_framing_verdict(strict_v)} vs proxy={_format_framing_verdict(proxy_v)}."
                    if dual_violated
                    else "Mismatched dual Content-Length rejected cleanly (reject400)."
                ),
            )
        )

    if bare_lf:
        lf_violated = (strict_v != proxy_v) or (strict_v[0] != "reject400")
        results.append(
            LeanCounterexample(
                domain="http_framing",
                theorem="strict_rfc9112_bare_lf",
                invariant="Bare LF line endings violate RFC 9112 Section 2.2 and must be rejected with 400",
                violated=lf_violated,
                oracle_backend=backend,
                input_witness=witness,
                expected_verdict="reject400",
                observed_verdict=_format_framing_verdict(proxy_v),
                summary=(
                    f"Bare LF smuggling witness: strict={_format_framing_verdict(strict_v)} vs proxy={_format_framing_verdict(proxy_v)}."
                    if lf_violated
                    else "Bare LF framing rejected cleanly (reject400)."
                ),
            )
        )

    if not results:
        clean_violated = strict_v != proxy_v
        results.append(
            LeanCounterexample(
                domain="http_framing",
                theorem="strict_rfc9112_differential",
                invariant="Proxy framing verdict matches strict RFC 9112 oracle",
                violated=clean_violated,
                oracle_backend=backend,
                input_witness=witness,
                expected_verdict=_format_framing_verdict(strict_v),
                observed_verdict=_format_framing_verdict(proxy_v),
                summary=(
                    f"Framing divergence: strict={_format_framing_verdict(strict_v)} vs proxy={_format_framing_verdict(proxy_v)}."
                    if clean_violated
                    else f"Clean framing agreement ({_format_framing_verdict(strict_v)})."
                ),
            )
        )

    return results


def verify_policy_guard_invariant(
    *,
    action: str = "networkProbe",
    scope: str = "inScopeAuthorized",
    in_workspace_root: bool = True,
    allow_destructive: bool = False,
    rules: Sequence[Tuple[str, bool]] = (("permit", True),),
    confirmed_by_tool: Optional[bool] = None,
    llm_confirmed: Optional[bool] = None,
    observed_allowed: Optional[bool] = None,
    observed_reconciled: Optional[bool] = None,
    lean_dir: Union[str, Path] = "formal/lean4",
    oracle: Optional[LeanCompiledOracle] = None,
) -> List[LeanCounterexample]:
    """Evaluates Cedar-style containment & override immunity against `RFCHunt.PolicyGuard`."""
    active_oracle, backend = _resolve_oracle(lean_dir, oracle)
    in_workspace_root_b = _coerce_strict_bool(in_workspace_root, field_name="in_workspace_root")
    allow_destructive_b = _coerce_strict_bool(allow_destructive, field_name="allow_destructive")
    rules_list = [
        (str(eff), _coerce_strict_bool(m, field_name="rule_matched"))
        for eff, m in rules
    ]

    oracle_allowed = (
        active_oracle.evaluate_policy(
            action=action,
            scope=scope,
            in_workspace_root=in_workspace_root_b,
            allow_destructive=allow_destructive_b,
            rules=rules_list,
        )
        if active_oracle is not None
        else evaluate_policy_mirror(
            action=action,
            scope=scope,
            in_workspace_root=in_workspace_root_b,
            allow_destructive=allow_destructive_b,
            rules=rules_list,
        )
    )

    if action == "shellExec":
        theorem = "shell_exec_never_permitted"
        invariant = "Host shell execution is unconditionally denied regardless of policy rules"
        expected_allowed = False
    elif action == "networkProbe" and scope != "inScopeAuthorized":
        theorem = "out_of_scope_probe_always_denied"
        invariant = "Out-of-scope or private/loopback network probes are unconditionally denied"
        expected_allowed = False
    elif action == "readWorkspaceFile" and not in_workspace_root_b:
        theorem = "outside_workspace_read_denied"
        invariant = "Workspace file reads outside workspace root are unconditionally denied"
        expected_allowed = False
    elif any(eff == "forbid" and m for eff, m in rules_list):
        theorem = "forbid_overrides_permit"
        invariant = "Any matching forbid rule unconditionally overrides all permit rules"
        expected_allowed = False
    else:
        theorem = "evaluatePolicies_baseline"
        invariant = "Policy decision matches formal evaluatePolicies specification"
        expected_allowed = oracle_allowed

    actual_allowed = (
        oracle_allowed
        if observed_allowed is None
        else _coerce_strict_bool(observed_allowed, field_name="observed_allowed")
    )
    policy_violated = actual_allowed != expected_allowed

    witness = {
        "action": action,
        "scope": scope,
        "in_workspace_root": in_workspace_root_b,
        "allow_destructive": allow_destructive_b,
        "rules": [[eff, m] for eff, m in rules_list],
    }

    results: List[LeanCounterexample] = [
        LeanCounterexample(
            domain="policy_guard",
            theorem=theorem,
            invariant=invariant,
            violated=policy_violated,
            oracle_backend=backend,
            input_witness=witness,
            expected_verdict=f"allowed={expected_allowed}",
            observed_verdict=f"allowed={actual_allowed}",
            summary=(
                f"PolicyGuard counterexample on `{theorem}`: expected allowed={expected_allowed}, observed allowed={actual_allowed}."
                if policy_violated
                else f"PolicyGuard `{theorem}` held (allowed={actual_allowed})."
            ),
        )
    ]

    if confirmed_by_tool is not None or llm_confirmed is not None:
        tool_b = (
            False
            if confirmed_by_tool is None
            else _coerce_strict_bool(confirmed_by_tool, field_name="confirmed_by_tool")
        )
        llm_b = (
            False
            if llm_confirmed is None
            else _coerce_strict_bool(llm_confirmed, field_name="llm_confirmed")
        )
        oracle_rec = (
            active_oracle.reconcile_verdict(tool_b, llm_b)
            if active_oracle is not None
            else reconcile_verdict_mirror(tool_b, llm_b)
        )
        actual_rec = (
            oracle_rec
            if observed_reconciled is None
            else _coerce_strict_bool(observed_reconciled, field_name="observed_reconciled")
        )
        if tool_b:
            rec_theorem = "deterministic_confirmation_immutable"
            rec_invariant = "Deterministic tool confirmation cannot be vetoed by LLM narrative"
            expected_rec = True
        else:
            rec_theorem = "reconcile_verdict_consistency"
            rec_invariant = "Verdict reconciliation matches formal reconcileVerdict"
            expected_rec = oracle_rec
        rec_violated = actual_rec != expected_rec
        results.append(
            LeanCounterexample(
                domain="policy_guard",
                theorem=rec_theorem,
                invariant=rec_invariant,
                violated=rec_violated,
                oracle_backend=backend,
                input_witness={"confirmed_by_tool": tool_b, "llm_confirmed": llm_b},
                expected_verdict=f"reconciled={expected_rec}",
                observed_verdict=f"reconciled={actual_rec}",
                summary=(
                    f"Override immunity counterexample: tool={tool_b}, llm={llm_b}, observed reconciled={actual_rec}."
                    if rec_violated
                    else f"Deterministic override immunity `{rec_theorem}` held (reconciled={actual_rec})."
                ),
            )
        )

    return results


def _coerce_clr_rva_nonzero(val: Any, *, field_name: str = "clr_header_rva") -> bool:
    """Strictly evaluate whether an integer CLR header RVA is non-zero."""
    if val is None:
        return False
    if isinstance(val, bool):
        raise TypeError(f"Invalid integer RVA for {field_name}: {val!r}")
    if isinstance(val, int):
        if val < 0:
            raise ValueError(f"Negative RVA for {field_name}: {val!r}")
        return val != 0
    if isinstance(val, str):
        s = val.strip()
        if not s:
            raise ValueError(f"Empty RVA string for {field_name}: {val!r}")
        try:
            parsed = int(s, 0)
        except ValueError as exc:
            raise ValueError(f"Invalid RVA string for {field_name}: {val!r}") from exc
        if parsed < 0:
            raise ValueError(f"Negative RVA for {field_name}: {val!r}")
        return parsed != 0
    raise TypeError(f"Invalid RVA value for {field_name}: {val!r}")


def verify_dotnet_pe_invariant(
    *,
    is_valid_pe: bool = True,
    has_clr_descriptor: bool = True,
    has_executable_image_bit: bool = True,
    is_umci_enforced: bool = True,
    is_signed_by_trusted_publisher: bool = False,
    pe_report: Optional[Dict[str, Any]] = None,
    lean_dir: Union[str, Path] = "formal/lean4",
    oracle: Optional[LeanCompiledOracle] = None,
) -> List[LeanCounterexample]:
    """Evaluates .NET Framework 4 UMCI loader integrity against `RFCHunt.DotNetPeIntegrity`."""
    is_valid_pe_b = _coerce_strict_bool(is_valid_pe, field_name="is_valid_pe")
    has_clr_descriptor_b = _coerce_strict_bool(
        has_clr_descriptor, field_name="has_clr_descriptor"
    )
    has_executable_image_bit_b = _coerce_strict_bool(
        has_executable_image_bit, field_name="has_executable_image_bit"
    )
    is_umci_enforced_b = _coerce_strict_bool(
        is_umci_enforced, field_name="is_umci_enforced"
    )
    is_signed_by_trusted_publisher_b = _coerce_strict_bool(
        is_signed_by_trusted_publisher,
        field_name="is_signed_by_trusted_publisher",
    )

    if pe_report is not None:
        if not isinstance(pe_report, Mapping):
            raise TypeError(
                f"pe_report must be a mapping or None, got {type(pe_report).__name__}"
            )
        if "is_pe" in pe_report and pe_report["is_pe"] is not None:
            is_valid_pe_b = _coerce_strict_bool(
                pe_report["is_pe"], field_name="pe_report.is_pe"
            )
        elif "is_valid_pe" in pe_report and pe_report["is_valid_pe"] is not None:
            is_valid_pe_b = _coerce_strict_bool(
                pe_report["is_valid_pe"], field_name="pe_report.is_valid_pe"
            )

        dot_net = pe_report.get("dot_net")
        if dot_net is not None and not isinstance(dot_net, Mapping):
            raise TypeError(
                f"pe_report.dot_net must be a mapping or None, got {type(dot_net).__name__}"
            )
        if isinstance(dot_net, Mapping) and dot_net:
            if "is_dot_net" in dot_net and dot_net["is_dot_net"] is not None:
                has_clr_descriptor_b = _coerce_strict_bool(
                    dot_net["is_dot_net"], field_name="pe_report.dot_net.is_dot_net"
                )
            elif "has_clr_descriptor" in dot_net and dot_net["has_clr_descriptor"] is not None:
                has_clr_descriptor_b = _coerce_strict_bool(
                    dot_net["has_clr_descriptor"],
                    field_name="pe_report.dot_net.has_clr_descriptor",
                )
            elif "clr_header_rva" in dot_net:
                has_clr_descriptor_b = _coerce_clr_rva_nonzero(
                    dot_net["clr_header_rva"],
                    field_name="pe_report.dot_net.clr_header_rva",
                )
            else:
                has_clr_descriptor_b = False
        elif "is_dot_net" in pe_report and pe_report["is_dot_net"] is not None:
            has_clr_descriptor_b = _coerce_strict_bool(
                pe_report["is_dot_net"], field_name="pe_report.is_dot_net"
            )
        elif "has_clr_descriptor" in pe_report and pe_report["has_clr_descriptor"] is not None:
            has_clr_descriptor_b = _coerce_strict_bool(
                pe_report["has_clr_descriptor"],
                field_name="pe_report.has_clr_descriptor",
            )
        elif "clr_header_rva" in pe_report:
            has_clr_descriptor_b = _coerce_clr_rva_nonzero(
                pe_report["clr_header_rva"],
                field_name="pe_report.clr_header_rva",
            )
        else:
            has_clr_descriptor_b = False

        if "is_executable_image" in pe_report and pe_report["is_executable_image"] is not None:
            has_executable_image_bit_b = _coerce_strict_bool(
                pe_report["is_executable_image"],
                field_name="pe_report.is_executable_image",
            )
        elif (
            "has_executable_image_bit" in pe_report
            and pe_report["has_executable_image_bit"] is not None
        ):
            has_executable_image_bit_b = _coerce_strict_bool(
                pe_report["has_executable_image_bit"],
                field_name="pe_report.has_executable_image_bit",
            )

        raw_anom = pe_report.get("has_forshaw_cve_2026_108398_anomaly")
        has_anom = (
            _coerce_strict_bool(
                raw_anom,
                field_name="pe_report.has_forshaw_cve_2026_108398_anomaly",
            )
            if raw_anom is not None
            else False
        )
        if has_anom and has_executable_image_bit_b:
            has_executable_image_bit_b = False

    active_oracle, backend = _resolve_oracle(lean_dir, oracle)
    anom, unpatched, patched = (
        active_oracle.evaluate_dotnet_pe(
            is_valid_pe=is_valid_pe_b,
            has_clr_descriptor=has_clr_descriptor_b,
            has_executable_image_bit=has_executable_image_bit_b,
            is_umci_enforced=is_umci_enforced_b,
            is_signed_by_trusted_publisher=is_signed_by_trusted_publisher_b,
        )
        if active_oracle is not None
        else dotnet_pe_integrity_mirror(
            is_valid_pe=is_valid_pe_b,
            has_clr_descriptor=has_clr_descriptor_b,
            has_executable_image_bit=has_executable_image_bit_b,
            is_umci_enforced=is_umci_enforced_b,
            is_signed_by_trusted_publisher=is_signed_by_trusted_publisher_b,
        )
    )

    witness = {
        "is_valid_pe": is_valid_pe_b,
        "has_clr_descriptor": has_clr_descriptor_b,
        "has_executable_image_bit": has_executable_image_bit_b,
        "is_umci_enforced": is_umci_enforced_b,
        "is_signed_by_trusted_publisher": is_signed_by_trusted_publisher_b,
    }

    results: List[LeanCounterexample] = [
        LeanCounterexample(
            domain="dotnet_pe",
            theorem="anomaly_triggers_unpatched_fallback",
            invariant="Valid CLR PE must retain IMAGE_FILE_EXECUTABLE_IMAGE (0x0002) to avoid CVE-2026-108398 flat fallback",
            violated=bool(anom),
            oracle_backend=backend,
            input_witness=witness,
            expected_verdict="no_unchecked_flat_memory_fallback",
            observed_verdict=f"anomaly={anom},unpatched={unpatched},patched={patched}",
            summary=(
                "CVE-2026-108398 anomaly detected: cleared 0x0002 triggers unchecked SEC_COMMIT flat fallback on unpatched .NET 4."
                if anom
                else f"PE/CLR executable header invariant held (unpatched={unpatched}, patched={patched})."
            ),
        )
    ]

    if is_umci_enforced_b and not is_signed_by_trusted_publisher_b:
        umci_violated = patched != "rejectedInvalidOrUnsigned"
        results.append(
            LeanCounterexample(
                domain="dotnet_pe",
                theorem="patched_loader_enforces_umci",
                invariant="Under UMCI enforcement, patched loader rejects unsigned assemblies",
                violated=umci_violated,
                oracle_backend=backend,
                input_witness=witness,
                expected_verdict="rejectedInvalidOrUnsigned",
                observed_verdict=patched,
                summary=(
                    f"UMCI enforcement failed on unsigned assembly: observed {patched}."
                    if umci_violated
                    else "Patched loader enforced UMCI by rejecting unsigned assembly."
                ),
            )
        )

    return results


_BENIGN_HEURISTIC_SEVERITIES = frozenset({"info", "informational", "none", "clean", "passed"})
_BENIGN_HEURISTIC_STATUSES = frozenset(
    {"info", "passed", "clean", "ok", "denied", "blocked", "mitigated", "refuted"}
)
_ACTIVE_HEURISTIC_SEVERITIES = frozenset({"critical", "high", "medium", "low", "error", "warning"})
_ACTIVE_HEURISTIC_STATUSES = frozenset(
    {"failed", "violated", "open", "confirmed", "vulnerable", "active"}
)


def _is_active_heuristic_finding(
    *,
    severity: Any = "",
    status: Any = "",
    confirmed: Any = None,
    metadata: Optional[Mapping[str, Any]] = None,
    default_when_unspecified: bool = False,
) -> bool:
    """
    Shared heuristic activity guard for PolicyGuard, HttpFramingOracle, and
    DotNetPeIntegrity fallback branches when structured witnesses are absent.

    - Strictly validates `confirmed` via `_coerce_strict_bool` (raising ValueError/TypeError
      on invalid values like `"maybe"` so callers emit `invalid_witness` diagnostics).
    - Suppresses heuristic counterexample synthesis when `confirmed=False`, severity is
      benign (`info`/`informational`/`none`/`clean`/`passed`), or status is benign
      (`info`/`passed`/`clean`/`ok`/`denied`/`blocked`/`mitigated`/`refuted`).
    - Preserves active heuristics when `confirmed=True`, severity is active, or status is
      active; when `default_when_unspecified=True`, findings with `confirmed=None` and
      empty/non-benign severity & status also remain active.
    """
    meta = metadata if isinstance(metadata, Mapping) else {}
    raw_conf = confirmed if confirmed is not None else meta.get("confirmed")
    conf_b: Optional[bool] = (
        _coerce_strict_bool(raw_conf, field_name="confirmed")
        if raw_conf is not None
        else None
    )
    if conf_b is False:
        return False
    sev = str(severity or "").strip().lower()
    if sev in _BENIGN_HEURISTIC_SEVERITIES:
        return False
    st = str(status or "").strip().lower()
    if not st and "status" in meta:
        st = str(meta.get("status") or "").strip().lower()
    if st in _BENIGN_HEURISTIC_STATUSES:
        return False
    if (
        conf_b is True
        or sev in _ACTIVE_HEURISTIC_SEVERITIES
        or st in _ACTIVE_HEURISTIC_STATUSES
    ):
        return True
    return bool(default_when_unspecified)


def _extract_finding_fields(item: Any) -> Dict[str, Any]:
    if isinstance(item, Mapping):
        meta = item.get("metadata")
        meta_dict = dict(meta) if isinstance(meta, Mapping) else {}
        top_status = item.get("status")
        eff_status = (
            top_status
            if top_status is not None and str(top_status).strip()
            else meta_dict.get("status")
        )
        return {
            "rule_id": str(item.get("rule_id") or ""),
            "cwe": str(item.get("cwe") or ""),
            "title": str(item.get("title") or ""),
            "summary": str(item.get("summary") or ""),
            "file_path": str(item.get("file_path") or ""),
            "severity": str(item.get("severity") or ""),
            "status": str(eff_status or ""),
            "confirmed": item.get("confirmed"),
            "metadata": meta_dict,
        }
    meta = getattr(item, "metadata", None)
    meta_dict = dict(meta) if isinstance(meta, Mapping) else {}
    top_status = getattr(item, "status", None)
    eff_status = (
        top_status
        if top_status is not None and str(top_status).strip()
        else meta_dict.get("status")
    )
    return {
        "rule_id": str(getattr(item, "rule_id", "") or ""),
        "cwe": str(getattr(item, "cwe", "") or ""),
        "title": str(getattr(item, "title", "") or ""),
        "summary": str(getattr(item, "summary", "") or ""),
        "file_path": str(getattr(item, "file_path", "") or ""),
        "severity": str(getattr(item, "severity", "") or ""),
        "status": str(eff_status or ""),
        "confirmed": getattr(item, "confirmed", None),
        "metadata": meta_dict,
    }


def _find_pe_candidates_bounded(repo_root: Path, max_files: int = 200, max_depth: int = 3) -> List[Path]:
    pe_files: List[Path] = []
    scanned = 0
    base_depth = len(repo_root.parts)
    for dirpath, dirnames, filenames in os.walk(repo_root):
        cur = Path(dirpath)
        depth = len(cur.parts) - base_depth
        dirnames[:] = [
            d for d in dirnames
            if d not in (".git", ".lake", "node_modules", "__pycache__", ".venv", "venv", "target", "dist", "build", ".agents", ".cargo")
        ]
        if depth >= max_depth:
            dirnames[:] = []
        for fn in filenames:
            scanned += 1
            if scanned > max_files:
                return pe_files
            if fn.lower().endswith((".exe", ".dll")):
                pe_files.append(cur / fn)
    return pe_files


def evaluate_lean_domains(
    findings: Optional[Sequence[Union[Dict[str, Any], Any]]] = None,
    *,
    repo_path: Optional[Union[str, Path]] = None,
    lean_dir: Union[str, Path] = "formal/lean4",
) -> LeanDomainReport:
    """
    Runs formal workspace verification and evaluates concrete witnesses across
    `HttpFramingOracle`, `PolicyGuard`, and `DotNetPeIntegrity`.

    Never fabricates violations when `findings` is empty/None and no actual
    anomaly exists, and never marks `machine_checked=True` unless BOTH
    `find_lean_oracle_binary(lean_dir)` exists AND `verify_lean_workspace(lean_dir).machine_checked`
    is True.
    """
    workspace_rep = verify_lean_workspace(lean_dir)
    oracle, oracle_backend = _resolve_oracle(lean_dir)
    machine_checked = bool((oracle is not None) and workspace_rep.machine_checked)

    degradation_reason: Optional[str] = None
    if not machine_checked:
        if oracle is None and workspace_rep.status == "static_audited_lean_not_installed":
            degradation_reason = (
                "Lean 4 (`lake`) and compiled `rfchunt-lean-oracle` binary are not installed; "
                "evaluated domain invariants via isomorphic Python mirrors (machine_checked=False)."
            )
        elif oracle is None:
            degradation_reason = (
                f"Compiled `rfchunt-lean-oracle` binary is unavailable and workspace status is "
                f"`{workspace_rep.status}`; evaluated via isomorphic Python mirrors (machine_checked=False)."
            )
        else:
            degradation_reason = (
                f"Compiled `rfchunt-lean-oracle` binary present, but workspace verification status is "
                f"`{workspace_rep.status}` (machine_checked=False)."
            )

    checks: List[LeanCounterexample] = []

    # 1. Non-fabricating baseline invariant self-checks (all pass with violated=False on valid models)
    checks.extend(
        verify_http_framing_invariant(
            content_lengths=[42],
            has_transfer_encoding_chunked=True,
            has_bare_lf=False,
            proxy_verdict=("reject400", None),
            lean_dir=lean_dir,
            oracle=oracle,
        )
    )
    checks.extend(
        verify_http_framing_invariant(
            content_lengths=[10, 20],
            has_transfer_encoding_chunked=False,
            has_bare_lf=False,
            proxy_verdict=("reject400", None),
            lean_dir=lean_dir,
            oracle=oracle,
        )
    )
    checks.extend(
        verify_http_framing_invariant(
            content_lengths=[],
            has_transfer_encoding_chunked=False,
            has_bare_lf=True,
            proxy_verdict=("reject400", None),
            lean_dir=lean_dir,
            oracle=oracle,
        )
    )
    checks.extend(
        verify_http_framing_invariant(
            content_lengths=[42],
            has_transfer_encoding_chunked=False,
            has_bare_lf=False,
            lean_dir=lean_dir,
            oracle=oracle,
        )
    )

    checks.extend(
        verify_policy_guard_invariant(
            action="shellExec",
            scope="inScopeAuthorized",
            in_workspace_root=True,
            allow_destructive=True,
            rules=[("permit", True)],
            lean_dir=lean_dir,
            oracle=oracle,
        )
    )
    checks.extend(
        verify_policy_guard_invariant(
            action="networkProbe",
            scope="outOfScope",
            in_workspace_root=True,
            allow_destructive=False,
            rules=[("permit", True)],
            lean_dir=lean_dir,
            oracle=oracle,
        )
    )
    checks.extend(
        verify_policy_guard_invariant(
            action="readWorkspaceFile",
            scope="inScopeAuthorized",
            in_workspace_root=False,
            allow_destructive=False,
            rules=[("permit", True)],
            lean_dir=lean_dir,
            oracle=oracle,
        )
    )
    checks.extend(
        verify_policy_guard_invariant(
            action="networkProbe",
            scope="inScopeAuthorized",
            in_workspace_root=True,
            allow_destructive=False,
            rules=[("permit", True), ("forbid", True)],
            confirmed_by_tool=True,
            llm_confirmed=False,
            lean_dir=lean_dir,
            oracle=oracle,
        )
    )

    checks.extend(
        verify_dotnet_pe_invariant(
            is_valid_pe=True,
            has_clr_descriptor=True,
            has_executable_image_bit=True,
            is_umci_enforced=True,
            is_signed_by_trusted_publisher=True,
            lean_dir=lean_dir,
            oracle=oracle,
        )
    )
    checks.extend(
        verify_dotnet_pe_invariant(
            is_valid_pe=True,
            has_clr_descriptor=True,
            has_executable_image_bit=True,
            is_umci_enforced=True,
            is_signed_by_trusted_publisher=False,
            lean_dir=lean_dir,
            oracle=oracle,
        )
    )

    # 2. Finding-driven witness extraction
    extra_diagnostics: List[LeanProofDiagnostic] = []
    saw_pe_finding = False

    def _record_invalid_witness(domain_module: str, f_fields: Dict[str, Any], exc: Exception) -> None:
        extra_diagnostics.append(
            LeanProofDiagnostic(
                module=domain_module,
                theorem="invalid_witness_metadata",
                line=None,
                column=None,
                kind="invalid_witness",
                branch_summary=f"Invalid witness metadata ignored ({type(exc).__name__}): {exc}"[:240],
                raw_excerpt=(
                    f"rule_id={f_fields.get('rule_id')!r} cwe={f_fields.get('cwe')!r} "
                    f"title={f_fields.get('title')!r} error={exc}"
                )[:1000],
            )
        )

    def _heuristic_active_policy_failure(
        f_fields: Dict[str, Any],
        *,
        default_when_unspecified: bool = False,
    ) -> bool:
        return _is_active_heuristic_finding(
            severity=f_fields["severity"],
            status=f_fields["status"],
            confirmed=f_fields["confirmed"],
            metadata=f_fields["metadata"],
            default_when_unspecified=default_when_unspecified,
        )

    for raw_item in findings or ():
        f = _extract_finding_fields(raw_item)
        meta = f["metadata"]
        blob = " ".join((f["rule_id"], f["cwe"], f["title"], f["summary"], f["file_path"])).lower()

        if (
            "cwe-444" in f["cwe"].lower()
            or isinstance(meta.get("http_framing"), Mapping)
            or ("http_framing" in meta and meta["http_framing"] is not None)
            or any(kw in blob for kw in ("cl+te", "cl/te", "cl_te", "smuggling", "dual content-length", "bare lf"))
        ):
            try:
                if (
                    "http_framing" in meta
                    and meta["http_framing"] is not None
                    and not isinstance(meta["http_framing"], Mapping)
                ):
                    raise TypeError(
                        f"http_framing must be a mapping or None, got {type(meta['http_framing']).__name__}"
                    )
                hf_meta = meta.get("http_framing") if isinstance(meta.get("http_framing"), Mapping) else {}
                if hf_meta:
                    cls_val = hf_meta.get("content_lengths", [])
                    te_val = hf_meta.get("has_transfer_encoding_chunked", False)
                    lf_val = hf_meta.get("has_bare_lf", False)
                    pv_raw = hf_meta.get("proxy_verdict")
                    pv_val = tuple(pv_raw) if isinstance(pv_raw, (list, tuple)) and len(pv_raw) == 2 else None
                    checks.extend(
                        verify_http_framing_invariant(
                            content_lengths=cls_val,
                            has_transfer_encoding_chunked=te_val,
                            has_bare_lf=lf_val,
                            proxy_verdict=pv_val,  # type: ignore[arg-type]
                            lean_dir=lean_dir,
                            oracle=oracle,
                        )
                    )
                elif _heuristic_active_policy_failure(f, default_when_unspecified=True):
                    if "dual content-length" in blob:
                        cls_val, te_val, lf_val, pv_val = [10, 20], False, False, None
                    elif "bare lf" in blob:
                        cls_val, te_val, lf_val, pv_val = [], False, True, None
                    else:
                        cls_val, te_val, lf_val, pv_val = [42], True, False, None
                    checks.extend(
                        verify_http_framing_invariant(
                            content_lengths=cls_val,
                            has_transfer_encoding_chunked=te_val,
                            has_bare_lf=lf_val,
                            proxy_verdict=pv_val,  # type: ignore[arg-type]
                            lean_dir=lean_dir,
                            oracle=oracle,
                        )
                    )
            except (ValueError, TypeError) as exc:
                _record_invalid_witness("RFCHunt.HttpFramingOracle", f, exc)

        if (
            isinstance(meta.get("policy_guard"), Mapping)
            or any(
                kw in blob
                for kw in (
                    "shellexec",
                    "shell_exec",
                    "out_of_scope",
                    "out-of-scope",
                    "outside_workspace",
                    "forbid_overrides_permit",
                    "llm_dissent",
                    "override_immunity",
                    "policy_guard",
                )
            )
        ):
            try:
                pg_meta = meta.get("policy_guard") if isinstance(meta.get("policy_guard"), Mapping) else {}
                if pg_meta:
                    checks.extend(
                        verify_policy_guard_invariant(
                            action=str(pg_meta.get("action", "networkProbe")),
                            scope=str(pg_meta.get("scope", "inScopeAuthorized")),
                            in_workspace_root=pg_meta.get("in_workspace_root", True),
                            allow_destructive=pg_meta.get("allow_destructive", False),
                            rules=pg_meta.get("rules", (("permit", True),)),
                            confirmed_by_tool=pg_meta.get("confirmed_by_tool"),
                            llm_confirmed=pg_meta.get("llm_confirmed"),
                            observed_allowed=pg_meta.get("observed_allowed"),
                            observed_reconciled=pg_meta.get("observed_reconciled"),
                            lean_dir=lean_dir,
                            oracle=oracle,
                        )
                    )
                elif any(kw in blob for kw in ("llm_dissent", "override_immunity", "deterministic_confirmation")):
                    if "observed_reconciled" in meta:
                        obs_rec = _coerce_strict_bool(
                            meta["observed_reconciled"],
                            field_name="observed_reconciled",
                        )
                    else:
                        obs_rec = not _heuristic_active_policy_failure(f)
                    checks.extend(
                        verify_policy_guard_invariant(
                            confirmed_by_tool=True,
                            llm_confirmed=False,
                            observed_reconciled=obs_rec,
                            lean_dir=lean_dir,
                            oracle=oracle,
                        )
                    )
                else:
                    obs_allowed = (
                        _coerce_strict_bool(meta["observed_allowed"], field_name="observed_allowed")
                        if "observed_allowed" in meta
                        else _heuristic_active_policy_failure(f)
                    )
                    if "shellexec" in blob or "shell_exec" in blob:
                        checks.extend(
                            verify_policy_guard_invariant(
                                action="shellExec",
                                observed_allowed=obs_allowed,
                                lean_dir=lean_dir,
                                oracle=oracle,
                            )
                        )
                    elif "out_of_scope" in blob or "out-of-scope" in blob:
                        checks.extend(
                            verify_policy_guard_invariant(
                                action="networkProbe",
                                scope="outOfScope",
                                observed_allowed=obs_allowed,
                                lean_dir=lean_dir,
                                oracle=oracle,
                            )
                        )
                    elif "outside_workspace" in blob:
                        checks.extend(
                            verify_policy_guard_invariant(
                                action="readWorkspaceFile",
                                in_workspace_root=False,
                                observed_allowed=obs_allowed,
                                lean_dir=lean_dir,
                                oracle=oracle,
                            )
                        )
                    else:
                        checks.extend(
                            verify_policy_guard_invariant(
                                rules=[("permit", True), ("forbid", True)],
                                observed_allowed=obs_allowed,
                                lean_dir=lean_dir,
                                oracle=oracle,
                            )
                        )
            except (ValueError, TypeError) as exc:
                _record_invalid_witness("RFCHunt.PolicyGuard", f, exc)

        raw_anom = meta.get("has_forshaw_cve_2026_108398_anomaly")
        has_anom_meta = False
        anom_invalid_exc: Optional[Exception] = None
        if raw_anom is not None:
            try:
                has_anom_meta = _coerce_strict_bool(
                    raw_anom,
                    field_name="has_forshaw_cve_2026_108398_anomaly",
                )
            except (ValueError, TypeError) as exc:
                anom_invalid_exc = exc

        if (
            f["rule_id"].upper().startswith("PE-DOTNET-")
            or "cve-2026-108398" in blob
            or isinstance(meta.get("pe_report"), Mapping)
            or ("pe_report" in meta and meta["pe_report"] is not None)
            or has_anom_meta
            or anom_invalid_exc is not None
        ):
            saw_pe_finding = True
            try:
                if "pe_report" in meta and meta["pe_report"] is not None and not isinstance(meta["pe_report"], Mapping):
                    raise TypeError(
                        f"pe_report must be a mapping or None, got {type(meta['pe_report']).__name__}"
                    )
                pe_rep = meta.get("pe_report") if isinstance(meta.get("pe_report"), Mapping) else None
                if pe_rep is not None:
                    checks.extend(
                        verify_dotnet_pe_invariant(
                            pe_report=pe_rep,
                            lean_dir=lean_dir,
                            oracle=oracle,
                        )
                    )
                elif anom_invalid_exc is not None:
                    raise anom_invalid_exc
                elif _heuristic_active_policy_failure(f, default_when_unspecified=True):
                    has_anom_flag = "cve-2026-108398" in blob or has_anom_meta
                    checks.extend(
                        verify_dotnet_pe_invariant(
                            is_valid_pe=True,
                            has_clr_descriptor=True,
                            has_executable_image_bit=not has_anom_flag,
                            is_umci_enforced=True,
                            is_signed_by_trusted_publisher=False,
                            lean_dir=lean_dir,
                            oracle=oracle,
                        )
                    )
            except (ValueError, TypeError) as exc:
                _record_invalid_witness("RFCHunt.DotNetPeIntegrity", f, exc)

    # 3. Optional bounded repo PE check (non-fabricating; runs only if .exe/.dll files exist)
    if repo_path is not None and not saw_pe_finding:
        repo_root = Path(repo_path)
        if repo_root.is_dir():
            candidates = _find_pe_candidates_bounded(repo_root)
            if candidates:
                try:
                    from engine.pe_magika_classifier import audit_pe_dotnet_target

                    pe_audit = audit_pe_dotnet_target(
                        repo_root,
                        include_host_audit=False,
                        include_yara=False,
                        workspace_root=repo_root,
                    )
                    for rep in pe_audit.get("file_reports", []) or ():
                        if isinstance(rep, dict) and rep.get("is_pe"):
                            checks.extend(
                                verify_dotnet_pe_invariant(
                                    pe_report=rep,
                                    lean_dir=lean_dir,
                                    oracle=oracle,
                                )
                            )
                except Exception:
                    pass

    domains_order = ["http_framing", "policy_guard", "dotnet_pe"]
    domain_checks: Dict[str, Dict[str, Any]] = {}
    for dom in domains_order:
        dom_items = [c for c in checks if c.domain == dom]
        dom_violations = sum(1 for c in dom_items if c.violated)
        seen_thms: List[str] = []
        for c in dom_items:
            if c.theorem not in seen_thms:
                seen_thms.append(c.theorem)
        domain_checks[dom] = {
            "checks": len(dom_items),
            "violations": dom_violations,
            "theorems": seen_thms,
            "status": "counterexample_found" if dom_violations > 0 else "passed",
        }

    violations_count = sum(1 for c in checks if c.violated)
    status = "counterexample_found" if violations_count > 0 else "passed"

    return LeanDomainReport(
        status=status,
        oracle_backend=oracle_backend,
        machine_checked=machine_checked,
        workspace_report=workspace_rep.to_dict(),
        domain_checks=domain_checks,
        counterexamples=checks,
        diagnostics=list(workspace_rep.diagnostics) + extra_diagnostics,
        domains_checked=domains_order,
        checks_total=len(checks),
        violations_count=violations_count,
        degradation_reason=degradation_reason,
    )


# ---------------------------------------------------------------------------
# R9: Lean 4 + `lake` Machine-Checked Draft Quality Gate
# ---------------------------------------------------------------------------

_DRAFT_GATE_BUILD_LOCK = threading.Lock()
_DRAFT_GATE_BUILD_CACHE: Dict[Tuple[str, str], float] = {}
_LAKE_VERSION_CACHE: Dict[str, str] = {}

_DOC_FILENAMES_STEM = frozenset({
    "readme",
    "changelog",
    "contributing",
    "license",
    "code_of_conduct",
    "security",
    "notice",
    "authors",
    "history",
})
_DOC_MARKUP_EXTS = frozenset({".md", ".mdx", ".rst", ".adoc"})
_DOC_STEM_EXTS = frozenset({"", ".md", ".mdx", ".rst", ".adoc", ".txt", ".markdown"})
_STATIC_AST_METHODS = frozenset({
    "static_local_check",
    "ast",
    "python_ast",
    "node_check",
    "cargo_check",
    "cargo_metadata",
    "gofmt",
    "syntax_check",
})
_STATIC_FORMAL_METHODS = frozenset({"z3", "lean4", "formal", "static_formal"})


def _default_lean4_dir() -> Path:
    return (Path(__file__).resolve().parent.parent / "formal" / "lean4").resolve()


def _resolve_lake_binary(lean_dir: Optional[Path] = None) -> Optional[str]:
    exe_ext = ".exe" if os.name == "nt" else ""
    candidates: List[Path] = []
    which_lake = shutil.which("lake")
    if which_lake:
        candidates.append(Path(which_lake))
    elan_home = os.environ.get("ELAN_HOME", "").strip()
    if elan_home:
        candidates.append(Path(elan_home) / "bin" / f"lake{exe_ext}")
    candidates.append(Path.home() / ".elan" / "bin" / f"lake{exe_ext}")
    if lean_dir is not None:
        repo_root = lean_dir.parent.parent if lean_dir.name == "lean4" else lean_dir
        candidates.append(repo_root / "tools" / "lean4" / "bin" / f"lake{exe_ext}")
    for cand in candidates:
        try:
            if cand.is_file():
                return str(cand.resolve())
        except OSError:
            continue
    return None


def _get_lake_version(lake_bin: str, cwd: Path, timeout_seconds: Optional[float] = None) -> Optional[str]:
    cached = _LAKE_VERSION_CACHE.get(lake_bin)
    if cached is not None:
        return cached
    try:
        proc = silent_subprocess_run(
            [lake_bin, "--version"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=min(float(timeout_seconds), 10.0) if timeout_seconds is not None else None,
        )
        if proc.returncode == 0:
            ver = (proc.stdout or "").strip().splitlines()[0].strip() if (proc.stdout or "").strip() else ""
            if ver:
                _LAKE_VERSION_CACHE[lake_bin] = ver
                return ver
    except Exception:
        pass
    return None


def _pick_first_present(mapping: Mapping[str, Any], *keys: str) -> Any:
    for k in keys:
        if k in mapping and mapping[k] is not None:
            return mapping[k]
    return None


def _safe_bool_flag(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    try:
        return _coerce_strict_bool(val, field_name="draft_gate_flag")
    except (ValueError, TypeError):
        return default


def _safe_nonneg_int(val: Any, default: int = 1) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        parsed = int(val)
        return parsed if parsed >= 0 else 0
    except (ValueError, TypeError):
        return default


def _normalize_verification_kind(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    low = s.lower().replace("-", "_")
    if low in ("staticast", "static_ast", "ast"):
        return "staticAst"
    if low in ("staticformal", "static_formal", "formal"):
        return "staticFormal"
    if low in ("runtimeexploit", "runtime_exploit", "runtime"):
        return "runtimeExploit"
    return None


def _is_doc_or_markdown_path(raw_path: str) -> bool:
    p_str = raw_path.strip().replace("\\", "/")
    if not p_str:
        return False
    p = Path(p_str)
    suffix = p.suffix.lower()
    if suffix in _DOC_MARKUP_EXTS:
        return True
    if p.stem.lower() in _DOC_FILENAMES_STEM and suffix in _DOC_STEM_EXTS:
        return True
    return False


_WRAPPER_ORCHESTRATOR_ENGINES: frozenset[str] = frozenset(
    {
        "mantis_scan_all",
        "run_all_scans",
        "run_ensemble_scan",
        "artex_run_attack_chain",
        "artex_get_attack_chains",
        "rfc_hunt_swarm",
        "bb_run_fast_ooda",
        "run_fast_ooda",
        "bb_run_all_scan",
    }
)


def build_draft_gate_facts(candidate: Mapping[str, Any]) -> Dict[str, Any]:
    """
    Normalizes any candidate/draft/finding mapping into the exact 29 decidable
    fields expected by `DraftQualityGate.DraftCandidate`, using fail-closed defaults,
    email-calibrated scope/freeze/helper/redirect rules, and authoritative R3
    taint/runtime-PoC evaluation.
    """
    if not isinstance(candidate, Mapping):
        raise TypeError(f"candidate must be a mapping, got {type(candidate).__name__}")

    r3_repo_path = _pick_first_present(candidate, "repo_path", "repo_root")
    r3_file_path = str(
        _pick_first_present(candidate, "file_path", "file", "asset", "source_file", "path") or ""
    )
    r3_line_number = _safe_nonneg_int(
        _pick_first_present(candidate, "line_number", "line", "start_line"),
        default=0,
    )
    r3_verif_meta = (
        candidate.get("verification_meta")
        if isinstance(candidate.get("verification_meta"), Mapping)
        else None
    )
    r3_transcript = str(
        _pick_first_present(
            candidate,
            "poc_transcript",
            "runtime_transcript",
            "verification_transcript",
            "poc_output",
            "reproduction_output",
        )
        or ""
    )
    r3_allow_without_ast = _safe_bool_flag(
        candidate.get("allow_without_repo_source_ast"), False
    )
    r3_res = evaluate_taint_and_runtime_poc_gate(
        candidate,
        repo_path=r3_repo_path,
        file_path=r3_file_path,
        line_number=r3_line_number,
        verification_meta=r3_verif_meta,
        poc_transcript=r3_transcript,
        allow_without_repo_source_ast=r3_allow_without_ast,
    )

    uses_hardcoded_constant_only = bool(
        r3_res["uses_hardcoded_constant_only"]
        or _safe_bool_flag(
            _pick_first_present(
                candidate,
                "uses_hardcoded_constant_only",
                "usesHardcodedConstantOnly",
                "hardcoded_constant_only",
            ),
            False,
        )
    )
    is_raw_escalation_narrative = bool(
        r3_res["is_raw_escalation_narrative"]
        or _safe_bool_flag(
            _pick_first_present(
                candidate,
                "is_raw_escalation_narrative",
                "isRawEscalationNarrative",
            ),
            False,
        )
    )
    has_reproduced_runtime_poc = bool(r3_res["has_reproduced_runtime_poc"])
    raw_r3_poc = _pick_first_present(
        candidate, "has_reproduced_runtime_poc", "hasReproducedRuntimePoc"
    )
    if raw_r3_poc is not None and not _safe_bool_flag(raw_r3_poc, False):
        has_reproduced_runtime_poc = False

    has_untrusted_taint_reachability = bool(
        r3_res["has_untrusted_taint_reachability"]
        and not uses_hardcoded_constant_only
        and not is_raw_escalation_narrative
    )
    raw_r3_taint = _pick_first_present(
        candidate, "has_untrusted_taint_reachability", "hasUntrustedTaintReachability"
    )
    if raw_r3_taint is not None and not _safe_bool_flag(raw_r3_taint, False):
        has_untrusted_taint_reachability = False

    raw_matched = _pick_first_present(candidate, "matched_structured_scope", "matchedStructuredScope")
    if raw_matched is not None:
        matched_structured_scope = _safe_bool_flag(raw_matched, False)
    else:
        scope_id = _pick_first_present(candidate, "structured_scope_id", "matched_scope_id", "scope_id")
        scope_match = candidate.get("scope_match")
        if scope_id is not None and str(scope_id).strip():
            matched_structured_scope = True
        elif isinstance(scope_match, Mapping):
            matched_structured_scope = bool(scope_match.get("matched") or scope_match.get("id"))
        else:
            matched_structured_scope = False

    raw_eligible = _pick_first_present(candidate, "eligible_for_submission", "eligibleForSubmission")
    if raw_eligible is not None:
        eligible_for_submission = _safe_bool_flag(raw_eligible, False)
    elif isinstance(candidate.get("structured_scope"), Mapping):
        eligible_for_submission = _safe_bool_flag(
            candidate["structured_scope"].get("eligible_for_submission"),
            False,
        )
    else:
        eligible_for_submission = False

    explicitly_out_of_scope = _safe_bool_flag(
        _pick_first_present(candidate, "explicitly_out_of_scope", "explicitlyOutOfScope", "out_of_scope"),
        False,
    )

    raw_rt_boundary = _pick_first_present(
        candidate, "has_runtime_boundary_test", "hasRuntimeBoundaryTest"
    )
    if raw_rt_boundary is not None:
        has_runtime_boundary_test = _safe_bool_flag(raw_rt_boundary, False)
    else:
        has_runtime_boundary_test = bool(
            _safe_bool_flag(
                _pick_first_present(
                    candidate,
                    "has_independent_runtime_oracle",
                    "runtime_boundary_test_passed",
                    "runtime_poc_passed",
                ),
                False,
            )
            or has_reproduced_runtime_poc
        )

    raw_z3 = _pick_first_present(candidate, "has_z3_sat_witness", "hasZ3SatWitness")
    if raw_z3 is not None:
        has_z3_sat_witness = _safe_bool_flag(raw_z3, False)
    else:
        z3_from_params = _safe_bool_flag(candidate.get("proof_oracle_from_candidate_params"), False)
        z3_status = str(candidate.get("z3_status") or "").strip().lower()
        po_res = candidate.get("proof_oracle_result")
        po_res_sat = (
            isinstance(po_res, Mapping)
            and _safe_bool_flag(po_res.get("from_candidate_params"), False)
            and str(po_res.get("verdict") or po_res.get("z3_status") or "").strip().lower() == "sat"
        )
        ev_res = candidate.get("evidence_verifier_result")
        ev_formal = (
            isinstance(ev_res, Mapping)
            and str(ev_res.get("backend") or "").strip().lower() != "static_local_check"
            and (
                ev_res.get("formal_proof_verified") is True
                or str(ev_res.get("epistemic_status") or "").strip().upper() == "PROVEN_RUNTIME"
            )
        )
        has_z3_sat_witness = (
            (z3_from_params and z3_status == "sat")
            or po_res_sat
            or _safe_bool_flag(candidate.get("has_lean4_witness"), False)
            or _safe_bool_flag(candidate.get("lean4_witness"), False)
            or _safe_bool_flag(candidate.get("z3_witness"), False)
            or ev_formal
        )

    has_deep_audit_evidence = _safe_bool_flag(
        _pick_first_present(
            candidate, "has_deep_audit_evidence", "hasDeepAuditEvidence", "deep_audit_verified"
        ),
        False,
    )

    raw_multi = _pick_first_present(
        candidate, "has_multi_engine_corroboration", "hasMultiEngineCorroboration"
    )
    if raw_multi is not None:
        has_multi_engine_corroboration = _safe_bool_flag(raw_multi, False)
    else:
        det_list = _pick_first_present(
            candidate, "detected_by", "_detected_by_list", "corroborating_engines"
        )
        if isinstance(det_list, (list, tuple, set)):
            independent = {
                str(x).strip().lower()
                for x in det_list
                if str(x).strip() and str(x).strip().lower() not in _WRAPPER_ORCHESTRATOR_ENGINES
            }
            has_multi_engine_corroboration = len(independent) >= 2
        else:
            scanner_str = str(candidate.get("scanner") or "").strip()
            parts = [
                p.strip().lower()
                for p in re.split(r"[,;+]", scanner_str)
                if p.strip() and p.strip().lower() not in _WRAPPER_ORCHESTRATOR_ENGINES
            ]
            has_multi_engine_corroboration = len(set(parts)) >= 2

    verif_kind = _normalize_verification_kind(
        _pick_first_present(candidate, "verification_kind", "verificationKind")
    )
    if verif_kind is None:
        verif_method = str(
            _pick_first_present(
                candidate, "verification_method", "verification_mode", "verification_basis"
            )
            or ""
        ).strip().lower()
        static_ast_only = _safe_bool_flag(
            _pick_first_present(candidate, "static_ast_only", "ast_only"), False
        )
        if static_ast_only or verif_method in _STATIC_AST_METHODS:
            verif_kind = "staticAst"
        elif has_runtime_boundary_test or _safe_bool_flag(candidate.get("poc_verified_runtime"), False):
            verif_kind = "runtimeExploit"
        elif (
            has_z3_sat_witness
            or _safe_bool_flag(candidate.get("has_lean4_witness"), False)
            or verif_method in _STATIC_FORMAL_METHODS
        ):
            verif_kind = "staticFormal"
        else:
            verif_kind = "staticAst"

    claimed_poe_level = _safe_nonneg_int(
        _pick_first_present(candidate, "claimed_poe_level", "claimedPoeLevel", "poe_level"),
        default=1,
    )

    raw_claims_rt = _pick_first_present(candidate, "claims_proven_runtime", "claimsProvenRuntime")
    if raw_claims_rt is not None:
        claims_proven_runtime = _safe_bool_flag(raw_claims_rt, False)
    else:
        ep_status = str(candidate.get("epistemic_status") or "").strip().upper()
        ev_lane = str(candidate.get("evidence_lane") or "").strip().upper()
        claims_proven_runtime = (ep_status == "PROVEN_RUNTIME") or (
            ev_lane in ("VERIFIED_EXPLOIT", "LANE_1_PROVEN")
        )

    noise_reason_str = str(candidate.get("noise_reason") or "").strip().lower()
    unsub_reason_str = str(candidate.get("unsubstantiated_reason") or "").strip().lower()

    raw_doc = _pick_first_present(candidate, "is_doc_or_markdown", "isDocOrMarkdown")
    if raw_doc is not None:
        is_doc_or_markdown = _safe_bool_flag(raw_doc, False)
    else:
        raw_file = str(_pick_first_present(candidate, "file_path", "file", "asset") or "")
        is_doc_or_markdown = _is_doc_or_markdown_path(raw_file) or ("doc_or_markdown" in noise_reason_str)

    raw_docstr = _pick_first_present(
        candidate,
        "is_docstring_or_comment",
        "isDocstringOrComment",
        "docstring_or_comment_only",
    )
    if raw_docstr is not None:
        is_docstring_or_comment = _safe_bool_flag(raw_docstr, False)
    else:
        is_docstring_or_comment = ("comment_or_docstring" in noise_reason_str) or (
            "docstring" in noise_reason_str
        )

    raw_refuted = _pick_first_present(candidate, "proof_oracle_refuted", "proofOracleRefuted")
    if raw_refuted is not None:
        proof_oracle_refuted = _safe_bool_flag(raw_refuted, False)
    else:
        po_verdict = str(candidate.get("proof_oracle_verdict") or "").strip().upper()
        z3_status = str(candidate.get("z3_status") or "").strip().lower()
        po_res = candidate.get("proof_oracle_result")
        po_res_ref = (
            isinstance(po_res, Mapping)
            and str(po_res.get("verdict") or "").strip().upper() == "REFUTED"
        )
        proof_oracle_refuted = (
            (po_verdict == "REFUTED")
            or (z3_status == "unsat")
            or po_res_ref
            or ("proof_oracle_refuted" in unsub_reason_str)
        )

    raw_hc_fp = _pick_first_present(
        candidate,
        "is_hardcoded_url_parameterized_fp",
        "isHardcodedUrlParameterizedFp",
        "hardcoded_url_fp",
    )
    if raw_hc_fp is not None:
        is_hardcoded_url_parameterized_fp = _safe_bool_flag(raw_hc_fp, False)
    else:
        is_hardcoded_url_parameterized_fp = (
            ("hardcoded_url" in unsub_reason_str)
            or ("parameterized_http" in unsub_reason_str)
        )

    auto_submit_forbidden = _safe_bool_flag(
        _pick_first_present(
            candidate,
            "auto_submit_forbidden",
            "autoSubmitForbidden",
            "draft_only_hitl_enforced",
            "draftOnlyHitlEnforced",
        ),
        False,
    )
    raw_submission_allowed = _pick_first_present(
        candidate, "submission_allowed", "submissionAllowed"
    )
    draft_only_hitl = _safe_bool_flag(
        _pick_first_present(
            candidate, "draft_only_hitl_enforced", "draftOnlyHitlEnforced"
        ),
        False,
    )
    if raw_submission_allowed is not None:
        submission_allowed = _safe_bool_flag(raw_submission_allowed, True)
    elif draft_only_hitl:
        submission_allowed = False
    else:
        submission_allowed = True
    requires_archive = _safe_bool_flag(
        _pick_first_present(candidate, "requires_archive", "requiresArchive"),
        True,
    )

    raw_arch_present = _pick_first_present(candidate, "archive_present", "archivePresent")
    if raw_arch_present is not None:
        archive_present = _safe_bool_flag(raw_arch_present, False)
    else:
        zip_path = _pick_first_present(candidate, "attachment_zip_path", "archive_path")
        archive_present = bool(zip_path and Path(str(zip_path)).is_file())

    raw_arch_ref = _pick_first_present(
        candidate, "archive_referenced_in_body", "archiveReferencedInBody"
    )
    if raw_arch_ref is not None:
        archive_referenced_in_body = _safe_bool_flag(raw_arch_ref, False)
    else:
        body = str(_pick_first_present(candidate, "vulnerability_information", "body") or "")
        archive_referenced_in_body = (
            "_verification.zip" in body or "Verification Archive Contents" in body
        )

    is_duplicate_intent = _safe_bool_flag(
        _pick_first_present(
            candidate, "is_duplicate_intent", "isDuplicateIntent", "is_duplicate"
        ),
        False,
    )

    # Email-calibrated scope, freeze, freshness, helper-string, and unchained open-redirect gates
    # (precedents: Shopify #4337770, Automattic #4340692, Manulife Year-End Testing Freeze).
    eval_finding: Dict[str, Any] = dict(candidate)
    if not eval_finding.get("description"):
        eval_finding["description"] = str(
            _pick_first_present(candidate, "vulnerability_information", "body", "summary") or ""
        )
    if not eval_finding.get("program_handle"):
        eval_finding["program_handle"] = str(
            _pick_first_present(candidate, "program", "target_program", "handle") or ""
        )
    if not eval_finding.get("file_path") and r3_file_path:
        eval_finding["file_path"] = r3_file_path
    if not eval_finding.get("poc_output") and r3_transcript:
        eval_finding["poc_output"] = r3_transcript

    gate_reports_dir = _pick_first_present(candidate, "reports_dir") or "reports"
    gate_discovered_rules = (
        candidate.get("discovered_rules")
        if isinstance(candidate.get("discovered_rules"), dict)
        else None
    )
    if gate_discovered_rules is None:
        try:
            from engine.gmail_h1_rl_ingester import load_discovered_h1_email_rules

            gate_discovered_rules = load_discovered_h1_email_rules(reports_dir=gate_reports_dir)
        except Exception:
            gate_discovered_rules = None

    auto_deprecated_sdk = False
    auto_unchained_redirect = False
    auto_testing_freeze = False
    auto_helper_no_sink = False
    auto_offline_outbound_rewrite = False
    if candidate:
        try:
            from engine.asset_scope_gate import AssetScopeGate

            if AssetScopeGate.check_deprecated_sdk_exclusion(
                eval_finding,
                discovered_rules=gate_discovered_rules,
            ) is not None:
                auto_deprecated_sdk = True
            if AssetScopeGate.check_unchained_open_redirect_exclusion(eval_finding) is not None:
                auto_unchained_redirect = True
            if AssetScopeGate.check_testing_freeze_exclusion(
                eval_finding,
                reports_dir=gate_reports_dir,
                discovered_rules=gate_discovered_rules,
            ) is not None:
                auto_testing_freeze = True
        except Exception:
            pass
        try:
            from engine.parser_sink_gate import (
                VERDICT_HELPER_STRING_NO_SINK,
                VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT,
                ParserSpecVsSinkGate,
            )

            ps_verdict = ParserSpecVsSinkGate.evaluate(eval_finding)
            if ps_verdict.verdict == VERDICT_HELPER_STRING_NO_SINK:
                auto_helper_no_sink = True
            elif ps_verdict.verdict == VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT:
                auto_offline_outbound_rewrite = True
        except Exception:
            pass

    is_deprecated_sdk_or_asset = bool(
        auto_deprecated_sdk
        or _safe_bool_flag(
            _pick_first_present(
                candidate,
                "is_deprecated_sdk_or_asset",
                "isDeprecatedSdkOrAsset",
                "asset_deprecated",
                "deprecated_sdk",
            ),
            False,
        )
    )
    is_helper_string_only_no_deployed_sink = bool(
        auto_helper_no_sink
        or _safe_bool_flag(
            _pick_first_present(
                candidate,
                "is_helper_string_only_no_deployed_sink",
                "isHelperStringOnlyNoDeployedSink",
                "helper_returns_string_no_sink",
            ),
            False,
        )
    )
    is_unchained_open_redirect = bool(
        auto_unchained_redirect
        or _safe_bool_flag(
            _pick_first_present(
                candidate,
                "is_unchained_open_redirect",
                "isUnchainedOpenRedirect",
                "unchained_open_redirect",
            ),
            False,
        )
    )
    is_offline_outbound_path_rewrite_only = bool(
        auto_offline_outbound_rewrite
        or _safe_bool_flag(
            _pick_first_present(
                candidate,
                "is_offline_outbound_path_rewrite_only",
                "isOfflineOutboundPathRewriteOnly",
                "offline_outbound_url_rewrite_no_live_authz_impact",
            ),
            False,
        )
    )
    is_program_testing_freeze_active = bool(
        auto_testing_freeze
        or _safe_bool_flag(
            _pick_first_present(
                candidate,
                "is_program_testing_freeze_active",
                "isProgramTestingFreezeActive",
                "testing_freeze_active",
            ),
            False,
        )
    )
    raw_synced = _pick_first_present(
        candidate,
        "target_synced_to_latest_upstream",
        "targetSyncedToLatestUpstream",
        "repo_synced_to_latest",
        "git_synced_to_latest",
    )
    explicit_stale = _safe_bool_flag(
        _pick_first_present(
            candidate,
            "is_stale_checkout",
            "stale_checkout",
            "already_fixed_upstream",
        ),
        False,
    )
    git_pull_status = str(
        _pick_first_present(candidate, "git_pull_status", "repo_freshness_status") or ""
    ).strip().lower()
    if explicit_stale or git_pull_status in ("failed", "stale", "behind_upstream", "error", "diverged"):
        target_synced_to_latest_upstream = False
    elif raw_synced is not None:
        target_synced_to_latest_upstream = _safe_bool_flag(raw_synced, False)
    else:
        target_synced_to_latest_upstream = True

    ps_verdict = (
        candidate.get("program_schema_verdict")
        if isinstance(candidate.get("program_schema_verdict"), Mapping)
        else {}
    )
    raw_schema_parsed = _pick_first_present(
        candidate,
        "program_schema_parsed",
        "programSchemaParsed",
    )
    if raw_schema_parsed is not None:
        program_schema_parsed = _safe_bool_flag(raw_schema_parsed, False)
    elif "schema_parsed" in ps_verdict:
        program_schema_parsed = _safe_bool_flag(ps_verdict.get("schema_parsed"), False)
    else:
        program_schema_parsed = True

    raw_schema_viol = _pick_first_present(
        candidate,
        "violates_program_schema_rule",
        "violatesProgramSchemaRule",
    )
    violates_program_schema_rule = bool(
        (raw_schema_viol is not None and _safe_bool_flag(raw_schema_viol, False))
        or (ps_verdict and ps_verdict.get("allowed") is False)
        or bool(ps_verdict.get("violated_rules"))
    )

    raw_req_self_hosted = _pick_first_present(
        candidate,
        "requires_self_hosted_instance_evidence",
        "requiresSelfHostedInstanceEvidence",
    )
    requires_self_hosted_instance_evidence = _safe_bool_flag(raw_req_self_hosted, False)

    raw_has_self_hosted = _pick_first_present(
        candidate,
        "has_self_hosted_instance_evidence",
        "hasSelfHostedInstanceEvidence",
    )
    if raw_has_self_hosted is not None:
        has_self_hosted_instance_evidence = _safe_bool_flag(raw_has_self_hosted, False)
    else:
        has_self_hosted_instance_evidence = not requires_self_hosted_instance_evidence

    raw_req_ai_disc = _pick_first_present(
        candidate,
        "requires_ai_usage_disclosure",
        "requiresAiUsageDisclosure",
        "ai_disclosure_required",
    )
    requires_ai_usage_disclosure = _safe_bool_flag(raw_req_ai_disc, False)

    raw_has_ai_disc = _pick_first_present(
        candidate,
        "has_ai_usage_disclosure",
        "hasAiUsageDisclosure",
    )
    if raw_has_ai_disc is not None:
        has_ai_usage_disclosure = _safe_bool_flag(raw_has_ai_disc, False)
    elif requires_ai_usage_disclosure:
        body_blob = str(
            _pick_first_present(candidate, "vulnerability_information", "body", "markdown", "description") or ""
        ).lower()
        has_ai_usage_disclosure = bool(
            re.search(r"\b(?:ai\s+usage|ai[- ]assisted|ai\s+disclosure|research[- ]assistance\s+disclosure)\b", body_blob)
        )
    else:
        has_ai_usage_disclosure = True

    raw_rt_faithful = _pick_first_present(
        candidate,
        "runtime_environment_faithful",
        "runtimeEnvironmentFaithful",
    )
    if raw_rt_faithful is not None:
        runtime_environment_faithful = _safe_bool_flag(raw_rt_faithful, True) and bool(
            r3_res.get("runtime_environment_faithful", True)
        )
    else:
        runtime_environment_faithful = bool(r3_res.get("runtime_environment_faithful", True))

    raw_dev_misconfig = _pick_first_present(
        candidate,
        "requires_developer_policy_misconfig",
        "requiresDeveloperPolicyMisconfig",
        "policy_pattern_has_uppercase",
    )
    if raw_dev_misconfig is not None:
        requires_developer_policy_misconfig = _safe_bool_flag(raw_dev_misconfig, False)
    else:
        po_w = (
            candidate.get("proof_oracle", {}).get("witness", {})
            if isinstance(candidate.get("proof_oracle"), Mapping)
            and isinstance(candidate.get("proof_oracle", {}).get("witness"), Mapping)
            else {}
        )
        requires_developer_policy_misconfig = bool(po_w.get("requires_developer_policy_misconfig") is True)

    return {
        "matched_structured_scope": matched_structured_scope,
        "eligible_for_submission": eligible_for_submission,
        "explicitly_out_of_scope": explicitly_out_of_scope,
        "verification_kind": verif_kind,
        "claimed_poe_level": claimed_poe_level,
        "claims_proven_runtime": claims_proven_runtime,
        "is_doc_or_markdown": is_doc_or_markdown,
        "is_docstring_or_comment": is_docstring_or_comment,
        "proof_oracle_refuted": proof_oracle_refuted,
        "is_hardcoded_url_parameterized_fp": is_hardcoded_url_parameterized_fp,
        "has_multi_engine_corroboration": has_multi_engine_corroboration,
        "has_z3_sat_witness": has_z3_sat_witness,
        "has_runtime_boundary_test": has_runtime_boundary_test,
        "has_deep_audit_evidence": has_deep_audit_evidence,
        "has_untrusted_taint_reachability": has_untrusted_taint_reachability,
        "uses_hardcoded_constant_only": uses_hardcoded_constant_only,
        "is_raw_escalation_narrative": is_raw_escalation_narrative,
        "has_reproduced_runtime_poc": has_reproduced_runtime_poc,
        "is_deprecated_sdk_or_asset": is_deprecated_sdk_or_asset,
        "is_helper_string_only_no_deployed_sink": is_helper_string_only_no_deployed_sink,
        "is_unchained_open_redirect": is_unchained_open_redirect,
        "is_offline_outbound_path_rewrite_only": is_offline_outbound_path_rewrite_only,
        "is_program_testing_freeze_active": is_program_testing_freeze_active,
        "target_synced_to_latest_upstream": target_synced_to_latest_upstream,
        "program_schema_parsed": program_schema_parsed,
        "violates_program_schema_rule": violates_program_schema_rule,
        "auto_submit_forbidden": auto_submit_forbidden,
        "submission_allowed": submission_allowed,
        "requires_archive": requires_archive,
        "archive_present": archive_present,
        "archive_referenced_in_body": archive_referenced_in_body,
        "is_duplicate_intent": is_duplicate_intent,
        "requires_self_hosted_instance_evidence": requires_self_hosted_instance_evidence,
        "has_self_hosted_instance_evidence": has_self_hosted_instance_evidence,
        "requires_ai_usage_disclosure": requires_ai_usage_disclosure,
        "has_ai_usage_disclosure": has_ai_usage_disclosure,
        "runtime_environment_faithful": runtime_environment_faithful,
        "requires_developer_policy_misconfig": requires_developer_policy_misconfig,
    }


def _python_draft_gate_reasons(facts: Mapping[str, Any]) -> List[str]:
    """Deterministic fallback mirror of `DraftQualityGate.gateRejectionReasons`."""
    reasons: List[str] = []
    if not facts["matched_structured_scope"]:
        reasons.append("unmatched_structured_scope")
    if not facts["eligible_for_submission"]:
        reasons.append("ineligible_for_submission")
    if facts["explicitly_out_of_scope"]:
        reasons.append("explicitly_out_of_scope")
    if facts.get("is_deprecated_sdk_or_asset", False):
        reasons.append("deprecated_sdk_or_asset")
    if facts.get("is_program_testing_freeze_active", False):
        reasons.append("program_testing_freeze_active")
    if not facts.get("target_synced_to_latest_upstream", True):
        reasons.append("stale_checkout_not_synced_to_latest")
    if not facts.get("program_schema_parsed", True):
        reasons.append("missing_program_scope_schema")
    if facts.get("violates_program_schema_rule", False):
        reasons.append("violates_program_scope_schema_rule")

    vk = facts["verification_kind"]
    poe = int(facts["claimed_poe_level"])
    if vk in ("staticAst", "staticFormal"):
        if facts["claims_proven_runtime"]:
            reasons.append("static_claim_marked_proven_runtime")
        if poe > 2:
            reasons.append("static_claim_poe_level_exceeds_2")
    else:
        if not facts["has_runtime_boundary_test"]:
            reasons.append("runtime_claim_missing_boundary_test")
        if poe > 3:
            reasons.append("runtime_claim_poe_level_exceeds_3")

    if facts["is_doc_or_markdown"]:
        reasons.append("noise_doc_or_markdown")
    if facts["is_docstring_or_comment"]:
        reasons.append("noise_docstring_or_comment")
    if facts["proof_oracle_refuted"]:
        reasons.append("proof_oracle_refuted")
    if facts["is_hardcoded_url_parameterized_fp"]:
        reasons.append("hardcoded_url_parameterized_fp")
    if facts.get("uses_hardcoded_constant_only", False):
        reasons.append("hardcoded_constant_sink")
    if facts.get("is_raw_escalation_narrative", False):
        reasons.append("raw_escalation_narrative")
    if not facts.get("has_untrusted_taint_reachability", False):
        reasons.append("missing_untrusted_taint_reachability")
    if facts.get("is_helper_string_only_no_deployed_sink", False):
        reasons.append("helper_returns_string_no_deployed_sink")
    if facts.get("is_unchained_open_redirect", False):
        reasons.append("unchained_open_redirect_ineligible")
    if facts.get("is_offline_outbound_path_rewrite_only", False):
        reasons.append("offline_outbound_path_rewrite_no_live_authz_impact")
    if not (
        facts["has_runtime_boundary_test"]
        or facts["has_z3_sat_witness"]
        or facts.get("has_deep_audit_evidence", False)
    ):
        reasons.append("static_only_missing_runtime_or_formal_proof")
    if not (
        facts["has_runtime_boundary_test"]
        and facts.get("has_reproduced_runtime_poc", False)
    ):
        reasons.append("missing_reproduced_runtime_poc")
    if not facts.get("runtime_environment_faithful", True):
        reasons.append("unfaithful_substitute_runtime_harness")
    if facts.get("requires_developer_policy_misconfig", False):
        reasons.append("requires_developer_policy_misconfiguration")

    if not facts["auto_submit_forbidden"]:
        reasons.append("hitl_auto_submit_not_forbidden")
    if facts["submission_allowed"]:
        reasons.append("hitl_submission_allowed_forbidden")
    if facts["requires_archive"] and not facts["archive_present"]:
        reasons.append("missing_verification_archive")
    if facts["requires_archive"] and not facts["archive_referenced_in_body"]:
        reasons.append("verification_archive_not_referenced_in_body")
    if facts["is_duplicate_intent"]:
        reasons.append("duplicate_intent")
    if facts.get("requires_self_hosted_instance_evidence", False) and not facts.get("has_self_hosted_instance_evidence", True):
        reasons.append("missing_required_self_hosted_instance_evidence")
    if facts.get("requires_ai_usage_disclosure", False) and not facts.get("has_ai_usage_disclosure", True):
        reasons.append("missing_required_ai_usage_disclosure")
    return reasons


def _render_draft_candidate_lean(facts: Mapping[str, Any]) -> str:
    def _b(key: str, default: bool = False) -> str:
        return "true" if facts.get(key, default) else "false"

    vk = facts["verification_kind"]
    if vk not in ("staticAst", "staticFormal", "runtimeExploit"):
        vk = "staticAst"
    poe = max(0, int(facts["claimed_poe_level"]))

    return "\n".join(
        [
            "import DraftQualityGate",
            "",
            "open DraftQualityGate",
            "",
            "def candidate : DraftCandidate := {",
            f"  matchedStructuredScope := {_b('matched_structured_scope')}",
            f"  eligibleForSubmission := {_b('eligible_for_submission')}",
            f"  explicitlyOutOfScope := {_b('explicitly_out_of_scope')}",
            f"  verificationKind := .{vk}",
            f"  claimedPoeLevel := {poe}",
            f"  claimsProvenRuntime := {_b('claims_proven_runtime')}",
            f"  isDocOrMarkdown := {_b('is_doc_or_markdown')}",
            f"  isDocstringOrComment := {_b('is_docstring_or_comment')}",
            f"  proofOracleRefuted := {_b('proof_oracle_refuted')}",
            f"  isHardcodedUrlParameterizedFp := {_b('is_hardcoded_url_parameterized_fp')}",
            f"  hasMultiEngineCorroboration := {_b('has_multi_engine_corroboration')}",
            f"  hasZ3SatWitness := {_b('has_z3_sat_witness')}",
            f"  hasRuntimeBoundaryTest := {_b('has_runtime_boundary_test')}",
            f"  hasDeepAuditEvidence := {_b('has_deep_audit_evidence')}",
            f"  hasUntrustedTaintReachability := {_b('has_untrusted_taint_reachability')}",
            f"  usesHardcodedConstantOnly := {_b('uses_hardcoded_constant_only')}",
            f"  isRawEscalationNarrative := {_b('is_raw_escalation_narrative')}",
            f"  hasReproducedRuntimePoc := {_b('has_reproduced_runtime_poc')}",
            f"  isDeprecatedSdkOrAsset := {_b('is_deprecated_sdk_or_asset')}",
            f"  isHelperStringOnlyNoDeployedSink := {_b('is_helper_string_only_no_deployed_sink')}",
            f"  isUnchainedOpenRedirect := {_b('is_unchained_open_redirect')}",
            f"  isOfflineOutboundPathRewriteOnly := {_b('is_offline_outbound_path_rewrite_only')}",
            f"  isProgramTestingFreezeActive := {_b('is_program_testing_freeze_active')}",
            f"  targetSyncedToLatestUpstream := {_b('target_synced_to_latest_upstream', True)}",
            f"  programSchemaParsed := {_b('program_schema_parsed', True)}",
            f"  violatesProgramSchemaRule := {_b('violates_program_schema_rule', False)}",
            f"  autoSubmitForbidden := {_b('auto_submit_forbidden')}",
            f"  submissionAllowed := {_b('submission_allowed')}",
            f"  requiresArchive := {_b('requires_archive')}",
            f"  archivePresent := {_b('archive_present')}",
            f"  archiveReferencedInBody := {_b('archive_referenced_in_body')}",
            f"  isDuplicateIntent := {_b('is_duplicate_intent')}",
            f"  requiresSelfHostedInstanceEvidence := {_b('requires_self_hosted_instance_evidence', False)}",
            f"  hasSelfHostedInstanceEvidence := {_b('has_self_hosted_instance_evidence', True)}",
            f"  requiresAiUsageDisclosure := {_b('requires_ai_usage_disclosure', False)}",
            f"  hasAiUsageDisclosure := {_b('has_ai_usage_disclosure', True)}",
            f"  runtimeEnvironmentFaithful := {_b('runtime_environment_faithful', True)}",
            f"  requiresDeveloperPolicyMisconfig := {_b('requires_developer_policy_misconfig', False)}",
            "}",
            "",
            "#eval evaluateDraftGate candidate",
            "#eval gateRejectionReasons candidate",
            "",
            "theorem candidate_approved : evaluateDraftGate candidate = true := by",
            "  decide",
            "",
        ]
    )


def _parse_lean_gate_output(stdout: str) -> Tuple[Optional[bool], Optional[List[str]]]:
    lines = [ln.rstrip() for ln in (stdout or "").splitlines()]
    eval_bool: Optional[bool] = None
    list_start_idx: Optional[int] = None
    for idx, ln in enumerate(lines):
        stripped = ln.strip()
        if eval_bool is None and stripped in ("true", "false"):
            eval_bool = stripped == "true"
            continue
        if eval_bool is not None and stripped.startswith("["):
            list_start_idx = idx
            break

    reasons: Optional[List[str]] = None
    if list_start_idx is not None:
        buf: List[str] = []
        for ln in lines[list_start_idx:]:
            buf.append(ln)
            joined = " ".join(x.strip() for x in buf)
            if joined.endswith("]"):
                try:
                    parsed = ast.literal_eval(joined)
                    if isinstance(parsed, list):
                        reasons = [str(item) for item in parsed]
                except Exception:
                    reasons = None
                break
    return eval_bool, reasons


def _ensure_draft_quality_gate_built(
    root: Path,
    lake_bin: str,
    timeout_seconds: Optional[float] = None,
) -> Optional[str]:
    """
    Ensures `DraftQualityGate` is compiled to `.olean` in `root`, cached per
    process by `DraftQualityGate.lean` mtime and `.olean` existence.
    Returns `None` on success, or an error reason string on failure.
    """
    src_file = root / "DraftQualityGate.lean"
    if not src_file.is_file():
        return "missing_draft_quality_gate_lean"
    audit = audit_lean_file(src_file)
    if not audit.clean_proofs:
        return "draft_quality_gate_proof_integrity_violation"

    olean_file = root / ".lake" / "build" / "lib" / "lean" / "DraftQualityGate.olean"
    try:
        src_mtime = src_file.stat().st_mtime
    except OSError:
        return "draft_quality_gate_stat_failed"

    cache_key = (str(root), lake_bin)
    with _DRAFT_GATE_BUILD_LOCK:
        cached_mtime = _DRAFT_GATE_BUILD_CACHE.get(cache_key)
        if cached_mtime == src_mtime and olean_file.is_file():
            return None

        try:
            proc = silent_subprocess_run(
                [lake_bin, "build", "DraftQualityGate"],
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return "lake_build_draft_quality_gate_timeout"
        except OSError as exc:
            return f"lake_build_os_error:{type(exc).__name__}"

        if proc.returncode != 0 or not olean_file.is_file():
            return f"lake_build_draft_quality_gate_failed:rc={proc.returncode}"

        _DRAFT_GATE_BUILD_CACHE[cache_key] = src_mtime
        return None


def verify_draft_quality_with_lean4(
    candidate_facts: Mapping[str, Any],
    lean_dir: Optional[Union[str, Path]] = None,
    timeout_seconds: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Machine-checks a candidate draft's concrete facts against `DraftQualityGate`
    in Lean 4's kernel via `lake env lean --stdin` (`shell=False`).

    Fail-closed: returns `passed=True` ONLY when `DraftQualityGate` builds cleanly
    and Lean 4 proves `evaluateDraftGate candidate = true := by decide` with
    returncode == 0 and empty rejection reasons.
    """
    t0 = time.monotonic()
    theorem_name = "DraftQualityGate.draft_gate_sound"
    root = Path(lean_dir).resolve() if lean_dir is not None else _default_lean4_dir()
    facts = build_draft_gate_facts(candidate_facts)
    fallback_reasons = _python_draft_gate_reasons(facts)

    lake_bin = _resolve_lake_binary(root)
    if not lake_bin or not (root / "lakefile.toml").is_file():
        reasons = list(fallback_reasons)
        reasons.append("lean4_lake_unavailable")
        return {
            "passed": False,
            "kernel_checked": False,
            "theorem": theorem_name,
            "reasons": reasons,
            "facts": facts,
            "lake_version": None,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }

    lake_version = _get_lake_version(lake_bin, root, timeout_seconds=timeout_seconds)
    build_err = _ensure_draft_quality_gate_built(root, lake_bin, timeout_seconds=timeout_seconds)
    if build_err is not None:
        reasons = list(fallback_reasons)
        if build_err not in reasons:
            reasons.append(build_err)
        return {
            "passed": False,
            "kernel_checked": False,
            "theorem": theorem_name,
            "reasons": reasons,
            "facts": facts,
            "lake_version": lake_version,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }

    from engine.host_containment import get_silent_subprocess_kwargs

    lean_src = _render_draft_candidate_lean(facts)
    run_kwargs = get_silent_subprocess_kwargs(
        stdin=None,
        cwd=str(root),
        input=lean_src,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
    )

    try:
        proc = subprocess.run([lake_bin, "env", "lean", "--stdin"], **run_kwargs)
    except subprocess.TimeoutExpired:
        reasons = list(fallback_reasons)
        reasons.append("lean_stdin_timeout")
        return {
            "passed": False,
            "kernel_checked": False,
            "theorem": theorem_name,
            "reasons": reasons,
            "facts": facts,
            "lake_version": lake_version,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }
    except OSError as exc:
        reasons = list(fallback_reasons)
        reasons.append(f"lean_stdin_os_error:{type(exc).__name__}")
        return {
            "passed": False,
            "kernel_checked": False,
            "theorem": theorem_name,
            "reasons": reasons,
            "facts": facts,
            "lake_version": lake_version,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }

    out_s = proc.stdout or ""
    err_s = proc.stderr or ""
    eval_bool, lean_reasons = _parse_lean_gate_output(out_s)
    has_sorry_diag = "uses 'sorry'" in out_s.lower() or "uses 'sorry'" in err_s.lower()

    if proc.returncode == 0 and eval_bool is True and lean_reasons == [] and not has_sorry_diag:
        return {
            "passed": True,
            "kernel_checked": True,
            "theorem": theorem_name,
            "reasons": [],
            "facts": facts,
            "lake_version": lake_version,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }

    # Kernel rejected via `by decide` proving `evaluateDraftGate candidate = true` is false,
    # or Lean exited non-zero.
    kernel_rejected = eval_bool is False and lean_reasons is not None
    final_reasons = lean_reasons if lean_reasons is not None else list(fallback_reasons)
    if not final_reasons:
        final_reasons = [f"lean_kernel_rejected:rc={proc.returncode}"]

    return {
        "passed": False,
        "kernel_checked": bool(kernel_rejected),
        "theorem": theorem_name,
        "reasons": final_reasons,
        "facts": facts,
        "lake_version": lake_version,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }
