"""
Autonomous Source-Grounded Draft Triage Engine (`engine/draft_triager.py`)
==========================================================================

Automatically triages RFCHunt local HackerOne drafts against actual target source
code BEFORE they pollute `reports/hackerone/` or reach HackerOne submission gates.

Core Invariants:
  1. Source-Grounded Deterministic Refutation: inspects the actual file and surrounding
     code window on disk (zero network calls, zero `shell=True`, fast < 50 ms/draft).
  2. Never Promotes Unproven Claims: deterministic triage can REFUTE false positives
     (`REFUTED_FP` / `HARDENING_ONLY`) or KEEP genuine candidates (`PASSED_NEEDS_LIVE_POC`
     / `PASSED_COMPLETED`), but NEVER promotes `UNRESOLVED` static findings to
     `PROVEN_RUNTIME` or bypasses the 14-check Zero-Violation Submission Gate.
  3. Zero-Skip Lossless Accounting: confirmed false positives are NEVER silently deleted;
     their tickets transition to `informative_prevented` / `hardening_pr_only` in SQLite
     and their Markdown files are stamped with the refutation proof and archived into
     `reports/hackerone/triaged_out/`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from engine.epistemic_state import EpistemicStatus


TRIAGE_VERDICT_PASSED_COMPLETED = "PASSED_COMPLETED"
TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC = "PASSED_NEEDS_LIVE_POC"
TRIAGE_VERDICT_REFUTED_FP = "REFUTED_FP"
TRIAGE_VERDICT_HARDENING_ONLY = "HARDENING_ONLY"

# Path segments / file patterns that belong to non-production tooling, fuzzing, benchmarks, or i18n
_LOCALE_SEGMENTS = frozenset({"locales", "locale", "i18n", "l10n", "translations"})
_LOCALE_FILE_RX = re.compile(r"^(?:messages|strings|translations)\.(?:js|ts|json|po|pot)$", re.IGNORECASE)
_NON_PROD_TOOLING_SEGMENTS = frozenset(
    {
        "fuzz",
        "fuzzing",
        "bench",
        "benches",
        "benchmarks",
        "benchmark",
        "examples",
        "example",
        "docs",
        "doc",
        "fixtures",
        "testdata",
        "__tests__",
        "__mocks__",
        "unit_tests",
        "integration_tests",
    }
)
_NON_PROD_TOOLING_SUBSTR_SEG_RX = re.compile(r"(?:^|[-_])(fuzz|fuzzing|bench|benching|benchmarks?)(?:$|[-_])", re.IGNORECASE)
_NON_PROD_FILE_RX = re.compile(
    r"(^generate[-_].*[-_]tests?\.[A-Za-z0-9]+$|[-_](?:bench|benching|fuzz|fuzzer)\.[A-Za-z0-9]+$)",
    re.IGNORECASE,
)
_DEV_CLI_PATH_RX = re.compile(r"(?:^|/)(?:cmds|cli)/dev/", re.IGNORECASE)

# Documented public/shared/dev/test CA key indicators
_PUBLIC_DEV_CA_NAME_RX = re.compile(
    r"(?:chia_ca|public_ca|dev_ca|test_ca|dummy_ca|sample_ca|example_ca|snakeoil|localhost).*\.(?:key|pem)$",
    re.IGNORECASE,
)

# GitHub Actions analysis regexes
_GHA_WORKFLOW_PATH_RX = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)
_GHA_UNTRUSTED_TRIGGERS = frozenset(
    {
        "pull_request_target",
        "issue_comment",
        "issues",
        "discussion",
        "discussion_comment",
        "workflow_run",
        "fork",
    }
)
_GHA_UNTRUSTED_EXPR_RX = re.compile(
    r"\$\{\{[^}]*(?:github\.event\.(?:issue|pull_request|comment|review|discussion|commits|head_commit|pages)"
    r"|github\.head_ref)[^}]*\}\}",
    re.IGNORECASE,
)
_GHA_ANY_EXPR_RX = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")

# Rust panic/unwrap false-positive patterns
_RUST_CONST_NONZERO_UNWRAP_RX = re.compile(
    r"\bNonZero(?:Usize|U8|U16|U32|U64|U128|Isize|I8|I16|I32|I64)::new\s*\(\s*[1-9][0-9_]*\s*\)\s*\.(?:unwrap|expect)\s*\(",
)
_RUST_CONST_REGEX_UNWRAP_RX = re.compile(
    r'\bRegex::new\s*\(\s*r?#?"[^"]+"#?\s*\)\s*\.(?:unwrap|expect)\s*\('
)
_RUST_MUTEX_POISON_UNWRAP_RX = re.compile(
    r"\.(?:lock|read|write)\s*\(\s*\)\s*\.(?:unwrap|expect)\s*\("
)

# Concrete execution / shell / LLM-prompt sinks (used to refute CWE-77/78/AISCAN-001 hallucinations)
_REAL_CMD_OR_PROMPT_SINK_RX = re.compile(
    r"(?:\bsubprocess\.(?:run|Popen|call|check_output|check_call|getoutput)\b"
    r"|\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\b"
    r"|\bchild_process\b|\bexecSync\b|\bexecFile\b|\bspawnSync\b|\bCommand::new\b"
    r"|\bshell\s*[:=]\s*(?:True|true)\b"
    r"|\beval\s*\(|\bexec\s*\(|\bnew\s+Function\s*\("
    r"|\b(?:openai|anthropic|ollama|langchain|litellm|llama_cpp|chat\.completions|generate_content)\b"
    r"|\bsystem_prompt\b|\bprompt_template\b|\bprompt\s*[+=])",
    re.IGNORECASE,
)

# Security / auth boundary keywords (to distinguish local config ENOENT helpers from auth gates)
_AUTH_SECURITY_BOUNDARY_RX = re.compile(
    r"\b(?:auth|authorize|authenticate|permission|isAllowed|verifySignature|signature|jwt|bearer|token|rbac|acl|csrf|origin|policy|allowlist|whitelist|admin|privilege)\b",
    re.IGNORECASE,
)
_ENOENT_DEFAULT_CATCH_RX = re.compile(
    r"(?:error\.code\s*===?\s*['\"]ENOENT['\"]|FileNotFoundError|ErrorKind::NotFound)",
    re.IGNORECASE,
)


# Crypto-hex & test-vector PHI false-positive patterns (e.g. 96-byte BLS signatures / hashes triggering Luhn PAN checks)
_PHI_CRYPTO_HEX_LITERAL_RX = re.compile(
    r'(?:\bfrom_hex\s*\(\s*"[0-9a-fA-F]{32,}"|\bhex!\s*\(\s*"[0-9a-fA-F]{32,}"|["\'][0-9a-fA-F]{64,}["\']|0x[0-9a-fA-F]{32,})',
)
_PHI_BLOCKCHAIN_FIXTURE_PATH_RX = re.compile(
    r"(?:^|/)(?:generator[-_]tests?|pool-\d|block-[0-9a-f]{6,})|\.clsp$",
    re.IGNORECASE,
)
_PHI_CRYPTO_RUST_BASENAME_RX = re.compile(
    r"(?:^|/)(?:signature|pubkey|public_key|secret_key|bls|hash|tree_hash|merkle|spend|coin|program|allocator|serde)[^/]*\.rs$",
    re.IGNORECASE,
)
_RUST_TEST_ATTR_RX = re.compile(
    r"^\s*#\[\s*(?:cfg\s*\(\s*test\s*\)|(?:tokio::)?test|rstest)\b",
)


def _is_inside_rust_test(lines: List[str], line_number: int) -> bool:
    """Returns True if 1-indexed `line_number` lies inside a Rust `#[cfg(test)]`, `#[test]`, or `#[rstest]` block."""
    if not lines:
        return False
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))

    # 1. Nearby #[test] / #[rstest] / #[cfg(test)] attribute on enclosing test function (within 60 lines above)
    for back in range(idx, max(-1, idx - 60), -1):
        if _RUST_TEST_ATTR_RX.search(lines[back]):
            return True

    # 2. Enclosing `#[cfg(test)] mod ... { ... }` module tracking brace nesting from top of file
    in_cfg_test_pending = False
    test_mod_depth: Optional[int] = None
    brace_depth = 0
    for i in range(idx + 1):
        ln = lines[i]
        stripped = ln.strip()
        if re.match(r"^#\[\s*cfg\s*\(\s*test\s*\)\s*\]", stripped):
            in_cfg_test_pending = True
        opens = ln.count("{")
        closes = ln.count("}")
        if in_cfg_test_pending and ("mod " in stripped or "fn " in stripped) and opens > 0:
            test_mod_depth = brace_depth + 1
            in_cfg_test_pending = False
        brace_depth = max(0, brace_depth + opens - closes)
        if test_mod_depth is not None and brace_depth < test_mod_depth:
            test_mod_depth = None
    return test_mod_depth is not None


def _split_asset_path_and_line(asset: str) -> Tuple[str, int]:
    """Splits `<path>:<line>` into `(path, line_number)` without corrupting Windows drive letters."""
    raw = str(asset or "").strip()
    m = re.match(r"^(.+?):(\d+)$", raw)
    if m:
        return m.group(1).strip(), max(1, int(m.group(2)))
    return raw, 1


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _norm_rel_path(path_str: str) -> str:
    s = str(path_str or "").replace("\\", "/").strip()
    # Strip Windows drive or absolute prefix down to relative-looking segments for segment inspection
    return s


def _strip_pytest_ancestors(parts: Sequence[str]) -> List[str]:
    out: List[str] = []
    for seg in parts:
        low = seg.lower()
        if low.startswith("pytest-") or low in ("tmp", "temp", "appdata", "local"):
            continue
        out.append(seg)
    return out


def _resolve_source_file(
    file_path: str,
    *,
    repo_path: Optional[Union[str, Path]] = None,
    search_repos: Sequence[Union[str, Path]] = (),
) -> Optional[Path]:
    raw = str(file_path or "").strip()
    if not raw:
        return None
    # Strip trailing `:line` if passed in asset_identifier form
    raw_clean = re.sub(r":\d+$", "", raw).strip()
    p = Path(raw_clean)
    if p.is_absolute() and p.is_file():
        return p

    rel_norm = raw_clean.replace("\\", "/")
    while rel_norm.startswith("./"):
        rel_norm = rel_norm[2:]
    rel_norm = rel_norm.lstrip("/")
    roots: List[Path] = []
    if repo_path:
        roots.append(Path(repo_path))
    for sr in search_repos or ():
        if sr:
            roots.append(Path(sr))

    for root in roots:
        if not root.exists():
            continue
        cand = root / rel_norm
        if cand.is_file():
            return cand

    # Fallback: if relative path is just a basename (from asset_identifier), do bounded shallow check?
    # Avoid expensive recursive walks on huge repos; only exact relative path resolution!
    return None


def _read_lines_safe(path: Path, max_bytes: int = 512 * 1024) -> Optional[List[str]]:
    try:
        if not path.is_file() or path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _analyze_gha_workflow(lines: List[str], line_number: int) -> Tuple[bool, str, str]:
    """
    Inspects a GitHub Actions workflow YAML file at `line_number` (1-indexed).
    Returns `(is_refuted_fp, reason_code, explanation)`.
    """
    if not lines:
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    flagged_line = lines[idx]

    # 1. Extract top-level `on:` triggers
    triggers: List[str] = []
    in_on = False
    on_indent = 0
    for ln in lines:
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if indent == 0 and re.match(r"^on\s*:", stripped):
            in_on = True
            on_indent = indent
            rest = stripped.split(":", 1)[1].strip()
            if rest.startswith("[") and rest.endswith("]"):
                for tok in rest[1:-1].split(","):
                    t = tok.strip().strip("'\"")
                    if t:
                        triggers.append(t.lower())
                in_on = False
            elif rest:
                triggers.append(rest.strip("'\"").lower())
                in_on = False
            continue
        if in_on:
            if indent <= on_indent:
                in_on = False
            elif indent == 2:
                m_tr = re.match(r"^-?\s*([A-Za-z0-9_.-]+)\s*:?", stripped)
                if m_tr:
                    triggers.append(m_tr.group(1).lower())

    has_untrusted_trigger = any(t in _GHA_UNTRUSTED_TRIGGERS for t in triggers)

    # 2. Determine whether `line_number` is inside a `run:` shell block or inside YAML `with:`/`uses:`/`env:`
    in_run_block = False
    target_indent = len(flagged_line) - len(flagged_line.lstrip(" "))
    if re.match(r"^\s*-?\s*run\s*:", flagged_line):
        in_run_block = True
    else:
        for back in range(idx - 1, max(-1, idx - 45), -1):
            bl = lines[back]
            bs = bl.strip()
            if not bs or bs.startswith("#"):
                continue
            b_indent = len(bl) - len(bl.lstrip(" "))
            if b_indent < target_indent:
                if re.match(r"^-?\s*run\s*:\s*(?:\||>|$)", bs):
                    in_run_block = True
                else:
                    in_run_block = False
                break

    # 3. Extract hardcoded workflow/job `env:` constants
    hardcoded_envs: set[str] = set()
    in_env = False
    env_indent = 0
    for ln in lines:
        bs = ln.strip()
        if not bs or bs.startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        if re.match(r"^env\s*:\s*$", bs):
            in_env = True
            env_indent = ind
            continue
        if in_env:
            if ind <= env_indent:
                in_env = False
            else:
                m_kv = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$", bs)
                if m_kv and "${{" not in m_kv.group(2):
                    hardcoded_envs.add(m_kv.group(1))

    has_untrusted_expr = bool(_GHA_UNTRUSTED_EXPR_RX.search(flagged_line))
    exprs = _GHA_ANY_EXPR_RX.findall(flagged_line)
    all_exprs_are_hardcoded_env = bool(exprs) and all(
        re.match(r"^env\.([A-Za-z_][A-Za-z0-9_]*)$", e.strip())
        and re.match(r"^env\.([A-Za-z_][A-Za-z0-9_]*)$", e.strip()).group(1) in hardcoded_envs  # type: ignore[union-attr]
        for e in exprs
    )

    if not in_run_block:
        return (
            True,
            "gha_safe_yaml_input_or_maintainer_trigger",
            (
                f"Flagged workflow line {line_number} (`{flagged_line.strip()[:120]}`) is a YAML action input "
                f"(`with:`/`uses:`), NOT inside a `run:` shell script block (triggers={triggers or ['unknown']})."
            ),
        )
    if all_exprs_are_hardcoded_env:
        return (
            True,
            "gha_hardcoded_env_constant",
            (
                f"Flagged workflow `run:` line {line_number} only interpolates workflow-hardcoded `env.*` "
                f"constants ({exprs}), not untrusted attacker input."
            ),
        )
    if triggers and not has_untrusted_trigger and not has_untrusted_expr:
        return (
            True,
            "gha_safe_yaml_input_or_maintainer_trigger",
            (
                f"Workflow uses maintainer/scheduled triggers only ({triggers}) with no untrusted "
                f"PR/issue event expression at line {line_number}."
            ),
        )
    return False, "", ""


def _analyze_rust_panic(lines: List[str], line_number: int) -> Tuple[bool, str, str]:
    """
    Inspects a Rust file at `line_number` (1-indexed) to refute unreachable/idiomatic unwraps:
      - compile-time non-zero literal `NonZero*::new(50_000).unwrap()` / `Regex::new("...").unwrap()`
      - standard `Mutex::lock().expect(...)` / `RwLock::read().unwrap()` poison propagation
      - `#[cfg(test)]` test-only panics
      - structurally balanced `ParseOp::SExp`/`Cons` deserialization stack loops (`clvm_rs` `de.rs`)
    """
    if not lines:
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    target_line = lines[idx]
    win_start = max(0, idx - 22)
    win_end = min(len(lines), idx + 8)
    window_text = "\n".join(lines[win_start:win_end])
    prefix_text = "\n".join(lines[: idx + 1])

    if _RUST_CONST_NONZERO_UNWRAP_RX.search(target_line) or _RUST_CONST_REGEX_UNWRAP_RX.search(target_line):
        return (
            True,
            "rust_const_nonzero_literal_unwrap",
            f"Line {line_number} unwraps a compile-time valid non-zero/literal constructor (`{target_line.strip()[:120]}`); panic is mathematically unreachable.",
        )

    if _RUST_MUTEX_POISON_UNWRAP_RX.search(target_line):
        return (
            True,
            "rust_mutex_poison_unwrap",
            f"Line {line_number} (`{target_line.strip()[:120]}`) is idiomatic Rust Mutex/RwLock poison propagation, not an attacker-triggerable panic.",
        )

    # Check if inside #[cfg(test)] module or #[test] / #[rstest] function
    if _is_inside_rust_test(lines, int(line_number or 1)):
        return (
            True,
            "rust_test_only_panic",
            f"Line {line_number} resides inside a Rust `#[cfg(test)]`/`#[test]` test block, not production code.",
        )

    # Structurally balanced ParseOp stack invariant (e.g. clvm_rs src/serde/de.rs):
    # ops initialized with 1 SExp; Cons branch pushes Cons + 2 SExps; each SExp pushes 1 value;
    # Cons pops 2 values and pushes 1 -> values.len() >= 2 at Cons and == 1 on loop exit.
    if (
        "ParseOp::SExp" in window_text
        and "ParseOp::Cons" in window_text
        and "values.pop()" in window_text
        and "ops.push(ParseOp::Cons)" in window_text
        and window_text.count("ops.push(ParseOp::SExp)") >= 2
        and (".unwrap()" in target_line)
    ):
        return (
            True,
            "rust_loop_invariant_balanced_stack",
            (
                f"Line {line_number} (`{target_line.strip()[:100]}`) is protected by the ParseOp stack invariant: "
                "each `Cons` pushes two `SExp` ops before popping two values, guaranteeing non-empty `values`."
            ),
        )

    return False, "", ""


@dataclass
class DraftTriageResult:
    draft_id: str
    program_handle: str
    rule_id: str
    file_path: str
    line_number: int
    verdict: str  # PASSED_COMPLETED | PASSED_NEEDS_LIVE_POC | REFUTED_FP | HARDENING_ONLY
    target_ticket_state: str  # ready_to_submit | needs_live_poc | informative_prevented | hardening_pr_only
    reason_code: str
    explanation: str
    evidence_excerpt: str = ""
    source_verified: bool = False
    checks_run: List[str] = field(default_factory=list)
    archived_path: str = ""
    triaged_at: str = field(default_factory=_utc_now_iso)

    @property
    def is_rejected(self) -> bool:
        return self.verdict in (TRIAGE_VERDICT_REFUTED_FP, TRIAGE_VERDICT_HARDENING_ONLY)

    @property
    def is_actionable(self) -> bool:
        return self.verdict in (TRIAGE_VERDICT_PASSED_COMPLETED, TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def triage_draft_candidate(
    *,
    draft_id: str,
    program_handle: str,
    rule_id: str,
    title: str,
    cwe: str,
    scanner: str,
    file_path: str,
    line_number: int = 1,
    epistemic_status: str = EpistemicStatus.UNRESOLVED.value,
    submission_eligible: bool = False,
    evidence: str = "",
    description: str = "",
    repo_path: Optional[Union[str, Path]] = None,
    search_repos: Sequence[Union[str, Path]] = (),
) -> DraftTriageResult:
    """
    Runs deterministic source-grounded autonomous triage on a draft candidate.

    Returns a `DraftTriageResult` classifying the candidate as:
      - `REFUTED_FP` (`informative_prevented`),
      - `HARDENING_ONLY` (`hardening_pr_only`),
      - `PASSED_COMPLETED` (`ready_to_submit` when `PROVEN_RUNTIME` & `submission_eligible`), or
      - `PASSED_NEEDS_LIVE_POC` (`needs_live_poc`).
    """
    checks_run: List[str] = []
    norm_path = _norm_rel_path(file_path)
    low_path = norm_path.lower()
    path_parts = _strip_pytest_ancestors([p for p in norm_path.split("/") if p])
    low_parts = [p.lower() for p in path_parts]
    filename = path_parts[-1] if path_parts else ""
    rule_up = str(rule_id or "").strip().upper()
    cwe_up = str(cwe or "").strip().upper()
    scanner_low = str(scanner or "").strip().lower()
    title_low = str(title or "").strip().lower()

    def _reject(
        verdict: str,
        state: str,
        code: str,
        explanation: str,
        *,
        excerpt: str = "",
        src_verified: bool = False,
    ) -> DraftTriageResult:
        return DraftTriageResult(
            draft_id=draft_id,
            program_handle=program_handle,
            rule_id=rule_id,
            file_path=file_path,
            line_number=int(line_number or 1),
            verdict=verdict,
            target_ticket_state=state,
            reason_code=code,
            explanation=explanation,
            evidence_excerpt=excerpt[:240],
            source_verified=src_verified,
            checks_run=checks_run,
        )

    # 1. Locale / i18n translation bundles (frequent AISCAN-001 / RTL unicode false positives)
    checks_run.append("path_locale_and_tooling")
    if any(seg in _LOCALE_SEGMENTS for seg in low_parts[:-1]) or _LOCALE_FILE_RX.match(filename):
        return _reject(
            TRIAGE_VERDICT_REFUTED_FP,
            "informative_prevented",
            "i18n_locale_translation_bundle",
            f"Target file `{norm_path}` is an i18n/localization string bundle, not executable security logic.",
        )

    # 2. Non-production fuzzing, benchmarking, tooling, and test-vector generator scripts
    dir_parts = low_parts[:-1]
    if (
        any(seg in _NON_PROD_TOOLING_SEGMENTS or _NON_PROD_TOOLING_SUBSTR_SEG_RX.search(seg) for seg in dir_parts)
        or _NON_PROD_FILE_RX.search(filename)
        or (
            "tools" in dir_parts
            and any(tok in low_path for tok in ("generate", "bench", "fuzz", "test", "tools/src/bin/"))
        )
    ):
        return _reject(
            TRIAGE_VERDICT_REFUTED_FP,
            "informative_prevented",
            "non_production_tooling_or_fuzz_path",
            f"Target file `{norm_path}` is a non-production fuzzing, benchmark, or developer test-generator tool.",
        )

    # 3. Local developer CLI subcommands (`*/cmds/dev/*`)
    if _DEV_CLI_PATH_RX.search(low_path):
        return _reject(
            TRIAGE_VERDICT_HARDENING_ONLY,
            "hardening_pr_only",
            "local_dev_cli_non_boundary",
            f"Target file `{norm_path}` is a local developer CLI helper (`cmds/dev/`), outside remote HackerOne trust boundaries.",
        )

    # Resolve real source file on disk for deep semantic triage
    resolved_src = _resolve_source_file(file_path, repo_path=repo_path, search_repos=search_repos)
    src_lines = _read_lines_safe(resolved_src) if resolved_src is not None else None
    src_verified = src_lines is not None
    excerpt = ""
    if src_lines:
        l_idx = max(0, min(len(src_lines) - 1, int(line_number or 1) - 1))
        excerpt = src_lines[l_idx].strip()

    ep_up = str(epistemic_status or EpistemicStatus.UNRESOLVED.value).strip().upper()
    is_runtime_proven = ep_up == EpistemicStatus.PROVEN_RUNTIME.value

    # 4. Documented public/shared/dev/test CA keys (e.g., Chia's intentional public P2P `chia_ca.key`)
    checks_run.append("public_shared_ca_key_check")
    if (
        "PRIVATEKEY" in rule_up
        or "TRUFFLEHOG" in rule_up
        or cwe_up == "CWE-798"
        or low_path.endswith((".key", ".pem"))
    ):
        if _PUBLIC_DEV_CA_NAME_RX.search(filename):
            has_sibling_ssl_creator = False
            if resolved_src is not None:
                sib_names = {p.name.lower() for p in resolved_src.parent.iterdir() if p.is_file()}
                has_sibling_ssl_creator = bool(
                    {"create_ssl.py", "chia_ca.crt", "renewedselfsignedca.conf"} & sib_names
                )
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                "documented_public_shared_ca_key",
                (
                    f"`{norm_path}` is an intentionally committed public/shared or dev/test CA key "
                    f"(sibling_ssl_tooling={has_sibling_ssl_creator}), not a leaked private credential."
                ),
                excerpt=excerpt,
                src_verified=src_verified,
            )

    # 5. GitHub Actions workflow expression injection grounding
    checks_run.append("gha_workflow_injection_check")
    if (
        not is_runtime_proven
        and (
            "GHA" in rule_up
            or _GHA_WORKFLOW_PATH_RX.search(low_path)
            or "github actions" in title_low
        )
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_gha_workflow(src_lines, int(line_number or 1))
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 6. Rust panic / unwrap reachability grounding
    checks_run.append("rust_panic_reachability_check")
    if (
        not is_runtime_proven
        and ("PANIC" in rule_up or cwe_up == "CWE-248")
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_rust_panic(src_lines, int(line_number or 1))
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 7. Command / shell / AI prompt injection sink grounding (refutes AISCAN-001 / CWE-77 / CWE-78 false alarms)
    checks_run.append("cmd_and_prompt_sink_grounding")
    is_cmd_or_ai_claim = bool(
        rule_up.startswith("AISCAN")
        or "aiscan" in scanner_low
        or cwe_up in ("CWE-77", "CWE-78")
        or "ai risk finding" in title_low
    )
    if not is_runtime_proven and is_cmd_or_ai_claim and not _GHA_WORKFLOW_PATH_RX.search(low_path) and src_lines is not None:
        l_idx = max(0, min(len(src_lines) - 1, int(line_number or 1) - 1))
        win_txt = "\n".join(src_lines[max(0, l_idx - 12) : min(len(src_lines), l_idx + 13)])
        if not _REAL_CMD_OR_PROMPT_SINK_RX.search(win_txt):
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                "no_command_or_prompt_sink_at_location",
                (
                    f"Source inspection of `{norm_path}:{line_number}` (±12 lines) found ZERO shell, "
                    f"subprocess, eval, or LLM-prompt execution sink matching `{rule_id}` ({cwe_up})."
                ),
                excerpt=excerpt,
                src_verified=True,
            )

    # 8. Fail-open local config default helper grounding (`INV-RULE5-FAIL-OPEN` / `CWE-636`)
    checks_run.append("fail_open_config_default_check")
    if not is_runtime_proven and ("FAIL-OPEN" in rule_up or cwe_up == "CWE-636") and src_lines is not None:
        file_txt = "\n".join(src_lines)
        l_idx = max(0, min(len(src_lines) - 1, int(line_number or 1) - 1))
        win_txt = "\n".join(src_lines[max(0, l_idx - 15) : min(len(src_lines), l_idx + 15)])
        if _ENOENT_DEFAULT_CATCH_RX.search(win_txt) and not _AUTH_SECURITY_BOUNDARY_RX.search(file_txt):
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                "local_config_enoent_default_not_auth_boundary",
                (
                    f"`{norm_path}:{line_number}` only returns a default boolean on missing local config "
                    f"(`ENOENT`/`FileNotFoundError`) and rethrows other errors; no authentication or authorization boundary is present."
                ),
                excerpt=excerpt,
                src_verified=True,
            )

    # 9. Path traversal in standalone local/dev scripts without remote handler context
    checks_run.append("path_traversal_boundary_check")
    if not is_runtime_proven and (cwe_up == "CWE-22" or "PATH" in rule_up) and any(
        seg in ("tools", "scripts", "bin") for seg in dir_parts
    ):
        return _reject(
            TRIAGE_VERDICT_HARDENING_ONLY,
            "hardening_pr_only",
            "non_boundary_offline_script_path",
            f"`{norm_path}:{line_number}` is inside a developer script directory (`tools/`/`scripts/`), not an externally reachable endpoint.",
            excerpt=excerpt,
            src_verified=src_verified,
        )

    # 10. Crypto hex test vectors / Rust #[cfg(test)] assertions / blockchain fixtures triggering PHI-HIPAA-* rules
    checks_run.append("phi_crypto_hex_or_test_fixture_check")
    is_phi_claim = bool(
        rule_up.startswith("PHI-")
        or cwe_up == "CWE-359"
        or "phiscanner" in scanner_low
        or "phi" in scanner_low
        or "hipaa phi" in title_low
    )
    if not is_runtime_proven and is_phi_claim:
        if _PHI_BLOCKCHAIN_FIXTURE_PATH_RX.search(low_path):
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                "phi_blockchain_test_fixture_fp",
                f"`{norm_path}:{line_number}` is a blockchain/generator test fixture whose numeric amounts/hashes falsely match PHI/PAN regexes.",
                excerpt=excerpt,
                src_verified=src_verified,
            )
        if src_lines is not None:
            l_idx = max(0, min(len(src_lines) - 1, int(line_number or 1) - 1))
            target_ln = src_lines[l_idx]
            win_txt = "\n".join(src_lines[max(0, l_idx - 3) : min(len(src_lines), l_idx + 4)])
            in_rust_test = low_path.endswith(".rs") and _is_inside_rust_test(src_lines, int(line_number or 1))
            has_crypto_hex = bool(_PHI_CRYPTO_HEX_LITERAL_RX.search(target_ln) or _PHI_CRYPTO_HEX_LITERAL_RX.search(win_txt))
            if in_rust_test or has_crypto_hex:
                return _reject(
                    TRIAGE_VERDICT_REFUTED_FP,
                    "informative_prevented",
                    "phi_crypto_hex_or_test_vector_fp",
                    (
                        f"Source inspection of `{norm_path}:{line_number}` confirmed a cryptographic hex literal "
                        f"or Rust test assertion (`in_rust_test={in_rust_test}`, `crypto_hex={has_crypto_hex}`), not real HIPAA PHI."
                    ),
                    excerpt=excerpt,
                    src_verified=True,
                )

    # Passed all deterministic refutation checks!
    if is_runtime_proven and bool(submission_eligible):
        return DraftTriageResult(
            draft_id=draft_id,
            program_handle=program_handle,
            rule_id=rule_id,
            file_path=file_path,
            line_number=int(line_number or 1),
            verdict=TRIAGE_VERDICT_PASSED_COMPLETED,
            target_ticket_state="ready_to_submit",
            reason_code="triage_passed_completed_runtime_proven",
            explanation=(
                f"Passed all {len(checks_run)} deterministic source-grounded triage checks with "
                "PROVEN_RUNTIME evidence and zero submission-gate violations."
            ),
            evidence_excerpt=excerpt[:240],
            source_verified=src_verified,
            checks_run=checks_run,
        )

    return DraftTriageResult(
        draft_id=draft_id,
        program_handle=program_handle,
        rule_id=rule_id,
        file_path=file_path,
        line_number=int(line_number or 1),
        verdict=TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC,
        target_ticket_state="needs_live_poc",
        reason_code="triage_passed_needs_live_runtime_poc",
        explanation=(
            f"Passed all {len(checks_run)} deterministic triage checks as an actionable production "
            f"candidate (epistemic={ep_up}); requires Level 3 live runtime PoC before HackerOne submission."
        ),
        evidence_excerpt=excerpt[:240],
        source_verified=src_verified,
        checks_run=checks_run,
    )


def _extract_file_and_line_from_draft_obj(draft: Any) -> Tuple[str, int]:
    """Extracts the most specific relative/absolute file path and line number from a HackerOneReportDraft."""
    vuln_info = str(getattr(draft, "vulnerability_information", "") or "")
    m_asset = re.search(r"-\s+\*\*Asset / File\*\*:\s*`([^`]+?)(?::(\d+))?`", vuln_info)
    if m_asset:
        return m_asset.group(1).strip(), int(m_asset.group(2) or 1)
    asset = str(getattr(draft, "asset_identifier", "") or "").strip()
    m_col = re.match(r"^(.+?):(\d+)$", asset)
    if m_col:
        return m_col.group(1).strip(), int(m_col.group(2))
    return asset, 1


def triage_hackerone_draft(
    draft: Any,
    *,
    repo_path: Optional[Union[str, Path]] = None,
    search_repos: Sequence[Union[str, Path]] = (),
    ticket_store: Optional[Any] = None,
    archive_fp_markdown: bool = True,
) -> DraftTriageResult:
    """
    Triages a `HackerOneReportDraft` object, updates its SQLite ticket state when refuted,
    and optionally archives confirmed FP Markdown drafts into `reports/hackerone/triaged_out/`
    (lossless — never deleted).
    """
    file_path, line_num = _extract_file_and_line_from_draft_obj(draft)
    res = triage_draft_candidate(
        draft_id=str(getattr(draft, "draft_id", "") or ""),
        program_handle=str(getattr(draft, "program_handle", "") or ""),
        rule_id=str(getattr(draft, "source_rule_id", "") or ""),
        title=str(getattr(draft, "title", "") or ""),
        cwe=str(getattr(draft, "weakness_cwe", "") or ""),
        scanner=str(getattr(draft, "source_scanner", "") or ""),
        file_path=file_path,
        line_number=line_num,
        epistemic_status=str(getattr(draft, "epistemic_status", "") or EpistemicStatus.UNRESOLVED.value),
        submission_eligible=bool(getattr(draft, "submission_eligible", False)),
        evidence=str(getattr(draft, "vulnerability_information", "") or "")[:1500],
        description=str(getattr(draft, "impact", "") or "")[:800],
        repo_path=repo_path,
        search_repos=search_repos,
    )
    if res.is_rejected:
        _apply_rejection_actions(
            res,
            markdown_path=str(getattr(draft, "markdown_path", "") or ""),
            ticket_store=ticket_store,
            archive_fp_markdown=archive_fp_markdown,
        )
    return res


def _apply_rejection_actions(
    res: DraftTriageResult,
    *,
    markdown_path: str = "",
    ticket_store: Optional[Any] = None,
    archive_fp_markdown: bool = True,
) -> None:
    """Losslessly transitions ticket state and archives refuted FP Markdown out of active drafts."""
    if ticket_store is not None and res.draft_id:
        try:
            if ticket_store.get_ticket(res.draft_id) is not None:
                ticket_store.transition_state(
                    res.draft_id,
                    res.target_ticket_state,
                    reason=f"auto_triage:{res.reason_code}: {res.explanation[:220]}",
                    actor="autonomous_triage",
                )
        except Exception:
            pass

    if archive_fp_markdown and markdown_path:
        src_md = Path(markdown_path)
        if src_md.is_file() and src_md.parent.name.lower() != "triaged_out":
            try:
                archive_dir = src_md.parent / "triaged_out"
                archive_dir.mkdir(parents=True, exist_ok=True)
                dest_md = archive_dir / src_md.name
                banner = (
                    f"> **[AUTO-TRIAGED OUT — DO NOT SUBMIT TO HACKERONE]**  \n"
                    f"> - **Verdict**: `{res.verdict}` (`ticket_state={res.target_ticket_state}`)  \n"
                    f"> - **Reason**: `{res.reason_code}`  \n"
                    f"> - **Source Verified**: `{res.source_verified}`  \n"
                    f"> - **Explanation**: {res.explanation}  \n"
                    f"> - **Triaged At**: `{res.triaged_at}`\n\n"
                )
                orig_text = src_md.read_text(encoding="utf-8", errors="replace")
                if "[AUTO-TRIAGED OUT — DO NOT SUBMIT TO HACKERONE]" not in orig_text:
                    dest_md.write_text(banner + orig_text, encoding="utf-8")
                else:
                    shutil.copy2(src_md, dest_md)
                src_md.unlink(missing_ok=True)
                res.archived_path = str(dest_md)
            except OSError:
                pass


def parse_markdown_draft_metadata(md_path: Union[str, Path]) -> Dict[str, Any]:
    """Parses structured header metadata from a local RFCHunt HackerOne Markdown draft."""
    p = Path(md_path)
    text = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
    title_m = re.search(r"(?m)^#\s+(.+)$", text)
    prog_m = re.search(r"-\s+\*\*HackerOne Program\*\*:\s*`([^`]+)`", text)
    cwe_m = re.search(r"-\s+\*\*Weakness\*\*:\s*`([^`]+)`", text)
    ep_m = re.search(r"-\s+\*\*Epistemic Status\*\*:\s*`([^`]+)`", text)
    gate_m = re.search(r"-\s+\*\*Zero-Violation Submission Gate\*\*:\s*`can_submit=(True|False)`", text)
    asset_file_m = re.search(r"-\s+\*\*Asset / File\*\*:\s*`([^`]+?)(?::(\d+))?`", text)
    asset_fallback_m = re.search(r"-\s+\*\*Asset\*\*:\s*`([^`]+?)(?::(\d+))?`", text)
    det_m = re.search(r"detected by\s*`([^`]+)`\s*/\s*`([^`]+)`", text)

    file_path = ""
    line_num = 1
    if asset_file_m:
        file_path = asset_file_m.group(1).strip()
        line_num = int(asset_file_m.group(2) or 1)
    elif asset_fallback_m:
        file_path = asset_fallback_m.group(1).strip()
        line_num = int(asset_fallback_m.group(2) or 1)

    prog_handle = prog_m.group(1).strip() if prog_m else ""
    # Reconstruct deterministic draft_id from filename suffix (`<program>_<rule>_<fp8>.md`) if present
    draft_id = ""
    fn_m = re.match(r"^([A-Za-z0-9_-]+)_([A-Za-z0-9_.-]+)_([0-9a-f]{8})\.md$", p.name, re.IGNORECASE)
    if fn_m and prog_handle:
        draft_id = f"H1-{prog_handle.upper()}-{fn_m.group(3).upper()}"

    return {
        "draft_id": draft_id,
        "program_handle": prog_handle,
        "title": title_m.group(1).strip() if title_m else p.stem,
        "cwe": cwe_m.group(1).strip() if cwe_m else "",
        "epistemic_status": ep_m.group(1).strip() if ep_m else EpistemicStatus.UNRESOLVED.value,
        "submission_eligible": bool(gate_m and gate_m.group(1) == "True"),
        "file_path": file_path,
        "line_number": line_num,
        "scanner": det_m.group(1).strip() if det_m else "",
        "rule_id": det_m.group(2).strip() if det_m else (fn_m.group(2) if fn_m else ""),
        "markdown_path": str(p),
        "is_autohunt_generated": bool(prog_m and det_m),
    }


def triage_existing_markdown_drafts(
    drafts_dir: Union[str, Path],
    *,
    program_handle: Optional[str] = None,
    search_repos: Sequence[Union[str, Path]] = (),
    ticket_store: Optional[Any] = None,
    archive_fp_markdown: bool = True,
    autohunt_generated_only: bool = True,
) -> Dict[str, Any]:
    """
    Scans and triages existing local Markdown drafts in `drafts_dir` (non-recursive; ignores
    `triaged_out/`). Refuted FPs are losslessly archived to `triaged_out/` and updated in SQLite.
    """
    root = Path(drafts_dir)
    if not root.is_dir():
        return {
            "status": "no_drafts_dir",
            "total_evaluated": 0,
            "passed_completed": 0,
            "passed_needs_live_poc": 0,
            "refuted_fp": 0,
            "hardening_only": 0,
            "results": [],
        }

    results: List[DraftTriageResult] = []
    prog_low = str(program_handle or "").strip().lower()
    for md_file in sorted(root.glob("*.md")):
        meta = parse_markdown_draft_metadata(md_file)
        if autohunt_generated_only and not meta["is_autohunt_generated"]:
            continue
        if prog_low and meta["program_handle"].lower() != prog_low:
            continue
        res = triage_draft_candidate(
            draft_id=meta["draft_id"],
            program_handle=meta["program_handle"],
            rule_id=meta["rule_id"],
            title=meta["title"],
            cwe=meta["cwe"],
            scanner=meta["scanner"],
            file_path=meta["file_path"],
            line_number=meta["line_number"],
            epistemic_status=meta["epistemic_status"],
            submission_eligible=meta["submission_eligible"],
            search_repos=search_repos,
        )
        if res.is_rejected:
            _apply_rejection_actions(
                res,
                markdown_path=str(md_file),
                ticket_store=ticket_store,
                archive_fp_markdown=archive_fp_markdown,
            )
        results.append(res)

    return {
        "status": "completed",
        "total_evaluated": len(results),
        "passed_completed": sum(1 for r in results if r.verdict == TRIAGE_VERDICT_PASSED_COMPLETED),
        "passed_needs_live_poc": sum(1 for r in results if r.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC),
        "refuted_fp": sum(1 for r in results if r.verdict == TRIAGE_VERDICT_REFUTED_FP),
        "hardening_only": sum(1 for r in results if r.verdict == TRIAGE_VERDICT_HARDENING_ONLY),
        "results": [r.to_dict() for r in results],
    }


def triage_stale_sql_tickets(
    ticket_store: Any,
    *,
    program_handle: Optional[str] = None,
    search_repos: Sequence[Union[str, Path]] = (),
    states: Sequence[str] = ("needs_live_poc", "draft_local"),
    limit: int = 100,
) -> Dict[str, Any]:
    """
    Audits existing SQLite tickets in `states` against deterministic source/path triage rules
    (including test-fixture PHI false positives like `pool-2-1-0.txt` / `block-e5002df2.txt`)
    and transitions confirmed false positives to `informative_prevented` / `hardening_pr_only`.
    """
    if ticket_store is None:
        return {"status": "no_ticket_store", "evaluated": 0, "transitioned": 0}
    evaluated = 0
    transitioned = 0
    details: List[Dict[str, Any]] = []
    phi_fixture_rx = re.compile(
        r"(?:exposed\s+hipaa\s+phi|phi\s*\((?:pan|npi|ssn)\))",
        re.IGNORECASE,
    )
    fixture_file_rx = re.compile(
        r"(?:^|/)(?:generator[-_]tests?|tests?|fixtures?|testdata|pool-\d|block-[0-9a-f]{6,})",
        re.IGNORECASE,
    )
    for st in states:
        try:
            rows = ticket_store.list_tickets(program_handle=program_handle, state=st, limit=limit)
        except Exception:
            continue
        for row in rows:
            did = str(row.get("draft_id") or "").strip()
            if not did:
                continue
            evaluated += 1
            title = str(row.get("title") or "")
            asset = str(row.get("asset_identifier") or "")
            asset_path, asset_line = _split_asset_path_and_line(asset)
            md_path = str(row.get("local_markdown_path") or "")
            if md_path and Path(md_path).is_file():
                try:
                    md_meta = parse_markdown_draft_metadata(md_path)
                    if md_meta.get("file_path"):
                        asset_path = str(md_meta["file_path"])
                        asset_line = int(md_meta.get("line_number") or asset_line)
                except Exception:
                    pass
            asset_norm = asset_path.replace("\\", "/")
            rule_id = str(row.get("source_rule_id") or "")
            cwe = str(row.get("weakness_cwe") or "")
            scanner = str(row.get("source_scanner") or "")
            ep = str(row.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value)
            # 1. Catch legacy test-fixture / blockchain-hash / crypto-hex PHI false-positive tickets
            if (
                str(ep).strip().upper() != EpistemicStatus.PROVEN_RUNTIME.value
                and phi_fixture_rx.search(title)
                and (
                    fixture_file_rx.search(asset_norm)
                    or asset_norm.lower().endswith((".txt", ".hex", ".clsp"))
                    or _PHI_CRYPTO_RUST_BASENAME_RX.search(asset_norm)
                )
            ):
                try:
                    ticket_store.transition_state(
                        did,
                        "informative_prevented",
                        reason="auto_triage:legacy_test_fixture_phi_fp",
                        actor="autonomous_triage",
                    )
                    transitioned += 1
                    details.append({"draft_id": did, "reason_code": "legacy_test_fixture_phi_fp"})
                except Exception:
                    pass
                continue
            # 2. Run standard source-grounded candidate triage
            res = triage_draft_candidate(
                draft_id=did,
                program_handle=str(row.get("program_handle") or ""),
                rule_id=rule_id,
                title=title,
                cwe=cwe,
                scanner=scanner,
                file_path=asset_path,
                line_number=asset_line,
                epistemic_status=ep,
                submission_eligible=False,
                search_repos=search_repos,
            )
            if res.is_rejected:
                try:
                    ticket_store.transition_state(
                        did,
                        res.target_ticket_state,
                        reason=f"auto_triage:{res.reason_code}",
                        actor="autonomous_triage",
                    )
                    transitioned += 1
                    details.append({"draft_id": did, "reason_code": res.reason_code})
                except Exception:
                    pass
    return {
        "status": "completed",
        "evaluated": evaluated,
        "transitioned": transitioned,
        "details": details,
    }


__all__ = [
    "DraftTriageResult",
    "TRIAGE_VERDICT_HARDENING_ONLY",
    "TRIAGE_VERDICT_PASSED_COMPLETED",
    "TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC",
    "TRIAGE_VERDICT_REFUTED_FP",
    "parse_markdown_draft_metadata",
    "triage_draft_candidate",
    "triage_existing_markdown_drafts",
    "triage_hackerone_draft",
    "triage_stale_sql_tickets",
]
