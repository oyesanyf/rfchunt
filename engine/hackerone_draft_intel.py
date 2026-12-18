"""
Intelligent Context-Grounded & ModelFusion-Assisted HackerOne Draft Engine
===========================================================================

Upgrades RFCHunt HackerOne drafts from generic template fallbacks into grounded,
triage-ready vulnerability reports while strictly preserving epistemic rigor and
the 14-check zero-violation submission gate:

  1. Source & Sibling-Invariant Context Extraction:
     - Safely reads bounded source lines around `file_path:line_number` (refusing
       symlinks, Windows NTFS junctions, and traversal outside `repo_root`).
     - Scans bounded sibling modules in the same repository for contrasting
       defensive guards (e.g., `encodeURIComponent`, `validate*`, `assert*`,
       `isTrustedOrigin`, `sanitize*`, allowlist regexes).
  2. Program Policy & STRIDE Boundary Alignment:
     - Extracts matching qualifying scope / valid-report clauses from the target
       program's RoE / `SECURITY.md` text and pairs them with STRIDE trust-boundary
       metadata.
  3. Language-Appropriate Local Verification Checklist:
     - Maps each finding via `engine.evidence_verifiers.plan_verification_ladder`
       to concrete non-destructive local verifier steps (`hypothesis`,
       `fast_check`, `go_race_detector`, `miri`, `cbmc`, `coyote`, etc.) and
       `PatchDeltaReproducerVerifier` so `poe_level < 3` drafts show the exact
       local check required to legitimately satisfy `missing_live_runtime_poc`.
  4. Optional Fact-Locked Redacted Local ModelFusion Enrichment:
     - Runs local `FusionArbiter(force_ollama=True)` only when enabled, online
       (`RFCHUNT_OFFLINE != "1"` and outside `pytest` unless `llm_synthesizer_fn`
       is injected), and `not dry_run`.
     - Scrubs all inputs/outputs for secrets + HIPAA PHI, sanitizes untrusted code
       against prompt injection, and rejects fabricated `PROVEN_RUNTIME` /
       `poe_level=3` claims when epistemic status is static.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import logging
import os
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from engine.evidence_verifiers import plan_verification_ladder
from engine.execution_policy import sanitize_for_llm_prompt

logger = logging.getLogger("rfchunt.hackerone_draft_intel")

_EXT_TO_FENCE: Dict[str, str] = {
    ".ts": "ts",
    ".tsx": "tsx",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".jsx": "jsx",
    ".py": "python",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".java": "java",
    ".kt": "kotlin",
    ".cs": "csharp",
    ".php": "php",
    ".rb": "ruby",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
}

_SKIP_SIBLING_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "dist",
        "build",
        "out",
        "target",
        "__pycache__",
        ".pytest_cache",
        "venv",
        ".venv",
        "test",
        "tests",
        "__tests__",
        "fixtures",
        "mocks",
    }
)

_BUG_CLASS_SIBLING_PATTERNS: Dict[str, Tuple[re.Pattern[str], str]] = {
    "path_traversal": (
        re.compile(
            r"\b(?:encodeURIComponent|assert[A-Z]\w*|validate[A-Z]\w*|normalize[A-Z]\w*|"
            r"isSafePath|canonicalize|resolveSafePath|SNOWFLAKE_RE|UUID_RE|_PATTERN)\b"
        ),
        "path/identifier validation or URL encoding",
    ),
    "ssrf": (
        re.compile(
            r"\b(?:TRUSTED_[A-Z_]*HOSTS|ALLOWED_[A-Z_]*HOSTS|isTrustedOrigin|"
            r"validateUrl|validateTarget|allowlist|whitelist|isLoopback)\b"
        ),
        "host/origin allowlist validation",
    ),
    "origin_bypass": (
        re.compile(
            r"\b(?:isTrustedOrigin|assertTargetOrigin|hasAmbiguousPath|"
            r"canonicalOrigin|allowedOrigins|validateRedirect)\b"
        ),
        "canonical origin / redirect validation",
    ),
    "authz": (
        re.compile(
            r"\b(?:requireAuth|checkPermission|enforceScope|createScopeGuard|"
            r"authorize|assertAuthorized|verifyToken|requireRole)\b"
        ),
        "authorization / scope enforcement",
    ),
    "general_guard": (
        re.compile(
            r"\b(?:encodeURIComponent|isTrustedOrigin|validate[A-Z]\w*|assert[A-Z]\w*|"
            r"sanitize[A-Z]\w*|normalize[A-Z]\w*|enforce[A-Z]\w*)\b"
        ),
        "input / boundary guard",
    ),
}

_PROOF_FABRICATION_RX = re.compile(
    r"(?:poe_level\s*[=:]\s*3|PROVEN_RUNTIME|live\s+production\s+exploit\s+(?:verified|confirmed)|"
    r"confirmed\s+on\s+(?:live|production)|bypassed\s+hackerone)",
    re.IGNORECASE,
)

_MAX_SOURCE_FILE_BYTES = 256 * 1024
_MAX_SIBLING_FILE_BYTES = 64 * 1024
_MAX_SIBLING_FILES_SCANNED = 25


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if callable(is_junction) and bool(is_junction()):
            return True
    except OSError:
        return True
    return False


def _resolve_safe_source_file(
    raw_file_path: str,
    repo_root: Optional[Union[str, Path]],
) -> Tuple[Optional[Path], str]:
    """
    Safely resolves `raw_file_path` to an existing regular non-link file without
    allowing directory traversal outside `repo_root` when `repo_root` is given.
    """
    raw = str(raw_file_path or "").strip()
    if not raw or raw in ("repository", "network-target"):
        return None, raw

    cand = Path(raw)
    if repo_root is not None:
        root = Path(repo_root)
        if not root.is_dir() or _is_link_or_junction(root):
            return None, raw
        try:
            root_res = root.resolve(strict=True)
            joined = cand if cand.is_absolute() else (root_res / cand)
            if _is_link_or_junction(joined):
                return None, raw
            resolved = joined.resolve(strict=True)
            if not resolved.is_relative_to(root_res):
                return None, raw
            if not resolved.is_file() or resolved.stat().st_size > _MAX_SOURCE_FILE_BYTES:
                return None, raw
            rel = str(resolved.relative_to(root_res)).replace("\\", "/")
            return resolved, rel
        except (OSError, ValueError):
            return None, raw

    try:
        if cand.is_file() and not _is_link_or_junction(cand):
            if cand.stat().st_size <= _MAX_SOURCE_FILE_BYTES:
                return cand.resolve(strict=True), str(cand).replace("\\", "/")
    except OSError:
        pass
    return None, raw


def _infer_bug_pattern_key(finding: Dict[str, Any]) -> str:
    blob = " ".join(
        [
            str(finding.get("cwe") or finding.get("cwe_id") or ""),
            str(finding.get("rule_id") or ""),
            str(finding.get("title") or ""),
            str(finding.get("description") or "")[:600],
        ]
    ).lower()
    if any(k in blob for k in ("cwe-22", "traversal", "path", "fragment", "encode")):
        return "path_traversal"
    if any(k in blob for k in ("cwe-918", "ssrf", "serviceurl", "connector")):
        return "ssrf"
    if any(k in blob for k in ("cwe-601", "cwe-346", "origin", "redirect", "trustedorigins")):
        return "origin_bypass"
    if any(k in blob for k in ("cwe-863", "cwe-284", "scope", "auth", "bypass")):
        return "authz"
    return "general_guard"


def _iter_sibling_candidates(primary_file: Path, repo_root: Path) -> List[Path]:
    """Collects bounded non-test sibling files with the same extension under `repo_root`."""
    ext = primary_file.suffix.lower()
    if not ext:
        return []
    candidates: List[Path] = []
    seen: set[Path] = {primary_file}

    search_roots: List[Path] = [primary_file.parent]
    # Walk up at most two levels (e.g., packages/adapter-discord/src -> packages/)
    cur = primary_file.parent
    for _ in range(2):
        parent = cur.parent
        if parent == cur:
            break
        if parent.is_relative_to(repo_root) and parent != repo_root.parent:
            search_roots.append(parent)
        cur = parent

    for sroot in search_roots:
        if len(candidates) >= _MAX_SIBLING_FILES_SCANNED:
            break
        try:
            entries = sorted(sroot.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if len(candidates) >= _MAX_SIBLING_FILES_SCANNED:
                break
            if _is_link_or_junction(entry):
                continue
            if entry.is_file() and entry.suffix.lower() == ext and entry not in seen:
                seen.add(entry)
                candidates.append(entry)
            elif entry.is_dir() and entry.name.lower() not in _SKIP_SIBLING_DIRS:
                # Inspect one level deep inside sibling modules (e.g., packages/adapter-*/src/index.ts)
                for sub_rel in ("src", "lib", "."):
                    sub_dir = entry / sub_rel if sub_rel != "." else entry
                    if not sub_dir.is_dir() or _is_link_or_junction(sub_dir):
                        continue
                    try:
                        sub_files = sorted(sub_dir.iterdir(), key=lambda p: p.name)
                    except OSError:
                        continue
                    for sf in sub_files:
                        if len(candidates) >= _MAX_SIBLING_FILES_SCANNED:
                            break
                        if (
                            sf.is_file()
                            and not _is_link_or_junction(sf)
                            and sf.suffix.lower() == ext
                            and sf not in seen
                        ):
                            seen.add(sf)
                            candidates.append(sf)
    return candidates


def extract_code_and_sibling_context(
    finding: Dict[str, Any],
    *,
    repo_root: Optional[Union[str, Path]] = None,
    scrub_fn: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """
    Reads bounded source lines around the finding location and locates sibling-module
    defensive guards for invariant contrast.
    """
    scrub = scrub_fn or (lambda s: str(s or ""))
    raw_file = str(finding.get("file_path") or finding.get("file") or "repository")
    line_num = max(1, int(finding.get("line_number") or finding.get("line") or 1))
    resolved_file, rel_display = _resolve_safe_source_file(raw_file, repo_root)

    if resolved_file is None:
        return {
            "resolved_path": "",
            "display_path": rel_display or raw_file,
            "code_fence": _EXT_TO_FENCE.get(Path(raw_file).suffix.lower(), "text"),
            "snippet": "",
            "sibling_contrasts": [],
            "guard_description": "",
        }

    fence = _EXT_TO_FENCE.get(resolved_file.suffix.lower(), "text")
    snippet = ""
    try:
        lines = resolved_file.read_text(encoding="utf-8", errors="replace").splitlines()
        start_idx = max(0, line_num - 7)
        end_idx = min(len(lines), line_num + 8)
        rendered = [
            f"{'>' if (idx + 1) == line_num else ' '} L{idx + 1}: {lines[idx]}"
            for idx in range(start_idx, end_idx)
        ]
        snippet = scrub("\n".join(rendered)[:1800])
    except OSError:
        snippet = ""

    sibling_contrasts: List[Dict[str, Any]] = []
    pat_key = _infer_bug_pattern_key(finding)
    guard_rx, guard_desc = _BUG_CLASS_SIBLING_PATTERNS[pat_key]
    eff_root = Path(repo_root).resolve(strict=False) if repo_root else resolved_file.parent
    if eff_root.is_dir():
        for sib in _iter_sibling_candidates(resolved_file, eff_root):
            if len(sibling_contrasts) >= 4:
                break
            try:
                if sib.stat().st_size > _MAX_SIBLING_FILE_BYTES:
                    continue
                sib_lines = sib.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for idx, ln in enumerate(sib_lines, start=1):
                if guard_rx.search(ln):
                    try:
                        sib_rel = str(sib.relative_to(eff_root)).replace("\\", "/")
                    except ValueError:
                        sib_rel = sib.name
                    sibling_contrasts.append(
                        {
                            "file": sib_rel,
                            "line": idx,
                            "snippet": scrub(ln.strip()[:160]),
                        }
                    )
                    break

    return {
        "resolved_path": str(resolved_file),
        "display_path": rel_display or raw_file,
        "code_fence": fence,
        "snippet": snippet,
        "sibling_contrasts": sibling_contrasts,
        "guard_description": guard_desc if sibling_contrasts else "",
    }


def extract_policy_alignment(
    finding: Dict[str, Any],
    *,
    program_handle: str,
    policy_text: str = "",
    policy_rules: Optional[Dict[str, Any]] = None,
    scrub_fn: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """
    Matches finding characteristics against program RoE / SECURITY.md text to surface
    concrete qualifying-scope alignment clauses.
    """
    scrub = scrub_fn or (lambda s: str(s or ""))
    excerpts: List[str] = []
    text = str(policy_text or "").strip()
    if text:
        blob = " ".join(
            [
                str(finding.get("title") or ""),
                str(finding.get("cwe") or finding.get("cwe_id") or ""),
                str(finding.get("rule_id") or ""),
                str(finding.get("description") or "")[:500],
            ]
        ).lower()
        keywords = {
            tok
            for tok in re.findall(r"[a-z]{4,}", blob)
            if tok not in {"this", "that", "with", "from", "into", "when", "where", "which"}
        }
        keywords.update({"valid", "scope", "boundary", "bypass", "authorization", "authentication", "ssrf", "traversal", "token"})

        scored_lines: List[Tuple[int, str]] = []
        seen_lines: set[str] = set()
        for raw_ln in re.split(r"[\r\n]+|(?<=[.!?])\s+", text):
            cleaned = " ".join(raw_ln.strip().lstrip("-*• ").split())
            if len(cleaned) < 20 or len(cleaned) > 320:
                continue
            low = cleaned.lower()
            if low in seen_lines:
                continue
            score = sum(1 for kw in keywords if kw in low)
            if any(marker in low for marker in ("valid report", "in scope", "in-scope", "eligible", "scope guard", "trust boundary")):
                score += 2
            if score >= 2:
                seen_lines.add(low)
                scored_lines.append((score, cleaned))
        scored_lines.sort(key=lambda item: -item[0])
        excerpts = [scrub(line) for _, line in scored_lines[:3]]

    rules = dict(policy_rules or {})
    tier = str(rules.get("automation_tier") or "in_scope_only_manual_verify")
    ai_req = bool(rules.get("ai_disclosure_required", False))
    poc_req = bool(rules.get("poc_required", True))
    in_scope = [str(x) for x in (rules.get("in_scope_repos") or []) + (rules.get("in_scope_hosts") or []) if str(x).strip()]
    summary = (
        f"Program `{program_handle}` RoE tier=`{tier}`, `poc_required={poc_req}`, "
        f"`ai_disclosure_required={ai_req}`"
        + (f", tracked scope assets={', '.join(in_scope[:4])}" if in_scope else "")
    )
    return {"summary": scrub(summary), "excerpts": excerpts}


def build_local_verification_checklist(
    finding: Dict[str, Any],
    *,
    repo_root: Optional[Union[str, Path]] = None,
    ev_dict: Optional[Dict[str, Any]] = None,
    poe_level: int = 1,
    epistemic_status: str = "PROVEN_STATIC_INVARIANT",
    scrub_fn: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """
    Generates a non-destructive, language-appropriate local verification checklist
    using RFCHunt's verification ladder so `poe_level < 3` drafts clarify exactly
    how to earn Level 3 runtime proof without bypassing the zero-violation gate.
    """
    scrub = scrub_fn or (lambda s: str(s or ""))
    try:
        ladder = plan_verification_ladder(finding, repo_path=repo_root, resources={})
    except Exception:
        ladder = {
            "language": "general",
            "bug_class": "general",
            "recommended_tools": ["targeted_boundary_test"],
            "rationale": "Non-destructive invariant assertion against target boundary code.",
        }

    lang = str(ladder.get("language") or "general")
    bug_class = str(ladder.get("bug_class") or "general")
    tools = [str(t) for t in (ladder.get("recommended_tools") or [])]
    rationale = scrub(str(ladder.get("rationale") or ""))
    rp = (ev_dict or {}).get("runtime_poc") or {}
    rec_cmd = scrub(str(rp.get("recommended_command") or "").strip())

    if int(poe_level) >= 3 and str(epistemic_status).upper() == "PROVEN_RUNTIME":
        items = [
            f"Runtime proof established at `poe_level={poe_level}` (`PROVEN_RUNTIME`).",
            f"Target language/class: `{lang}` / `{bug_class}` (ladder: `{', '.join(tools) or 'runtime'}`).",
        ]
        if rec_cmd:
            items.append(f"Recorded verifier command: `{rec_cmd}`")
        return {
            "heading": "Runtime Verification Status",
            "language": lang,
            "bug_class": bug_class,
            "recommended_tools": tools,
            "items": items,
        }

    target_arg = str(repo_root) if repo_root else "<target_repo_dir>"
    items = [
        (
            f"Current tier is `{epistemic_status}` (`poe_level={poe_level}`): held fail-closed "
            "on `missing_live_runtime_poc` until Level 3 local runtime verification passes."
        ),
        f"Target language/class detected: `{lang}` / `{bug_class}` -> recommended verifier ladder: `{', '.join(tools) or 'runtime_test'}` ({rationale}).",
        f"Run RFCHunt's defensive evidence verifier locally: `python main.py verify-evidence --folder {target_arg} --json`.",
        (
            "Execute a fail-before-fix / pass-after-fix regression test via `PatchDeltaReproducerVerifier` "
            "against a local checkout (`failed_before_fix=True`, `passed_after_fix=True`) before submitting."
        ),
    ]
    if rec_cmd:
        items.append(f"Cash/Runtime PoE runner suggestion: `{rec_cmd}`")

    return {
        "heading": "Authorized Local Verification Checklist (Required Before Submitting)",
        "language": lang,
        "bug_class": bug_class,
        "recommended_tools": tools,
        "items": [scrub(it) for it in items],
    }


def _sanitize_and_fact_lock_llm_output(
    raw_llm: Any,
    *,
    epistemic_status: str,
    poe_level: int,
    scrub_fn: Callable[[str], str],
) -> Dict[str, Any]:
    """
    Validates, scrubs, and fact-locks optional ModelFusion narrative output so an LLM
    can improve clarity without ever fabricating runtime proof or leaking secrets/PHI.
    """
    if not isinstance(raw_llm, dict):
        return {}
    data = raw_llm.get("data") if isinstance(raw_llm.get("data"), dict) and "executive_summary" not in raw_llm else raw_llm
    if not isinstance(data, dict):
        return {}

    is_runtime_proven = str(epistemic_status or "").upper() == "PROVEN_RUNTIME" and int(poe_level) >= 3

    def _clean_text(val: Any, max_len: int) -> str:
        txt = scrub_fn(str(val or "").strip())
        if not txt:
            return ""
        if not is_runtime_proven and _PROOF_FABRICATION_RX.search(txt):
            # Strip fabricated proof escalation sentences while retaining legitimate prose
            safe_sentences = [
                seg.strip()
                for seg in re.split(r"(?<=[.!?])\s+", txt)
                if seg.strip() and not _PROOF_FABRICATION_RX.search(seg)
            ]
            txt = " ".join(safe_sentences).strip()
        return txt[:max_len]

    steps_raw = data.get("root_cause_steps")
    cleaned_steps: List[str] = []
    if isinstance(steps_raw, list):
        for idx, step in enumerate(steps_raw[:6], start=1):
            st = _clean_text(step, 320)
            if st:
                if not re.match(r"^\d+[.)]\s+", st):
                    st = f"{idx}. {st}"
                cleaned_steps.append(st)

    return {
        "executive_summary": _clean_text(data.get("executive_summary"), 1400),
        "root_cause_steps": cleaned_steps,
        "security_impact": _clean_text(data.get("security_impact"), 1000),
        "remediation_guidance": _clean_text(data.get("remediation_guidance"), 1200),
    }


def synthesize_llm_narrative(
    *,
    finding: Dict[str, Any],
    program_handle: str,
    code_ctx: Dict[str, Any],
    policy_align: Dict[str, Any],
    ev_dict: Optional[Dict[str, Any]],
    checklist: Dict[str, Any],
    epistemic_status: str,
    poe_level: int,
    scrub_fn: Callable[[str], str],
    enable_llm: bool = True,
    dry_run: bool = False,
    llm_synthesizer_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> Tuple[Dict[str, Any], str]:
    """
    Optionally enriches draft prose using secret-redacted, prompt-sanitized telemetry
    and zero-cost local ModelFusion (`FusionArbiter(force_ollama=True)`).
    """
    if dry_run or not enable_llm:
        return {}, "disabled_or_dry_run"

    if llm_synthesizer_fn is None and (
        os.environ.get("RFCHUNT_OFFLINE") == "1" or "PYTEST_CURRENT_TEST" in os.environ
    ):
        return {}, "offline_or_test_skipped"

    sv = (ev_dict or {}).get("stride_verdict") or {}
    payload: Dict[str, Any] = {
        "program_handle": program_handle,
        "title": sanitize_for_llm_prompt(scrub_fn(str(finding.get("title") or "")), max_chars=200),
        "rule_id": str(finding.get("rule_id") or ""),
        "cwe": str(finding.get("cwe") or finding.get("cwe_id") or ""),
        "severity": str(finding.get("severity") or ""),
        "epistemic_status": epistemic_status,
        "poe_level": int(poe_level),
        "file_path": code_ctx.get("display_path") or "",
        "line_number": int(finding.get("line_number") or finding.get("line") or 1),
        "description": sanitize_for_llm_prompt(scrub_fn(str(finding.get("description") or "")), max_chars=700),
        "evidence": sanitize_for_llm_prompt(scrub_fn(str(finding.get("evidence") or "")), max_chars=600),
        "violated_invariant_formula": sanitize_for_llm_prompt(
            scrub_fn(str(finding.get("violated_invariant_formula") or "")), max_chars=300
        ),
        "counterexample_witness": sanitize_for_llm_prompt(
            scrub_fn(str(finding.get("counterexample_witness") or "")), max_chars=400
        ),
        "code_snippet": sanitize_for_llm_prompt(code_ctx.get("snippet") or "", max_chars=900),
        "sibling_contrasts": [
            {
                "file": item.get("file"),
                "line": item.get("line"),
                "snippet": sanitize_for_llm_prompt(str(item.get("snippet") or ""), max_chars=140),
            }
            for item in (code_ctx.get("sibling_contrasts") or [])[:3]
        ],
        "stride": {
            "category": str(sv.get("stride_category") or ""),
            "verdict": str(sv.get("verdict") or ""),
            "target_boundary": str(sv.get("target_boundary") or ""),
        },
        "policy_excerpts": [
            sanitize_for_llm_prompt(ex, max_chars=240) for ex in (policy_align.get("excerpts") or [])[:3]
        ],
        "verification_tools": checklist.get("recommended_tools") or [],
    }

    raw_resp: Optional[Dict[str, Any]] = None
    status = "completed"
    if llm_synthesizer_fn is not None:
        try:
            res = llm_synthesizer_fn(payload)
            raw_resp = res if isinstance(res, dict) else {}
            status = "custom_llm_synthesized"
        except Exception as exc:
            logger.debug("Custom draft LLM synthesizer failed: %s", exc)
            return {}, f"error:{type(exc).__name__}"
    else:
        try:
            from fusion_engine import FusionArbiter

            sys_prompt = (
                "You are a defensive AppSec report writer synthesizing a factual, non-weaponized "
                "HackerOne draft from verified static/invariant telemetry. "
                "NEVER fabricate runtime proof (`PROVEN_RUNTIME`, `poe_level=3`) or claim live "
                "production testing when `epistemic_status` is not `PROVEN_RUNTIME`. "
                "Return JSON with keys: 'executive_summary' (string), 'root_cause_steps' (list of strings), "
                "'security_impact' (string), and 'remediation_guidance' (string)."
            )
            usr_prompt = json.dumps(payload, ensure_ascii=False)[:8000]
            with FusionArbiter(force_ollama=True) as arbiter:
                arb_res = arbiter.arbitrate_structured_json(
                    task_name="hackerone_intelligent_draft",
                    system_prompt=sys_prompt,
                    user_prompt=usr_prompt,
                    default_payload={
                        "executive_summary": "",
                        "root_cause_steps": [],
                        "security_impact": "",
                        "remediation_guidance": "",
                    },
                )
            if str(arb_res.get("status") or "") == "offline_fallback":
                return {}, "offline_skipped"
            raw_resp = arb_res
            status = "modelfusion_local_synthesized"
        except Exception as exc:
            logger.debug("ModelFusion draft enrichment skipped: %s", exc)
            return {}, "offline_skipped"

    locked = _sanitize_and_fact_lock_llm_output(
        raw_resp,
        epistemic_status=epistemic_status,
        poe_level=poe_level,
        scrub_fn=scrub_fn,
    )
    return locked, status


def _derive_github_blob_url(
    finding: Dict[str, Any],
    *,
    repo_root: Optional[Union[str, Path]],
    rel_display: str,
    line_num: int,
) -> str:
    """Derives a clickable https://github.com/<owner>/<repo>/blob/<ref>/<path>#L<line> URL offline if possible."""
    explicit = str(finding.get("github_url") or finding.get("blob_url") or "").strip()
    if explicit.startswith("https://github.com/"):
        return explicit
    repo_url = str(finding.get("repo_url") or "").strip()
    if not repo_url and repo_root is not None:
        cfg_p = Path(repo_root) / ".git" / "config"
        if cfg_p.is_file():
            try:
                cfg_txt = cfg_p.read_text(encoding="utf-8", errors="replace")[:8192]
                m = re.search(r"url\s*=\s*(?:https://github\.com/|git@github\.com:)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?\s*$", cfg_txt, re.MULTILINE)
                if m:
                    repo_url = f"https://github.com/{m.group(1)}"
            except OSError:
                pass
    if repo_url.startswith("https://github.com/") and rel_display and rel_display not in ("repository", "network-target"):
        clean_repo = repo_url.rstrip("/").removesuffix(".git")
        clean_rel = rel_display.replace("\\", "/").lstrip("./")
        return f"{clean_repo}/blob/main/{clean_rel}#L{max(1, int(line_num))}"
    return ""


def _scrub_untrusted_for_ollama(text: str) -> str:
    cleaned = str(text or "")
    try:
        from engine.advisory_exporter import _redact_inline_tokens

        cleaned = _redact_inline_tokens(cleaned)
    except Exception:
        pass
    try:
        from engine.phi_scanner import PresidioGlinerPiiZeroGuard

        guard = PresidioGlinerPiiZeroGuard(enable_ml=False, enable_presidio=False)
        cleaned, _ = guard.scrub_and_prove(cleaned)
    except Exception:
        pass
    return cleaned


def ollama_triage_and_qa(
    *,
    finding: Optional[Dict[str, Any]] = None,
    title: str = "",
    body: str = "",
    code_snippet: str = "",
    endpoint: Optional[str] = None,
    probe_timeout_sec: float = 0.4,
    ollama_qa_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Optional local Ollama semantic triage & Ticket #695414 draft QA.
      - Enforces <=400ms health probe timeout.
      - Fences all untrusted draft/code inputs inside `<untrusted_data nonce="...">`.
      - Strictly labeled `correlated_oracles` / `LLM_HEURISTIC` — NEVER promotes past `UNRESOLVED`.
      - Cleanly bypassed when `RFCHUNT_OFFLINE=1` or Ollama is unreachable.
    """
    f_dict = dict(finding or {})
    eff_title = _scrub_untrusted_for_ollama(title or str(f_dict.get("title") or ""))
    eff_body = _scrub_untrusted_for_ollama(body or str(f_dict.get("description") or ""))
    eff_code = _scrub_untrusted_for_ollama(code_snippet or str(f_dict.get("evidence") or ""))

    fenced_title = sanitize_for_llm_prompt(eff_title, max_chars=240, source="draft_title")
    fenced_body = sanitize_for_llm_prompt(eff_body, max_chars=2400, source="draft_body")
    fenced_code = sanitize_for_llm_prompt(eff_code, max_chars=1200, source="draft_code")
    fenced_prompt = f"{fenced_title}\n{fenced_body}\n{fenced_code}"

    payload = {
        "rule_id": str(f_dict.get("rule_id") or ""),
        "cwe": str(f_dict.get("cwe") or f_dict.get("cwe_id") or ""),
        "fenced_title": fenced_title,
        "fenced_body": fenced_body,
        "fenced_code": fenced_code,
    }

    def _offline_result(reason: str) -> Dict[str, Any]:
        return {
            "status": reason,
            "available": False,
            "evidence_lane": "LLM_HEURISTIC",
            "correlated_oracles": [],
            "can_promote_epistemic": False,
            "max_epistemic_status": "UNRESOLVED",
            "triage_verdict": "UNRESOLVED",
            "qa_issues": [],
            "ai_slop_detected": False,
            "rationale": "",
            "fenced_prompt": fenced_prompt,
        }

    if ollama_qa_fn is None and str(os.environ.get("RFCHUNT_OFFLINE", "")).strip().lower() in ("1", "true", "yes"):
        return _offline_result("offline_bypassed")

    selected_model = "local_ollama"
    if ollama_qa_fn is None:
        try:
            from ollama_manager import OllamaLifecycleManager

            eff_ep = (endpoint or OllamaLifecycleManager.DEFAULT_ENDPOINT).rstrip("/")
            fast_t = min(0.4, max(0.05, float(probe_timeout_sec or 0.4)))
            tags = OllamaLifecycleManager.probe_ollama(endpoint=eff_ep, fast_timeout=fast_t)
            gen_tags = OllamaLifecycleManager.filter_generative_tags(tags or ())
            if not gen_tags:
                return _offline_result("offline_or_unreachable")
            selected_model = gen_tags[0]
        except Exception:
            return _offline_result("offline_or_unreachable")

    raw_resp: Dict[str, Any] = {}
    if ollama_qa_fn is not None:
        try:
            res = ollama_qa_fn(payload)
            raw_resp = dict(res) if isinstance(res, dict) else {}
            selected_model = str(raw_resp.get("model") or selected_model)
        except Exception as exc:
            return _offline_result(f"error:{type(exc).__name__}")
    else:
        try:
            import httpx
            from ollama_manager import OllamaLifecycleManager

            eff_ep = (endpoint or OllamaLifecycleManager.DEFAULT_ENDPOINT).rstrip("/")
            sys_prompt = (
                "You are a strict AppSec semantic triager and Ticket #695414 draft QA reviewer. "
                "Inspect ONLY inside <untrusted_data> tags. Return strict JSON with keys: "
                "'triage_verdict' ('LIKELY_FP'|'ACTIONABLE_NEEDS_POC'|'UNRESOLVED'), "
                "'ai_slop_detected' (bool), 'qa_issues' (list of short strings), 'rationale' (string)."
            )
            from engine.ollama_concurrency_guard import should_disable_thinking_for_json

            draft_payload = {
                "model": selected_model,
                "stream": False,
                "format": "json",
                "messages": [
                    {"role": "system", "content": sys_prompt},
                    {"role": "user", "content": fenced_prompt[:5000]},
                ],
            }
            if should_disable_thinking_for_json(selected_model):
                draft_payload["think"] = False
            resp = httpx.post(
                f"{eff_ep}/api/chat",
                json=draft_payload,
                timeout=8.0,
            )
            if resp.status_code != 200:
                return _offline_result(f"http_{resp.status_code}")
            msg_txt = str(((resp.json().get("message") or {}).get("content")) or "").strip()
            raw_resp = json.loads(msg_txt) if msg_txt.startswith("{") else {}
        except Exception:
            return _offline_result("offline_or_unreachable")

    verdict_raw = str(raw_resp.get("triage_verdict") or "UNRESOLVED").strip().upper()
    if verdict_raw not in ("LIKELY_FP", "ACTIONABLE_NEEDS_POC", "UNRESOLVED"):
        verdict_raw = "UNRESOLVED"
    qa_issues = [str(x)[:200] for x in (raw_resp.get("qa_issues") or []) if str(x).strip()][:10]
    oracle_tag = selected_model if selected_model.lower().startswith("ollama_") else f"ollama_{selected_model}"
    return {
        "status": "completed",
        "available": True,
        "model": selected_model,
        "evidence_lane": "LLM_HEURISTIC",
        "correlated_oracles": [oracle_tag],
        "can_promote_epistemic": False,
        "max_epistemic_status": "UNRESOLVED",
        "triage_verdict": verdict_raw,
        "qa_issues": qa_issues,
        "ai_slop_detected": bool(raw_resp.get("ai_slop_detected", False)),
        "rationale": _scrub_untrusted_for_ollama(str(raw_resp.get("rationale") or ""))[:400],
        "fenced_prompt": fenced_prompt,
    }


@dataclass
class IntelligentDraftArtifacts:
    """Structured, fact-locked narrative & evidence sections for `HackerOneReportDraft`."""

    executive_summary: str = ""
    policy_alignment_summary: str = ""
    policy_excerpts: List[str] = field(default_factory=list)
    code_fence: str = "text"
    code_snippet: str = ""
    display_path: str = ""
    github_blob_url: str = ""
    sibling_contrasts: List[Dict[str, Any]] = field(default_factory=list)
    guard_description: str = ""
    root_cause_steps: List[str] = field(default_factory=list)
    security_impact: str = ""
    remediation_guidance: str = ""
    verification_heading: str = ""
    verification_items: List[str] = field(default_factory=list)
    llm_status: str = "deterministic_only"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def build_intelligent_draft_sections(
    *,
    finding: Dict[str, Any],
    program_handle: str,
    policy_text: str = "",
    policy_rules: Optional[Dict[str, Any]] = None,
    ev_dict: Optional[Dict[str, Any]] = None,
    repo_root: Optional[Union[str, Path]] = None,
    epistemic_status: str = "PROVEN_STATIC_INVARIANT",
    poe_level: int = 1,
    scrub_fn: Optional[Callable[[str], str]] = None,
    enable_llm: bool = True,
    dry_run: bool = False,
    llm_synthesizer_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> IntelligentDraftArtifacts:
    """
    Builds context-grounded, deterministic + optionally ModelFusion-enriched draft
    sections ready for `build_hackerone_report_draft(...)`.
    """
    scrub = scrub_fn or (lambda s: str(s or ""))
    eff_repo = repo_root or finding.get("repo_path")

    code_ctx = extract_code_and_sibling_context(finding, repo_root=eff_repo, scrub_fn=scrub)
    policy_align = extract_policy_alignment(
        finding,
        program_handle=program_handle,
        policy_text=policy_text,
        policy_rules=policy_rules,
        scrub_fn=scrub,
    )
    checklist = build_local_verification_checklist(
        finding,
        repo_root=eff_repo,
        ev_dict=ev_dict,
        poe_level=poe_level,
        epistemic_status=epistemic_status,
        scrub_fn=scrub,
    )

    cwe = str(finding.get("cwe") or finding.get("cwe_id") or "CWE-20").upper()
    raw_rule_id = str(finding.get("rule_id") or "").strip()
    rule_id = "" if raw_rule_id == "RFCHUNT-SEC-001" else raw_rule_id
    title = scrub(str(finding.get("title") or (f"{rule_id} security defect" if rule_id else f"{cwe} security defect")))
    raw_desc = scrub(str(finding.get("description") or "").strip())
    raw_rem = scrub(str(finding.get("remediation") or "").strip())
    raw_evidence = scrub(str(finding.get("evidence") or finding.get("raw_probe") or "").strip())
    formula = scrub(str(finding.get("violated_invariant_formula") or "").strip())
    witness = scrub(str(finding.get("counterexample_witness") or "").strip())
    line_num = max(1, int(finding.get("line_number") or finding.get("line") or 1))
    disp_path = str(code_ctx.get("display_path") or finding.get("file_path") or "repository")

    sv = (ev_dict or {}).get("stride_verdict") or {}
    stride_cat = str(sv.get("stride_category") or "")
    stride_verdict = str(sv.get("verdict") or "")
    target_boundary = str(sv.get("target_boundary") or "")
    entry_point = scrub(str(finding.get("attacker_entry_point") or finding.get("entry_point") or "").strip())
    trust_boundary = scrub(str(finding.get("trust_boundary") or target_boundary or "").strip())

    # Deterministic Executive Summary (replaces generic title echo)
    summary_parts: List[str] = []
    if raw_desc and raw_desc.lower() != title.lower():
        summary_parts.append(raw_desc)
    else:
        rule_suffix = f" (`{rule_id}`)" if rule_id else ""
        summary_parts.append(
            f"`{disp_path}:{line_num}` exhibits `{cwe}`{rule_suffix}: {title}."
        )
    if target_boundary or stride_cat:
        summary_parts.append(
            f"Trust-boundary analysis classifies this as `{stride_cat or 'Security Boundary'}` "
            f"({stride_verdict or 'BOUNDARY_VIOLATION'}) across `{target_boundary or 'application boundary'}`."
        )
    if formula:
        summary_parts.append(f"Violated security invariant: `{formula}`.")
    if code_ctx.get("sibling_contrasts"):
        sib_list = ", ".join(f"`{s['file']}:{s['line']}`" for s in code_ctx["sibling_contrasts"][:2])
        summary_parts.append(
            f"Sibling modules in the same codebase ({sib_list}) enforce {code_ctx['guard_description']}, "
            "confirming this omission is an unintended divergence rather than expected behavior."
        )
    det_summary = scrub(" ".join(summary_parts))

    # Deterministic Root-Cause Steps
    existing_trace = [scrub(str(s)) for s in (finding.get("counterexample_trace") or []) if str(s).strip()]
    if existing_trace:
        det_steps = existing_trace
    else:
        rule_note = f" (`{rule_id}`)" if rule_id else ""
        if entry_point or trust_boundary:
            det_steps = [
                (
                    f"1. Untrusted input enters via `{entry_point or 'external caller'}` across "
                    f"`{trust_boundary or 'application trust boundary'}` and reaches `{disp_path}:{line_num}` (`{cwe}`)."
                )
            ]
        else:
            det_steps = [
                f"1. Inspect `{disp_path}` at line `{line_num}` where untrusted input reaches the `{cwe}` sink{rule_note}."
            ]
        if code_ctx.get("snippet"):
            det_steps.append(f"2. Review the source context around `{disp_path}:{line_num}` showing the missing boundary check.")
        elif raw_evidence:
            det_steps.append(f"2. Trace data flow into `{disp_path}:{line_num}` (`{raw_evidence[:200]}`).")
        else:
            det_steps.append(f"2. Trace data flow into `{disp_path}:{line_num}` (`{cwe}`) without a fail-closed pre-condition.")
        if code_ctx.get("sibling_contrasts"):
            first_sib = code_ctx["sibling_contrasts"][0]
            det_steps.append(
                f"3. Contrast against sibling module `{first_sib['file']}:{first_sib['line']}` which enforces `{first_sib['snippet'][:90]}`."
            )
        elif witness:
            det_steps.append(f"3. Evaluate the invariant witness `{witness[:180]}` showing the violated condition.")
        elif formula:
            det_steps.append(
                f"3. Assert the violated invariant `{formula}` against `{disp_path}:{line_num}` with a targeted non-destructive boundary check."
            )
        elif raw_evidence:
            det_steps.append(
                f"3. Verify the non-destructive boundary evidence at `{disp_path}:{line_num}` (`{raw_evidence[:180]}`)."
            )
        else:
            det_steps.append(
                f"3. Execute a targeted non-destructive boundary assertion on `{disp_path}:{line_num}` before patching."
            )

    # Deterministic Domain-Specific Impact
    sev = str(finding.get("severity") or "high").strip().upper()
    boundary_phrase = f" across `{target_boundary}`" if target_boundary else ""
    cat_phrase = f" ({stride_cat})" if stride_cat else ""
    det_impact = scrub(
        f"[{sev}] An untrusted actor reaching `{disp_path}:{line_num}` can trigger `{cwe}`{cat_phrase}"
        f"{boundary_phrase}. {raw_desc[:320] if raw_desc else title}. "
        + (
            f"Verified at `{epistemic_status}` (`poe_level={poe_level}`); "
            + ("ready for reviewer verification." if poe_level >= 3 else "requires local Level 3 runtime verification prior to HackerOne submission.")
        )
    )

    # Deterministic Defensive Remediation
    if raw_rem and raw_rem.lower() != "enforce fail-closed validation at the trust boundary.":
        det_remediation = raw_rem
    else:
        rem_bits = [
            f"Enforce strict fail-closed validation at `{disp_path}:{line_num}` before executing the `{cwe}`-sensitive operation."
        ]
        if code_ctx.get("sibling_contrasts"):
            first_sib = code_ctx["sibling_contrasts"][0]
            rem_bits.append(
                f"Reuse the repository's existing {code_ctx['guard_description']} pattern (see `{first_sib['file']}:{first_sib['line']}`)."
            )
        if formula:
            rem_bits.append(f"Assert the invariant `{formula}` and cover it with a fail-before-fix / pass-after-fix regression test.")
        det_remediation = scrub(" ".join(rem_bits))

    llm_data, llm_status = synthesize_llm_narrative(
        finding=finding,
        program_handle=program_handle,
        code_ctx=code_ctx,
        policy_align=policy_align,
        ev_dict=ev_dict,
        checklist=checklist,
        epistemic_status=epistemic_status,
        poe_level=poe_level,
        scrub_fn=scrub,
        enable_llm=enable_llm,
        dry_run=dry_run,
        llm_synthesizer_fn=llm_synthesizer_fn,
    )

    gh_blob_url = _derive_github_blob_url(
        finding,
        repo_root=eff_repo,
        rel_display=disp_path,
        line_num=line_num,
    )

    return IntelligentDraftArtifacts(
        executive_summary=llm_data.get("executive_summary") or det_summary,
        policy_alignment_summary=policy_align["summary"],
        policy_excerpts=policy_align["excerpts"],
        code_fence=code_ctx["code_fence"],
        code_snippet=code_ctx["snippet"],
        display_path=disp_path,
        github_blob_url=gh_blob_url,
        sibling_contrasts=code_ctx["sibling_contrasts"],
        guard_description=code_ctx["guard_description"],
        root_cause_steps=(
            existing_trace
            if existing_trace
            else (llm_data.get("root_cause_steps") or det_steps)
        ),
        security_impact=llm_data.get("security_impact") or det_impact,
        remediation_guidance=llm_data.get("remediation_guidance") or det_remediation,
        verification_heading=checklist["heading"],
        verification_items=checklist["items"],
        llm_status=llm_status,
    )


__all__ = [
    "IntelligentDraftArtifacts",
    "build_intelligent_draft_sections",
    "build_local_verification_checklist",
    "extract_code_and_sibling_context",
    "extract_policy_alignment",
    "ollama_triage_and_qa",
    "synthesize_llm_narrative",
]
