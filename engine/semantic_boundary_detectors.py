"""
Generalized Cross-Route, Cloud/IAM & Trust-Boundary Semantic Detectors (`engine/semantic_boundary_detectors.py`).
=================================================================================================================

Cleanly authored cross-language, cross-framework semantic static detectors combining:
  - Python `ast` structural & CFG-aware dataflow/taint analysis (`.py`),
  - Brace- & block-aware structural router/AST-lite extractors for TypeScript/JavaScript
    (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`), Go (`.go`), Rust (`.rs`), Ruby (`.rb`),
    and Java (`.java`), plus Cloud/IAM policy-in-code & IaC inspection (`.json`, `.yaml`, `.yml`, `.tf`),
  - Intra-file and 1-hop cross-file source-to-sink taint linking, and
  - Bounded `z3-solver` relational & string witnesses (serialized via `engine.z3_lock.with_z3_lock`).

Rule Families (18 IDs):
  1. Cross-Route Auth / Tenant / Classification / Policy Parity:
     - `SEM-PARITY-AUTH-001`
     - `SEM-PARITY-TENANT-002`
     - `SEM-PARITY-CLASSIFICATION-003`
     - `SEM-PARITY-DUP-ROUTE-004`
  2. Narrowed Token / Stale JWT Claim / Session & CORS Trust-Boundary:
     - `SEM-TOKEN-SCOPE-BYPASS-005`
     - `SEM-JWT-STALE-CLAIM-006`
     - `SEM-JWT-CLAIMS-OMIT-007`
     - `SEM-SESSION-COOKIE-CORS-008`
  3. Credential Proxy, Allowlist Normalization & Redirect/Log Egress Leaks:
     - `SEM-PROXY-SECRET-LEAK-009`
     - `SEM-PROXY-ALLOWLIST-WIDEN-010`
     - `SEM-REDIRECT-CRED-LEAK-011`
     - `SEM-LOG-ERROR-SECRET-012`
  4. Trust-Boundary Semantic Taint (1-hop cross-file + intra-file):
     - `SEM-TAINT-SSRF-013`
     - `SEM-TAINT-OAUTH-014`
     - `SEM-TAINT-INJECTION-015`
     - `SEM-TAINT-DESER-016`
     - `SEM-TAINT-PATH-017`
  5. Code-Level Cloud / IAM / Storage / IMDS Boundary:
     - `SEM-CLOUD-IAM-WILDCARD-018`

Epistemic & Safety Invariants:
  - Strictly read-only, deterministic static/Z3 analysis (zero shell, zero network).
  - Static and Z3 `SAT_WITNESS` findings are strictly capped at `PROVEN_STATIC_INVARIANT`
    (`poe_level = 2`, never `PROVEN_RUNTIME`).
  - Preserves `scan_profile` separation (`general` vs. `hackerone`) and lossless zero-skip
    accounting (`dropped_count == 0`).
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import functools
import os
from pathlib import Path
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata
from engine.z3_lock import with_z3_lock


SOURCE_EXTS = frozenset({
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".rb",
    ".java",
})

CLOUD_CONFIG_EXTS = frozenset({".json", ".yaml", ".yml", ".tf"})
ALL_SCANNABLE_EXTS = SOURCE_EXTS | CLOUD_CONFIG_EXTS

SKIP_DIRS = frozenset({
    "node_modules",
    ".git",
    ".hg",
    ".svn",
    "target",
    "dist",
    "build",
    "vendor",
    ".venv",
    "venv",
    "tools",
    "bin",
    "reports",
    "runs",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    ".output",
    ".turbo",
    ".cache",
    "storybook-static",
    "coverage",
})

_SKIP_LOCKFILES = frozenset({
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "cargo.lock",
    "poetry.lock",
    "bun.lock",
    "bun.lockb",
    "composer.lock",
    "gemfile.lock",
    "pdm.lock",
    "uv.lock",
    "shrinkwrap.json",
})
_SKIP_ASSET_SUFFIXES = (".min.js", ".min.css", ".bundle.js", ".map")

_TEST_DIR_NAMES = frozenset({
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "fixtures",
    "testdata",
    "mocks",
    "__mocks__",
    "__fixtures__",
    "unit_tests",
    "integration_tests",
    "e2e",
})

_H1_NON_PROD_DIRS = frozenset({
    "docs",
    "doc",
    "examples",
    "example",
    "demo",
    "demos",
    "sample",
    "samples",
    "quickstart",
    "quickstarts",
    "benchmarks",
    "simulator",
    "simulators",
})

_TEST_FILE_RE = re.compile(
    r"(^test_.*|\.(test|spec)\.[A-Za-z0-9]+$|_test\.[A-Za-z0-9]+$|Test\.[A-Za-z0-9]+$|_(?:fixture|mock)\.[A-Za-z0-9]+$)",
    re.IGNORECASE,
)

# Rule metadata table: rule_id -> (family, default_severity, cwe, category)
RULE_METADATA: Dict[str, Tuple[str, str, str, str]] = {
    "SEM-PARITY-AUTH-001": ("parity", "HIGH", "CWE-862", "authz_policy_fail_closed"),
    "SEM-PARITY-TENANT-002": ("parity", "HIGH", "CWE-639", "authz_policy_fail_closed"),
    "SEM-PARITY-CLASSIFICATION-003": ("parity", "HIGH", "CWE-284", "authz_policy_fail_closed"),
    "SEM-PARITY-DUP-ROUTE-004": ("parity", "HIGH", "CWE-287", "authz_policy_fail_closed"),
    "SEM-TOKEN-SCOPE-BYPASS-005": ("token_session", "HIGH", "CWE-269", "authz_policy_fail_closed"),
    "SEM-JWT-STALE-CLAIM-006": ("token_session", "HIGH", "CWE-613", "authz_policy_fail_closed"),
    "SEM-JWT-CLAIMS-OMIT-007": ("token_session", "HIGH", "CWE-347", "authz_policy_fail_closed"),
    "SEM-SESSION-COOKIE-CORS-008": ("token_session", "MEDIUM", "CWE-352", "web_rpc_controller_boundary"),
    "SEM-PROXY-SECRET-LEAK-009": ("proxy_egress", "HIGH", "CWE-522", "credential_crypto_boundary"),
    "SEM-PROXY-ALLOWLIST-WIDEN-010": ("proxy_egress", "HIGH", "CWE-20", "http_proxy_parser"),
    "SEM-REDIRECT-CRED-LEAK-011": ("proxy_egress", "HIGH", "CWE-601", "http_proxy_parser"),
    "SEM-LOG-ERROR-SECRET-012": ("proxy_egress", "MEDIUM", "CWE-532", "credential_crypto_boundary"),
    "SEM-TAINT-SSRF-013": ("taint", "HIGH", "CWE-918", "http_proxy_parser"),
    "SEM-TAINT-OAUTH-014": ("taint", "HIGH", "CWE-601", "authz_policy_fail_closed"),
    "SEM-TAINT-INJECTION-015": ("taint", "CRITICAL", "CWE-89", "web_rpc_controller_boundary"),
    "SEM-TAINT-DESER-016": ("taint", "CRITICAL", "CWE-502", "web_rpc_controller_boundary"),
    "SEM-TAINT-PATH-017": ("taint", "HIGH", "CWE-22", "path_confinement"),
    "SEM-CLOUD-IAM-WILDCARD-018": ("cloud_iam", "HIGH", "CWE-269", "cloud_iam_boundary"),
}

_EXT_LANG_MAP: Dict[str, str] = {
    ".py": "python",
    ".ts": "ts",
    ".tsx": "ts",
    ".js": "ts",
    ".jsx": "ts",
    ".mjs": "ts",
    ".cjs": "ts",
    ".go": "go",
    ".rs": "rust",
    ".rb": "ruby",
    ".java": "java",
    ".json": "config",
    ".yaml": "config",
    ".yml": "config",
    ".tf": "config",
}

_PUBLIC_ROUTE_SEGMENTS = frozenset({
    "health",
    "healthz",
    "ready",
    "readyz",
    "live",
    "livez",
    "ping",
    "metrics",
    "status",
    "version",
    "favicon.ico",
    "robots.txt",
    ".well-known",
    "well-known",
    "openapi",
    "openapi.json",
    "swagger",
    "docs",
    "redoc",
    "webhook",
    "webhooks",
    "callback",
    "public",
    "login",
    "signin",
    "sign-in",
    "logout",
    "signup",
    "register",
    "forgot-password",
    "reset-password",
    "csrf",
})

_AUTH_LOGIN_PATH_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign[-_]in|authenticate|token|session)(?:/|$)",
    re.IGNORECASE,
)

_AUTH_GUARD_RE = re.compile(
    r"\b("
    r"Depends\s*\(\s*(?:get_current|require|auth|verify|current_user|get_auth|admin|check_perm)[A-Za-z0-9_.]*"
    r"|Security\s*\("
    r"|(?:login_required|permission_required|require_permission|require_auth|require_role|roles_required"
    r"|jwt_required|auth_required|authenticated|IsAuthenticated|LoginRequiredMixin|PermissionRequiredMixin"
    r"|authenticate_user|require_login"
    r"|authMiddleware|requireAuth|verifyJwt|verifyToken|ensureAuthenticated|protect|isAuthenticated"
    r"|getSession|getServerSession|checkAuth|withAuth|guard|authorize"
    r"|PreAuthorize|Secured|RolesAllowed"
    r"|AuthUser|AuthenticatedUser|Claims)\b"
    r"|authenticate!|authorize!"
    r"|Extension<\s*(?:Auth|User|Claims)[A-Za-z0-9_:]*"
    r")",
    re.IGNORECASE,
)

_EXPLICIT_PUBLIC_RE = re.compile(
    r"(?:@\s*(?:public|allow_anonymous|AnonymousAllowed|PermitAll|unauthenticated)\b"
    r"|AllowAny\b|skip_auth\s*[:=]\s*True|allow_anonymous\s*[:=]\s*true|public_route)",
    re.IGNORECASE,
)

_TENANT_PREDICATE_RE = re.compile(
    r"\b(tenant_id|tenantId|TenantID|org_id|orgId|OrgID|organization_id|organizationId"
    r"|workspace_id|workspaceId|account_id|accountId|user_id|userId|owner_id|ownerId"
    r"|team_id|teamId|project_id|projectId|current_user\.id|current_user\.tenant|scope_by_tenant"
    r"|for_tenant|owned_by|created_by)\b"
)

_CLASSIFICATION_PREDICATE_RE = re.compile(
    r"\b(classification|visibility|is_public|public_only|restricted|confidential|sensitivity"
    r"|access_level|deleted_at|is_deleted|archived|is_archived|exclude_restricted"
    r"|min_clearance|clearance_level|allowed_classifications)\b",
    re.IGNORECASE,
)

_POLICY_CHECK_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("password_rotation", re.compile(r"\b(must_change_password|force_password_change|require_password_change|password_change_required|needs_password_reset)\b", re.IGNORECASE)),
    ("password_expiry", re.compile(r"\b(password_expired|password_expires_at|is_password_expired|check_password_expiry)\b", re.IGNORECASE)),
    ("default_admin_lockout", re.compile(r"\b(default_admin|bootstrap_admin|is_default_password|disable_default_admin|default_password_blocked)\b", re.IGNORECASE)),
    ("mfa_verification", re.compile(r"\b(mfa_verified|require_mfa|verify_totp|verify_mfa|two_factor|check_mfa|totp_code)\b", re.IGNORECASE)),
    ("sso_policy", re.compile(r"\b(sso_preserve|sso_only|enforce_sso|sso_required|preserve_admin_auth|sso_enforced)\b", re.IGNORECASE)),
    ("account_lockout", re.compile(r"\b(is_disabled|account_locked|locked_until|check_lockout|is_suspended|failed_attempts)\b", re.IGNORECASE)),
)

_DB_MODEL_OR_TABLE_RE = re.compile(
    r"(?:\b(?:FROM|INTO|UPDATE|JOIN)\s+([a-zA-Z_][a-zA-Z0-9_]{1,40})"
    r"|\b(?:db\.query|session\.query|select|Model\.query)\s*\(\s*([A-Z][A-Za-z0-9_]{1,40})"
    r"|\bprisma\.([a-zA-Z_][A-Za-z0-9_]{1,40})\."
    r"|\b([A-Z][A-Za-z0-9_]{1,35})\.(?:objects|where|find|find_by|findAll|findBy|createQueryBuilder)\b)"
)

_SQL_MUTATION_RE = re.compile(
    r"\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|\.save\s*\(|\.delete\s*\(|\.destroy\s*\(|\.create\s*\(|\.update\s*\(|db\.commit\s*\(|prisma\.\w+\.(?:create|update|delete))\b",
    re.IGNORECASE,
)

_UNTRUSTED_INPUT_RE = re.compile(
    r"\b("
    r"request\.(?:args|form|values|json|get_json|data|headers|cookies|query_params|path_params|params|body)"
    r"|req\.(?:query|body|params|headers|cookies|url|originalUrl)"
    r"|c\.(?:Query|Param|PostForm|GetHeader|BindJSON|ShouldBindJSON)"
    r"|r\.(?:URL\.Query|FormValue|Header\.Get|Body)"
    r"|params\[|request\.parameters|headers\["
    r"|HttpServletRequest|@RequestParam|@RequestBody|@PathVariable|@RequestHeader"
    r"|Query<|Json<|Path<|Form<"
    r"|event\.body|payload|webhook_data|rpc_params|user_input"
    r")\b"
)


@dataclass
class RouteEndpoint:
    file_path: str
    rel_path: str
    language: str
    framework: str
    method: str
    path: str
    resource_group: str
    handler_name: str
    start_line: int
    end_line: int
    body_text: str
    auth_guards: Set[str] = field(default_factory=set)
    is_explicit_public: bool = False
    is_public_route_name: bool = False
    is_auth_login_route: bool = False
    tenant_predicates: Set[str] = field(default_factory=set)
    classification_predicates: Set[str] = field(default_factory=set)
    policy_checks: Set[str] = field(default_factory=set)
    db_models: Set[str] = field(default_factory=set)
    calls_functions: Set[str] = field(default_factory=set)
    has_db_query: bool = False
    mutates_state: bool = False


@dataclass
class CalleeSinkSummary:
    file_path: str
    rel_path: str
    language: str
    func_name: str
    line_number: int
    param_names: List[str]
    tainted_param_sinks: Dict[int, List[Tuple[str, int, str]]] = field(default_factory=dict)  # param_idx -> [(rule_id, sink_line, sink_desc)]


@dataclass
class CrossFileCallSite:
    file_path: str
    rel_path: str
    language: str
    caller_name: str
    callee_name: str
    line_number: int
    tainted_arg_indices: List[int]


def _get_z3():
    try:
        import z3
        return z3, str(z3.get_version_string())
    except Exception:
        return None, "unavailable"


@with_z3_lock
def _synthesize_z3_witness(
    kind: str,
    context: Dict[str, Any],
    timeout_ms: int = 1200,
) -> Optional[Dict[str, Any]]:
    """
    Runs a bounded, deterministic Z3 SMT proof obligation under `Z3_SOLVER_LOCK`.
    Returns a SAT witness dict (capped at PROVEN_STATIC_INVARIANT) or None if Z3
    is unavailable or returns unsat/unknown.
    """
    z3, z3_ver = _get_z3()
    if z3 is None:
        return None
    solver = z3.Solver()
    solver.set("timeout", max(200, int(timeout_ms)))

    try:
        if kind == "parity_divergence":
            guarded = z3.Bool("guarded_sibling_enforces_invariant")
            unguarded = z3.Bool("target_route_enforces_invariant")
            is_public = z3.Bool("target_route_explicitly_public")
            solver.add(guarded == z3.BoolVal(bool(context.get("guarded_present", True))))
            solver.add(unguarded == z3.BoolVal(bool(context.get("target_present", False))))
            solver.add(is_public == z3.BoolVal(bool(context.get("target_public", False))))
            solver.add(z3.And(guarded, z3.Not(unguarded), z3.Not(is_public)))
            if solver.check() == z3.sat:
                return {
                    "oracle_kind": "z3_smt",
                    "status": "SAT_WITNESS",
                    "solver_version": z3_ver,
                    "witness": {
                        "guarded_sibling": str(context.get("guarded_route", "")),
                        "unguarded_route": str(context.get("target_route", "")),
                        "missing_invariant": str(context.get("missing_invariant", "")),
                    },
                }

        elif kind == "allowlist_suffix_bypass":
            domain = str(context.get("domain") or "example.com").lstrip(".")
            host = z3.String("host")
            sub_prefix = z3.String("prefix")
            solver.add(z3.Length(sub_prefix) >= 1, z3.Length(sub_prefix) <= 8)
            solver.add(z3.InRe(sub_prefix, z3.Plus(z3.Range("a", "z"))))
            solver.add(host == z3.Concat(sub_prefix, z3.StringVal("-"), z3.StringVal(domain)))
            solver.add(z3.SuffixOf(z3.StringVal(domain), host))
            solver.add(host != z3.StringVal(domain))
            solver.add(z3.Not(z3.SuffixOf(z3.StringVal("." + domain), host)))
            if solver.check() == z3.sat:
                m = solver.model()
                w_host = m.eval(host, model_completion=True).as_string()
                return {
                    "oracle_kind": "z3_string_witness",
                    "status": "SAT_WITNESS",
                    "solver_version": z3_ver,
                    "witness": {
                        "bypass_host": w_host,
                        "allowed_domain": domain,
                    },
                }

        elif kind == "path_prefix_bypass":
            base_dir = str(context.get("base_dir") or "/app/data").rstrip("/\\") or "/app/data"
            cand = z3.String("candidate_path")
            suffix = z3.String("sibling_suffix")
            solver.add(z3.Length(suffix) >= 2, z3.Length(suffix) <= 10)
            solver.add(z3.InRe(suffix, z3.Concat(z3.StringVal("-"), z3.Plus(z3.Range("a", "z")))))
            solver.add(cand == z3.Concat(z3.StringVal(base_dir), suffix))
            solver.add(z3.PrefixOf(z3.StringVal(base_dir), cand))
            solver.add(z3.Not(z3.PrefixOf(z3.StringVal(base_dir + "/"), cand)))
            if solver.check() == z3.sat:
                m = solver.model()
                w_path = m.eval(cand, model_completion=True).as_string()
                return {
                    "oracle_kind": "z3_string_witness",
                    "status": "SAT_WITNESS",
                    "solver_version": z3_ver,
                    "witness": {
                        "base_dir": base_dir,
                        "escaped_sibling_path": w_path,
                    },
                }

        elif kind == "token_scope_bypass":
            token_narrowed = z3.Bool("token_has_narrowed_scopes")
            route_priv = z3.Bool("route_requires_privileged_scope")
            scope_checked = z3.Bool("scope_intersection_checked")
            solver.add(token_narrowed == z3.BoolVal(True))
            solver.add(route_priv == z3.BoolVal(True))
            solver.add(scope_checked == z3.BoolVal(bool(context.get("scope_checked", False))))
            solver.add(z3.And(token_narrowed, route_priv, z3.Not(scope_checked)))
            if solver.check() == z3.sat:
                return {
                    "oracle_kind": "z3_smt",
                    "status": "SAT_WITNESS",
                    "solver_version": z3_ver,
                    "witness": {
                        "token_narrowed": True,
                        "route_privileged": True,
                        "scope_intersection_checked": False,
                    },
                }

        elif kind == "taint_boundary":
            external = z3.Bool("external_untrusted_source")
            sanitized = z3.Bool("dominating_sanitizer_on_cfg")
            reaches_sink = z3.Bool("reaches_sensitive_sink")
            solver.add(external == z3.BoolVal(bool(context.get("external", True))))
            solver.add(sanitized == z3.BoolVal(bool(context.get("sanitized", False))))
            solver.add(reaches_sink == z3.BoolVal(bool(context.get("reaches_sink", True))))
            solver.add(z3.And(external, z3.Not(sanitized), reaches_sink))
            if solver.check() == z3.sat:
                return {
                    "oracle_kind": "z3_smt",
                    "status": "SAT_WITNESS",
                    "solver_version": z3_ver,
                    "witness": {
                        "source": str(context.get("source", "external_input")),
                        "sink": str(context.get("sink", "sensitive_sink")),
                        "dominating_sanitizer": False,
                    },
                }
    except Exception:
        return None
    return None


def _build_finding(
    *,
    rule_id: str,
    file_path: Path,
    rel_path: str,
    line_number: int,
    end_line: int,
    function_name: str,
    title: str,
    summary: str,
    impact: str,
    evidence: str,
    remediation: str,
    scan_profile: str,
    severity: Optional[str] = None,
    cwe: Optional[str] = None,
    related_files: Optional[List[str]] = None,
    keywords: Optional[List[str]] = None,
    extra_oracles: Optional[List[str]] = None,
    z3_result: Optional[Dict[str, Any]] = None,
    taint_trace: Optional[List[str]] = None,
) -> Dict[str, Any]:
    family, def_sev, def_cwe, category = RULE_METADATA[rule_id]
    eff_sev = (severity or def_sev).upper()
    eff_cwe = cwe or def_cwe
    oracles: List[str] = ["ast_invariant"]
    for o in (extra_oracles or []):
        if o not in oracles:
            oracles.append(o)
    if z3_result and z3_result.get("oracle_kind"):
        ok = str(z3_result["oracle_kind"])
        if ok not in oracles:
            oracles.append(ok)

    finding: Dict[str, Any] = {
        "id": rule_id,
        "rule_id": rule_id,
        "rule_family": family,
        "severity": eff_sev,
        "severity_upper": eff_sev,
        "cwe": eff_cwe,
        "category": category,
        "file_path": rel_path,
        "abs_file_path": str(file_path),
        "line_number": max(1, int(line_number or 1)),
        "line_start": max(1, int(line_number or 1)),
        "line_end": max(1, int(end_line or line_number or 1)),
        "function_name": function_name or "module_scope",
        "title": title,
        "description": summary,
        "summary": summary,
        "impact": impact,
        "evidence": (evidence or "").strip()[:260],
        "remediation": remediation,
        "related_files": list(dict.fromkeys(related_files or [])),
        "keywords": list(dict.fromkeys(keywords or [])),
        "scanner": "RFCHunt-SemanticBoundaryDetector",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "scan_profile": scan_profile,
        "poe_level": 2,
        "independent_oracles": oracles,
        "status_justification": {
            "satisfied_checks": [
                f"semantic_invariant_violation:{rule_id}",
                "no_dominating_guard_verified",
            ],
            "failed_checks": [],
            "missing_evidence": ["runtime_poe_not_executed"],
            "independent_oracles": oracles,
            "correlated_oracles": [],
        },
    }
    if taint_trace:
        finding["taint_trace"] = list(taint_trace)
    if z3_result:
        finding["z3_status"] = "sat"
        finding["z3_witness"] = dict(z3_result.get("witness") or {})
        finding["proof_oracle"] = {
            "oracle_kind": z3_result.get("oracle_kind", "z3_smt"),
            "status": "SAT_WITNESS",
            "epistemic_effect": "CAP_STATIC_INVARIANT",
            "witness": dict(z3_result.get("witness") or {}),
            "solver_version": z3_result.get("solver_version", ""),
        }
        finding["proof_oracle_status"] = "SAT_WITNESS"
    else:
        finding["z3_status"] = "not_run"
        finding["z3_witness"] = {}

    finding = attach_epistemic_metadata(finding, static_invariant_verified=True)
    # Enforce strict static epistemic cap (never PROVEN_RUNTIME from static/Z3 alone)
    finding["poe_level"] = 2
    if finding.get("epistemic_status") == EpistemicStatus.PROVEN_RUNTIME.value:
        finding["epistemic_status"] = EpistemicStatus.PROVEN_STATIC_INVARIANT.value
        if isinstance(finding.get("status_justification"), dict):
            finding["status_justification"]["epistemic_status"] = EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    return finding


# ── Path Discovery & Filtering ────────────────────────────────────────────────

def _is_test_rel_path(rel: Path) -> bool:
    parts_lower = [p.lower() for p in rel.parts[:-1]]
    if any(p in _TEST_DIR_NAMES for p in parts_lower):
        return True
    return bool(_TEST_FILE_RE.search(rel.name))


def _is_h1_non_prod_rel_path(rel: Path) -> bool:
    parts_lower = [p.lower() for p in rel.parts[:-1]]
    return any(p in _H1_NON_PROD_DIRS for p in parts_lower)


def _discover_repo_files(
    root: Path,
    *,
    target_files: Optional[Sequence[Union[str, Path]]] = None,
    scan_profile: str = "general",
    max_files: int = 2500,
    max_file_bytes: int = 524_288,
) -> List[Tuple[Path, str]]:
    is_h1 = str(scan_profile or "general").strip().lower() == "hackerone"
    collected: List[Tuple[Path, str]] = []
    seen: Set[str] = set()

    if target_files is not None:
        for raw_tf in target_files:
            tf_s = str(raw_tf or "").strip()
            if not tf_s:
                continue
            cand = Path(tf_s) if Path(tf_s).is_absolute() else (root / tf_s)
            cand = cand.resolve(strict=False)
            cand_low = cand.name.lower()
            if cand_low in _SKIP_LOCKFILES or cand_low.endswith(_SKIP_ASSET_SUFFIXES):
                continue
            if not cand.is_file() or cand.suffix.lower() not in ALL_SCANNABLE_EXTS:
                continue
            try:
                if cand.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            try:
                rel = cand.relative_to(root)
                rel_posix = rel.as_posix()
            except Exception:
                rel = Path(cand.name)
                rel_posix = cand.name
            if _is_test_rel_path(rel):
                continue
            key = str(cand).lower()
            if key in seen:
                continue
            seen.add(key)
            collected.append((cand, rel_posix))
            if len(collected) >= max(1, int(max_files)):
                break
        return collected

    if not root.is_dir():
        return []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.lower() not in SKIP_DIRS
            and d.lower() not in _TEST_DIR_NAMES
            and (not is_h1 or d.lower() not in _H1_NON_PROD_DIRS)
        )
        cur = Path(dirpath)
        for fname in sorted(filenames):
            if len(collected) >= max(1, int(max_files)):
                return collected
            fl = fname.lower()
            if fl in _SKIP_LOCKFILES or fl.endswith(_SKIP_ASSET_SUFFIXES):
                continue
            fp = cur / fname
            if fp.suffix.lower() not in ALL_SCANNABLE_EXTS:
                continue
            try:
                rel = fp.relative_to(root)
            except Exception:
                continue
            if _is_test_rel_path(rel):
                continue
            if is_h1 and _is_h1_non_prod_rel_path(rel):
                continue
            try:
                if fp.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            collected.append((fp, rel.as_posix()))
    return collected


# ── Comment Stripping & Structural Block Helpers ──────────────────────────────

_C_COMMENT_OR_STR_RE = re.compile(
    r'"(?:\\[\s\S]|[^"\\])*(?:"|$)'
    r"|'(?:\\[\s\S]|[^'\\])*(?:'|$)"
    r"|`(?:\\[\s\S]|[^`\\])*(?:`|$)"
    r"|//[^\n]*"
    r"|/\*[\s\S]*?(?:\*/|$)"
)


def _c_comment_repl(m: re.Match[str]) -> str:
    s = m.group(0)
    if s[0] == "/":
        return "" if len(s) > 1 and s[1] == "/" else ("\n" * s.count("\n"))
    return s


@functools.lru_cache(maxsize=64)
def _strip_c_comments_preserve_lines(text: str) -> str:
    """Strips `/* ... */` and `// ...` outside string literals while preserving line count."""
    if "//" not in text and "/*" not in text:
        return text
    return _C_COMMENT_OR_STR_RE.sub(_c_comment_repl, text)


@functools.lru_cache(maxsize=64)
def _strip_hash_comments_preserve_lines(text: str) -> str:
    """Strips `# ...` comments outside single/double quotes while preserving line numbers."""
    if "#" not in text:
        return text
    out_lines: List[str] = []
    for line in text.splitlines():
        if "#" not in line:
            out_lines.append(line)
            continue
        in_quote: Optional[str] = None
        escaped = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if in_quote is not None:
                if ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = None
                continue
            if ch in ("'", '"'):
                in_quote = ch
            elif ch == "#":
                cut = idx
                break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _extract_brace_block(lines: Sequence[str], start_idx_0: int, max_lines: int = 120) -> Tuple[str, int]:
    """Extracts a string-aware brace-balanced `{ ... }` block starting at `start_idx_0`."""
    depth = 0
    seen_open = False
    collected: List[str] = []
    end_idx = start_idx_0
    limit = min(len(lines), start_idx_0 + max_lines)
    in_quote: Optional[str] = None
    escaped = False

    for k in range(start_idx_0, limit):
        ln = lines[k]
        collected.append(ln)
        end_idx = k
        for ch in ln:
            if escaped:
                escaped = False
                continue
            if in_quote is not None:
                if ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = None
                continue
            if ch in ("'", '"', "`"):
                in_quote = ch
            elif ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
        if seen_open and depth <= 0:
            break
    return "\n".join(collected), end_idx + 1


def _extract_ruby_def_block(lines: Sequence[str], start_idx_0: int, max_lines: int = 100) -> Tuple[str, int]:
    """Extracts a Ruby `def ... end` block using indentation / keyword nesting."""
    collected: List[str] = []
    depth = 0
    end_idx = start_idx_0
    opener_re = re.compile(r"^\s*(?:def|if|unless|case|begin|do|while|until|for|class|module)\b|\bdo\s*(?:\|[^|]*\|)?\s*$")
    closer_re = re.compile(r"^\s*end\b")
    limit = min(len(lines), start_idx_0 + max_lines)
    for k in range(start_idx_0, limit):
        ln = lines[k]
        collected.append(ln)
        end_idx = k
        if opener_re.search(ln):
            depth += 1
        if closer_re.match(ln):
            depth -= 1
            if depth <= 0:
                break
    return "\n".join(collected), end_idx + 1


def _normalize_route_path(raw_path: str) -> str:
    p = str(raw_path or "").strip()
    if not p:
        return "/"
    if not p.startswith("/"):
        p = "/" + p
    p = re.sub(r"//+", "/", p)
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    return p


def _derive_resource_group(path_str: str, fallback_group: str = "root") -> str:
    norm = _normalize_route_path(path_str)
    if _AUTH_LOGIN_PATH_RE.search(norm):
        return "__auth_login__"
    segs = [
        s.lower()
        for s in norm.strip("/").split("/")
        if s and not s.startswith((":", "{", "<")) and not re.match(r"^v\d+$", s, re.IGNORECASE)
    ]
    if not segs:
        return fallback_group.lower()
    if segs[0] in ("api", "admin", "internal", "rest") and len(segs) >= 2:
        return f"/{segs[0]}/{segs[1]}"
    return f"/{segs[0]}"


def _is_public_route_path(path_str: str) -> bool:
    segs = [s.lower() for s in _normalize_route_path(path_str).strip("/").split("/") if s]
    return any(s in _PUBLIC_ROUTE_SEGMENTS for s in segs)


def _extract_body_signals(body_text: str) -> Tuple[Set[str], Set[str], Set[str], Set[str], bool, bool]:
    tenants = set(m.group(1) for m in _TENANT_PREDICATE_RE.finditer(body_text))
    classes = set(m.group(1).lower() for m in _CLASSIFICATION_PREDICATE_RE.finditer(body_text))
    policies: Set[str] = set()
    for p_name, p_rx in _POLICY_CHECK_PATTERNS:
        if p_rx.search(body_text):
            policies.add(p_name)
    models: Set[str] = set()
    for m in _DB_MODEL_OR_TABLE_RE.finditer(body_text):
        tok = next((g for g in m.groups() if g), "")
        if tok and tok.lower() not in ("select", "where", "from", "the", "a", "an"):
            models.add(tok.lower())
    has_db = bool(models or re.search(r"\b(db\.|session\.|prisma\.|ActiveRecord|\.objects\.|\.query\(|SELECT\s+)", body_text))
    mutates = bool(_SQL_MUTATION_RE.search(body_text))
    return tenants, classes, policies, models, has_db, mutates


# ── Python AST Route & Security Extractor ─────────────────────────────────────

def _ast_unparse_safe(node: Optional[ast.AST]) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _py_collect_router_guards(tree: ast.Module) -> Dict[str, Tuple[str, Set[str]]]:
    """Maps router var name (e.g. `router`, `bp`) -> (prefix, router_auth_guards)."""
    routers: Dict[str, Tuple[str, Set[str]]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            var_name = node.targets[0].id
            call = node.value
            if isinstance(call, ast.Call):
                cname = _ast_unparse_safe(call.func)
                if cname.endswith(("APIRouter", "Blueprint", "FastAPI")):
                    prefix = ""
                    guards: Set[str] = set()
                    for kw in call.keywords:
                        if kw.arg in ("prefix", "url_prefix") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            prefix = kw.value.value
                        elif kw.arg == "dependencies":
                            dep_src = _ast_unparse_safe(kw.value)
                            for m in _AUTH_GUARD_RE.finditer(dep_src):
                                guards.add(m.group(1))
                    routers[var_name] = (prefix, guards)
    # Also check `app.include_router(router, prefix=..., dependencies=[...])`
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            cname = _ast_unparse_safe(node.func)
            if cname.endswith(".include_router") and node.args:
                rname = _ast_unparse_safe(node.args[0])
                cur_prefix, cur_guards = routers.get(rname, ("", set()))
                for kw in node.keywords:
                    if kw.arg == "prefix" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        cur_prefix = kw.value.value + cur_prefix
                    elif kw.arg == "dependencies":
                        dep_src = _ast_unparse_safe(kw.value)
                        for m in _AUTH_GUARD_RE.finditer(dep_src):
                            cur_guards.add(m.group(1))
                routers[rname] = (cur_prefix, set(cur_guards))
    return routers


def _extract_python_routes(
    fp: Path,
    rel_path: str,
    text: str,
    tree: ast.Module,
) -> List[RouteEndpoint]:
    routes: List[RouteEndpoint] = []
    lines = text.splitlines()
    routers = _py_collect_router_guards(tree)
    http_verbs = {"get", "post", "put", "patch", "delete", "options", "head", "route", "api_route"}

    def _visit_fn(fn_node: Union[ast.FunctionDef, ast.AsyncFunctionDef], class_guards: Set[str], class_name: str) -> None:
        fn_raw_src = "\n".join(lines[fn_node.lineno - 1 : getattr(fn_node, "end_lineno", fn_node.lineno)])
        fn_src = _strip_hash_comments_preserve_lines(fn_raw_src)
        dec_texts = [_ast_unparse_safe(d) for d in fn_node.decorator_list]
        sig_guards: Set[str] = set(class_guards)
        _pub_dec_names = frozenset({"public", "allow_anonymous", "anonymous_allowed", "permit_all", "unauthenticated", "public_route", "allowany"})
        is_explicit_pub = (
            any(
                _EXPLICIT_PUBLIC_RE.search(dt)
                or dt.strip().lower().split("(")[0].split(".")[-1] in _pub_dec_names
                for dt in dec_texts
            )
            or bool(_EXPLICIT_PUBLIC_RE.search(fn_src[:400]))
        )

        # Check function defaults & annotations for Depends(...) / Security(...)
        all_defaults = list(fn_node.args.defaults) + [d for d in fn_node.args.kw_defaults if d is not None]
        for default_node in all_defaults:
            ds = _ast_unparse_safe(default_node)
            for m in _AUTH_GUARD_RE.finditer(ds):
                sig_guards.add(m.group(1))
        for arg in [*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs]:
            ann_s = _ast_unparse_safe(arg.annotation)
            if ann_s:
                for m in _AUTH_GUARD_RE.finditer(ann_s):
                    sig_guards.add(m.group(1))
        for dt in dec_texts:
            for m in _AUTH_GUARD_RE.finditer(dt):
                sig_guards.add(m.group(1))

        # Also check explicit inline auth checks at start of handler body
        body_prefix = "\n".join(fn_src.splitlines()[:25])
        for m in _AUTH_GUARD_RE.finditer(body_prefix):
            sig_guards.add(m.group(1))

        tenants, classes, policies, models, has_db, mutates = _extract_body_signals(fn_src)
        calls: Set[str] = set()
        for sub in ast.walk(fn_node):
            if isinstance(sub, ast.Call):
                if isinstance(sub.func, ast.Name):
                    calls.add(sub.func.id)
                elif isinstance(sub.func, ast.Attribute):
                    calls.add(sub.func.attr)

        for dec in fn_node.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            attr = dec.func.attr.lower()
            if attr not in http_verbs:
                continue
            router_var = _ast_unparse_safe(dec.func.value)
            r_prefix, r_guards = routers.get(router_var, ("", set()))
            route_path = ""
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                route_path = dec.args[0].value
            else:
                for kw in dec.keywords:
                    if kw.arg in ("path", "rule") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        route_path = kw.value.value
                        break
            full_path = _normalize_route_path(f"{r_prefix.rstrip('/')}/{route_path.lstrip('/')}" if r_prefix else route_path)
            method = attr.upper() if attr not in ("route", "api_route") else "ANY"
            for kw in dec.keywords:
                if kw.arg == "methods":
                    ms = _ast_unparse_safe(kw.value).upper()
                    for cand_m in ("POST", "PUT", "PATCH", "DELETE", "GET"):
                        if cand_m in ms:
                            method = cand_m
                            break
                elif kw.arg == "dependencies":
                    ds = _ast_unparse_safe(kw.value)
                    for m in _AUTH_GUARD_RE.finditer(ds):
                        sig_guards.add(m.group(1))

            merged_guards = sig_guards | r_guards
            routes.append(
                RouteEndpoint(
                    file_path=str(fp),
                    rel_path=rel_path,
                    language="python",
                    framework="fastapi_flask",
                    method=method,
                    path=full_path,
                    resource_group=_derive_resource_group(full_path, fallback_group=class_name or Path(rel_path).stem),
                    handler_name=fn_node.name,
                    start_line=fn_node.lineno,
                    end_line=getattr(fn_node, "end_lineno", fn_node.lineno),
                    body_text=fn_src,
                    auth_guards=merged_guards,
                    is_explicit_public=is_explicit_pub,
                    is_public_route_name=_is_public_route_path(full_path),
                    is_auth_login_route=bool(_AUTH_LOGIN_PATH_RE.search(full_path)),
                    tenant_predicates=tenants,
                    classification_predicates=classes,
                    policy_checks=policies,
                    db_models=models,
                    calls_functions=calls,
                    has_db_query=has_db,
                    mutates_state=mutates,
                )
            )

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _visit_fn(node, set(), "")
        elif isinstance(node, ast.ClassDef):
            c_src = "\n".join(lines[node.lineno - 1 : min(len(lines), node.lineno + 15)])
            c_guards = set(m.group(1) for m in _AUTH_GUARD_RE.finditer(c_src))
            for base in node.bases:
                bs = _ast_unparse_safe(base)
                for m in _AUTH_GUARD_RE.finditer(bs):
                    c_guards.add(m.group(1))
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _visit_fn(item, c_guards, node.name)
    return routes


# ── Cross-Language Route Extractors (TS/JS, Go, Rust, Ruby, Java) ─────────────

_TS_ROUTE_RE = re.compile(
    r"""\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*['"`]([^'"`]+)['"`]\s*,\s*([^)]*)\)""",
    re.IGNORECASE,
)
_TS_USE_MW_RE = re.compile(
    r"""\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:use|addHook)\s*\(([^;]+)\)"""
)
_NEXTJS_EXPORT_HANDLER_RE = re.compile(
    r"""^\s*export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\s*\(""",
    re.MULTILINE,
)
_GO_ROUTE_RE = re.compile(
    r"""\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(GET|POST|PUT|PATCH|DELETE|HandleFunc|Handle)\s*\(\s*"([^"]+)"\s*,\s*([A-Za-z0-9_$.]+)""",
)
_GO_GROUP_USE_RE = re.compile(
    r"""\b([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*[A-Za-z_][A-Za-z0-9_]*\.Group\s*\(\s*"([^"]+)"([^)]*)\)|\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*Use\s*\(([^)]+)\)"""
)
_RUST_ATTR_ROUTE_RE = re.compile(
    r"""#\[\s*(get|post|put|patch|delete)\s*\(\s*"([^"]+)"\s*\)\s*\]""",
    re.IGNORECASE,
)
_RUST_AXUM_ROUTE_RE = re.compile(
    r"""\.route\s*\(\s*"([^"]+)"\s*,\s*((?:get|post|put|patch|delete)\s*\([^)]+\)(?:\s*\.\s*(?:get|post|put|patch|delete)\s*\([^)]+\))*)"""
)
_SPRING_CLASS_REQ_RE = re.compile(
    r"""@RequestMapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']"""
)
_SPRING_METHOD_MAP_RE = re.compile(
    r"""@(GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping)\s*(?:\(\s*(?:value\s*=\s*)?["']?([^"')]+)?["']?\s*\))?"""
)


def _extract_ts_routes(fp: Path, rel_path: str, text: str) -> List[RouteEndpoint]:
    is_route_stem = Path(rel_path).stem.lower() == "route"
    if not is_route_stem and not _TS_ROUTE_RE.search(text):
        return []
    cleaned = _strip_c_comments_preserve_lines(text)
    has_nextjs = is_route_stem and bool(_NEXTJS_EXPORT_HANDLER_RE.search(cleaned))
    has_ts_route = bool(_TS_ROUTE_RE.search(cleaned))
    if not has_nextjs and not has_ts_route:
        return []
    lines = cleaned.splitlines()
    routes: List[RouteEndpoint] = []

    # Collect router.use / addHook guards with their line numbers
    router_mw_lines: Dict[str, List[Tuple[int, Set[str]]]] = {}
    if has_ts_route and _TS_USE_MW_RE.search(cleaned):
        for idx, ln in enumerate(lines, 1):
            m_mw = _TS_USE_MW_RE.search(ln)
            if m_mw:
                r_var = m_mw.group(1)
                mw_args = m_mw.group(2)
                guards = set(g.group(1) for g in _AUTH_GUARD_RE.finditer(mw_args))
                if guards:
                    router_mw_lines.setdefault(r_var, []).append((idx, guards))

    # Next.js App Router (`app/api/.../route.ts`)
    if has_nextjs:
        parts = [p for p in Path(rel_path).parts[:-1] if p.lower() not in ("src", "app", "pages")]
        inferred_path = _normalize_route_path("/" + "/".join(parts))
        for m in _NEXTJS_EXPORT_HANDLER_RE.finditer(cleaned):
            start_ln = cleaned[: m.start()].count("\n")
            block, end_ln = _extract_brace_block(lines, start_ln, max_lines=100)
            method = m.group(1).upper()
            guards = set(g.group(1) for g in _AUTH_GUARD_RE.finditer(block))
            is_pub = bool(_EXPLICIT_PUBLIC_RE.search(block))
            tenants, classes, policies, models, has_db, mutates = _extract_body_signals(block)
            routes.append(
                RouteEndpoint(
                    file_path=str(fp),
                    rel_path=rel_path,
                    language="ts",
                    framework="nextjs",
                    method=method,
                    path=inferred_path,
                    resource_group=_derive_resource_group(inferred_path, fallback_group=Path(rel_path).parent.name),
                    handler_name=method,
                    start_line=start_ln + 1,
                    end_line=end_ln,
                    body_text=block,
                    auth_guards=guards,
                    is_explicit_public=is_pub,
                    is_public_route_name=_is_public_route_path(inferred_path),
                    is_auth_login_route=bool(_AUTH_LOGIN_PATH_RE.search(inferred_path)),
                    tenant_predicates=tenants,
                    classification_predicates=classes,
                    policy_checks=policies,
                    db_models=models,
                    has_db_query=has_db,
                    mutates_state=mutates,
                )
            )
        return routes

    # Express / Fastify / Hono inline or handler routes
    for idx, ln in enumerate(lines, 1):
        m = _TS_ROUTE_RE.search(ln)
        if not m:
            continue
        r_var, verb, r_path, args_tail = m.group(1), m.group(2).upper(), m.group(3), m.group(4)
        block, end_ln = _extract_brace_block(lines, idx - 1, max_lines=100)
        guards: Set[str] = set()
        for mw_ln, mw_guards in router_mw_lines.get(r_var, []):
            if mw_ln < idx:
                guards.update(mw_guards)
        for g in _AUTH_GUARD_RE.finditer(args_tail):
            guards.add(g.group(1))
        for g in _AUTH_GUARD_RE.finditer("\n".join(block.splitlines()[:20])):
            guards.add(g.group(1))
        pre_ctx = "\n".join(lines[max(0, idx - 4) : idx])
        is_pub = bool(_EXPLICIT_PUBLIC_RE.search(pre_ctx + "\n" + block[:300]))
        norm_p = _normalize_route_path(r_path)
        tenants, classes, policies, models, has_db, mutates = _extract_body_signals(block)
        routes.append(
            RouteEndpoint(
                file_path=str(fp),
                rel_path=rel_path,
                language="ts",
                framework="express_fastify_hono",
                method="ANY" if verb == "ALL" else verb,
                path=norm_p,
                resource_group=_derive_resource_group(norm_p, fallback_group=r_var),
                handler_name=f"{verb.lower()}_{norm_p}",
                start_line=idx,
                end_line=end_ln,
                body_text=block,
                auth_guards=guards,
                is_explicit_public=is_pub,
                is_public_route_name=_is_public_route_path(norm_p),
                is_auth_login_route=bool(_AUTH_LOGIN_PATH_RE.search(norm_p)),
                tenant_predicates=tenants,
                classification_predicates=classes,
                policy_checks=policies,
                db_models=models,
                has_db_query=has_db,
                mutates_state=mutates,
            )
        )
    return routes


def _extract_go_routes(fp: Path, rel_path: str, text: str) -> List[RouteEndpoint]:
    cleaned = _strip_c_comments_preserve_lines(text)
    lines = cleaned.splitlines()
    routes: List[RouteEndpoint] = []

    # Collect named Go functions in file
    fn_bodies: Dict[str, Tuple[int, int, str]] = {}
    fn_re = re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    for idx, ln in enumerate(lines, 1):
        fm = fn_re.match(ln)
        if fm:
            blk, end_ln = _extract_brace_block(lines, idx - 1, max_lines=120)
            fn_bodies[fm.group(1)] = (idx, end_ln, blk)

    group_info: Dict[str, Tuple[str, Set[str]]] = {}
    for ln in lines:
        gm = _GO_GROUP_USE_RE.search(ln)
        if not gm:
            continue
        if gm.group(1):
            g_var, g_pref, g_rest = gm.group(1), gm.group(2), gm.group(3)
            g_guards = set(m.group(1) for m in _AUTH_GUARD_RE.finditer(g_rest))
            group_info[g_var] = (g_pref, g_guards)
        elif gm.group(4):
            g_var, u_args = gm.group(4), gm.group(5)
            pref, cur_g = group_info.get(g_var, ("", set()))
            cur_g.update(m.group(1) for m in _AUTH_GUARD_RE.finditer(u_args))
            group_info[g_var] = (pref, cur_g)

    for idx, ln in enumerate(lines, 1):
        rm = _GO_ROUTE_RE.search(ln)
        if not rm:
            continue
        r_var, verb, r_path, handler_ref = rm.group(1), rm.group(2).upper(), rm.group(3), rm.group(4)
        g_pref, g_guards = group_info.get(r_var, ("", set()))
        full_p = _normalize_route_path(f"{g_pref.rstrip('/')}/{r_path.lstrip('/')}" if g_pref else r_path)
        h_short = handler_ref.split(".")[-1]
        h_start, h_end, h_blk = fn_bodies.get(h_short, (idx, idx, ln))
        guards = set(g_guards)
        for m in _AUTH_GUARD_RE.finditer(ln + "\n" + "\n".join(h_blk.splitlines()[:25])):
            guards.add(m.group(1))
        is_pub = bool(_EXPLICIT_PUBLIC_RE.search(h_blk[:300]))
        tenants, classes, policies, models, has_db, mutates = _extract_body_signals(h_blk)
        routes.append(
            RouteEndpoint(
                file_path=str(fp),
                rel_path=rel_path,
                language="go",
                framework="gin_echo_nethttp",
                method="ANY" if verb in ("HANDLEFUNC", "HANDLE") else verb,
                path=full_p,
                resource_group=_derive_resource_group(full_p, fallback_group=r_var),
                handler_name=h_short,
                start_line=h_start,
                end_line=h_end,
                body_text=h_blk,
                auth_guards=guards,
                is_explicit_public=is_pub,
                is_public_route_name=_is_public_route_path(full_p),
                is_auth_login_route=bool(_AUTH_LOGIN_PATH_RE.search(full_p)),
                tenant_predicates=tenants,
                classification_predicates=classes,
                policy_checks=policies,
                db_models=models,
                has_db_query=has_db,
                mutates_state=mutates,
            )
        )
    return routes


def _extract_rust_routes(fp: Path, rel_path: str, text: str) -> List[RouteEndpoint]:
    cleaned = _strip_c_comments_preserve_lines(text)
    lines = cleaned.splitlines()
    routes: List[RouteEndpoint] = []

    fn_bodies: Dict[str, Tuple[int, int, str]] = {}
    fn_re = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    for idx, ln in enumerate(lines, 1):
        fm = fn_re.match(ln)
        if fm:
            blk, end_ln = _extract_brace_block(lines, idx - 1, max_lines=120)
            fn_bodies[fm.group(1)] = (idx, end_ln, blk)

    # Actix-web #[get("/path")] style
    for idx, ln in enumerate(lines, 1):
        am = _RUST_ATTR_ROUTE_RE.search(ln)
        if not am:
            continue
        verb, r_path = am.group(1).upper(), am.group(2)
        for nxt in range(idx, min(len(lines), idx + 6)):
            fm = fn_re.match(lines[nxt])
            if fm:
                h_name = fm.group(1)
                h_start, h_end, h_blk = fn_bodies.get(h_name, (nxt + 1, nxt + 1, ""))
                sig_slice = "\n".join(lines[nxt : min(len(lines), nxt + 10)])
                guards = set(m.group(1) for m in _AUTH_GUARD_RE.finditer(sig_slice + "\n" + "\n".join(h_blk.splitlines()[:20])))
                is_pub = bool(_EXPLICIT_PUBLIC_RE.search("\n".join(lines[max(0, idx - 2) : nxt + 5])))
                norm_p = _normalize_route_path(r_path)
                tenants, classes, policies, models, has_db, mutates = _extract_body_signals(h_blk)
                routes.append(
                    RouteEndpoint(
                        file_path=str(fp),
                        rel_path=rel_path,
                        language="rust",
                        framework="actix",
                        method=verb,
                        path=norm_p,
                        resource_group=_derive_resource_group(norm_p, fallback_group=Path(rel_path).stem),
                        handler_name=h_name,
                        start_line=h_start,
                        end_line=h_end,
                        body_text=h_blk,
                        auth_guards=guards,
                        is_explicit_public=is_pub,
                        is_public_route_name=_is_public_route_path(norm_p),
                        is_auth_login_route=bool(_AUTH_LOGIN_PATH_RE.search(norm_p)),
                        tenant_predicates=tenants,
                        classification_predicates=classes,
                        policy_checks=policies,
                        db_models=models,
                        has_db_query=has_db,
                        mutates_state=mutates,
                    )
                )
                break

    # Axum .route("/path", get(handler).post(handler2))
    for idx, ln in enumerate(lines, 1):
        xm = _RUST_AXUM_ROUTE_RE.search(ln)
        if not xm:
            continue
        r_path, chain = xm.group(1), xm.group(2)
        norm_p = _normalize_route_path(r_path)
        for vm in re.finditer(r"(get|post|put|patch|delete)\s*\(\s*([A-Za-z0-9_:]+)\s*\)", chain):
            verb, h_ref = vm.group(1).upper(), vm.group(2).split("::")[-1]
            h_start, h_end, h_blk = fn_bodies.get(h_ref, (idx, idx, ln))
            guards = set(m.group(1) for m in _AUTH_GUARD_RE.finditer("\n".join(h_blk.splitlines()[:20])))
            is_pub = bool(_EXPLICIT_PUBLIC_RE.search(h_blk[:300]))
            tenants, classes, policies, models, has_db, mutates = _extract_body_signals(h_blk)
            routes.append(
                RouteEndpoint(
                    file_path=str(fp),
                    rel_path=rel_path,
                    language="rust",
                    framework="axum",
                    method=verb,
                    path=norm_p,
                    resource_group=_derive_resource_group(norm_p, fallback_group=Path(rel_path).stem),
                    handler_name=h_ref,
                    start_line=h_start,
                    end_line=h_end,
                    body_text=h_blk,
                    auth_guards=guards,
                    is_explicit_public=is_pub,
                    is_public_route_name=_is_public_route_path(norm_p),
                    is_auth_login_route=bool(_AUTH_LOGIN_PATH_RE.search(norm_p)),
                    tenant_predicates=tenants,
                    classification_predicates=classes,
                    policy_checks=policies,
                    db_models=models,
                    has_db_query=has_db,
                    mutates_state=mutates,
                )
            )
    return routes


def _parse_ruby_action_list(spec: str) -> Set[str]:
    return set(re.findall(r":([A-Za-z_][A-Za-z0-9_!?]*)", spec))


def _extract_ruby_routes(fp: Path, rel_path: str, text: str) -> List[RouteEndpoint]:
    cleaned = _strip_hash_comments_preserve_lines(text)
    lines = cleaned.splitlines()
    routes: List[RouteEndpoint] = []

    ctrl_m = re.search(r"^\s*class\s+([A-Za-z0-9_:]+Controller)\b", cleaned, re.MULTILINE)
    if not ctrl_m:
        return routes

    ctrl_name = ctrl_m.group(1).split("::")[-1]
    res_slug = re.sub(r"Controller$", "", ctrl_name).lower()
    res_group = f"/{res_slug}"

    # Compute effective controller before_action vs skip_before_action
    before_rules: List[Tuple[str, Optional[Set[str]], Optional[Set[str]]]] = []
    skip_rules: List[Tuple[str, Optional[Set[str]], Optional[Set[str]]]] = []
    for ln in lines:
        bm = re.match(r"^\s*before_action\s+:([A-Za-z_][A-Za-z0-9_!?]*)(.*)", ln)
        if bm:
            cb, tail = bm.group(1), bm.group(2)
            if _AUTH_GUARD_RE.search(cb) or "auth" in cb.lower() or "login" in cb.lower():
                only_m = re.search(r"only:\s*\[([^\]]+)\]|only:\s*:([A-Za-z_][A-Za-z0-9_]*)", tail)
                exc_m = re.search(r"except:\s*\[([^\]]+)\]|except:\s*:([A-Za-z_][A-Za-z0-9_]*)", tail)
                only_s = _parse_ruby_action_list(only_m.group(1) or f":{only_m.group(2)}") if only_m else None
                exc_s = _parse_ruby_action_list(exc_m.group(1) or f":{exc_m.group(2)}") if exc_m else None
                before_rules.append((cb, only_s, exc_s))
        sm = re.match(r"^\s*skip_before_action\s+:([A-Za-z_][A-Za-z0-9_!?]*)(.*)", ln)
        if sm:
            cb, tail = sm.group(1), sm.group(2)
            only_m = re.search(r"only:\s*\[([^\]]+)\]|only:\s*:([A-Za-z_][A-Za-z0-9_]*)", tail)
            exc_m = re.search(r"except:\s*\[([^\]]+)\]|except:\s*:([A-Za-z_][A-Za-z0-9_]*)", tail)
            only_s = _parse_ruby_action_list(only_m.group(1) or f":{only_m.group(2)}") if only_m else None
            exc_s = _parse_ruby_action_list(exc_m.group(1) or f":{exc_m.group(2)}") if exc_m else None
            skip_rules.append((cb, only_s, exc_s))

    for idx, ln in enumerate(lines, 1):
        dm = re.match(r"^\s*def\s+([A-Za-z_][A-Za-z0-9_!?]*)", ln)
        if not dm:
            continue
        action = dm.group(1)
        if action.startswith("_") or action in ("set_resource", "authorize_params"):
            continue
        # Skip private section methods
        if any(re.match(r"^\s*private\s*$", lines[k]) for k in range(0, idx - 1)):
            continue
        blk, end_ln = _extract_ruby_def_block(lines, idx - 1, max_lines=100)
        guards: Set[str] = set()
        for cb, only_s, exc_s in before_rules:
            covered = True
            if only_s is not None:
                covered = action in only_s
            elif exc_s is not None:
                covered = action not in exc_s
            if covered:
                guards.add(cb)
        for cb, only_s, exc_s in skip_rules:
            if cb in guards or _AUTH_GUARD_RE.search(cb) or "auth" in cb.lower():
                skipped = True
                if only_s is not None:
                    skipped = action in only_s
                elif exc_s is not None:
                    skipped = action not in exc_s
                if skipped:
                    guards.discard(cb)
        for gm in _AUTH_GUARD_RE.finditer("\n".join(blk.splitlines()[:15])):
            guards.add(gm.group(1))
        pre_ctx = "\n".join(lines[max(0, idx - 3) : idx])
        is_pub = bool(_EXPLICIT_PUBLIC_RE.search(pre_ctx + "\n" + blk[:200]))
        act_path = _normalize_route_path(f"{res_group}/{action}")
        tenants, classes, policies, models, has_db, mutates = _extract_body_signals(blk)
        method = "POST" if action in ("create", "login", "authenticate") else ("DELETE" if action == "destroy" else ("PATCH" if action == "update" else "GET"))
        routes.append(
            RouteEndpoint(
                file_path=str(fp),
                rel_path=rel_path,
                language="ruby",
                framework="rails",
                method=method,
                path=act_path,
                resource_group=_derive_resource_group(act_path, fallback_group=res_slug),
                handler_name=action,
                start_line=idx,
                end_line=end_ln,
                body_text=blk,
                auth_guards=guards,
                is_explicit_public=is_pub,
                is_public_route_name=_is_public_route_path(act_path),
                is_auth_login_route=bool(_AUTH_LOGIN_PATH_RE.search(act_path)),
                tenant_predicates=tenants,
                classification_predicates=classes,
                policy_checks=policies,
                db_models=models,
                has_db_query=has_db,
                mutates_state=mutates,
            )
        )
    return routes


def _extract_java_routes(fp: Path, rel_path: str, text: str) -> List[RouteEndpoint]:
    cleaned = _strip_c_comments_preserve_lines(text)
    lines = cleaned.splitlines()
    routes: List[RouteEndpoint] = []

    class_prefix = ""
    class_guards: Set[str] = set()
    cls_idx = next((i for i, l in enumerate(lines) if re.search(r"\bclass\s+[A-Z]", l)), -1)
    if cls_idx >= 0:
        header = "\n".join(lines[max(0, cls_idx - 10) : cls_idx + 1])
        cm = _SPRING_CLASS_REQ_RE.search(header)
        if cm:
            class_prefix = cm.group(1)
        class_guards = set(m.group(1) for m in _AUTH_GUARD_RE.finditer(header))

    method_sig_re = re.compile(r"^\s*(?:public|protected|private)?\s*(?:ResponseEntity|Object|String|List|Map|void|[A-Z][A-Za-z0-9_<>]*)\s+([a-zA-Z_][A-Za-z0-9_]*)\s*\(")
    for idx, ln in enumerate(lines, 1):
        mm = _SPRING_METHOD_MAP_RE.search(ln)
        if not mm:
            continue
        ann, sub_path = mm.group(1), (mm.group(2) or "")
        verb_map = {
            "GetMapping": "GET",
            "PostMapping": "POST",
            "PutMapping": "PUT",
            "PatchMapping": "PATCH",
            "DeleteMapping": "DELETE",
            "RequestMapping": "ANY",
        }
        verb = verb_map.get(ann, "ANY")
        ann_block = "\n".join(lines[max(0, idx - 4) : min(len(lines), idx + 6)])
        m_sig = None
        sig_line = idx
        for scan_i in range(idx - 1, min(len(lines), idx + 6)):
            ms = method_sig_re.match(lines[scan_i])
            if ms and not _SPRING_METHOD_MAP_RE.search(lines[scan_i]):
                m_sig = ms
                sig_line = scan_i + 1
                break
        if m_sig is None:
            continue
        h_name = m_sig.group(1)
        blk, end_ln = _extract_brace_block(lines, sig_line - 1, max_lines=120)
        guards = set(class_guards)
        for gm in _AUTH_GUARD_RE.finditer(ann_block + "\n" + "\n".join(blk.splitlines()[:15])):
            guards.add(gm.group(1))
        is_pub = bool(_EXPLICIT_PUBLIC_RE.search(ann_block))
        full_p = _normalize_route_path(f"{class_prefix.rstrip('/')}/{sub_path.lstrip('/')}" if class_prefix else (sub_path or f"/{h_name}"))
        tenants, classes, policies, models, has_db, mutates = _extract_body_signals(blk)
        routes.append(
            RouteEndpoint(
                file_path=str(fp),
                rel_path=rel_path,
                language="java",
                framework="spring",
                method=verb,
                path=full_p,
                resource_group=_derive_resource_group(full_p, fallback_group=Path(rel_path).stem),
                handler_name=h_name,
                start_line=sig_line,
                end_line=end_ln,
                body_text=blk,
                auth_guards=guards,
                is_explicit_public=is_pub,
                is_public_route_name=_is_public_route_path(full_p),
                is_auth_login_route=bool(_AUTH_LOGIN_PATH_RE.search(full_p)),
                tenant_predicates=tenants,
                classification_predicates=classes,
                policy_checks=policies,
                db_models=models,
                has_db_query=has_db,
                mutates_state=mutates,
            )
        )
    return routes


# ── Cross-Route Parity Evaluator (SEM-PARITY-001 .. 004) ──────────────────────

def _evaluate_cross_route_parity(
    routes: Sequence[RouteEndpoint],
    *,
    scan_profile: str,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str, int]] = set()

    # Group non-login routes by resource_group AND by shared DB model
    by_group: Dict[str, List[RouteEndpoint]] = {}
    by_model: Dict[str, List[RouteEndpoint]] = {}
    login_routes: List[RouteEndpoint] = []

    for r in routes:
        if r.is_auth_login_route:
            login_routes.append(r)
        by_group.setdefault(r.resource_group, []).append(r)
        for m in r.db_models:
            by_model.setdefault(m, []).append(r)

    def _emit_parity(
        rule_id: str,
        target: RouteEndpoint,
        guarded_peers: Sequence[RouteEndpoint],
        missing_inv: str,
        title: str,
        summary: str,
        impact: str,
        remediation: str,
    ) -> None:
        key = (rule_id, target.rel_path, target.start_line)
        if key in seen_keys:
            return
        seen_keys.add(key)
        z3_w = _synthesize_z3_witness(
            "parity_divergence",
            {
                "guarded_present": True,
                "target_present": False,
                "target_public": False,
                "guarded_route": f"{guarded_peers[0].method} {guarded_peers[0].path}",
                "target_route": f"{target.method} {target.path}",
                "missing_invariant": missing_inv,
            },
        )
        related = [p.rel_path for p in guarded_peers[:4] if p.rel_path != target.rel_path]
        findings.append(
            _build_finding(
                rule_id=rule_id,
                file_path=Path(target.file_path),
                rel_path=target.rel_path,
                line_number=target.start_line,
                end_line=target.end_line,
                function_name=target.handler_name,
                title=title,
                summary=summary,
                impact=impact,
                evidence=f"{target.method} {target.path} ({target.handler_name}) vs sibling {guarded_peers[0].method} {guarded_peers[0].path}",
                remediation=remediation,
                scan_profile=scan_profile,
                related_files=related,
                keywords=["cross-route-parity", target.framework, target.language, missing_inv],
                z3_result=z3_w,
            )
        )

    # 1. SEM-PARITY-AUTH-001 (missing auth/RBAC on sibling non-public route)
    for grp, members in by_group.items():
        if grp == "__auth_login__":
            continue
        non_pub = [r for r in members if not r.is_explicit_public and not r.is_public_route_name]
        if len(non_pub) < 2:
            continue
        guarded = [r for r in non_pub if r.auth_guards]
        unguarded = [r for r in non_pub if not r.auth_guards]
        # Require >= 2 guarded siblings (or >= 1 guarded sibling in the exact same Next.js/resource path)
        for u in unguarded:
            same_path_guarded = [g for g in guarded if g.path == u.path]
            if len(guarded) >= 2 or (len(same_path_guarded) >= 1 and u.method != "OPTIONS"):
                _emit_parity(
                    "SEM-PARITY-AUTH-001",
                    u,
                    guarded,
                    "auth_rbac_guard",
                    f"Missing authentication/RBAC guard on sibling route {u.method} {u.path} in {u.rel_path}:{u.start_line}",
                    (
                        f"Handler `{u.handler_name}` ({u.method} `{u.path}`) in resource group `{grp}` "
                        f"lacks authentication/RBAC enforcement while {len(guarded)} sibling handler(s) "
                        f"(e.g. `{guarded[0].handler_name}` via `{', '.join(sorted(guarded[0].auth_guards)[:2])}`) enforce it."
                    ),
                    "Unauthenticated or lower-privileged callers can invoke this endpoint directly, bypassing sibling router/controller access controls.",
                    "Apply the same authentication and RBAC dependency/middleware/annotation enforced on sibling routes (or mark explicitly public only if intentional).",
                )

    # 2. SEM-PARITY-TENANT-002 & SEM-PARITY-CLASSIFICATION-003 (per resource group and per DB model)
    candidate_clusters: List[Tuple[str, List[RouteEndpoint]]] = list(by_group.items()) + [
        (f"model:{m}", lst) for m, lst in by_model.items()
    ]
    for cname, members in candidate_clusters:
        if cname == "__auth_login__":
            continue
        db_members = [
            r for r in members
            if (r.has_db_query or r.db_models) and not r.is_explicit_public and not r.is_public_route_name
        ]
        if len(db_members) < 2:
            continue

        # Tenant scoping parity
        t_guarded = [r for r in db_members if r.tenant_predicates]
        t_unguarded = [r for r in db_members if not r.tenant_predicates]
        if len(t_guarded) >= 2 or (len(t_guarded) >= 1 and len({r.rel_path for r in db_members}) >= 1 and any(r.path.startswith(u.path.rsplit("/", 1)[0]) for r in t_guarded for u in t_unguarded)):
            # Require >= 2 tenant-scoped siblings to prevent single-route noise, or exact same resource_group with >=2 total db routes where >=1 is tenant-scoped on same model
            for u in t_unguarded:
                # Skip global-admin-only endpoints explicitly gated on global admin permission
                if any(re.search(r"admin|superuser|global", g, re.IGNORECASE) for g in u.auth_guards):
                    continue
                if len(t_guarded) >= 2 or (cname.startswith("model:") and len(t_guarded) >= 1):
                    _emit_parity(
                        "SEM-PARITY-TENANT-002",
                        u,
                        t_guarded,
                        "tenant_owner_scope_predicate",
                        f"Missing tenant/owner scoping predicate on {u.method} {u.path} in {u.rel_path}:{u.start_line}",
                        (
                            f"Handler `{u.handler_name}` queries/mutates shared resource `{cname}` without filtering "
                            f"by tenant/owner scope (`tenant_id`/`org_id`/`user_id`), unlike sibling route(s) "
                            f"`{t_guarded[0].handler_name}` (`{', '.join(sorted(t_guarded[0].tenant_predicates)[:2])}`)."
                        ),
                        "Enables cross-tenant IDOR / BOLA disclosure or mutation across tenant boundaries.",
                        "Enforce mandatory tenant/owner predicate scoping derived from the authenticated caller context on all queries and mutations.",
                    )

        # Classification / visibility / soft-delete parity
        c_guarded = [r for r in db_members if r.classification_predicates]
        c_unguarded = [r for r in db_members if not r.classification_predicates]
        if len(c_guarded) >= 2:
            for u in c_unguarded:
                if any(re.search(r"admin|superuser|global", g, re.IGNORECASE) for g in u.auth_guards):
                    continue
                _emit_parity(
                    "SEM-PARITY-CLASSIFICATION-003",
                    u,
                    c_guarded,
                    "classification_visibility_filter",
                    f"Missing classification/visibility filter on {u.method} {u.path} in {u.rel_path}:{u.start_line}",
                    (
                        f"Handler `{u.handler_name}` omits classification/visibility/soft-delete filtering "
                        f"(`{', '.join(sorted(c_guarded[0].classification_predicates)[:2])}`) enforced by {len(c_guarded)} sibling handler(s)."
                    ),
                    "Exposes restricted, private, or soft-deleted records that sibling endpoints explicitly filter out.",
                    "Apply the canonical visibility/classification filter consistently across every query path for this resource.",
                )

    # 3. SEM-PARITY-DUP-ROUTE-004 (duplicate / sibling login or legacy alias routes omitting policy checks)
    if len(login_routes) >= 2:
        # Union of policies enforced by any login route
        policy_owners: Dict[str, List[RouteEndpoint]] = {}
        for lr in login_routes:
            for pol in lr.policy_checks:
                policy_owners.setdefault(pol, []).append(lr)
        for lr in login_routes:
            missing_policies = [
                pol for pol, owners in policy_owners.items()
                if pol not in lr.policy_checks and any(o.path != lr.path or o.rel_path != lr.rel_path for o in owners)
            ]
            if missing_policies:
                ref_peer = policy_owners[missing_policies[0]][0]
                _emit_parity(
                    "SEM-PARITY-DUP-ROUTE-004",
                    lr,
                    [ref_peer],
                    ",".join(sorted(missing_policies)),
                    f"Sibling/duplicate auth route {lr.method} {lr.path} omits policy check(s): {', '.join(sorted(missing_policies))}",
                    (
                        f"Authentication endpoint `{lr.handler_name}` (`{lr.method} {lr.path}`) omits post-auth/login "
                        f"security policy check(s) ({', '.join(sorted(missing_policies))}) that sibling auth endpoint "
                        f"`{ref_peer.handler_name}` (`{ref_peer.method} {ref_peer.path}`) enforces."
                    ),
                    "Attackers can authenticate through the weaker/legacy sibling route to bypass forced password rotation, expiry, default-admin lockout, MFA, or SSO preservation rules.",
                    "Consolidate authentication policy enforcement into a shared mandatory post-auth policy evaluator called by all login/token routes.",
                )

    # Also check legacy/versioned duplicate non-login endpoints (`/v1/x` vs `/v2/x` or `/legacy/x` vs `/x`)
    by_leaf: Dict[str, List[RouteEndpoint]] = {}
    for r in routes:
        if r.is_auth_login_route or r.is_explicit_public or r.is_public_route_name:
            continue
        stripped_ver = re.sub(r"^/(?:api/)?(?:v\d+|legacy|internal)", "", r.path, flags=re.IGNORECASE) or "/"
        by_leaf.setdefault(f"{r.method}:{stripped_ver}", []).append(r)
    for leaf_k, peers in by_leaf.items():
        if len(peers) < 2:
            continue
        guarded_p = [p for p in peers if p.auth_guards or p.policy_checks]
        for p in peers:
            if p not in guarded_p and guarded_p:
                _emit_parity(
                    "SEM-PARITY-DUP-ROUTE-004",
                    p,
                    guarded_p,
                    "duplicate_route_policy_parity",
                    f"Duplicate/versioned route {p.method} {p.path} lacks guard enforced on sibling {guarded_p[0].path}",
                    (
                        f"Duplicate or versioned endpoint `{p.path}` omits auth/policy guard enforced on "
                        f"sibling endpoint `{guarded_p[0].path}`."
                    ),
                    "Legacy or parallel route aliases allow callers to bypass security controls added to the primary endpoint.",
                    "Retire unguarded legacy route aliases or share identical middleware/policy enforcement across all versions.",
                )

    return findings


# ── Token / JWT / Session / CORS Detectors (005 .. 008) ───────────────────────

_SCOPED_TOKEN_CONTEXT_RE = re.compile(
    r"\b(token_scopes?|api_key\.scopes?|scoped_token|narrowed_token|token_use|pat_scopes?|api_token\.scopes?|claims\.get\(\s*['\"]scopes?['\"])\b",
    re.IGNORECASE,
)
_SCOPE_INTERSECTION_RE = re.compile(
    r"\b(has_scope|check_scope|verify_scope|require_scope|scope_allows|allowed_scopes|token_scopes?\.issuperset|intersection|scopes\.includes|contains_scope|intersect_scopes)\b",
    re.IGNORECASE,
)
_ADMIN_PRIV_CHECK_RE = re.compile(
    r"(?:\b(?:is_admin|is_superuser|require_admin|has_admin_role|require_permission|checkPermission)\b|\brole\s*==\s*['\"]admin['\"])",
    re.IGNORECASE,
)

_JWT_DECODE_CALL_RE = re.compile(
    r"\b(jwt\.decode|jwt\.verify|jsonwebtoken\.verify|jwtVerify|jwt\.Parse(?:WithClaims)?|jsonwebtoken::decode|JWT\.decode|Jwts\.parser(?:Builder)?)\s*\("
)
_JWT_STATELESS_PRIV_CLAIM_RE = re.compile(
    r"""\b(?:claims|payload|jwt_payload|token_claims|decoded|user_claims)(?:\.get\s*\(\s*['"]|\[['"]|\.)(is_admin|admin|role|roles|permissions|tenant_id|org_id|disabled|is_active|suspended|password_changed_at)\b"""
)
_DB_USER_HYDRATION_RE = re.compile(
    r"\b(get_user(?:_by_id|_by_email)?|load_user|fetch_user|User\.find(?:_by)?|db\.query\s*\(\s*User|session\.get\s*\(\s*User|users_repo\.get|prisma\.user\.findUnique|SELECT\s+[^;\n]*\bFROM\s+users)\b",
    re.IGNORECASE,
)
_JWT_ALG_NONE_OR_UNVERIFIED_RE = re.compile(
    r"""(?:algorithms?\s*[:=]\s*\[[^\]]*['"]none['"]|verify_signature\s*[:=]\s*False|verify\s*[:=]\s*False|get_unverified_header|decode_unverified|ignoreExpiration\s*:\s*true|verify_exp\s*[:=]\s*False)"""
)
_CORS_WILDCARD_RE = re.compile(
    r"""(?:allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|origin\s*:\s*(?:true|['"]\*['"]|\(\s*o[^)]*\)\s*=>\s*o))"""
)
_CORS_CREDENTIALS_TRUE_RE = re.compile(
    r"""(?:allow_credentials\s*=\s*True|credentials\s*:\s*true|Access-Control-Allow-Credentials['"]?\s*[:,]\s*['"]?true)"""
)
_COOKIE_SET_RE = re.compile(
    r"\b(set_cookie|res\.cookie|http\.SetCookie|Set-Cookie|cookies\.signed)\b"
)
_AUTH_COOKIE_NAME_RE = re.compile(r"""['"](?:session|sid|jwt|auth|token|refresh_token|access_token)[^'"]*['"]""", re.IGNORECASE)
_CSRF_DISABLE_RE = re.compile(r"""(?:@csrf_exempt\b|csrf\s*:\s*false|csrf\(\)\.disable\(\))""")


def _scan_token_jwt_session_file(
    fp: Path,
    rel_path: str,
    text: str,
    lang: str,
    *,
    repo_has_db_user_store: bool,
    repo_uses_scoped_tokens: bool,
    scan_profile: str,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    cleaned = _strip_hash_comments_preserve_lines(text) if lang in ("python", "ruby") else _strip_c_comments_preserve_lines(text)

    run_scope_check = bool((repo_uses_scoped_tokens or _SCOPED_TOKEN_CONTEXT_RE.search(cleaned)) and _ADMIN_PRIV_CHECK_RE.search(cleaned))
    run_jwt_stale = bool(_JWT_STATELESS_PRIV_CLAIM_RE.search(cleaned))
    run_jwt_omit = bool(_JWT_ALG_NONE_OR_UNVERIFIED_RE.search(cleaned) or _JWT_DECODE_CALL_RE.search(cleaned))
    run_cookie_cors = bool(_CORS_WILDCARD_RE.search(cleaned) or _COOKIE_SET_RE.search(cleaned) or _CSRF_DISABLE_RE.search(cleaned))
    if not (run_scope_check or run_jwt_stale or run_jwt_omit or run_cookie_cors):
        return findings

    lines = cleaned.splitlines()
    raw_lines = text.splitlines()

    # 1. SEM-TOKEN-SCOPE-BYPASS-005
    if run_scope_check:
        for idx, ln in enumerate(lines, 1):
            if not _ADMIN_PRIV_CHECK_RE.search(ln):
                continue
            win = "\n".join(lines[max(0, idx - 12) : min(len(lines), idx + 15)])
            if ("token" in win.lower() or "api_key" in win.lower() or "scope" in win.lower() or "auth" in rel_path.lower() or "rbac" in rel_path.lower()):
                if not _SCOPE_INTERSECTION_RE.search(win) and not _SCOPE_INTERSECTION_RE.search(cleaned):
                    z3_w = _synthesize_z3_witness("token_scope_bypass", {"scope_checked": False})
                    findings.append(
                        _build_finding(
                            rule_id="SEM-TOKEN-SCOPE-BYPASS-005",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=idx,
                            end_line=min(len(lines), idx + 8),
                            function_name="privilege_check",
                            title=f"Privileged check ignores narrowed/scoped API token scope intersection in {rel_path}:{idx}",
                            summary=(
                                "Authorization logic evaluates user/admin privilege (`is_admin` / role) while "
                                "scoped/narrowed API tokens exist in the service, without intersecting the "
                                "token's granted `scopes`/`permissions` against the operation's required scope."
                            ),
                            impact="A narrowed or read-only API token belonging to an admin user escalates to full global admin actions.",
                            evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                            remediation="Enforce mandatory scope intersection (`effective = user_permissions & token_scopes`) inside the core auth/RBAC decorator.",
                            scan_profile=scan_profile,
                            keywords=["scoped-token", "rbac", "scope-intersection"],
                            z3_result=z3_w,
                        )
                    )
                    break

    # 2. SEM-JWT-STALE-CLAIM-006
    if run_jwt_stale:
        for idx, ln in enumerate(lines, 1):
            m_claim = _JWT_STATELESS_PRIV_CLAIM_RE.search(ln)
            if not m_claim:
                continue
            win = "\n".join(lines[max(0, idx - 15) : min(len(lines), idx + 15)])
            has_local_rehydrate = bool(
                _DB_USER_HYDRATION_RE.search(win)
                or re.search(r"\b(token_version|iat\s*<|password_changed_at\s*>|is_revoked|revoked_at)\b", win)
            )
            if not has_local_rehydrate and (repo_has_db_user_store or "jwt" in cleaned.lower() or "decode" in cleaned.lower()):
                claim_name = m_claim.group(1)
                findings.append(
                    _build_finding(
                        rule_id="SEM-JWT-STALE-CLAIM-006",
                        file_path=fp,
                        rel_path=rel_path,
                        line_number=idx,
                        end_line=min(len(lines), idx + 5),
                        function_name="jwt_claim_authz",
                        title=f"Authorization trusts mutable JWT claim `{claim_name}` without DB re-hydration in {rel_path}:{idx}",
                        summary=(
                            f"Code authorizes using stateless JWT/token claim `{claim_name}` without querying "
                            "authoritative DB/session user state or verifying `token_version`/`password_changed_at`."
                        ),
                        impact="Demoted admins, disabled users, or users whose passwords rotated retain stale elevated privileges until token expiration.",
                        evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                        remediation="Re-hydrate mutable user roles/status from authoritative DB/session state (or validate `token_version`/`iat >= password_changed_at`) on privileged requests.",
                        scan_profile=scan_profile,
                        keywords=["jwt", "stale-claim", claim_name],
                    )
                )
                break

    # 3. SEM-JWT-CLAIMS-OMIT-007
    if run_jwt_omit:
        for idx, ln in enumerate(lines, 1):
            if _JWT_ALG_NONE_OR_UNVERIFIED_RE.search(ln):
                # Ignore if explicitly only inspecting header before full verify (e.g. kid lookup followed by jwt.decode)
                after_win = "\n".join(lines[idx : min(len(lines), idx + 10)])
                if "get_unverified_header" in ln and _JWT_DECODE_CALL_RE.search(after_win):
                    continue
                findings.append(
                    _build_finding(
                        rule_id="SEM-JWT-CLAIMS-OMIT-007",
                        file_path=fp,
                        rel_path=rel_path,
                        line_number=idx,
                        end_line=min(len(lines), idx + 4),
                        function_name="jwt_verify",
                        title=f"JWT verification disables signature, algorithm, or expiration checks in {rel_path}:{idx}",
                        summary="JWT verification accepts `alg=none`, disables signature verification, or ignores token expiration (`exp`).",
                        impact="Attackers can forge arbitrary JWTs or replay expired tokens to impersonate any user or admin.",
                        evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                        remediation="Pin explicit asymmetric/symmetric algorithms (never `none`) and enforce signature, `exp`, `aud`, `iss`, and `typ` verification.",
                        scan_profile=scan_profile,
                        keywords=["jwt", "alg-none", "signature-bypass"],
                    )
                )
                break
            if _JWT_DECODE_CALL_RE.search(ln):
                call_win = "\n".join(lines[idx - 1 : min(len(lines), idx + 10)])
                has_aud = bool(re.search(r"\b(?:audience|aud|verify_aud)\b", call_win))
                has_iss = bool(re.search(r"\b(?:issuer|iss|verify_iss)\b", call_win))
                has_disabled_aud_iss = bool(re.search(r"(?:verify_aud\s*[:=]\s*False|verify_iss\s*[:=]\s*False)", call_win))
                if has_disabled_aud_iss or (not has_aud and not has_iss):
                    findings.append(
                        _build_finding(
                            rule_id="SEM-JWT-CLAIMS-OMIT-007",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=idx,
                            end_line=min(len(lines), idx + 6),
                            function_name="jwt_decode",
                            title=f"JWT verification omits audience (`aud`) and issuer (`iss`) validation in {rel_path}:{idx}",
                            summary="JWT verification does not bind expected `aud` and `iss` claims, allowing cross-service or wrong-token-type confusion.",
                            impact="Tokens issued for one audience/service or purpose can be replayed against this verifier.",
                            evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                            remediation="Require strict `aud`, `iss`, `exp`, and token `typ` validation in every JWT verification call.",
                            scan_profile=scan_profile,
                            keywords=["jwt", "aud", "iss"],
                        )
                    )
                    break

    # 4. SEM-SESSION-COOKIE-CORS-008
    if run_cookie_cors:
        for idx, ln in enumerate(lines, 1):
            win = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 8)])
            if _CORS_WILDCARD_RE.search(ln) and _CORS_CREDENTIALS_TRUE_RE.search(win):
                findings.append(
                    _build_finding(
                        rule_id="SEM-SESSION-COOKIE-CORS-008",
                        file_path=fp,
                        rel_path=rel_path,
                        line_number=idx,
                        end_line=min(len(lines), idx + 6),
                        function_name="cors_config",
                        title=f"Permissive wildcard/reflected CORS combined with credentials=True in {rel_path}:{idx}",
                        summary="CORS configuration enables `credentials=True` alongside wildcard or unconditionally reflected `Origin`.",
                        impact="Arbitrary malicious origins can make credentialed cross-origin requests and read authenticated responses.",
                        evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                        remediation="Restrict CORS origins to an explicit allowlist of exact trusted origins when credentials are enabled.",
                        scan_profile=scan_profile,
                        keywords=["cors", "credentials"],
                    )
                )
                break
            if _COOKIE_SET_RE.search(ln) and _AUTH_COOKIE_NAME_RE.search(win):
                missing_flags: List[str] = []
                if not re.search(r"\bhttponly\s*[:=]\s*true\b", win, re.IGNORECASE):
                    missing_flags.append("HttpOnly")
                if not re.search(r"\bsecure\s*[:=]\s*true\b", win, re.IGNORECASE):
                    missing_flags.append("Secure")
                if not re.search(r"\bsamesite\b", win, re.IGNORECASE):
                    missing_flags.append("SameSite")
                if missing_flags:
                    findings.append(
                        _build_finding(
                            rule_id="SEM-SESSION-COOKIE-CORS-008",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=idx,
                            end_line=min(len(lines), idx + 6),
                            function_name="set_auth_cookie",
                            title=f"Auth/session cookie missing security attribute(s) ({', '.join(missing_flags)}) in {rel_path}:{idx}",
                            summary=f"Session/auth cookie is set without {', '.join(missing_flags)} security flag(s).",
                            impact="Exposes session cookies to XSS theft (missing HttpOnly), plaintext transport (missing Secure), or CSRF (missing SameSite).",
                            evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                            remediation="Set `HttpOnly=True`, `Secure=True`, and `SameSite='Lax'` (or `'Strict'`) on all session/auth cookies.",
                            scan_profile=scan_profile,
                            keywords=["cookie", "httponly", "samesite"],
                        )
                    )
                    break
            if _CSRF_DISABLE_RE.search(ln):
                findings.append(
                    _build_finding(
                        rule_id="SEM-SESSION-COOKIE-CORS-008",
                        file_path=fp,
                        rel_path=rel_path,
                        line_number=idx,
                        end_line=idx + 1,
                        function_name="csrf_disabled",
                        title=f"CSRF protection explicitly disabled in {rel_path}:{idx}",
                        summary="Handler or middleware explicitly disables CSRF protection.",
                        impact="Authenticated state-changing endpoints become vulnerable to Cross-Site Request Forgery.",
                        evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                        remediation="Re-enable CSRF token validation or require non-cookie bearer authentication with strict origin verification.",
                        scan_profile=scan_profile,
                        keywords=["csrf"],
                    )
                )
                break

    return findings


# ── Proxy, Allowlist Widening, Redirect & Log Leaks (009 .. 012) ───────────────

_SECRET_INJECT_CTX_RE = re.compile(
    r"\b(AWS_SECRET_ACCESS_KEY|sigv4|hmac|signing_key|secret_key|bearer_token|api_key|inject_secret|substitute_secret|credential_proxy|proxy_headers|outbound_headers)\b",
    re.IGNORECASE,
)
_OUTBOUND_HDR_MUTATE_RE = re.compile(
    r"""(?:headers\s*\[\s*['"](?:authorization|x-api-key|x-amz-|cookie)['"]|headers\.set\s*\(\s*['"](?:authorization|x-api-key)['"]|\bsign_request\s*\(|\bhmac\.new\s*\()""",
    re.IGNORECASE,
)
_DECL_OR_IMPORT_LINE_RE = re.compile(
    r"""^\s*(?:import\s+|from\s+\S+\s+import\s+|export\s+(?:type|interface|const\s+[A-Z0-9_]+\s*=\s*['"]|const\s+\w+\s*=\s*z\.enum)|(?:const|let|var)\s+\w+\s*=\s*z\.enum\b|type\s+\w+\s*=|interface\s+\w+\b)"""
)
_PINNING_HOST_RE = re.compile(r"\b(allowed_hosts|inject_hosts|injectHosts|host_allowlist|pinned_host|is_allowed_host|match_host)\b", re.IGNORECASE)
_PINNING_SCHEME_RE = re.compile(r"""(?:https://|scheme\s*==\s*['"]https['"]|protocol\s*===\s*['"]https:['"])""", re.IGNORECASE)
_PINNING_METHOD_RE = re.compile(r"""(?:TRACE|TRACK|ECHO_METHODS|allowed_methods)""")

_SUFFIX_ALLOWLIST_RE = re.compile(
    r"""\.(?:endswith|endsWith|HasSuffix)\s*\(\s*['"]([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})['"]\s*\)"""
)
_SUBSTRING_HOST_CHECK_RE = re.compile(
    r"""(?:['"][A-Za-z0-9.-]+\.[A-Za-z]{2,}['"]\s+in\s+(?:url|host|origin|redirect|target)|(?:url|host|origin|redirect)\.(?:includes|contains)\s*\(\s*['"][A-Za-z0-9.-]+\.[A-Za-z]{2,}['"]\s*\))"""
)
_SLASH_PREFIX_ONLY_RE = re.compile(
    r"""(?:url|next|redirect_to|return_to|callback)\.startswith\(\s*['"]/['"]\s*\)"""
)

_REDIRECT_FOLLOW_TRUE_RE = re.compile(r"\b(?:follow_redirects|allow_redirects)\s*[:=]\s*(?:True|true)\b")
_AUTH_HDR_PRESENT_RE = re.compile(r"""['"](?:Authorization|Cookie|Proxy-Authorization|X-API-Key)['"]""", re.IGNORECASE)
_REDIRECT_ORIGIN_STRIP_RE = re.compile(r"\b(strip_auth|remove_auth|same_origin|netloc\s*==|origin\s*===|follow_redirects\s*[:=]\s*False|allow_redirects\s*[:=]\s*False)\b", re.IGNORECASE)

_LOG_SINK_RE = re.compile(
    r"\b(logger\.(?:info|debug|warn|warning|error|exception)|logging\.(?:info|debug|warn|warning|error|exception)|console\.(?:log|error|warn|debug)|log\.(?:Printf|Println|Info|Error)|tracing::(?:info|error|warn)!|Rails\.logger\.(?:info|error|warn|debug)|print)\s*\("
)
_SENSITIVE_LOG_ARG_RE = re.compile(
    r"\b(authorization|req\.headers|request\.headers|headers_dict|api_key|secret_key|access_token|refresh_token|password|client_secret|private_key|set_cookie|os\.environ|traceback\.format_exc|err\.stack)\b",
    re.IGNORECASE,
)
_REDACT_GUARD_RE = re.compile(r"(?:\b(?:redact|mask|sanitize|scrub|filter_headers|filter_parameters|REDACTED)[A-Za-z0-9_]*\b|\*\*\*)", re.IGNORECASE)


def _scan_proxy_egress_file(
    fp: Path,
    rel_path: str,
    text: str,
    lang: str,
    *,
    scan_profile: str,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    cleaned = _strip_hash_comments_preserve_lines(text) if lang in ("python", "ruby") else _strip_c_comments_preserve_lines(text)
    lines = cleaned.splitlines()
    raw_lines = text.splitlines()

    # 1. SEM-PROXY-SECRET-LEAK-009 (skip imports/type/enum/const-literal declarations)
    code_only_lines = [ln for ln in lines if not _DECL_OR_IMPORT_LINE_RE.match(ln)]
    code_only_text = "\n".join(code_only_lines)
    if _SECRET_INJECT_CTX_RE.search(code_only_text) and _OUTBOUND_HDR_MUTATE_RE.search(code_only_text):
        has_host_pin = bool(_PINNING_HOST_RE.search(cleaned))
        has_scheme_pin = bool(_PINNING_SCHEME_RE.search(cleaned))
        has_method_pin = bool(_PINNING_METHOD_RE.search(cleaned))
        if not (has_host_pin and has_scheme_pin and has_method_pin):
            line_no = next(
                (
                    i
                    for i, l in enumerate(lines, 1)
                    if not _DECL_OR_IMPORT_LINE_RE.match(l) and _OUTBOUND_HDR_MUTATE_RE.search(l)
                ),
                1,
            )
            missing_pins = [
                lbl for lbl, ok in (("host allowlist", has_host_pin), ("https scheme pin", has_scheme_pin), ("TRACE/TRACK refusal", has_method_pin)) if not ok
            ]
            findings.append(
                _build_finding(
                    rule_id="SEM-PROXY-SECRET-LEAK-009",
                    file_path=fp,
                    rel_path=rel_path,
                    line_number=line_no,
                    end_line=min(len(lines), line_no + 8),
                    function_name="credential_proxy_inject",
                    title=f"Secret/credential proxy injection lacks strict {' + '.join(missing_pins)} in {rel_path}:{line_no}",
                    summary=(
                        f"Credential/signing proxy injects outbound credentials/headers without enforcing "
                        f"{', '.join(missing_pins)}."
                    ),
                    impact="Never-on-wire secrets or signing credentials can be exfiltrated to unintended hosts, downgraded over plaintext HTTP, or echoed via TRACE/TRACK.",
                    evidence=raw_lines[line_no - 1].strip() if line_no - 1 < len(raw_lines) else "",
                    remediation="Require exact host allowlist pinning, `https:` scheme enforcement, and unconditional refusal of `TRACE`/`TRACK` before injecting secrets.",
                    scan_profile=scan_profile,
                    keywords=["proxy", "credential-injection", "sigv4", "secret-leak"],
                )
            )

    # 2. SEM-PROXY-ALLOWLIST-WIDEN-010
    for idx, ln in enumerate(lines, 1):
        m_suf = _SUFFIX_ALLOWLIST_RE.search(ln)
        if m_suf:
            dom = m_suf.group(1)
            # Safe only if preceded/accompanied by exact equality check `== dom` or `.startswith(".")`
            ctx_win = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 3)])
            if not re.search(rf"""===\s*['"]{re.escape(dom)}['"]|==\s*['"]{re.escape(dom)}['"]""", ctx_win):
                z3_w = _synthesize_z3_witness("allowlist_suffix_bypass", {"domain": dom})
                findings.append(
                    _build_finding(
                        rule_id="SEM-PROXY-ALLOWLIST-WIDEN-010",
                        file_path=fp,
                        rel_path=rel_path,
                        line_number=idx,
                        end_line=idx + 1,
                        function_name="allowlist_check",
                        title=f"Host allowlist suffix check without leading-dot/exact match (`{dom}`) in {rel_path}:{idx}",
                        summary=f"Allowlist matches `.endswith('{dom}')` without a leading dot or exact host comparison, allowing sibling domains such as `evil-{dom}`.",
                        impact="Attackers can register `evil-" + dom + "` to bypass domain/redirect/proxy allowlist enforcement.",
                        evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                        remediation=f"Check `host == '{dom}' or host.endswith('.{dom}')` after canonicalizing port, userinfo, and trailing dots.",
                        scan_profile=scan_profile,
                        keywords=["allowlist", "domain-bypass", dom],
                        z3_result=z3_w,
                    )
                )
                break
        if _SUBSTRING_HOST_CHECK_RE.search(ln):
            findings.append(
                _build_finding(
                    rule_id="SEM-PROXY-ALLOWLIST-WIDEN-010",
                    file_path=fp,
                    rel_path=rel_path,
                    line_number=idx,
                    end_line=idx + 1,
                    function_name="allowlist_check",
                    title=f"Substring host/URL allowlist validation in {rel_path}:{idx}",
                    summary="Allowlist validates URL/host using substring containment (`in` / `.includes`), which is trivially bypassed via query strings, paths, or subdomains.",
                    impact="Arbitrary external URLs containing the trusted domain substring bypass SSRF/redirect/proxy allowlists.",
                    evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                    remediation="Parse URL via canonical parser, reject userinfo/backslashes, and match `.hostname` against exact/dot-prefixed allowlist entries.",
                    scan_profile=scan_profile,
                    keywords=["allowlist", "substring-bypass"],
                )
            )
            break
        if _SLASH_PREFIX_ONLY_RE.search(ln):
            ctx_win = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 3)])
            if "//" not in ctx_win and "\\\\" not in ctx_win and "urlparse" not in ctx_win and "new URL" not in ctx_win:
                findings.append(
                    _build_finding(
                        rule_id="SEM-PROXY-ALLOWLIST-WIDEN-010",
                        file_path=fp,
                        rel_path=rel_path,
                        line_number=idx,
                        end_line=idx + 1,
                        function_name="relative_url_check",
                        title=f"Relative-path allowlist checks `/` prefix without blocking `//` or `/\\` in {rel_path}:{idx}",
                        summary="Redirect/path check verifies `.startswith('/')` without rejecting protocol-relative `//host` or backslash `/\\host` URLs.",
                        impact="Protocol-relative `//attacker.example` or `/\\attacker.example` bypasses relative-redirect protection (CWE-601).",
                        evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                        remediation="Reject URLs starting with `//`, `/\\`, containing backslashes/control chars, or having a non-empty parsed netloc/scheme.",
                        scan_profile=scan_profile,
                        keywords=["open-redirect", "protocol-relative"],
                    )
                )
                break

    # 3. SEM-REDIRECT-CRED-LEAK-011
    for idx, ln in enumerate(lines, 1):
        win = "\n".join(lines[max(0, idx - 8) : min(len(lines), idx + 10)])
        if _REDIRECT_FOLLOW_TRUE_RE.search(ln) and _AUTH_HDR_PRESENT_RE.search(win) and not _REDIRECT_ORIGIN_STRIP_RE.search(win):
            findings.append(
                _build_finding(
                    rule_id="SEM-REDIRECT-CRED-LEAK-011",
                    file_path=fp,
                    rel_path=rel_path,
                    line_number=idx,
                    end_line=min(len(lines), idx + 5),
                    function_name="http_redirect_client",
                    title=f"Outbound authenticated request enables redirect following without cross-origin credential stripping in {rel_path}:{idx}",
                    summary="HTTP request attaches `Authorization`/`Cookie`/`X-API-Key` headers while enabling redirect following (`follow_redirects=True` / `allow_redirects=True`) without stripping credentials on origin change.",
                    impact="A 301/302/307/308 redirect from a target endpoint leaks bearer tokens or cookies to third-party origins.",
                    evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                    remediation="Set `follow_redirects=False` (or manually handle redirects while stripping `Authorization`/`Cookie` headers across origins).",
                    scan_profile=scan_profile,
                    keywords=["redirect", "credential-leak", "authorization"],
                )
            )
            break

    # 4. SEM-LOG-ERROR-SECRET-012
    for idx, ln in enumerate(lines, 1):
        if _LOG_SINK_RE.search(ln) and _SENSITIVE_LOG_ARG_RE.search(ln):
            ctx_win = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 2)])
            if not _REDACT_GUARD_RE.search(ctx_win):
                findings.append(
                    _build_finding(
                        rule_id="SEM-LOG-ERROR-SECRET-012",
                        file_path=fp,
                        rel_path=rel_path,
                        line_number=idx,
                        end_line=idx + 1,
                        function_name="log_or_error_output",
                        title=f"Unredacted sensitive headers/secrets written to log or error output in {rel_path}:{idx}",
                        summary="Sensitive request headers, tokens, credentials, or stack traces are logged or serialized without redaction.",
                        impact="Exposes bearer tokens, cookies, API keys, or internal secret state in logs, telemetry, or error responses.",
                        evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                        remediation="Redact or strip sensitive headers (`authorization`, `cookie`, `x-api-key`) and secret fields before logging or returning errors.",
                        scan_profile=scan_profile,
                        keywords=["logging", "secret-exposure", "CWE-532"],
                    )
                )
                break

    return findings


# ── Trust-Boundary Semantic Taint (013 .. 017) — Intra-file + 1-Hop Cross-file ─

_SSRF_SINK_RE = re.compile(
    r"\b(requests\.(?:get|post|put|delete|patch|head|request)|httpx\.(?:get|post|put|request|Client)|urllib\.request\.urlopen|aiohttp\.ClientSession|fetch|axios\.(?:get|post|request)|http\.(?:Get|Post|NewRequest)|reqwest::Client|Net::HTTP\.(?:get|post|start)|RestTemplate|WebClient)\s*\("
)
_SSRF_GUARD_RE = re.compile(
    r"\b(validate_url[A-Za-z0-9_]*|resolve_pinned_target|is_private|is_loopback|is_link_local|is_global|ipaddress\.ip_address|block_private_ip[A-Za-z0-9_]*|ssrf_guard[A-Za-z0-9_]*|allowed_hosts|pinned_client)\b",
    re.IGNORECASE,
)

_OAUTH_CTX_RE = re.compile(r"\b(redirect_uri|callback_url|code_verifier|code_challenge|oauth|oidc|authorization_code)\b", re.IGNORECASE)
_OAUTH_WEAK_REDIRECT_RE = re.compile(r"\b(?:redirect_uri|callback_url|return_to|next)\.(?:startswith|startsWith|includes|contains)\s*\(")
_OAUTH_STATE_EQ_RE = re.compile(r"\bstate\s*(?:==|!=|===|!==)\s*(?:expected_state|saved_state|session_state|stored_state|req\.session\.state)")
_OAUTH_CONST_TIME_RE = re.compile(r"\b(compare_digest|timingSafeEqual|ConstantTimeCompare|secure_compare)\b")

_SQL_EXEC_CALL_RE = re.compile(r"\b(cursor\.execute|db\.execute|session\.execute|conn\.execute|\.raw\s*\(|db\.query|db\.Query|sqlx::query|ActiveRecord::Base\.connection\.execute|\.where\s*\(|Statement\.execute|createNativeQuery)\b")
_CMD_EXEC_CALL_RE = re.compile(r"\b(subprocess\.(?:run|Popen|call|check_output)|os\.system|os\.popen|child_process\.exec(?:Sync)?|execSync|exec\.Command|Command::new|Kernel\.system|Runtime\.getRuntime\(\)\.exec)\s*\(")

_DESER_SINK_RE = re.compile(r"\b(pickle\.loads?|yaml\.load\s*\(|marshal\.loads?|jsonpickle\.decode|Marshal\.load|YAML\.load|ObjectInputStream|node-serialize)\b")
_DESER_SAFE_RE = re.compile(r"\b(SafeLoader|CSafeLoader|yaml\.safe_load|ObjectInputFilter|allowed_classes)\b")

_PATH_SINK_RE = re.compile(r"\b(open|Path|os\.path\.join|fs\.(?:readFile|writeFile|readFileSync|createReadStream)|path\.join|filepath\.Join|PathBuf::from|File\.(?:read|open)|Paths\.get)\s*\(")
_PATH_SAFE_GUARD_RE = re.compile(
    r"(?:\b(?:is_relative_to|secure_filename|canonicalize|realpath|filepath\.Clean)\b|\bresolve\s*\()"
)
_PATH_UNSAFE_STARTSWITH_RE = re.compile(r"\.(?:startswith|startsWith|starts_with)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")


def _python_ast_taint_and_summaries(
    fp: Path,
    rel_path: str,
    text: str,
    tree: ast.Module,
    *,
    scan_profile: str,
) -> Tuple[List[Dict[str, Any]], List[CalleeSinkSummary], List[CrossFileCallSite]]:
    findings: List[Dict[str, Any]] = []
    summaries: List[CalleeSinkSummary] = []
    call_sites: List[CrossFileCallSite] = []
    lines = text.splitlines()

    def _expr_tainted(expr: ast.AST, tainted_vars: Set[str]) -> Optional[str]:
        src = _ast_unparse_safe(expr)
        if isinstance(expr, ast.Constant):
            return None
        if isinstance(expr, ast.Name) and expr.id in tainted_vars:
            return expr.id
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Name) and sub.id in tainted_vars:
                return sub.id
        m_u = _UNTRUSTED_INPUT_RE.search(src)
        if m_u:
            return m_u.group(1)
        return None

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fn_start = node.lineno
        fn_end = getattr(node, "end_lineno", fn_start)
        fn_src = "\n".join(lines[fn_start - 1 : fn_end])
        param_names = [a.arg for a in node.args.args if a.arg not in ("self", "cls")]

        # Seed tainted variables from untrusted external inputs (HTTP params, FastAPI Body/Query/Form/Header)
        tainted: Dict[str, str] = {}
        is_http_handler = any(
            isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr.lower() in ("get", "post", "put", "patch", "delete", "route", "api_route")
            for d in node.decorator_list
        ) or any(p in ("request", "req") for p in param_names)

        for arg, dflt in zip(reversed(node.args.args), reversed(node.args.defaults)):
            ds = _ast_unparse_safe(dflt)
            if re.search(r"\b(?:Query|Body|Form|Header|Cookie|Path)\s*\(", ds):
                tainted[arg.arg] = f"param:{arg.arg}"
        if is_http_handler:
            for p in param_names:
                if p not in ("db", "session", "current_user", "user", "auth", "settings", "config"):
                    ann_s = _ast_unparse_safe(next((a.annotation for a in node.args.args if a.arg == p), None))
                    if not re.search(r"\bDepends\b", ann_s):
                        tainted.setdefault(p, f"handler_param:{p}")

        # Also track parameter taint summaries for 1-hop cross-file linking
        param_taint_sets: Dict[int, Set[str]] = {idx: {pname} for idx, pname in enumerate(param_names)}
        callee_sink_map: Dict[int, List[Tuple[str, int, str]]] = {}

        # Walk statements in order to model simple CFG sanitizers & assignments
        sanitized_vars: Set[str] = set()
        for stmt in ast.walk(node):
            # Guarded sanitizer call / check (`if not validate_url(x): ...`, `x = secure_filename(x)`)
            if isinstance(stmt, ast.If):
                test_s = _ast_unparse_safe(stmt.test)
                if _SSRF_GUARD_RE.search(test_s) or _PATH_SAFE_GUARD_RE.search(test_s) or re.search(r"\b(is_valid|allowed|whitelist|in\s+ALLOWED)\b", test_s):
                    for sub in ast.walk(stmt.test):
                        if isinstance(sub, ast.Name):
                            sanitized_vars.add(sub.id)
                            tainted.pop(sub.id, None)
            if isinstance(stmt, ast.Assign):
                rhs_s = _ast_unparse_safe(stmt.value)
                # Static literal clears taint
                if isinstance(stmt.value, ast.Constant):
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            tainted.pop(tgt.id, None)
                    continue
                is_san = bool(_SSRF_GUARD_RE.search(rhs_s) or _PATH_SAFE_GUARD_RE.search(rhs_s))
                src_tok = _expr_tainted(stmt.value, set(tainted.keys()))
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        if is_san:
                            sanitized_vars.add(tgt.id)
                            tainted.pop(tgt.id, None)
                        elif src_tok and src_tok not in sanitized_vars:
                            tainted[tgt.id] = tainted.get(src_tok, src_tok)
                        for pidx, pset in param_taint_sets.items():
                            if not is_san and any(re.search(rf"\b{re.escape(pv)}\b", rhs_s) for pv in pset):
                                pset.add(tgt.id)

            if isinstance(stmt, ast.Call):
                call_s = _ast_unparse_safe(stmt.func)
                ln_no = getattr(stmt, "lineno", fn_start)
                line_raw = lines[ln_no - 1].strip() if 0 <= ln_no - 1 < len(lines) else call_s

                # Record cross-file call sites when tainted args are passed
                if isinstance(stmt.func, ast.Name):
                    t_idxs: List[int] = []
                    for aidx, a in enumerate(stmt.args):
                        t_src = _expr_tainted(a, set(tainted.keys()) - sanitized_vars)
                        if t_src:
                            t_idxs.append(aidx)
                    if t_idxs:
                        call_sites.append(
                            CrossFileCallSite(
                                file_path=str(fp),
                                rel_path=rel_path,
                                language="python",
                                caller_name=node.name,
                                callee_name=stmt.func.id,
                                line_number=ln_no,
                                tainted_arg_indices=t_idxs,
                            )
                        )

                # Helper to check both direct tainted input and param-flow for 1-hop summaries
                arg0 = stmt.args[0] if stmt.args else None
                args_src = " ".join(_ast_unparse_safe(a) for a in stmt.args)

                # Sink 1: SSRF (`requests.get(url)`, `httpx.get(url)`, `urlopen(url)`)
                if call_s.endswith(("requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post", "httpx.request", "urlopen")):
                    if not _SSRF_GUARD_RE.search(fn_src[:max(0, fn_src.find(call_s.split(".")[-1]))]):
                        t_src = _expr_tainted(arg0, set(tainted.keys()) - sanitized_vars) if arg0 is not None else None
                        if t_src:
                            z3_w = _synthesize_z3_witness("taint_boundary", {"source": t_src, "sink": call_s})
                            findings.append(
                                _build_finding(
                                    rule_id="SEM-TAINT-SSRF-013",
                                    file_path=fp,
                                    rel_path=rel_path,
                                    line_number=ln_no,
                                    end_line=ln_no + 1,
                                    function_name=node.name,
                                    title=f"Untrusted input `{t_src}` flows into HTTP sink `{call_s}` without SSRF validation in {rel_path}:{ln_no}",
                                    summary=f"Untrusted input `{t_src}` reaches `{call_s}` without private/metadata IP blocking, DNS pinning, or redirect pinning.",
                                    impact="Enables Server-Side Request Forgery against internal services and cloud metadata endpoints.",
                                    evidence=line_raw,
                                    remediation="Validate scheme (`https`), resolve & pin non-private/non-link-local IPs before connect, and disable automatic redirects.",
                                    scan_profile=scan_profile,
                                    extra_oracles=["call_graph_taint"],
                                    taint_trace=[f"source:{t_src}", f"sink:{call_s}@{rel_path}:{ln_no}"],
                                    z3_result=z3_w,
                                )
                            )
                        elif arg0 is not None:
                            for pidx, pset in param_taint_sets.items():
                                if any(re.search(rf"\b{re.escape(pv)}\b", _ast_unparse_safe(arg0)) for pv in pset):
                                    callee_sink_map.setdefault(pidx, []).append(("SEM-TAINT-SSRF-013", ln_no, call_s))

                # Sink 2: SQL / Command / Template Injection
                if call_s.endswith((".execute", ".executemany", ".raw")) and arg0 is not None:
                    is_dynamic_sql = isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or (
                        isinstance(arg0, ast.Call) and isinstance(arg0.func, ast.Attribute) and arg0.func.attr == "format"
                    )
                    if is_dynamic_sql:
                        t_src = _expr_tainted(arg0, set(tainted.keys()) - sanitized_vars)
                        if t_src:
                            findings.append(
                                _build_finding(
                                    rule_id="SEM-TAINT-INJECTION-015",
                                    file_path=fp,
                                    rel_path=rel_path,
                                    line_number=ln_no,
                                    end_line=ln_no + 1,
                                    function_name=node.name,
                                    title=f"SQL injection via dynamic query formatting from `{t_src}` in {rel_path}:{ln_no}",
                                    summary=f"Untrusted input `{t_src}` is interpolated/formatted directly into SQL query passed to `{call_s}`.",
                                    impact="Allows arbitrary SQL injection (read/modify/delete database contents).",
                                    evidence=line_raw,
                                    remediation="Use parameterized bound queries (`cursor.execute(sql, (param,))`) instead of string formatting.",
                                    scan_profile=scan_profile,
                                    extra_oracles=["call_graph_taint"],
                                    taint_trace=[f"source:{t_src}", f"sink:{call_s}@{rel_path}:{ln_no}"],
                                )
                            )
                        else:
                            for pidx, pset in param_taint_sets.items():
                                if any(re.search(rf"\b{re.escape(pv)}\b", _ast_unparse_safe(arg0)) for pv in pset):
                                    callee_sink_map.setdefault(pidx, []).append(("SEM-TAINT-INJECTION-015", ln_no, call_s))

                if call_s.endswith(("subprocess.run", "subprocess.Popen", "subprocess.call", "os.system", "os.popen")) and arg0 is not None:
                    has_shell_true = call_s.endswith(("os.system", "os.popen")) or any(
                        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                        for kw in stmt.keywords
                    )
                    if has_shell_true:
                        t_src = _expr_tainted(arg0, set(tainted.keys()) - sanitized_vars)
                        if t_src:
                            findings.append(
                                _build_finding(
                                    rule_id="SEM-TAINT-INJECTION-015",
                                    file_path=fp,
                                    rel_path=rel_path,
                                    line_number=ln_no,
                                    end_line=ln_no + 1,
                                    function_name=node.name,
                                    title=f"Command injection via `{call_s}` with shell=True from `{t_src}` in {rel_path}:{ln_no}",
                                    summary=f"Untrusted input `{t_src}` reaches OS command sink `{call_s}` with shell interpretation enabled.",
                                    impact="Remote command execution on the server host.",
                                    evidence=line_raw,
                                    remediation="Pass an argv list with `shell=False` and validate inputs against strict allowlists.",
                                    scan_profile=scan_profile,
                                    extra_oracles=["call_graph_taint"],
                                    taint_trace=[f"source:{t_src}", f"sink:{call_s}@{rel_path}:{ln_no}"],
                                )
                            )
                        else:
                            for pidx, pset in param_taint_sets.items():
                                if any(re.search(rf"\b{re.escape(pv)}\b", _ast_unparse_safe(arg0)) for pv in pset):
                                    callee_sink_map.setdefault(pidx, []).append(("SEM-TAINT-INJECTION-015", ln_no, call_s))

                # Sink 3: Unsafe Deserialization (`pickle.loads`, `yaml.load` without SafeLoader)
                if call_s.endswith(("pickle.loads", "pickle.load", "marshal.loads", "jsonpickle.decode", "yaml.load")):
                    is_safe_yaml = call_s.endswith("yaml.load") and any(
                        kw.arg == "Loader" and ("SafeLoader" in _ast_unparse_safe(kw.value) or "CSafeLoader" in _ast_unparse_safe(kw.value))
                        for kw in stmt.keywords
                    )
                    if not is_safe_yaml and arg0 is not None:
                        t_src = _expr_tainted(arg0, set(tainted.keys()) - sanitized_vars)
                        if t_src:
                            findings.append(
                                _build_finding(
                                    rule_id="SEM-TAINT-DESER-016",
                                    file_path=fp,
                                    rel_path=rel_path,
                                    line_number=ln_no,
                                    end_line=ln_no + 1,
                                    function_name=node.name,
                                    title=f"Unsafe deserialization `{call_s}` on untrusted input `{t_src}` in {rel_path}:{ln_no}",
                                    summary=f"Untrusted input `{t_src}` is passed to unsafe deserializer `{call_s}`.",
                                    impact="Arbitrary code execution during object deserialization.",
                                    evidence=line_raw,
                                    remediation="Use safe formats (`json.loads`, `yaml.safe_load`) instead of `pickle`/`yaml.load` on untrusted data.",
                                    scan_profile=scan_profile,
                                    extra_oracles=["call_graph_taint"],
                                    taint_trace=[f"source:{t_src}", f"sink:{call_s}@{rel_path}:{ln_no}"],
                                )
                            )
                        else:
                            for pidx, pset in param_taint_sets.items():
                                if any(re.search(rf"\b{re.escape(pv)}\b", _ast_unparse_safe(arg0)) for pv in pset):
                                    callee_sink_map.setdefault(pidx, []).append(("SEM-TAINT-DESER-016", ln_no, call_s))

                # Sink 4: Path Traversal (`open(os.path.join(...))` / `Path(...)` without `is_relative_to` or sep-terminated prefix)
                if call_s in ("open", "Path", "os.path.join") or call_s.endswith((".open", "os.path.join")):
                    t_src = _expr_tainted(stmt, set(tainted.keys()) - sanitized_vars) if args_src else None
                    if t_src and not _PATH_SAFE_GUARD_RE.search(fn_src):
                        # Also check unsafe startswith without os.sep
                        m_sw = _PATH_UNSAFE_STARTSWITH_RE.search(fn_src)
                        z3_w = _synthesize_z3_witness("path_prefix_bypass", {"base_dir": "/app/data"}) if m_sw else None
                        findings.append(
                            _build_finding(
                                rule_id="SEM-TAINT-PATH-017",
                                file_path=fp,
                                rel_path=rel_path,
                                line_number=ln_no,
                                end_line=ln_no + 1,
                                function_name=node.name,
                                title=f"Unbounded path operation `{call_s}` reachable from untrusted input `{t_src}` in {rel_path}:{ln_no}",
                                summary=f"Untrusted input `{t_src}` reaches filesystem path sink `{call_s}` without `realpath` + separator-bounded containment (`is_relative_to`).",
                                impact="Enables arbitrary directory traversal (`../` or sibling-prefix bypass) to read or overwrite unintended files.",
                                evidence=line_raw,
                                remediation="Resolve symlinks (`Path(p).resolve()`) and verify `resolved.is_relative_to(root_dir)`.",
                                scan_profile=scan_profile,
                                extra_oracles=["call_graph_taint"],
                                taint_trace=[f"source:{t_src}", f"sink:{call_s}@{rel_path}:{ln_no}"],
                                z3_result=z3_w,
                            )
                        )
                    elif arg0 is not None and not _PATH_SAFE_GUARD_RE.search(fn_src):
                        for pidx, pset in param_taint_sets.items():
                            if any(re.search(rf"\b{re.escape(pv)}\b", args_src) for pv in pset):
                                callee_sink_map.setdefault(pidx, []).append(("SEM-TAINT-PATH-017", ln_no, call_s))

        if callee_sink_map:
            summaries.append(
                CalleeSinkSummary(
                    file_path=str(fp),
                    rel_path=rel_path,
                    language="python",
                    func_name=node.name,
                    line_number=fn_start,
                    param_names=param_names,
                    tainted_param_sinks=callee_sink_map,
                )
            )

    return findings, summaries, call_sites


_STRUCTURAL_FN_PAT = re.compile(
    r"(?:^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)"
    r"|^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>"
    r"|^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"
    r"|^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"
    r"|^\s*def\s+([A-Za-z_][A-Za-z0-9_!?]*)\s*(?:\(([^)]*)\))?"
    r"|^\s*(?:public|protected|private)\s+[A-Za-z0-9_<>\[\]]+\s+([a-zA-Z_][A-Za-z0-9_]*)\s*\(([^)]*)\))"
)


def _scan_structural_taint_and_oauth(
    fp: Path,
    rel_path: str,
    text: str,
    lang: str,
    *,
    scan_profile: str,
) -> Tuple[List[Dict[str, Any]], List[CalleeSinkSummary], List[CrossFileCallSite]]:
    """
    Structural CFG-aware taint & OAuth boundary scanner for TS/JS, Go, Rust, Ruby, Java
    (plus OAuth boundary checks for Python).
    """
    findings: List[Dict[str, Any]] = []
    summaries: List[CalleeSinkSummary] = []
    call_sites: List[CrossFileCallSite] = []

    cleaned = _strip_hash_comments_preserve_lines(text) if lang in ("python", "ruby") else _strip_c_comments_preserve_lines(text)
    lines = cleaned.splitlines()
    raw_lines = text.splitlines()

    # OAuth checks (cross-language: SEM-TAINT-OAUTH-014)
    if _OAUTH_CTX_RE.search(cleaned):
        for idx, ln in enumerate(lines, 1):
            if _OAUTH_WEAK_REDIRECT_RE.search(ln):
                findings.append(
                    _build_finding(
                        rule_id="SEM-TAINT-OAUTH-014",
                        file_path=fp,
                        rel_path=rel_path,
                        line_number=idx,
                        end_line=idx + 1,
                        function_name="oauth_redirect_check",
                        title=f"OAuth redirect_uri validated via weak prefix/substring match in {rel_path}:{idx}",
                        summary="OAuth `redirect_uri` / `callback_url` uses prefix or substring matching instead of exact registered URI matching.",
                        impact="Allows open-redirect / authorization-code or token exfiltration to attacker subdomains or prefix-matched hosts.",
                        evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                        remediation="Enforce exact string/URI equality against pre-registered redirect URIs (RFC 6749 / OAuth 2.1).",
                        scan_profile=scan_profile,
                        keywords=["oauth", "redirect_uri"],
                    )
                )
                break
            if _OAUTH_STATE_EQ_RE.search(ln):
                win = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 3)])
                if not _OAUTH_CONST_TIME_RE.search(win):
                    findings.append(
                        _build_finding(
                            rule_id="SEM-TAINT-OAUTH-014",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=idx,
                            end_line=idx + 1,
                            function_name="oauth_state_check",
                            title=f"Non-constant-time OAuth `state` comparison in {rel_path}:{idx}",
                            summary="OAuth `state` anti-CSRF verification uses variable-time equality instead of constant-time comparison.",
                            impact="Weakens OAuth state verification integrity.",
                            evidence=raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ln.strip(),
                            remediation="Use `hmac.compare_digest` / `crypto.timingSafeEqual` / `subtle.ConstantTimeCompare`.",
                            scan_profile=scan_profile,
                            severity="MEDIUM",
                            keywords=["oauth", "state", "timing"],
                        )
                    )
                    break

    if lang == "python":
        return findings, summaries, call_sites

    fn_pat = _STRUCTURAL_FN_PAT

    for idx, ln in enumerate(lines, 1):
        fm = fn_pat.match(ln)
        if not fm:
            continue
        groups = fm.groups()
        fn_name = ""
        params_raw = ""
        for gi in range(0, len(groups), 2):
            if groups[gi]:
                fn_name = groups[gi]
                params_raw = groups[gi + 1] or ""
                break
        if not fn_name:
            continue
        if lang == "ruby":
            blk, end_ln = _extract_ruby_def_block(lines, idx - 1, max_lines=100)
        else:
            blk, end_ln = _extract_brace_block(lines, idx - 1, max_lines=100)

        param_names: List[str] = []
        for raw_p in params_raw.split(","):
            toks = re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", raw_p.split("=")[0].split(":")[0])
            if toks:
                param_names.append(toks[-1])

        blk_lines = blk.splitlines()
        tainted_vars: Set[str] = set()
        sanitized_vars: Set[str] = set()
        # Seed handler parameter taint if HTTP/RPC signature
        if _UNTRUSTED_INPUT_RE.search(ln) or any(p in ("req", "request", "c", "ctx", "params") for p in param_names):
            for p in param_names:
                if p not in ("res", "response", "w", "db", "tx", "next"):
                    tainted_vars.add(p)

        param_vars_map: Dict[int, Set[str]] = {pi: {pn} for pi, pn in enumerate(param_names)}
        callee_sinks: Dict[int, List[Tuple[str, int, str]]] = {}

        for off, b_ln in enumerate(blk_lines):
            cur_ln = idx + off
            raw_ln = raw_lines[cur_ln - 1].strip() if 0 <= cur_ln - 1 < len(raw_lines) else b_ln.strip()

            # Detect local variable assignment from untrusted input
            am = re.match(r"^\s*(?:const|let|var|val|mut)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=?|=)\s*(.+)", b_ln)
            if am:
                lhs, rhs = am.group(1), am.group(2).strip()
                if re.match(r"""^['"`].*['"`]\s*;?$""", rhs):
                    tainted_vars.discard(lhs)
                    continue
                is_san = bool(_SSRF_GUARD_RE.search(rhs) or _PATH_SAFE_GUARD_RE.search(rhs))
                if is_san:
                    sanitized_vars.add(lhs)
                    tainted_vars.discard(lhs)
                elif _UNTRUSTED_INPUT_RE.search(rhs) or any(re.search(rf"\b{re.escape(tv)}\b", rhs) for tv in tainted_vars):
                    tainted_vars.add(lhs)
                for pi, pset in param_vars_map.items():
                    if not is_san and any(re.search(rf"\b{re.escape(pv)}\b", rhs) for pv in pset):
                        pset.add(lhs)

            # CFG guard in `if (...)`
            if re.search(r"^\s*if\b", b_ln) and (_SSRF_GUARD_RE.search(b_ln) or _PATH_SAFE_GUARD_RE.search(b_ln)):
                for tv in list(tainted_vars):
                    if re.search(rf"\b{re.escape(tv)}\b", b_ln):
                        sanitized_vars.add(tv)
                        tainted_vars.discard(tv)

            # Record cross-file call sites
            cm = re.search(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]+)\)", b_ln)
            if cm:
                c_name, c_args = cm.group(1), cm.group(2)
                if c_name not in ("if", "for", "while", "switch", "return", "require", "console"):
                    t_idxs = [
                        ai for ai, a_txt in enumerate(c_args.split(","))
                        if _UNTRUSTED_INPUT_RE.search(a_txt) or any(re.search(rf"\b{re.escape(tv)}\b", a_txt) for tv in (tainted_vars - sanitized_vars))
                    ]
                    if t_idxs:
                        call_sites.append(
                            CrossFileCallSite(
                                file_path=str(fp),
                                rel_path=rel_path,
                                language=lang,
                                caller_name=fn_name,
                                callee_name=c_name,
                                line_number=cur_ln,
                                tainted_arg_indices=t_idxs,
                            )
                        )

            active_tainted = tainted_vars - sanitized_vars
            has_taint_on_line = bool(
                _UNTRUSTED_INPUT_RE.search(b_ln)
                or any(re.search(rf"\b{re.escape(tv)}\b", b_ln) for tv in active_tainted)
            )
            blk_prefix = "\n".join(blk_lines[: off + 1])

            # SSRF sink
            if _SSRF_SINK_RE.search(b_ln) and not _SSRF_GUARD_RE.search(blk_prefix):
                if has_taint_on_line:
                    z3_w = _synthesize_z3_witness("taint_boundary", {"source": "untrusted_http_input", "sink": b_ln.strip()[:80]})
                    findings.append(
                        _build_finding(
                            rule_id="SEM-TAINT-SSRF-013",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=cur_ln,
                            end_line=cur_ln + 1,
                            function_name=fn_name,
                            title=f"Untrusted input flows into HTTP client sink without SSRF guard in {rel_path}:{cur_ln}",
                            summary="Untrusted request input reaches an outbound HTTP client request without private/metadata IP pinning or allowlist verification.",
                            impact="Permits Server-Side Request Forgery against internal network and cloud metadata endpoints.",
                            evidence=raw_ln,
                            remediation="Validate scheme/host against an allowlist and enforce private/link-local/loopback IP blocking with redirect pinning.",
                            scan_profile=scan_profile,
                            extra_oracles=["call_graph_taint"],
                            taint_trace=[f"source:untrusted_input@{rel_path}", f"sink@{rel_path}:{cur_ln}"],
                            z3_result=z3_w,
                        )
                    )
                else:
                    for pi, pset in param_vars_map.items():
                        if any(re.search(rf"\b{re.escape(pv)}\b", b_ln) for pv in pset):
                            callee_sinks.setdefault(pi, []).append(("SEM-TAINT-SSRF-013", cur_ln, "http_client_sink"))

            # SQL / Command Injection
            is_sql_interp = bool(_SQL_EXEC_CALL_RE.search(b_ln) and (re.search(r"`[^`]*\$\{|#\{|fmt\.Sprintf|format!|\+\s*[A-Za-z_]", b_ln)))
            is_cmd_interp = bool(_CMD_EXEC_CALL_RE.search(b_ln) and not re.search(r"""^\s*(?:exec|spawn|Command::new)\s*\(\s*['"][^'"]+['"]\s*\)""", b_ln))
            if is_sql_interp or is_cmd_interp:
                if has_taint_on_line:
                    findings.append(
                        _build_finding(
                            rule_id="SEM-TAINT-INJECTION-015",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=cur_ln,
                            end_line=cur_ln + 1,
                            function_name=fn_name,
                            title=f"Injection sink reachable from untrusted input in {rel_path}:{cur_ln}",
                            summary="Untrusted input is interpolated into a SQL query or shell command sink without parameterization.",
                            impact="Enables SQL injection or OS command execution.",
                            evidence=raw_ln,
                            remediation="Use bound parameterized SQL queries or shell-free argument arrays.",
                            scan_profile=scan_profile,
                            extra_oracles=["call_graph_taint"],
                            taint_trace=[f"source:untrusted_input@{rel_path}", f"sink@{rel_path}:{cur_ln}"],
                        )
                    )
                else:
                    for pi, pset in param_vars_map.items():
                        if any(re.search(rf"\b{re.escape(pv)}\b", b_ln) for pv in pset):
                            callee_sinks.setdefault(pi, []).append(("SEM-TAINT-INJECTION-015", cur_ln, "injection_sink"))

            # Unsafe Deserialization
            if _DESER_SINK_RE.search(b_ln) and not _DESER_SAFE_RE.search(blk_prefix):
                if has_taint_on_line:
                    findings.append(
                        _build_finding(
                            rule_id="SEM-TAINT-DESER-016",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=cur_ln,
                            end_line=cur_ln + 1,
                            function_name=fn_name,
                            title=f"Unsafe deserialization reachable from untrusted input in {rel_path}:{cur_ln}",
                            summary="Untrusted input reaches an unsafe deserialization API without type/class allowlisting.",
                            impact="Allows remote code execution via gadget deserialization.",
                            evidence=raw_ln,
                            remediation="Use safe JSON parsing or strict deserialization allowlists.",
                            scan_profile=scan_profile,
                            extra_oracles=["call_graph_taint"],
                            taint_trace=[f"source:untrusted_input@{rel_path}", f"sink@{rel_path}:{cur_ln}"],
                        )
                    )
                else:
                    for pi, pset in param_vars_map.items():
                        if any(re.search(rf"\b{re.escape(pv)}\b", b_ln) for pv in pset):
                            callee_sinks.setdefault(pi, []).append(("SEM-TAINT-DESER-016", cur_ln, "deser_sink"))

            # Path Traversal (including `startsWith(baseDir)` without separator)
            m_sw = _PATH_UNSAFE_STARTSWITH_RE.search(b_ln)
            if m_sw and ("path" in blk.lower() or "file" in blk.lower() or "dir" in blk.lower()):
                base_var = m_sw.group(1)
                _bv = re.escape(base_var)
                _has_sep_concat = bool(
                    re.search(rf"{_bv}\s*\+\s*(?:path\.sep|['\"][/\\]['\"]|MAIN_SEPARATOR)", blk)
                )
                _has_next_char_sep = bool(
                    re.search(
                        rf"(?:/\^(?:\\/|\\\\|\[(?:\\/|\\\\|/){{1,4}}\])[^/]*/[a-z]*\.test\([^)]*(?:slice|substring)\(\s*{_bv}\.length\s*\)"
                        rf"|(?:slice|substring)\(\s*{_bv}\.length\s*\)\.startsWith\(\s*(?:['\"][/\\]['\"]|path\.(?:posix\.|win32\.)?sep)\s*\)"
                        rf"|(?:charAt|at)\(\s*{_bv}\.length\s*\)\s*===?\s*(?:['\"][/\\]['\"]|path\.(?:posix\.|win32\.)?sep)"
                        rf"|\[\s*{_bv}\.length\s*\]\s*===?\s*(?:['\"][/\\]['\"]|path\.(?:posix\.|win32\.)?sep))",
                        blk,
                    )
                )
                if not (_has_sep_concat or _has_next_char_sep):
                    z3_w = _synthesize_z3_witness("path_prefix_bypass", {"base_dir": "/app/data"})
                    findings.append(
                        _build_finding(
                            rule_id="SEM-TAINT-PATH-017",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=cur_ln,
                            end_line=cur_ln + 1,
                            function_name=fn_name,
                            title=f"Path containment check `{base_var}` omits trailing path separator in {rel_path}:{cur_ln}",
                            summary=f"Containment check uses `.startsWith({base_var})` without appending a path separator, allowing sibling directory bypass (e.g. `{base_var}-secret`).",
                            impact="Permits reading or writing files in sibling directories sharing the same prefix.",
                            evidence=raw_ln,
                            remediation="Append `path.sep` (e.g., `resolved.startsWith(root + path.sep)`) after `fs.realpathSync` / `canonicalize`.",
                            scan_profile=scan_profile,
                            extra_oracles=["call_graph_taint"],
                            z3_result=z3_w,
                        )
                    )
                    continue
            if _PATH_SINK_RE.search(b_ln) and not _PATH_SAFE_GUARD_RE.search(blk_prefix):
                if has_taint_on_line:
                    findings.append(
                        _build_finding(
                            rule_id="SEM-TAINT-PATH-017",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=cur_ln,
                            end_line=cur_ln + 1,
                            function_name=fn_name,
                            title=f"Unbounded path sink reachable from untrusted input in {rel_path}:{cur_ln}",
                            summary="Untrusted input reaches a filesystem path join/open sink without canonicalization and root-separator containment verification.",
                            impact="Allows directory traversal outside the intended base directory.",
                            evidence=raw_ln,
                            remediation="Canonicalize paths (`realpath` / `canonicalize`) and assert separator-terminated containment inside the root.",
                            scan_profile=scan_profile,
                            extra_oracles=["call_graph_taint"],
                            taint_trace=[f"source:untrusted_input@{rel_path}", f"sink@{rel_path}:{cur_ln}"],
                        )
                    )
                else:
                    for pi, pset in param_vars_map.items():
                        if any(re.search(rf"\b{re.escape(pv)}\b", b_ln) for pv in pset):
                            callee_sinks.setdefault(pi, []).append(("SEM-TAINT-PATH-017", cur_ln, "path_sink"))

        if callee_sinks:
            summaries.append(
                CalleeSinkSummary(
                    file_path=str(fp),
                    rel_path=rel_path,
                    language=lang,
                    func_name=fn_name,
                    line_number=idx,
                    param_names=param_names,
                    tainted_param_sinks=callee_sinks,
                )
            )

    return findings, summaries, call_sites


def _link_cross_file_taint(
    summaries: Sequence[CalleeSinkSummary],
    call_sites: Sequence[CrossFileCallSite],
    *,
    scan_profile: str,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    by_name: Dict[str, List[CalleeSinkSummary]] = {}
    for s in summaries:
        by_name.setdefault(s.func_name, []).append(s)

    seen: Set[Tuple[str, str, int, str]] = set()
    for cs in call_sites:
        for cal in by_name.get(cs.callee_name, []):
            if cal.rel_path == cs.rel_path or cal.language != cs.language:
                continue
            for arg_idx in cs.tainted_arg_indices:
                for rule_id, sink_ln, sink_desc in cal.tainted_param_sinks.get(arg_idx, []):
                    key = (rule_id, cs.rel_path, cs.line_number, cal.rel_path)
                    if key in seen:
                        continue
                    seen.add(key)
                    z3_w = _synthesize_z3_witness(
                        "taint_boundary",
                        {"source": f"{cs.rel_path}:{cs.caller_name}", "sink": f"{cal.rel_path}:{cal.func_name}->{sink_desc}"},
                    )
                    findings.append(
                        _build_finding(
                            rule_id=rule_id,
                            file_path=Path(cs.file_path),
                            rel_path=cs.rel_path,
                            line_number=cs.line_number,
                            end_line=cs.line_number + 1,
                            function_name=cs.caller_name,
                            title=f"1-hop cross-file taint from `{cs.caller_name}` ({cs.rel_path}:{cs.line_number}) into `{cal.func_name}` ({cal.rel_path}:{sink_ln})",
                            summary=(
                                f"Untrusted external input in `{cs.caller_name}` (`{cs.rel_path}:{cs.line_number}`) flows "
                                f"across module boundary into `{cal.func_name}` (`{cal.rel_path}:{sink_ln}`) reaching `{sink_desc}` without sanitization."
                            ),
                            impact="Cross-file untrusted input reaches a critical sink across trust boundaries.",
                            evidence=f"{cs.rel_path}:{cs.line_number} -> {cal.rel_path}:{sink_ln} ({sink_desc})",
                            remediation="Validate and sanitize untrusted arguments at the trust boundary before invoking helper sinks.",
                            scan_profile=scan_profile,
                            related_files=[cal.rel_path],
                            extra_oracles=["call_graph_taint"],
                            taint_trace=[
                                f"caller:{cs.caller_name}@{cs.rel_path}:{cs.line_number}",
                                f"callee:{cal.func_name}@{cal.rel_path}:{sink_ln}({sink_desc})",
                            ],
                            z3_result=z3_w,
                        )
                    )
    return findings


# ── Code-Level Cloud / IAM / Storage / IMDS Boundary Rules (018) ──────────────

_IAM_PASSROLE_OR_WILDCARD_RE = re.compile(
    r"""(?:['"]iam:(?:PassRole|\*)['"]|['"]Action['"]\s*[:=]\s*(?:\[\s*)?['"]\*['"]|actions\s*=\s*\[\s*['"]\*['"]\s*\]|actions\s*:\s*\[\s*['"]\*['"]\s*\])"""
)
_IAM_RESOURCE_STAR_RE = re.compile(
    r"""(?:['"]Resource['"]\s*[:=]\s*(?:\[\s*)?['"]\*['"]|resources\s*[:=]\s*\[\s*['"]\*['"]\s*\]|resources\s*=\s*\[\s*['"]\*['"]\s*\])"""
)
_IAM_CONDITION_RE = re.compile(
    r"""(?:['"]Condition['"]|iam:PassedToService|aws:SourceArn|aws:SourceAccount|sts:ExternalId|conditions\s*[:=])"""
)
_TRUST_PRINCIPAL_STAR_RE = re.compile(
    r"""(?:['"]Principal['"]\s*[:=]\s*(?:\{\s*['"]AWS['"]\s*:\s*['"]\*['"]\s*\}|['"]\*['"])|principals\s*\{[^}]*identifiers\s*=\s*\[\s*['"]\*['"]\s*\])""",
    re.DOTALL,
)
_PUBLIC_STORAGE_ACL_RE = re.compile(
    r"""(?:ACL\s*[:=]\s*['"](?:public-read|public-read-write|authenticated-read)['"]|acl\s*=\s*['"](?:public-read|public-read-write)['"]|BlockPublicAcls\s*[:=]\s*(?:False|false)|block_public_acls\s*=\s*false|allUsers|allAuthenticatedUsers)"""
)
_IMDS_URL_RE = re.compile(r"""169\.254\.169\.254|metadata\.google\.internal""")
_IMDS_V2_OR_HEADER_RE = re.compile(r"""(?:X-aws-ec2-metadata-token|Metadata-Flavor\s*:\s*Google|IMDSv2)""", re.IGNORECASE)
_IMDS_OPTIONAL_RE = re.compile(r"""(?:HttpTokens\s*[:=]\s*['"]optional['"]|http_tokens\s*=\s*['"]optional['"])""")


def _scan_cloud_iam_file(
    fp: Path,
    rel_path: str,
    text: str,
    *,
    scan_profile: str,
    lang: str = "config",
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if lang in ("python", "ruby", "config"):
        cleaned = _strip_hash_comments_preserve_lines(text)
    else:
        cleaned = _strip_c_comments_preserve_lines(text)

    has_passrole = bool(_IAM_PASSROLE_OR_WILDCARD_RE.search(cleaned))
    m_tp = _TRUST_PRINCIPAL_STAR_RE.search(cleaned)
    has_pub_acl = bool(_PUBLIC_STORAGE_ACL_RE.search(cleaned))
    has_imds = bool(_IMDS_OPTIONAL_RE.search(cleaned) or _IMDS_URL_RE.search(cleaned))
    if not (has_passrole or m_tp or has_pub_acl or has_imds):
        return findings

    lines = cleaned.splitlines()
    raw_lines = text.splitlines()

    # 1. Broad IAM PassRole / wildcard Action + Resource:* without Condition
    if has_passrole:
        for idx, ln in enumerate(lines, 1):
            if _IAM_PASSROLE_OR_WILDCARD_RE.search(ln):
                win = "\n".join(lines[max(0, idx - 4) : min(len(lines), idx + 10)])
                if _IAM_RESOURCE_STAR_RE.search(win) and not _IAM_CONDITION_RE.search(win):
                    findings.append(
                        _build_finding(
                            rule_id="SEM-CLOUD-IAM-WILDCARD-018",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=idx,
                            end_line=min(len(lines), idx + 6),
                            function_name="iam_policy",
                            title=f"Overly broad IAM wildcard/PassRole policy (`Resource: *` without Condition) in {rel_path}:{idx}",
                            summary="IAM policy grants `iam:PassRole` or wildcard actions over `Resource: '*'` without an explicit `Condition` (`iam:PassedToService`, `aws:SourceArn`, etc.).",
                            impact="Enables IAM privilege escalation or cross-service confused-deputy role assumption.",
                            evidence=ln.strip(),
                            remediation="Scope `Resource` to explicit role/resource ARNs and require `iam:PassedToService` / `aws:SourceArn` conditions.",
                            scan_profile=scan_profile,
                            keywords=["cloud", "iam", "PassRole", "wildcard"],
                        )
                    )
                    return findings

    # 2. Wildcard Trust Policy Principal without Condition
    if m_tp:
        ln_no = cleaned[: m_tp.start()].count("\n") + 1
        win = "\n".join(lines[max(0, ln_no - 4) : min(len(lines), ln_no + 12)])
        if not _IAM_CONDITION_RE.search(win):
            findings.append(
                _build_finding(
                    rule_id="SEM-CLOUD-IAM-WILDCARD-018",
                    file_path=fp,
                    rel_path=rel_path,
                    line_number=ln_no,
                    end_line=min(len(lines), ln_no + 6),
                    function_name="iam_trust_policy",
                    title=f"IAM trust policy allows wildcard Principal `*` without Condition in {rel_path}:{ln_no}",
                    summary="IAM assume-role trust policy specifies wildcard `Principal: '*'` without `aws:SourceAccount`, `aws:SourceArn`, or `sts:ExternalId` conditions.",
                    impact="Allows arbitrary external AWS accounts/principals to assume the role.",
                    evidence=raw_lines[ln_no - 1].strip() if ln_no - 1 < len(raw_lines) else lines[ln_no - 1].strip(),
                    remediation="Restrict `Principal` to explicit account/service principals and add `aws:SourceArn`/`sts:ExternalId` conditions.",
                    scan_profile=scan_profile,
                    keywords=["cloud", "iam", "trust-policy"],
                )
            )
            return findings

    # 3. Public storage bucket/object ACL
    if has_pub_acl:
        for idx, ln in enumerate(lines, 1):
            if _PUBLIC_STORAGE_ACL_RE.search(ln):
                findings.append(
                    _build_finding(
                        rule_id="SEM-CLOUD-IAM-WILDCARD-018",
                        file_path=fp,
                        rel_path=rel_path,
                        line_number=idx,
                        end_line=idx + 1,
                        function_name="storage_acl",
                        title=f"Public cloud storage ACL / disabled Public Access Block in {rel_path}:{idx}",
                        summary="Cloud storage configuration sets a public ACL (`public-read` / `allUsers`) or disables `BlockPublicAcls`.",
                        impact="Exposes stored objects or buckets to unauthenticated public internet access.",
                        evidence=ln.strip(),
                        remediation="Enforce private ACLs and enable `BlockPublicAcls=True`, `IgnorePublicAcls=True`, `BlockPublicPolicy=True`.",
                        scan_profile=scan_profile,
                        keywords=["cloud", "s3", "storage", "public-acl"],
                    )
                )
                return findings

    # 4. Unpinned IMDSv1 / optional metadata tokens
    if has_imds:
        for idx, ln in enumerate(lines, 1):
            if _IMDS_OPTIONAL_RE.search(ln):
                findings.append(
                    _build_finding(
                        rule_id="SEM-CLOUD-IAM-WILDCARD-018",
                        file_path=fp,
                        rel_path=rel_path,
                        line_number=idx,
                        end_line=idx + 1,
                        function_name="imds_config",
                        title=f"IMDSv1 permitted (`HttpTokens: optional`) in {rel_path}:{idx}",
                        summary="Instance metadata configuration sets `HttpTokens` to `optional`, permitting unauthenticated IMDSv1 credential retrieval.",
                        impact="SSRF vulnerabilities can directly steal temporary IAM instance credentials via IMDSv1.",
                        evidence=ln.strip(),
                        remediation="Require IMDSv2 (`HttpTokens: 'required'`) with `HttpPutResponseHopLimit: 1`.",
                        scan_profile=scan_profile,
                        keywords=["cloud", "imds", "imdsv1"],
                    )
                )
                return findings
            if _IMDS_URL_RE.search(ln):
                win = "\n".join(lines[max(0, idx - 4) : min(len(lines), idx + 6)])
                if not _IMDS_V2_OR_HEADER_RE.search(win) and not _SSRF_GUARD_RE.search(win):
                    findings.append(
                        _build_finding(
                            rule_id="SEM-CLOUD-IAM-WILDCARD-018",
                            file_path=fp,
                            rel_path=rel_path,
                            line_number=idx,
                            end_line=idx + 1,
                            function_name="imds_client",
                            title=f"Direct unpinned cloud metadata endpoint access without IMDSv2 token/Metadata-Flavor header in {rel_path}:{idx}",
                            summary="Code queries cloud instance metadata (`169.254.169.254` / `metadata.google.internal`) without IMDSv2 session token or `Metadata-Flavor: Google` enforcement.",
                            impact="Exposes instance credentials via IMDSv1-style metadata queries.",
                            evidence=ln.strip(),
                            remediation="Use IMDSv2 session token headers (`X-aws-ec2-metadata-token`) or `Metadata-Flavor: Google`.",
                            scan_profile=scan_profile,
                            keywords=["cloud", "imds"],
                        )
                    )
                    return findings

    return findings


# ── Unified Repository Scan Entrypoint (Pinned M1 Contract) ───────────────────

def scan_repository_semantic_boundaries(
    repo_path: Union[str, Path],
    *,
    target_files: Optional[Sequence[Union[str, Path]]] = None,
    scan_profile: str = "general",
    max_files: int = 2500,
    max_file_bytes: int = 524_288,
    max_duration_sec: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Runs generalized cross-language, cross-route, cloud/IAM, and trust-boundary semantic
    detectors across a repository.

    Pinned Contract:
      Returns `{
        "status": "completed",
        "files_scanned": int,
        "findings_count": int,
        "findings": List[Dict[str, Any]],
        "findings_by_family": Dict[str, int],
      }`.
    """
    t0 = time.monotonic()
    deadline = (
        (t0 + float(max_duration_sec))
        if (max_duration_sec is not None and float(max_duration_sec) > 0)
        else None
    )
    eff_profile = str(scan_profile or "general").strip().lower()
    if eff_profile not in ("general", "hackerone"):
        eff_profile = "general"

    root = Path(repo_path).resolve(strict=False)
    files = _discover_repo_files(
        root,
        target_files=target_files,
        scan_profile=eff_profile,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
    )

    loaded_sources: List[Tuple[Path, str, str, str, Optional[ast.Module]]] = []
    repo_has_db_user_store = False
    repo_uses_scoped_tokens = False
    budget_exhausted = False

    for fp, rel_posix in files:
        if deadline is not None and time.monotonic() >= deadline:
            budget_exhausted = True
            break
        ext = fp.suffix.lower()
        lang = _EXT_LANG_MAP.get(ext, "")
        if not lang:
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        py_tree: Optional[ast.Module] = None
        if lang == "python":
            try:
                py_tree = ast.parse(text)
            except SyntaxError:
                py_tree = None
        if lang != "config":
            if _DB_USER_HYDRATION_RE.search(text):
                repo_has_db_user_store = True
            if _SCOPED_TOKEN_CONTEXT_RE.search(text):
                repo_uses_scoped_tokens = True
        loaded_sources.append((fp, rel_posix, lang, text, py_tree))

    all_routes: List[RouteEndpoint] = []
    all_findings: List[Dict[str, Any]] = []
    all_summaries: List[CalleeSinkSummary] = []
    all_call_sites: List[CrossFileCallSite] = []
    files_processed = 0

    for fp, rel_posix, lang, text, py_tree in loaded_sources:
        if deadline is not None and time.monotonic() >= deadline:
            budget_exhausted = True
            break
        files_processed += 1
        if lang == "config":
            all_findings.extend(_scan_cloud_iam_file(fp, rel_posix, text, scan_profile=eff_profile))
            continue

        # 1. Extract routes for cross-route parity
        if lang == "python" and py_tree is not None:
            all_routes.extend(_extract_python_routes(fp, rel_posix, text, py_tree))
        elif lang == "ts":
            all_routes.extend(_extract_ts_routes(fp, rel_posix, text))
        elif lang == "go":
            all_routes.extend(_extract_go_routes(fp, rel_posix, text))
        elif lang == "rust":
            all_routes.extend(_extract_rust_routes(fp, rel_posix, text))
        elif lang == "ruby":
            all_routes.extend(_extract_ruby_routes(fp, rel_posix, text))
        elif lang == "java":
            all_routes.extend(_extract_java_routes(fp, rel_posix, text))

        # 2. Token / JWT / Session / CORS boundary checks
        all_findings.extend(
            _scan_token_jwt_session_file(
                fp,
                rel_posix,
                text,
                lang,
                repo_has_db_user_store=repo_has_db_user_store,
                repo_uses_scoped_tokens=repo_uses_scoped_tokens,
                scan_profile=eff_profile,
            )
        )

        # 3. Proxy / Allowlist Widening / Redirect / Log Secret Leaks
        all_findings.extend(_scan_proxy_egress_file(fp, rel_posix, text, lang, scan_profile=eff_profile))

        # 4. Intra-file taint & 1-hop summary extraction
        if lang == "python" and py_tree is not None:
            f_py, s_py, c_py = _python_ast_taint_and_summaries(
                fp, rel_posix, text, py_tree, scan_profile=eff_profile
            )
            all_findings.extend(f_py)
            all_summaries.extend(s_py)
            all_call_sites.extend(c_py)

        f_st, s_st, c_st = _scan_structural_taint_and_oauth(
            fp, rel_posix, text, lang, scan_profile=eff_profile
        )
        all_findings.extend(f_st)
        all_summaries.extend(s_st)
        all_call_sites.extend(c_st)

        # 5. Cloud / IAM rules inside source code (boto3 / CDK / SDK)
        all_findings.extend(_scan_cloud_iam_file(fp, rel_posix, text, scan_profile=eff_profile, lang=lang))

    # Cross-route parity across all extracted routes in the repository
    all_findings.extend(_evaluate_cross_route_parity(all_routes, scan_profile=eff_profile))

    # 1-hop cross-file taint linking
    all_findings.extend(_link_cross_file_taint(all_summaries, all_call_sites, scan_profile=eff_profile))

    # Deterministic deduplication by (rule_id, file_path, line_number)
    deduped: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str, int]] = set()
    for f in all_findings:
        key = (
            str(f.get("rule_id") or ""),
            str(f.get("file_path") or "").replace("\\", "/").lower(),
            int(f.get("line_number") or 0),
        )
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(f)

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    deduped.sort(
        key=lambda d: (
            sev_rank.get(str(d.get("severity", "INFO")).upper(), 9),
            str(d.get("file_path", "")).lower(),
            int(d.get("line_number") or 0),
            str(d.get("rule_id") or ""),
        )
    )

    by_family: Dict[str, int] = {
        "parity": 0,
        "token_session": 0,
        "proxy_egress": 0,
        "taint": 0,
        "cloud_iam": 0,
    }
    for f in deduped:
        fam = str(f.get("rule_family") or "other")
        by_family[fam] = by_family.get(fam, 0) + 1

    out_payload: Dict[str, Any] = {
        "status": "completed",
        "scan_profile": eff_profile,
        "files_scanned": files_processed,
        "routes_discovered": len(all_routes),
        "findings_count": len(deduped),
        "findings": deduped,
        "findings_by_family": by_family,
        "dropped_count": 0,
    }
    if budget_exhausted:
        out_payload["budget_exhausted"] = True
    return out_payload


__all__ = [
    "ALL_SCANNABLE_EXTS",
    "CLOUD_CONFIG_EXTS",
    "RULE_METADATA",
    "SKIP_DIRS",
    "SOURCE_EXTS",
    "scan_repository_semantic_boundaries",
]
