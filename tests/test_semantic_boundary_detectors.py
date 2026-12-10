"""
Comprehensive zero-mock unit and regression tests for `engine/semantic_boundary_detectors.py`
and its integration with `engine/ts_auth_edge_detectors.py` and `engine/deep_repo_audit.py`.

Verifies:
  - Cross-language / cross-framework detection across Python, TypeScript/JS, Go, Rust, Ruby, Java,
    and Cloud/IAM configs across all 18 `SEM-*` rule IDs.
  - Zero false positives on hardened/clean/mitigated code, public routes, router-level guards,
    `@public` annotations, test directories, and skipped build/vendor directories.
  - 1-hop cross-file taint tracking.
  - Epistemic cap (`PROVEN_STATIC_INVARIANT`, `poe_level == 2`), Z3 witnesses, and `dropped_count == 0`.
  - `scan_profile` separation (`general` vs `hackerone`) and pinned API return shape.
"""

from __future__ import annotations

from pathlib import Path

from engine.deep_repo_audit import run_trust_boundary_review
from engine.epistemic_state import EpistemicStatus
from engine.semantic_boundary_detectors import (
    RULE_METADATA,
    scan_repository_semantic_boundaries,
)
from engine.ts_auth_edge_detectors import (
    scan_repository_ts_auth_and_semantic,
    scan_repository_ts_auth_edge,
)


def test_pinned_contract_and_directory_exclusions(tmp_path: Path) -> None:
    repo = tmp_path / "polyglot_repo"
    # Excluded dirs should never be scanned
    for skip_dir in ("node_modules", ".git", "target", "dist", "build", "vendor", ".venv", "tools", "bin", "reports", "runs"):
        d = repo / skip_dir / "pkg"
        d.mkdir(parents=True, exist_ok=True)
        (d / "leaky.py").write_text(
            "import pickle\ndef f(request):\n    return pickle.loads(request.data)\n",
            encoding="utf-8",
        )
    # Test fixtures should never emit findings
    tdir = repo / "tests"
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "test_fixture.py").write_text(
        "import pickle\ndef test_x(request):\n    return pickle.loads(request.data)\n",
        encoding="utf-8",
    )
    # Examples dir: scanned under `general`, excluded under `hackerone`
    ex_dir = repo / "examples"
    ex_dir.mkdir(parents=True, exist_ok=True)
    (ex_dir / "demo_app.py").write_text(
        "import requests\ndef demo(request):\n    return requests.get(request.args['url'])\n",
        encoding="utf-8",
    )

    res_gen = scan_repository_semantic_boundaries(repo, scan_profile="general")
    assert res_gen["status"] == "completed"
    assert res_gen["files_scanned"] == 1
    assert res_gen["findings_count"] == 1
    assert res_gen["dropped_count"] == 0
    assert isinstance(res_gen["findings_by_family"], dict)
    assert res_gen["findings"][0]["rule_id"] == "SEM-TAINT-SSRF-013"
    assert res_gen["findings"][0]["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert res_gen["findings"][0]["poe_level"] == 2

    res_h1 = scan_repository_semantic_boundaries(repo, scan_profile="hackerone")
    assert res_h1["files_scanned"] == 0
    assert res_h1["findings_count"] == 0
    assert res_h1["dropped_count"] == 0


def test_python_cross_route_auth_tenant_classification_and_login_parity(tmp_path: Path) -> None:
    repo = tmp_path / "py_service"
    app_dir = repo / "app"
    app_dir.mkdir(parents=True)

    (app_dir / "logs_router.py").write_text(
        """
from fastapi import APIRouter, Depends

router = APIRouter(prefix="/api/logs")

@router.get("/list")
def list_logs(db, user=Depends(get_current_user)):
    return db.query(AuditLog).filter(
        AuditLog.tenant_id == user.tenant_id,
        AuditLog.classification != "RESTRICTED",
    ).all()

@router.get("/export")
def export_logs(db, user=Depends(get_current_user)):
    return db.query(AuditLog).filter(
        AuditLog.tenant_id == user.tenant_id,
        AuditLog.visibility == "PUBLIC",
    ).all()

@router.get("/search")
def search_logs(db, q: str):
    # Missing auth dependency, missing tenant_id, and missing classification filter!
    return db.query(AuditLog).filter(AuditLog.message.contains(q)).all()

@router.get("/health")
def logs_health():
    return {"ok": True}

@public
@router.get("/public-status")
def public_status():
    return {"status": "ok"}
""",
        encoding="utf-8",
    )

    (app_dir / "auth_routes.py").write_text(
        """
from fastapi import APIRouter

auth_router = APIRouter(prefix="/auth")

@auth_router.post("/login")
def username_login(payload: dict):
    user = lookup(payload["username"])
    if user.must_change_password or user.password_expired or user.is_default_admin:
        raise PermissionError("rotation required")
    if user.sso_preserve_admin_auth:
        raise PermissionError("sso required")
    return {"ok": True}

@auth_router.post("/email/login")
def email_login(payload: dict):
    user = lookup_by_email(payload["email"])
    return {"ok": True}
""",
        encoding="utf-8",
    )

    res = scan_repository_semantic_boundaries(repo)
    rules = {f["rule_id"] for f in res["findings"]}
    assert "SEM-PARITY-AUTH-001" in rules
    assert "SEM-PARITY-TENANT-002" in rules
    assert "SEM-PARITY-CLASSIFICATION-003" in rules
    assert "SEM-PARITY-DUP-ROUTE-004" in rules

    # Public routes must NOT be flagged
    flagged_fns = {f["function_name"] for f in res["findings"]}
    assert "logs_health" not in flagged_fns
    assert "public_status" not in flagged_fns

    # Z3 witness attached on parity divergence
    auth_f = next(f for f in res["findings"] if f["rule_id"] == "SEM-PARITY-AUTH-001")
    assert auth_f["z3_status"] == "sat"
    assert auth_f["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert auth_f["poe_level"] == 2


def test_hardened_python_router_dependencies_zero_fp(tmp_path: Path) -> None:
    repo = tmp_path / "hardened_py"
    repo.mkdir(parents=True)
    (repo / "routes.py").write_text(
        """
from fastapi import APIRouter, Depends

router = APIRouter(prefix="/api/orders", dependencies=[Depends(get_current_user)])

@router.get("/list")
def list_orders(db, user=Depends(get_current_user)):
    return db.query(Order).filter(Order.tenant_id == user.tenant_id, Order.visibility == "ACTIVE").all()

@router.get("/detail")
def get_order(order_id: int, db, user=Depends(get_current_user)):
    return db.query(Order).filter(Order.id == order_id, Order.tenant_id == user.tenant_id, Order.visibility == "ACTIVE").first()
""",
        encoding="utf-8",
    )
    res = scan_repository_semantic_boundaries(repo)
    assert res["findings_count"] == 0


def test_cross_language_parity_ts_go_rust_ruby_java(tmp_path: Path) -> None:
    repo = tmp_path / "multi_lang"
    # 1. TypeScript Next.js route.ts (GET guarded, DELETE unguarded)
    nx = repo / "app" / "api" / "billing" / "route.ts"
    nx.parent.mkdir(parents=True)
    nx.write_text(
        """
export async function GET(req: Request) {
    const session = await getSession(req);
    return Response.json({ tenantId: session.tenantId });
}
export async function DELETE(req: Request) {
    return Response.json({ deleted: true });
}
""",
        encoding="utf-8",
    )

    # 2. Go Gin routes (2 guarded, 1 unguarded)
    go_f = repo / "server" / "routes.go"
    go_f.parent.mkdir(parents=True)
    go_f.write_text(
        """
package server
func register(r *gin.Engine) {
    api := r.Group("/api/projects", authMiddleware)
    api.GET("/list", listProjects)
    api.POST("/create", createProject)
    r.GET("/api/projects/dump", dumpProjects)
}
func listProjects(c *gin.Context) {}
func createProject(c *gin.Context) {}
func dumpProjects(c *gin.Context) {}
""",
        encoding="utf-8",
    )

    # 3. Rust Actix routes (2 guarded with AuthUser, 1 unguarded)
    rs_f = repo / "src" / "handlers.rs"
    rs_f.parent.mkdir(parents=True)
    rs_f.write_text(
        """
#[get("/api/keys/list")]
pub async fn list_keys(user: AuthUser) -> impl Responder { "ok" }

#[post("/api/keys/create")]
pub async fn create_key(user: AuthUser) -> impl Responder { "ok" }

#[delete("/api/keys/purge")]
pub async fn purge_keys() -> impl Responder { "ok" }
""",
        encoding="utf-8",
    )

    # 4. Ruby Rails controller with `before_action` and `skip_before_action`
    rb_f = repo / "app" / "controllers" / "invoices_controller.rb"
    rb_f.parent.mkdir(parents=True)
    rb_f.write_text(
        """
class InvoicesController < ApplicationController
  before_action :authenticate_user!
  skip_before_action :authenticate_user!, only: [:export]

  def index
    @invoices = Invoice.where(tenant_id: current_user.tenant_id)
  end

  def show
    @invoice = Invoice.where(tenant_id: current_user.tenant_id).find(params[:id])
  end

  def export
    @invoices = Invoice.all
  end
end
""",
        encoding="utf-8",
    )

    # 5. Java Spring controller (2 @PreAuthorize, 1 unguarded)
    jv_f = repo / "src" / "main" / "java" / "ReportController.java"
    jv_f.parent.mkdir(parents=True)
    jv_f.write_text(
        """
@RestController
@RequestMapping("/api/reports")
public class ReportController {
    @PreAuthorize("hasRole('USER')")
    @GetMapping("/list")
    public Object listReports() { return null; }

    @PreAuthorize("hasRole('USER')")
    @PostMapping("/create")
    public Object createReport() { return null; }

    @GetMapping("/raw")
    public Object rawReports() { return null; }
}
""",
        encoding="utf-8",
    )

    res = scan_repository_semantic_boundaries(repo)
    auth_hits = [f for f in res["findings"] if f["rule_id"] == "SEM-PARITY-AUTH-001"]
    hit_files = {f["file_path"] for f in auth_hits}
    assert "app/api/billing/route.ts" in hit_files
    assert "server/routes.go" in hit_files
    assert "src/handlers.rs" in hit_files
    assert "app/controllers/invoices_controller.rb" in hit_files
    assert "src/main/java/ReportController.java" in hit_files


def test_token_scope_jwt_stale_claim_and_session_cors_detectors(tmp_path: Path) -> None:
    repo = tmp_path / "auth_boundaries"
    repo.mkdir(parents=True)
    (repo / "users_repo.py").write_text(
        "def get_user_by_id(db, uid):\n    return db.query(User).filter(User.id == uid).first()\n",
        encoding="utf-8",
    )
    (repo / "rbac_auth.py").write_text(
        """
import jwt

def check_scoped_admin(token_payload, user):
    # Repo supports token_scopes but RBAC ignores scope intersection
    token_scopes = token_payload.get("scopes", [])
    if user.is_admin:
        return True
    return False

def auth_from_jwt(raw_token, secret):
    claims = jwt.decode(raw_token, secret, algorithms=["HS256"])
    if claims.get("is_admin"):
        return {"admin": True}
    return {"admin": False}

def configure_cors_and_cookie(app, response):
    app.add_middleware(allow_origins=["*"], allow_credentials=True)
    response.set_cookie("session_id", "abc")
""",
        encoding="utf-8",
    )

    res = scan_repository_semantic_boundaries(repo)
    rules = {f["rule_id"] for f in res["findings"]}
    assert "SEM-TOKEN-SCOPE-BYPASS-005" in rules
    assert "SEM-JWT-STALE-CLAIM-006" in rules
    assert "SEM-JWT-CLAIMS-OMIT-007" in rules
    assert "SEM-SESSION-COOKIE-CORS-008" in rules

    # Hardened version must produce ZERO findings
    hardened = tmp_path / "auth_hardened"
    hardened.mkdir(parents=True)
    (hardened / "users_repo.py").write_text(
        "def get_user_by_id(db, uid):\n    return db.query(User).filter(User.id == uid).first()\n",
        encoding="utf-8",
    )
    (hardened / "rbac_auth.py").write_text(
        """
import jwt

def check_scoped_admin(token_payload, user, required_scope):
    token_scopes = set(token_payload.get("scopes", []))
    if user.is_admin and has_scope(token_scopes, required_scope):
        return True
    return False

def auth_from_jwt(db, raw_token, key):
    claims = jwt.decode(raw_token, key, algorithms=["RS256"], audience="api", issuer="https://auth.example.com")
    user = get_user_by_id(db, claims.get("sub"))
    if user and user.is_admin and claims.get("token_version") == user.token_version:
        return {"admin": True}
    return {"admin": False}

def configure_cors_and_cookie(app, response):
    app.add_middleware(allow_origins=["https://app.example.com"], allow_credentials=True)
    response.set_cookie("session_id", "abc", httponly=True, secure=True, samesite="Lax")
""",
        encoding="utf-8",
    )
    assert scan_repository_semantic_boundaries(hardened)["findings_count"] == 0


def test_proxy_secret_allowlist_redirect_and_log_leaks_with_z3_and_negatives(tmp_path: Path) -> None:
    repo = tmp_path / "proxy_repo"
    repo.mkdir(parents=True)
    (repo / "proxy.py").write_text(
        """
import logging
import requests

logger = logging.getLogger(__name__)

def forward_with_sigv4(url, headers, aws_secret):
    # Missing host allowlist, https scheme pinning, and TRACE/TRACK refusal
    headers["Authorization"] = f"AWS4-HMAC-SHA256 {aws_secret}"
    logger.info(request.headers)
    return requests.get(url, headers=headers, allow_redirects=True)

def is_allowed_host(host: str) -> bool:
    return host.endswith("trusted.example")
""",
        encoding="utf-8",
    )

    res = scan_repository_semantic_boundaries(repo)
    rules = {f["rule_id"] for f in res["findings"]}
    assert "SEM-PROXY-SECRET-LEAK-009" in rules
    assert "SEM-PROXY-ALLOWLIST-WIDEN-010" in rules
    assert "SEM-REDIRECT-CRED-LEAK-011" in rules
    assert "SEM-LOG-ERROR-SECRET-012" in rules

    widen = next(f for f in res["findings"] if f["rule_id"] == "SEM-PROXY-ALLOWLIST-WIDEN-010")
    assert widen["z3_status"] == "sat"
    assert "trusted.example" in widen["z3_witness"]["bypass_host"]

    # Hardened proxy must yield ZERO findings
    hardened = tmp_path / "proxy_hardened"
    hardened.mkdir(parents=True)
    (hardened / "proxy.py").write_text(
        """
import logging
import requests

logger = logging.getLogger(__name__)
ECHO_METHODS = {"TRACE", "TRACK"}

def is_allowed_host(host: str) -> bool:
    return host == "trusted.example" or host.endswith(".trusted.example")

def forward_with_sigv4(method, url, headers, aws_secret):
    if method.upper() in ECHO_METHODS:
        raise ValueError("echo method rejected")
    if not url.startswith("https://") or not is_allowed_host(allowed_hosts[0]):
        raise ValueError("host/scheme mismatch")
    headers["Authorization"] = f"AWS4-HMAC-SHA256 {aws_secret}"
    logger.info(redact_headers(request.headers))
    return requests.get(url, headers=headers, allow_redirects=False)
""",
        encoding="utf-8",
    )
    assert scan_repository_semantic_boundaries(hardened)["findings_count"] == 0


def test_intra_and_cross_file_taint_and_zero_fp_guards(tmp_path: Path) -> None:
    repo = tmp_path / "taint_repo"
    repo.mkdir(parents=True)

    # 1-hop cross-file taint: routes.py -> fetcher.py
    (repo / "fetcher.py").write_text(
        """
import requests

def fetch_remote_doc(target_url: str):
    return requests.get(target_url)
""",
        encoding="utf-8",
    )
    (repo / "routes.py").write_text(
        """
import os
import pickle
import subprocess
from fastapi import APIRouter, Query

router = APIRouter()

@router.get("/proxy")
def proxy_doc(url: str = Query(...)):
    return fetch_remote_doc(url)

@router.post("/sql-cmd")
def run_items(request, cursor):
    name = request.json()["name"]
    cursor.execute(f"SELECT * FROM items WHERE name = '{name}'")
    subprocess.run(f"echo {name}", shell=True)
    return pickle.loads(request.data)

@router.get("/file")
def read_doc(filename: str = Query(...)):
    return open(os.path.join("/app/data", filename)).read()
""",
        encoding="utf-8",
    )

    # OAuth & TS path prefix check without trailing separator
    (repo / "oauth_and_path.ts").write_text(
        """
import path from "path";
export function validateOAuthRedirect(redirect_uri: string, state: string, expected_state: string) {
    if (redirect_uri.startsWith("https://app.example.com")) {
        return state === expected_state;
    }
    return false;
}
export function checkSubdir(resolved: string, baseDir: string) {
    return resolved.startsWith(baseDir);
}
""",
        encoding="utf-8",
    )

    res = scan_repository_semantic_boundaries(repo)
    rules = {f["rule_id"] for f in res["findings"]}
    assert "SEM-TAINT-SSRF-013" in rules
    assert "SEM-TAINT-OAUTH-014" in rules
    assert "SEM-TAINT-INJECTION-015" in rules
    assert "SEM-TAINT-DESER-016" in rules
    assert "SEM-TAINT-PATH-017" in rules

    cross_hits = [f for f in res["findings"] if f["rule_id"] == "SEM-TAINT-SSRF-013" and f.get("related_files")]
    assert cross_hits and "fetcher.py" in cross_hits[0]["related_files"]

    # Hardened taint paths (static literals, parameterized SQL, SafeLoader, is_relative_to, validate_url)
    hardened = tmp_path / "taint_hardened"
    hardened.mkdir(parents=True)
    (hardened / "safe_app.py").write_text(
        """
from pathlib import Path
import hmac
import json
import subprocess
import yaml
import requests
from fastapi import APIRouter, Query

router = APIRouter()
STATIC_URL = "https://status.example.com/health"

@router.get("/safe-proxy")
def safe_proxy(url: str = Query(...)):
    if not validate_url(url):
        raise ValueError("blocked")
    return requests.get(url, allow_redirects=False)

@router.get("/static")
def static_call(cursor, q: str = Query(...)):
    cursor.execute("SELECT * FROM items WHERE name = %s", (q,))
    subprocess.run(["echo", "ok"], shell=False)
    yaml.safe_load(q)
    return requests.get(STATIC_URL)

@router.get("/safe-file")
def safe_file(name: str = Query(...)):
    root = Path("/app/data").resolve()
    target = (root / name).resolve()
    if not target.is_relative_to(root):
        raise PermissionError("traversal")
    return target.read_text(encoding="utf-8")
""",
        encoding="utf-8",
    )
    assert scan_repository_semantic_boundaries(hardened)["findings_count"] == 0


def test_cloud_iam_storage_imds_rules_and_hardened_negatives(tmp_path: Path) -> None:
    repo = tmp_path / "cloud_repo"
    repo.mkdir(parents=True)
    (repo / "iam_policy.json").write_text(
        '{"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}',
        encoding="utf-8",
    )
    (repo / "bucket.py").write_text(
        's3.put_object(Bucket="my-bucket", Key="k", ACL="public-read")\n',
        encoding="utf-8",
    )
    (repo / "imds.py").write_text(
        'import requests\ntok = requests.get("http://169.254.169.254/latest/meta-data/iam/")\n',
        encoding="utf-8",
    )

    res = scan_repository_semantic_boundaries(repo)
    cloud_hits = [f for f in res["findings"] if f["rule_id"] == "SEM-CLOUD-IAM-WILDCARD-018"]
    assert len(cloud_hits) >= 3

    # Hardened cloud configs must yield ZERO findings
    hardened = tmp_path / "cloud_hardened"
    hardened.mkdir(parents=True)
    (hardened / "iam_policy.json").write_text(
        '{"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::123:role/app", "Condition": {"StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}}}]}',
        encoding="utf-8",
    )
    (hardened / "bucket.py").write_text(
        's3.put_public_access_block(Bucket="b", PublicAccessBlockConfiguration={"BlockPublicAcls": True})\n',
        encoding="utf-8",
    )
    (hardened / "imds.py").write_text(
        'headers = {"X-aws-ec2-metadata-token": token}\nrequests.get("http://169.254.169.254/latest/meta-data/", headers=headers)\n',
        encoding="utf-8",
    )
    assert scan_repository_semantic_boundaries(hardened)["findings_count"] == 0


def test_integration_with_ts_auth_edge_and_deep_repo_audit(tmp_path: Path) -> None:
    repo = tmp_path / "integrated_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "allow.ts").write_text(
        """
export function checkAllowed(host: string): boolean {
    return host.endsWith("corp.example");
}
""",
        encoding="utf-8",
    )

    # Default TS scanner remains backward compatible (zero unexpected semantic noise)
    assert scan_repository_ts_auth_edge(repo) == []

    # Opt-in combined TS + semantic boundary scan finds SEM-PROXY-ALLOWLIST-WIDEN-010
    combined = scan_repository_ts_auth_and_semantic(repo)
    assert any(f["rule_id"] == "SEM-PROXY-ALLOWLIST-WIDEN-010" for f in combined)

    # Deep repo audit integrates semantic boundary detectors automatically
    deep_res = run_trust_boundary_review(repo, max_files=20, max_workers=1)
    assert deep_res["semantic_boundaries"]["status"] == "completed"
    assert any(f["rule_id"] == "SEM-PROXY-ALLOWLIST-WIDEN-010" for f in deep_res["findings"])
    assert len(RULE_METADATA) == 18
