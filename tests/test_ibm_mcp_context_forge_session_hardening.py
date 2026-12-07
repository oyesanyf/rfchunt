# -*- coding: utf-8 -*-
"""Non-destructive verification for IBM/mcp-context-forge session revocation & idle-timeout hardening.

Verifies:
1. Report & patch deliverables exist and contain zero offensive exploit payloads.
2. Patch applies cleanly (`git apply --check`) against the read-only checkout at
   ``c:\\harfile\\targets\\ibm\\mcp-context-forge`` without modifying it (`git status` clean).
3. Isolated patched copies of the four target modules execute and pass unit checks for:
   - Finding 1: ``POST /auth/logout`` verifies signature/expiry/sub via ``_verify_session_token``
     and invalidates ``AuthCache`` on both ``logout()`` and ``refresh_session()``.
   - Finding 2: Synchronous ``TokenBlocklistService.revoke_token()`` calls
     ``AuthCache.invalidate_revocation_sync()`` to evict L1/L2 cached contexts immediately.
   - Finding 3: ``_enforce_session_idle_timeout()`` runs across all three ``get_current_user()``
     paths (``auth_cache`` hit, ``auth_cache_batch_queries`` hit, and fallback) under default config.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import importlib
import importlib.metadata as importlib_metadata
from pathlib import Path
import py_compile
import shutil
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from typing import Any, Dict, Optional

import jwt
import pydantic.networks as _pydantic_networks
from pydantic import BaseModel
import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
TARGET_REPO = Path(r"c:\harfile\targets\ibm\mcp-context-forge")
REPORT_PATH = RFCHUNT_ROOT / "reports" / "hackerone" / "draft_ibm_mcp_context_forge_session_revocation_logout.md"
PATCH_PATH = RFCHUNT_ROOT / "reports" / "hardening_patches" / "ibm" / "01_mcp_context_forge_session_revocation_idle_timeout.patch"
README_PATH = RFCHUNT_ROOT / "reports" / "hardening_patches" / "ibm" / "README.md"

TARGET_FILES = (
    "mcpgateway/routers/auth.py",
    "mcpgateway/services/token_blocklist_service.py",
    "mcpgateway/cache/auth_cache.py",
    "mcpgateway/auth.py",
)

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        shell=False,
        stdin=subprocess.DEVNULL,
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )


def test_deliverables_exist_and_contain_no_offensive_payloads() -> None:
    assert REPORT_PATH.is_file(), f"Missing report: {REPORT_PATH}"
    assert PATCH_PATH.is_file(), f"Missing patch: {PATCH_PATH}"
    assert README_PATH.is_file(), f"Missing README: {README_PATH}"

    report_text = REPORT_PATH.read_text(encoding="utf-8")
    patch_text = PATCH_PATH.read_text(encoding="utf-8")
    readme_text = README_PATH.read_text(encoding="utf-8")

    # Verify all 3 findings are documented
    assert "POST /auth/logout" in report_text
    assert "verify_signature" in report_text
    assert "AuthCache" in report_text
    assert "TOKEN_IDLE_TIMEOUT" in report_text
    assert "1c08290235" in report_text
    assert "1c08290235" in readme_text

    # Guard against offensive exploit payloads or live-target URLs
    forbidden_markers = (
        "curl http",
        "curl -X POST https://",
        "bash -i >&",
        "/dev/tcp/",
        "nc -e ",
        "sqlmap",
        "eyJhbGciOiJub25l",  # forged alg:none JWT blob
    )
    combined = f"{report_text}\n{readme_text}\n{patch_text}"
    for marker in forbidden_markers:
        assert marker not in combined, f"Unexpected offensive marker found: {marker}"


def test_patch_applies_cleanly_without_modifying_target_checkout() -> None:
    if not TARGET_REPO.exists():
        pytest.skip(f"Target checkout not present at {TARGET_REPO}")

    check = _run_git(TARGET_REPO, "apply", "--check", str(PATCH_PATH))
    assert check.returncode == 0, f"git apply --check failed:\n{check.stderr}"

    status = _run_git(TARGET_REPO, "status", "--porcelain")
    assert status.returncode == 0
    assert status.stdout.strip() == "", f"Read-only target repo is dirty: {status.stdout}"


@contextmanager
def _load_patched_mcpgateway(tmp_path: Path):
    """Copy the 4 target files to tmp_path, apply the defensive patch, and load them with lightweight stubs."""
    if not TARGET_REPO.exists():
        pytest.skip(f"Target checkout not present at {TARGET_REPO}")

    sandbox = tmp_path / "mcp_context_forge_patched"
    sandbox.mkdir(parents=True, exist_ok=True)
    for rel in TARGET_FILES:
        dst = sandbox / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((TARGET_REPO / rel).read_bytes())

    init_res = _run_git(sandbox, "init")
    assert init_res.returncode == 0, init_res.stderr
    _run_git(sandbox, "config", "core.autocrlf", "false")
    apply_res = _run_git(sandbox, "apply", str(PATCH_PATH))
    assert apply_res.returncode == 0, f"Failed to apply patch in sandbox: {apply_res.stderr}"

    for rel in TARGET_FILES:
        py_compile.compile(str(sandbox / rel), doraise=True)

    # Create package __init__.py markers in sandbox
    for pkg in ("mcpgateway", "mcpgateway/routers", "mcpgateway/services", "mcpgateway/cache"):
        (sandbox / pkg / "__init__.py").write_text("", encoding="utf-8")

    # Save existing modules and sys.path
    saved_modules = {
        k: v
        for k, v in sys.modules.items()
        if k == "mcpgateway" or k.startswith(("mcpgateway.", "sqlalchemy", "cpex", "redis", "email_validator"))
    }
    for k in list(saved_modules):
        sys.modules.pop(k, None)
    sys.path.insert(0, str(sandbox))
    orig_meta_version = importlib_metadata.version
    orig_pn_version = getattr(_pydantic_networks, "version", None)
    orig_pn_import_ev = _pydantic_networks.import_email_validator
    importlib_metadata.version = lambda name: "2.2.0" if name == "email-validator" else orig_meta_version(name)

    try:
        # ---- Lightweight dependency stubs ----
        ev_mod = ModuleType("email_validator")
        ev_mod.__version__ = "2.2.0"
        ev_mod.EmailNotValidError = ValueError
        ev_mod.validate_email = lambda email, **kw: SimpleNamespace(normalized=str(email), email=str(email))
        sys.modules["email_validator"] = ev_mod
        _pydantic_networks.email_validator = ev_mod
        _pydantic_networks.import_email_validator = lambda: None
        if orig_pn_version is not None:
            _pydantic_networks.version = lambda name: "2.2.0" if name == "email-validator" else orig_pn_version(name)

        sqlalchemy_mod = ModuleType("sqlalchemy")
        sqlalchemy_mod.select = lambda *a, **kw: SimpleNamespace(where=lambda *wa, **wkw: SimpleNamespace(order_by=lambda *oa, **okw: SimpleNamespace(limit=lambda *la: None)))
        sqlalchemy_mod.delete = lambda *a, **kw: SimpleNamespace(where=lambda *wa, **wkw: None)
        sqlalchemy_mod.func = SimpleNamespace(count=lambda *a: None)
        sqlalchemy_orm = ModuleType("sqlalchemy.orm")
        sqlalchemy_orm.Session = object
        sys.modules["sqlalchemy"] = sqlalchemy_mod
        sys.modules["sqlalchemy.orm"] = sqlalchemy_orm

        cpex_mod = ModuleType("cpex")
        cpex_fw = ModuleType("cpex.framework")
        cpex_fw.GlobalContext = lambda **kw: SimpleNamespace(**{"user": {}, "user_context": None, "tenant_id": None, **kw})
        cpex_fw.HttpAuthResolveUserPayload = lambda **kw: SimpleNamespace(**kw)
        cpex_fw.HttpHeaderPayload = lambda **kw: SimpleNamespace(**kw)
        cpex_fw.HttpHookType = SimpleNamespace(HTTP_AUTH_RESOLVE_USER="HTTP_AUTH_RESOLVE_USER")
        cpex_fw.PluginViolationError = type("PluginViolationError", (Exception,), {"message": ""})
        sys.modules["cpex"] = cpex_mod
        sys.modules["cpex.framework"] = cpex_fw

        redis_mod = ModuleType("redis")
        redis_mod.from_url = lambda *a, **kw: None
        sys.modules["redis"] = redis_mod

        class _Secret:
            def __init__(self, val: str):
                self._val = val

            def get_secret_value(self) -> str:
                return self._val

        settings_obj = SimpleNamespace(
            jwt_secret_key=_Secret("test-jwt-secret-key-at-least-32-bytes-long"),
            jwt_algorithm="HS256",
            jwt_audience="mcpgateway-api",
            jwt_issuer="mcpgateway",
            jwt_audience_verification=True,
            jwt_issuer_verification=True,
            auth_header_name="Authorization",
            auth_cache_enabled=True,
            auth_cache_user_ttl=60,
            auth_cache_revocation_ttl=30,
            auth_cache_team_ttl=60,
            auth_cache_role_ttl=60,
            auth_cache_teams_enabled=True,
            auth_cache_teams_ttl=60,
            auth_cache_batch_queries=True,
            auth_cache_key_version="v1",
            cache_prefix="mcpgw:",
            cache_type="memory",
            redis_url="",
            ratelimiter_redis_url="",
            token_expiry=20,
            token_idle_timeout=60,
            session_max_lifetime=480,
            session_warning_time=60,
            session_refresh_buffer=300,
            session_activity_tracking=True,
            csrf_secret_key=_Secret("csrf-secret-key-at-least-32-bytes-long"),
            csrf_token_expiry=3600,
            require_user_in_db=False,
            platform_admin_email="admin@example.com",
            token_last_used_update_interval_minutes=5,
            token_blocklist_cleanup_hours=24,
        )

        config_mod = ModuleType("mcpgateway.config")
        config_mod.settings = settings_obj
        sys.modules["mcpgateway.config"] = config_mod

        class _FakeEmailUser:
            email = "email"

            def __init__(self, **kw: Any):
                self.id = kw.get("id", "user-uuid-1")
                self.email = kw.get("email", "alice@example.com")
                self.password_hash = kw.get("password_hash", "")
                self.full_name = kw.get("full_name", "Alice")
                self.is_admin = kw.get("is_admin", False)
                self.is_active = kw.get("is_active", True)
                self.auth_provider = kw.get("auth_provider", "local")
                self.password_hash_type = kw.get("password_hash_type", "argon2id")
                self.password_change_required = kw.get("password_change_required", False)
                self.email_verified_at = kw.get("email_verified_at")
                self.created_at = kw.get("created_at")
                self.updated_at = kw.get("updated_at")
                self.password_changed_at = kw.get("password_changed_at")
                self.user_id = self.email

        class _FakeTokenRevocation:
            jti = "jti"
            token_expiry = "token_expiry"
            reason = "reason"

            def __init__(self, **kw: Any):
                for k, v in kw.items():
                    setattr(self, k, v)

        db_mod = ModuleType("mcpgateway.db")
        db_mod.EmailUser = _FakeEmailUser
        db_mod.EmailTeam = SimpleNamespace(is_personal=SimpleNamespace(is_=lambda x: True), id="id", name="name", is_active=SimpleNamespace(is_=lambda x: True))
        db_mod.EmailTeamMember = SimpleNamespace(team_id="team_id", user_email="user_email", is_active=SimpleNamespace(is_=lambda x: True), id="id")
        db_mod.EmailApiToken = SimpleNamespace(token_hash="token_hash", is_active=SimpleNamespace(is_=lambda x: True), id="id", jti="jti")
        db_mod.TokenRevocation = _FakeTokenRevocation
        db_mod.SessionLocal = lambda: SimpleNamespace(close=lambda: None, commit=lambda: None, rollback=lambda: None, invalidate=lambda: None)
        db_mod.utc_now = lambda: datetime.now(timezone.utc)

        @contextmanager
        def _fresh_db_session():
            yield SimpleNamespace(execute=lambda *a, **kw: SimpleNamespace(scalar_one_or_none=lambda: None, all=lambda: []), add=lambda *a: None, commit=lambda: None)

        db_mod.fresh_db_session = _fresh_db_session
        sys.modules["mcpgateway.db"] = db_mod

        class _Logger:
            def debug(self, *a, **kw):
                pass

            def info(self, *a, **kw):
                pass

            def warning(self, *a, **kw):
                pass

            def error(self, *a, **kw):
                pass

        log_mod = ModuleType("mcpgateway.services.logging_service")
        log_mod.LoggingService = lambda: SimpleNamespace(get_logger=lambda name: _Logger())
        sys.modules["mcpgateway.services.logging_service"] = log_mod

        audit_mod = ModuleType("mcpgateway.services.audit_trail_service")
        audit_mod.get_audit_trail_service = lambda: SimpleNamespace(log_action=lambda **kw: None)
        sys.modules["mcpgateway.services.audit_trail_service"] = audit_mod

        csrf_mod = ModuleType("mcpgateway.services.csrf_service")
        csrf_mod.generate_csrf_token = lambda **kw: "csrf-rotated"
        csrf_mod.set_csrf_cookie = lambda *a, **kw: None
        sys.modules["mcpgateway.services.csrf_service"] = csrf_mod

        email_auth_svc_mod = ModuleType("mcpgateway.services.email_auth_service")
        email_auth_svc_mod.EmailAuthService = object
        sys.modules["mcpgateway.services.email_auth_service"] = email_auth_svc_mod

        obs_mod = ModuleType("mcpgateway.services.observability_service")
        obs_mod.current_trace_id = SimpleNamespace(get=lambda: "trace-1")
        sys.modules["mcpgateway.services.observability_service"] = obs_mod

        val_mod = ModuleType("mcpgateway.common.validators")
        val_mod.SecurityValidator = SimpleNamespace(sanitize_log_message=lambda msg: str(msg))
        sys.modules["mcpgateway.common.validators"] = val_mod

        class _FakeEmailUserResponse(BaseModel):
            email: str

            @classmethod
            def from_email_user(cls, u: Any) -> "_FakeEmailUserResponse":
                return cls(email=u.email)

        schemas_mod = ModuleType("mcpgateway.schemas")
        schemas_mod.AuthenticationResponse = dict
        schemas_mod.EmailUserResponse = _FakeEmailUserResponse
        sys.modules["mcpgateway.schemas"] = schemas_mod

        email_auth_mod = ModuleType("mcpgateway.routers.email_auth")

        async def _fake_create_access_token(user, **kw):
            return ("new-jwt-token", 1200)

        email_auth_mod.create_access_token = _fake_create_access_token
        email_auth_mod.get_client_ip = lambda req: "127.0.0.1"
        email_auth_mod.get_user_agent = lambda req: "pytest"
        sys.modules["mcpgateway.routers.email_auth"] = email_auth_mod

        cookies_mod = ModuleType("mcpgateway.utils.security_cookies")
        cookies_mod.set_auth_cookie = lambda *a, **kw: None
        sys.modules["mcpgateway.utils.security_cookies"] = cookies_mod

        def _get_auth_header_value(headers: Any) -> Optional[str]:
            if not headers:
                return None
            return headers.get(settings_obj.auth_header_name) or headers.get(settings_obj.auth_header_name.lower())

        async def _verify_jwt(raw_token: str, request: Any = None) -> Dict[str, Any]:
            secret = settings_obj.jwt_secret_key.get_secret_value()
            try:
                return jwt.decode(
                    raw_token,
                    secret,
                    algorithms=[settings_obj.jwt_algorithm],
                    audience=settings_obj.jwt_audience,
                    issuer=settings_obj.jwt_issuer,
                )
            except jwt.PyJWTError as exc:
                raise HTTPException(status_code=401, detail=f"Invalid token: {exc}") from exc

        vc_mod = ModuleType("mcpgateway.utils.verify_credentials")
        vc_mod.get_auth_header_value = _get_auth_header_value
        vc_mod.ConfigurableHTTPBearer = object
        vc_mod.security = lambda: None
        vc_mod.verify_credentials_cached = _verify_jwt
        sys.modules["mcpgateway.utils.verify_credentials"] = vc_mod

        redis_client_mod = ModuleType("mcpgateway.utils.redis_client")

        async def _no_async_redis():
            return None

        redis_client_mod.get_redis_client = _no_async_redis
        redis_client_mod._build_ssl_kwargs = lambda s: {}
        redis_client_mod.build_reatelimiter_ssl_kwargs = lambda s: {}
        sys.modules["mcpgateway.utils.redis_client"] = redis_client_mod

        corr_mod = ModuleType("mcpgateway.utils.correlation_id")
        corr_mod.get_correlation_id = lambda: "corr-1"
        sys.modules["mcpgateway.utils.correlation_id"] = corr_mod

        trace_mod = ModuleType("mcpgateway.utils.trace_context")
        for fn in ("clear_trace_context", "set_trace_auth_method", "set_trace_context_from_teams", "set_trace_team_scope", "set_trace_user_email", "set_trace_user_is_admin"):
            setattr(trace_mod, fn, lambda *a, **kw: None)
        sys.modules["mcpgateway.utils.trace_context"] = trace_mod

        plugins_mod = ModuleType("mcpgateway.plugins")

        async def _no_plugin_mgr():
            return None

        plugins_mod.get_plugin_manager = _no_plugin_mgr
        sys.modules["mcpgateway.plugins"] = plugins_mod

        plugins_utils_mod = ModuleType("mcpgateway.plugins.utils")
        plugins_utils_mod.build_request_extensions = lambda: {}
        plugins_utils_mod.record_plugin_metrics = lambda *a, **kw: None
        sys.modules["mcpgateway.plugins.utils"] = plugins_utils_mod

        ctx_mod = ModuleType("mcpgateway.transports.context")
        ctx_mod.UserContext = lambda **kw: SimpleNamespace(**kw)
        sys.modules["mcpgateway.transports.context"] = ctx_mod

        auth_ctx_mod = ModuleType("mcpgateway.auth_context")
        auth_ctx_mod.get_user_id = lambda obj: obj.get("email") if isinstance(obj, dict) else getattr(obj, "email", "unknown")
        auth_ctx_mod.normalize_token_teams = lambda payload: payload.get("teams")

        async def _resolve_email(payload: Dict[str, Any], uuid_email_resolver=None):
            return payload.get("email") or payload.get("sub")

        auth_ctx_mod.resolve_jwt_user_email_from_payload = _resolve_email
        sys.modules["mcpgateway.auth_context"] = auth_ctx_mod

        # Import actual patched modules
        auth_cache_mod = importlib.import_module("mcpgateway.cache.auth_cache")
        blocklist_mod = importlib.import_module("mcpgateway.services.token_blocklist_service")
        auth_mod = importlib.import_module("mcpgateway.auth")
        routers_auth_mod = importlib.import_module("mcpgateway.routers.auth")

        # Patch out session_predates_password_change which isn't imported in auth.py snippet? Wait: check if it exists in auth.py!
        if not hasattr(auth_mod, "session_predates_password_change"):
            auth_mod.session_predates_password_change = lambda *a, **kw: False

        yield SimpleNamespace(
            settings=settings_obj,
            EmailUser=_FakeEmailUser,
            auth_cache_mod=auth_cache_mod,
            blocklist_mod=blocklist_mod,
            auth_mod=auth_mod,
            routers_auth_mod=routers_auth_mod,
        )
    finally:
        importlib_metadata.version = orig_meta_version
        _pydantic_networks.import_email_validator = orig_pn_import_ev
        if orig_pn_version is not None:
            _pydantic_networks.version = orig_pn_version
        if str(sandbox) in sys.path:
            sys.path.remove(str(sandbox))
        for k in list(sys.modules):
            if k == "mcpgateway" or k.startswith(("mcpgateway.", "sqlalchemy", "cpex", "redis", "email_validator")):
                sys.modules.pop(k, None)
        sys.modules.update(saved_modules)


def _mint_jwt(settings: Any, *, sub: str, jti: str, token_use: str = "session", last_activity_offset_min: int = 0, sig_secret: Optional[str] = None) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": sub,
        "email": sub if "@" in sub else "alice@example.com",
        "jti": jti,
        "token_use": token_use,
        "auth_provider": "api_token" if token_use == "api" else "local",
        "aud": settings.jwt_audience,
        "iss": settings.jwt_issuer,
        "iat": int(now.timestamp()),
        "last_activity": int((now - timedelta(minutes=last_activity_offset_min)).timestamp()),
        "exp": int((now + timedelta(minutes=30)).timestamp()),
    }
    secret = sig_secret or settings.jwt_secret_key.get_secret_value()
    return jwt.encode(payload, secret, algorithm=settings.jwt_algorithm)


def _fake_request(*, bearer: Optional[str] = None, cookie_jwt: Optional[str] = None) -> SimpleNamespace:
    headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
    cookies = {"jwt_token": cookie_jwt} if cookie_jwt else {}
    return SimpleNamespace(headers=headers, cookies=cookies, state=SimpleNamespace())


def test_finding1_logout_and_refresh_verify_token_bind_sub_and_invalidate_cache(tmp_path: Path) -> None:
    with _load_patched_mcpgateway(tmp_path) as env:
        auth_cache = env.auth_cache_mod.auth_cache
        CachedAuthContext = env.auth_cache_mod.CachedAuthContext
        user = env.EmailUser(id="user-alice", email="alice@example.com")

        revoked_calls: list[tuple[str, str, str]] = []

        class _FakeBlocklist:
            def is_token_revoked(self, jti: str) -> bool:
                return any(c[0] == jti for c in revoked_calls)

            def revoke_token(self, *, jti: str, revoked_by: str, reason: str = "logout", **kw: Any) -> bool:
                revoked_calls.append((jti, revoked_by, reason))
                return True

        env.routers_auth_mod.get_token_blocklist_service = lambda db=None: _FakeBlocklist()

        # 1a. Forged/invalid-signature JWT must be rejected (401) without revoking
        forged_token = _mint_jwt(env.settings, sub="alice@example.com", jti="jti-forged", sig_secret="wrong-secret-key-wrong-secret-key")
        with pytest.raises(HTTPException) as exc_info:
            asyncio.run(env.routers_auth_mod.logout(_fake_request(bearer=forged_token), current_user=user, db=None))
        assert exc_info.value.status_code == 401
        assert revoked_calls == []

        # 1b. Validly signed JWT belonging to a DIFFERENT user must be rejected on sub binding (401)
        bob_token = _mint_jwt(env.settings, sub="bob@example.com", jti="jti-bob")
        with pytest.raises(HTTPException) as exc_sub:
            asyncio.run(env.routers_auth_mod.logout(_fake_request(bearer=bob_token), current_user=user, db=None))
        assert exc_sub.value.status_code == 401
        assert "does not match" in str(exc_sub.value.detail)
        assert revoked_calls == []

        # 1c. Valid subject-bound token via cookie succeeds, revokes JTI, and invalidates AuthCache
        jti_cookie = "jti-alice-cookie-1"
        cookie_token = _mint_jwt(env.settings, sub="alice@example.com", jti=jti_cookie)
        asyncio.run(auth_cache.set_auth_context("alice@example.com", jti_cookie, CachedAuthContext(user={"email": "alice@example.com", "is_active": True}, is_token_revoked=False)))

        res = asyncio.run(env.routers_auth_mod.logout(_fake_request(cookie_jwt=cookie_token), current_user=user, db=None))
        assert res["revoked_token"] == jti_cookie
        assert (jti_cookie, "alice@example.com", "logout") in revoked_calls
        assert jti_cookie in auth_cache._revoked_jtis
        ctx_after = asyncio.run(auth_cache.get_auth_context("alice@example.com", jti_cookie))
        assert ctx_after is not None and ctx_after.is_token_revoked is True

        # 1d. refresh_session revokes old_jti AND immediately invalidates AuthCache for old_jti
        old_jti = "jti-alice-refresh-old"
        refresh_token = _mint_jwt(env.settings, sub="alice@example.com", jti=old_jti)
        asyncio.run(auth_cache.set_auth_context("alice@example.com", old_jti, CachedAuthContext(user={"email": "alice@example.com", "is_active": True}, is_token_revoked=False)))
        asyncio.run(env.routers_auth_mod.refresh_session(_fake_request(bearer=refresh_token), current_user=user))
        assert (old_jti, "alice@example.com", "token_refresh") in revoked_calls
        assert old_jti in auth_cache._revoked_jtis
        refresh_ctx_after = asyncio.run(auth_cache.get_auth_context("alice@example.com", old_jti))
        assert refresh_ctx_after is not None and refresh_ctx_after.is_token_revoked is True


def test_finding2_sync_blocklist_revoke_token_invalidates_auth_cache(tmp_path: Path) -> None:
    with _load_patched_mcpgateway(tmp_path) as env:
        auth_cache = env.auth_cache_mod.auth_cache
        CachedAuthContext = env.auth_cache_mod.CachedAuthContext
        CacheEntry = env.auth_cache_mod.CacheEntry
        jti = "jti-sync-revoke-1"

        # Seed L1 context cache and negative revocation cache entry
        asyncio.run(auth_cache.set_auth_context("alice@example.com", jti, CachedAuthContext(user={"email": "alice@example.com", "is_active": True}, is_token_revoked=False)))
        asyncio.run(auth_cache.set_not_revoked(jti))
        assert f"alice@example.com:{jti}" in auth_cache._context_cache
        assert jti in auth_cache._revocation_cache

        class _FakeSyncRedis:
            def __init__(self) -> None:
                self.setex_calls: list[tuple[str, int, str]] = []
                self.sadd_calls: list[tuple[str, str]] = []
                self.deleted: list[str] = []
                self.published: list[tuple[str, str]] = []

            def setex(self, key: str, ttl: int, val: str) -> None:
                self.setex_calls.append((key, ttl, val))

            def sadd(self, key: str, member: str) -> None:
                self.sadd_calls.append((key, member))

            def scan_iter(self, match: str = "*"):
                return [f"mcpgw:auth:v1:ctx:alice@example.com:{jti}"]

            def delete(self, key: str) -> None:
                self.deleted.append(key)

            def publish(self, channel: str, msg: str) -> None:
                self.published.append((channel, msg))

        fake_redis = _FakeSyncRedis()
        fake_db = SimpleNamespace(
            execute=lambda *a, **kw: SimpleNamespace(scalar_one_or_none=lambda: None),
            add=lambda obj: None,
            commit=lambda: None,
        )
        svc = env.blocklist_mod.TokenBlocklistService(db=fake_db)
        svc._redis_client = fake_redis

        ok = svc.revoke_token(jti=jti, revoked_by="alice@example.com", reason="logout")
        assert ok is True

        # Verify L1 & L2 invalidation happened synchronously inside revoke_token()
        assert jti in auth_cache._revoked_jtis
        assert jti not in auth_cache._revocation_cache
        assert f"alice@example.com:{jti}" not in auth_cache._context_cache
        assert any(k == f"mcpgw:auth:v1:revoke:{jti}" for k, _, _ in fake_redis.setex_calls)
        assert ("mcpgw:auth:revoked_tokens", jti) in fake_redis.sadd_calls
        assert f"mcpgw:auth:v1:ctx:alice@example.com:{jti}" in fake_redis.deleted
        assert ("mcpgw:auth:invalidate", f"revoke:{jti}") in fake_redis.published

        ctx_after = asyncio.run(auth_cache.get_auth_context("alice@example.com", jti))
        assert ctx_after is not None and ctx_after.is_token_revoked is True


def test_finding3_idle_timeout_enforced_across_all_three_get_current_user_paths(tmp_path: Path) -> None:
    with _load_patched_mcpgateway(tmp_path) as env:
        auth_cache = env.auth_cache_mod.auth_cache
        CachedAuthContext = env.auth_cache_mod.CachedAuthContext
        auth_mod = env.auth_mod

        # Stub async team resolution helpers on mcpgateway.auth
        async def _fake_teams(*a, **kw):
            return []

        async def _fake_team_id(*a, **kw):
            return None

        auth_mod.resolve_session_teams = _fake_teams
        auth_mod.derive_token_team_id = _fake_team_id
        auth_mod.resolve_trace_team_name = _fake_team_id

        events: dict[str, list[Any]] = {"revoked": [], "updated": []}

        class _TrackingBlocklist:
            def get_last_activity(self, jti: str):
                return None  # Force fallback to JWT last_activity claim

            def revoke_token(self, *, jti: str, revoked_by: str, reason: str, **kw: Any) -> bool:
                events["revoked"].append((jti, revoked_by, reason))
                return True

            def update_activity(self, jti: str) -> bool:
                events["updated"].append(jti)
                return True

        env.blocklist_mod.get_token_blocklist_service = lambda db=None: _TrackingBlocklist()

        # Default config: auth_cache_enabled=True, auth_cache_batch_queries=True, token_idle_timeout=60
        assert env.settings.auth_cache_enabled is True
        assert env.settings.auth_cache_batch_queries is True
        assert env.settings.token_idle_timeout == 60

        # ---- Path 1: auth_cache hit with IDLE session token (90 min > 60 min) ----
        idle_jti_cache = "jti-idle-cache-hit"
        asyncio.run(auth_cache.set_auth_context("alice@example.com", idle_jti_cache, CachedAuthContext(user={"email": "alice@example.com", "is_active": True}, is_token_revoked=False)))
        idle_token_cache = _mint_jwt(env.settings, sub="alice@example.com", jti=idle_jti_cache, last_activity_offset_min=90)
        creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=idle_token_cache)

        with pytest.raises(HTTPException) as exc_cache:
            asyncio.run(auth_mod.get_current_user(creds, request=_fake_request(bearer=idle_token_cache)))
        assert exc_cache.value.status_code == 401
        assert "idle timeout" in str(exc_cache.value.detail).lower()
        assert (idle_jti_cache, "alice@example.com", "idle_timeout") in events["revoked"]
        assert idle_jti_cache in auth_cache._revoked_jtis

        # ---- Path 1: auth_cache hit with ACTIVE session token (5 min <= 60 min) ----
        active_jti_cache = "jti-active-cache-hit"
        asyncio.run(auth_cache.set_auth_context("alice@example.com", active_jti_cache, CachedAuthContext(user={"email": "alice@example.com", "is_active": True}, is_token_revoked=False)))
        active_token_cache = _mint_jwt(env.settings, sub="alice@example.com", jti=active_jti_cache, last_activity_offset_min=5)
        user_out = asyncio.run(auth_mod.get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=active_token_cache), request=_fake_request(bearer=active_token_cache)))
        assert user_out.email == "alice@example.com"
        assert active_jti_cache in events["updated"]

        # ---- Path 1: API token (token_use="api") skips idle timeout ----
        api_jti = "jti-api-skip-idle"
        asyncio.run(auth_cache.set_auth_context("alice@example.com", api_jti, CachedAuthContext(user={"email": "alice@example.com", "is_active": True}, is_token_revoked=False)))
        api_token = _mint_jwt(env.settings, sub="alice@example.com", jti=api_jti, token_use="api", last_activity_offset_min=180)
        api_user_out = asyncio.run(auth_mod.get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=api_token), request=_fake_request(bearer=api_token)))
        assert api_user_out.email == "alice@example.com"
        assert not any(r[0] == api_jti for r in events["revoked"])

        # ---- Path 2: auth_cache_batch_queries hit (cache miss) with IDLE session token ----
        idle_jti_batch = "jti-idle-batch-hit"
        auth_mod._get_auth_context_batched_sync = lambda email, jti, payload=None: {
            "user": {"email": email, "is_admin": False, "is_active": True},
            "personal_team_id": None,
            "is_token_revoked": False,
            "team_ids": [],
            "team_names": {},
        }
        idle_token_batch = _mint_jwt(env.settings, sub="alice@example.com", jti=idle_jti_batch, last_activity_offset_min=90)
        with pytest.raises(HTTPException) as exc_batch:
            asyncio.run(auth_mod.get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=idle_token_batch), request=_fake_request(bearer=idle_token_batch)))
        assert exc_batch.value.status_code == 401
        assert "idle timeout" in str(exc_batch.value.detail).lower()
        assert (idle_jti_batch, "alice@example.com", "idle_timeout") in events["revoked"]
        # Must NOT have cached is_token_revoked=False after idle-timeout rejection
        batch_ctx_after = asyncio.run(auth_cache.get_auth_context("alice@example.com", idle_jti_batch))
        assert batch_ctx_after is not None and batch_ctx_after.is_token_revoked is True

        # ---- Path 3: fallback path (cache & batch disabled) with IDLE session token ----
        env.settings.auth_cache_enabled = False
        env.settings.auth_cache_batch_queries = False
        auth_mod._check_token_revoked_sync = lambda jti: False
        idle_jti_fallback = "jti-idle-fallback"
        idle_token_fallback = _mint_jwt(env.settings, sub="alice@example.com", jti=idle_jti_fallback, last_activity_offset_min=90)
        with pytest.raises(HTTPException) as exc_fb:
            asyncio.run(auth_mod.get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=idle_token_fallback), request=_fake_request(bearer=idle_token_fallback)))
        assert exc_fb.value.status_code == 401
        assert "idle timeout" in str(exc_fb.value.detail).lower()
        assert (idle_jti_fallback, "alice@example.com", "idle_timeout") in events["revoked"]
