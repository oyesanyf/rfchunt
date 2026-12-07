"""
Non-destructive local verification tests for the IBM/mcp-context-forge
JwtClaimsExtractionPlugin defensive patch (`02_mcp_context_forge_jwt_claims_extraction_verify.patch`).

Core invariants verified without modifying `c:/harfile/targets/ibm/mcp-context-forge`:
  1. `git apply --check` succeeds cleanly against the read-only checkout while `git status` remains clean.
  2. Unpatched plugin accepts wrong-key/unsigned tokens and suffers the case-sensitive `Bearer` /
     hardcoded `Authorization` header-split fallback.
  3. Patched plugin (applied to an isolated temp copy only):
     - rejects wrong-key / unsigned JWTs fail-closed (`jwt_claims` never populated, stale claims cleared),
     - accepts lowercase `"bearer"` in structured credentials without falling back to `Authorization`,
     - honors custom `AUTH_HEADER_NAME` via `get_auth_header_value`,
     - populates verified claims (stripping raw `"token"`) when `verify_credentials_cached` succeeds.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import types
from typing import Any, Dict, Optional

import jwt
import pytest


CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET_REPO = Path(r"c:\harfile\targets\ibm\mcp-context-forge")
PATCH_PATH = REPO_ROOT / "reports" / "hardening_patches" / "ibm" / "02_mcp_context_forge_jwt_claims_extraction_verify.patch"
PLUGIN_REL = Path("plugins") / "jwt_claims_extraction" / "jwt_claims_extraction.py"


def _run_git(cwd: Path, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        shell=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        creationflags=CREATE_NO_WINDOW,
    )


def _install_stub_packages(monkeypatch: pytest.MonkeyPatch, *, trusted_secret: str, auth_header_name: str = "Authorization") -> None:
    """Installs minimal in-memory stubs for `cpex.framework` and `mcpgateway.utils.verify_credentials`."""
    cpex_pkg = types.ModuleType("cpex")
    cpex_fw = types.ModuleType("cpex.framework")

    @dataclass
    class HttpHeaderPayload:
        root: Dict[str, str] = field(default_factory=dict)

    @dataclass
    class HttpAuthResolveUserPayload:
        credentials: Optional[Dict[str, Any]] = None
        headers: HttpHeaderPayload = field(default_factory=HttpHeaderPayload)

    @dataclass
    class GlobalContext:
        request_id: str = "req-1"
        state: Dict[str, Any] = field(default_factory=dict)

    @dataclass
    class PluginContext:
        global_context: GlobalContext = field(default_factory=GlobalContext)

    @dataclass
    class PluginConfig:
        name: str = "jwt_claims_extraction"
        config: Dict[str, Any] = field(default_factory=dict)

    @dataclass
    class PluginResult:
        continue_processing: bool = True
        metadata: Dict[str, Any] = field(default_factory=dict)

        def __class_getitem__(cls, _item: Any) -> type:
            return cls

    class Plugin:
        def __init__(self, config: PluginConfig) -> None:
            self.config = config

    cpex_fw.HttpHeaderPayload = HttpHeaderPayload
    cpex_fw.HttpAuthResolveUserPayload = HttpAuthResolveUserPayload
    cpex_fw.GlobalContext = GlobalContext
    cpex_fw.PluginContext = PluginContext
    cpex_fw.PluginConfig = PluginConfig
    cpex_fw.PluginResult = PluginResult
    cpex_fw.Plugin = Plugin
    cpex_pkg.framework = cpex_fw

    mcpgw_pkg = types.ModuleType("mcpgateway")
    mcpgw_utils = types.ModuleType("mcpgateway.utils")
    mcpgw_vc = types.ModuleType("mcpgateway.utils.verify_credentials")

    def get_auth_header_value(headers: Any) -> Optional[str]:
        if not headers or not hasattr(headers, "get"):
            return None
        low = auth_header_name.lower()
        return headers.get(low) or headers.get(auth_header_name)

    async def verify_credentials_cached(token: str, request: Any = None) -> Dict[str, Any]:
        payload = jwt.decode(
            token,
            trusted_secret,
            algorithms=["HS256"],
            audience="mcpgateway-api",
            issuer="mcpgateway",
        )
        return {**payload, "token": token}

    mcpgw_vc.get_auth_header_value = get_auth_header_value
    mcpgw_vc.verify_credentials_cached = verify_credentials_cached
    mcpgw_utils.verify_credentials = mcpgw_vc
    mcpgw_pkg.utils = mcpgw_utils

    monkeypatch.setitem(sys.modules, "cpex", cpex_pkg)
    monkeypatch.setitem(sys.modules, "cpex.framework", cpex_fw)
    monkeypatch.setitem(sys.modules, "mcpgateway", mcpgw_pkg)
    monkeypatch.setitem(sys.modules, "mcpgateway.utils", mcpgw_utils)
    monkeypatch.setitem(sys.modules, "mcpgateway.utils.verify_credentials", mcpgw_vc)


def _load_module_from_path(mod_name: str, file_path: Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(mod_name, str(file_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _apply_patch_to_isolated_copy(tmp_path: Path) -> Path:
    isolated = tmp_path / "isolated_repo"
    dest_file = isolated / PLUGIN_REL
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(TARGET_REPO / PLUGIN_REL, dest_file)
    init_res = _run_git(isolated, ["init", "-q"])
    assert init_res.returncode == 0, init_res.stderr
    apply_res = _run_git(isolated, ["apply", str(PATCH_PATH)])
    assert apply_res.returncode == 0, f"git apply failed: {apply_res.stderr}"
    return dest_file


@pytest.mark.skipif(not (TARGET_REPO.is_dir() and PATCH_PATH.is_file()), reason="Local IBM checkout or defensive patch absent")
def test_jwt_claims_extraction_patch_applies_cleanly_readonly() -> None:
    """Verifies the defensive patch applies cleanly via `git apply --check` without mutating the target checkout."""
    chk = _run_git(TARGET_REPO, ["apply", "--check", str(PATCH_PATH)])
    assert chk.returncode == 0, f"git apply --check failed: {chk.stderr}"
    st = _run_git(TARGET_REPO, ["status", "--short"])
    assert st.returncode == 0
    assert st.stdout.strip() == "", f"Target checkout must remain unmodified, got: {st.stdout}"


@pytest.mark.skipif(not (TARGET_REPO.is_dir() and PATCH_PATH.is_file()), reason="Local IBM checkout or defensive patch absent")
def test_jwt_claims_extraction_unpatched_vs_patched_security_invariants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Proves unpatched claim forgery & header-split desync and verifies patched fail-closed behavior."""
    trusted_secret = "gateway-trusted-hmac-secret-key-0123456789"  # pragma: allowlist secret
    untrusted_secret = "attacker-controlled-forged-key-9876543210"  # pragma: allowlist secret

    valid_low_priv_jwt = jwt.encode(
        {"sub": "alice@example.com", "roles": ["viewer"], "iss": "mcpgateway", "aud": "mcpgateway-api"},
        trusted_secret,
        algorithm="HS256",
    )
    forged_admin_jwt = jwt.encode(
        {"sub": "admin@example.com", "roles": ["platform_admin"], "iss": "mcpgateway", "aud": "mcpgateway-api"},
        untrusted_secret,
        algorithm="HS256",
    )

    _install_stub_packages(monkeypatch, trusted_secret=trusted_secret, auth_header_name="X-Gateway-Auth")
    cpex_fw = sys.modules["cpex.framework"]

    # 1. Baseline: Unpatched plugin accepts forged token via case-split Authorization fallback
    unpatched_mod = _load_module_from_path("jwt_claims_unpatched", TARGET_REPO / PLUGIN_REL)
    unpatched_plugin = unpatched_mod.JwtClaimsExtractionPlugin(cpex_fw.PluginConfig(config={"context_key": "jwt_claims"}))
    split_payload = cpex_fw.HttpAuthResolveUserPayload(
        credentials={"scheme": "bearer", "credentials": valid_low_priv_jwt},
        headers=cpex_fw.HttpHeaderPayload(root={"Authorization": f"Bearer {forged_admin_jwt}"}),
    )
    ctx_unpatched = cpex_fw.PluginContext()
    asyncio.run(unpatched_plugin.http_auth_resolve_user(split_payload, ctx_unpatched))
    assert ctx_unpatched.global_context.state["jwt_claims"]["roles"] == ["platform_admin"]

    # 2. Patched plugin (isolated temp copy): honors lowercase "bearer" credentials, ignores Authorization
    patched_file = _apply_patch_to_isolated_copy(tmp_path)
    patched_mod = _load_module_from_path("jwt_claims_patched", patched_file)
    patched_plugin = patched_mod.JwtClaimsExtractionPlugin(cpex_fw.PluginConfig(config={"context_key": "jwt_claims"}))

    ctx_patched_split = cpex_fw.PluginContext()
    res_split = asyncio.run(patched_plugin.http_auth_resolve_user(split_payload, ctx_patched_split))
    assert res_split.continue_processing is True
    assert res_split.metadata["jwt_claims_extracted"] is True
    assert ctx_patched_split.global_context.state["jwt_claims"]["roles"] == ["viewer"]
    assert "token" not in ctx_patched_split.global_context.state["jwt_claims"]

    # 3. Patched plugin rejects forged JWT fail-closed (even with coexisting non-JWT auth plugin) & clears stale state
    forged_payload = cpex_fw.HttpAuthResolveUserPayload(
        credentials={"scheme": "Bearer", "credentials": forged_admin_jwt},
        headers=cpex_fw.HttpHeaderPayload(root={}),
    )
    ctx_forged = cpex_fw.PluginContext(global_context=cpex_fw.GlobalContext(state={"jwt_claims": {"stale": True}}))
    res_forged = asyncio.run(patched_plugin.http_auth_resolve_user(forged_payload, ctx_forged))
    assert res_forged.continue_processing is True
    assert res_forged.metadata["jwt_claims_extracted"] is False
    assert "jwt_claims" not in ctx_forged.global_context.state

    # 4. Patched plugin ignores hardcoded Authorization when AUTH_HEADER_NAME is X-Gateway-Auth
    header_only_payload = cpex_fw.HttpAuthResolveUserPayload(
        credentials=None,
        headers=cpex_fw.HttpHeaderPayload(root={"Authorization": f"Bearer {valid_low_priv_jwt}"}),
    )
    ctx_hdr = cpex_fw.PluginContext()
    res_hdr = asyncio.run(patched_plugin.http_auth_resolve_user(header_only_payload, ctx_hdr))
    assert res_hdr.continue_processing is True
    assert "jwt_claims" not in ctx_hdr.global_context.state

    # 5. Patched plugin accepts configured custom AUTH_HEADER_NAME with lowercase "bearer"
    custom_hdr_payload = cpex_fw.HttpAuthResolveUserPayload(
        credentials=None,
        headers=cpex_fw.HttpHeaderPayload(root={"x-gateway-auth": f"bearer {valid_low_priv_jwt}"}),
    )
    ctx_custom = cpex_fw.PluginContext()
    res_custom = asyncio.run(patched_plugin.http_auth_resolve_user(custom_hdr_payload, ctx_custom))
    assert res_custom.continue_processing is True
    assert res_custom.metadata["jwt_claims_extracted"] is True
    assert ctx_custom.global_context.state["jwt_claims"]["sub"] == "alice@example.com"
