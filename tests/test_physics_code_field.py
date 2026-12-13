"""
Unit & regression tests for RFCHunt Statistical-Physics & Spectral Graph Vulnerability
Field Engine (`engine/physics_code_field.py`) and `EnsembleOrchestrator` integration.
"""

from __future__ import annotations

from pathlib import Path

from engine.ensemble_orchestrator import EnsembleOrchestrator
from engine.physics_code_field import analyze_physics_code_field


def test_physics_field_detects_kirchhoff_laplacian_ising_and_free_energy(tmp_path: Path) -> None:
    api_dir = tmp_path / "app" / "routes"
    auth_dir = tmp_path / "app" / "auth"
    api_dir.mkdir(parents=True)
    auth_dir.mkdir(parents=True)

    # 4 sibling routes: 3 properly enforce auth (`verify_jwt` + `Depends(get_current_user)`),
    # 1 mutating route (`export_run`) omits auth and invokes a subprocess sink -> triggers BOTH
    # Kirchhoff unguarded sneak path AND Graph Laplacian Dirichlet parity dislocation!
    (api_dir / "handlers.py").write_text(
        """
import subprocess

def run_report_helper(cmd):
    return subprocess.run(cmd, check=False)

@app.post("/api/v1/users")
def create_user(req):
    verify_jwt(req)
    return subprocess.run(["id"], check=False)

@app.post("/api/v1/projects")
def create_project(req):
    verify_jwt(req)
    return subprocess.run(["ls"], check=False)

@app.delete("/api/v1/tokens")
def delete_token(req):
    verify_jwt(req)
    return {"ok": True}

@app.post("/api/v1/admin/export")
def export_run(req):
    return run_report_helper(req.cmd)
""",
        encoding="utf-8",
    )

    # Coupled auth files exhibiting Ising spin-glass cross-file contract frustration:
    # `jwt_config.py` declares verify_exp/verify_iss/verify_aud/verify_signature,
    # but `to_verifier_kwargs` drops them AND `jwt_loader.py` fails open returning None!
    (auth_dir / "jwt_config.py").write_text(
        """
class JWTConfig:
    verify_exp: bool = True
    verify_iss: bool = True
    verify_aud: bool = True
    verify_signature: bool = True

    def to_verifier_kwargs(self):
        return {
            "jwks_uri": "https://idp.example.com/.well-known/jwks.json",
            "algorithm": "RS256",
        }
""",
        encoding="utf-8",
    )
    (auth_dir / "jwt_loader.py").write_text(
        """
import os

def load_jwt_provider():
    required = os.getenv("JWT_REQUIRED", "false")
    try:
        return build_provider()
    except Exception:
        # JWT authentication disabled - running without auth
        return None
""",
        encoding="utf-8",
    )

    rep = analyze_physics_code_field(tmp_path)
    assert rep["status"] == "completed"
    assert rep["units_extracted"] >= 6
    rule_ids = {f["rule_id"] for f in rep["findings"]}
    assert "PHYS-KIRCHHOFF-SNEAK-PATH" in rule_ids
    assert "PHYS-LAPLACIAN-PARITY-DEFECT" in rule_ids
    assert "PHYS-ISING-CONTRACT-FRUSTRATION" in rule_ids
    assert rep["metrics"]["ising"]["total_frustration_energy"] >= 1.0
    assert len(rep["hotspots"]) >= 1
    assert rep["hotspots"][0]["free_energy"] > 0.0

    # Verify lossless integration inside EnsembleOrchestrator (`physics_code_field` executed, non-negating)
    orch = EnsembleOrchestrator(program="generic", embedded=True, enable_llm_verify=False)
    ens_rep = orch.run(tmp_path, out_dir=tmp_path / "ens_out")
    executed = set(orch.last_telemetry.get("engines_executed") or [])
    assert "physics_code_field" in executed
    assert any("physics_code_field" in c.engines for c in ens_rep.clusters)


def test_physics_field_does_not_flag_clean_consistent_codebase(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "math_utils.py").write_text(
        """
def add(a: int, b: int) -> int:
    return a + b

def multiply(a: int, b: int) -> int:
    return a * b
""",
        encoding="utf-8",
    )
    rep = analyze_physics_code_field(tmp_path)
    assert rep["status"] == "completed"
    assert rep["findings"] == []
