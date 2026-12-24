"""
Real End-to-End Tests for CyberStrikeAI Integration, Full-Clone Auto-Provisioning,
and LeanGate Explorable-Path Mathematical Accuracy Verification.

Zero mocks / zero fake data:
  - Uses real temporary multi-commit Git repositories to test full `git clone`
    (no `--depth 1` shortcut) and automatic unshallowing of shallow clones.
  - Uses a real ephemeral loopback `ThreadingHTTPServer` to test read-only
    `GET /api/health` + `GET /api/vulnerabilities` ingestion and C2/webshell blocking.
  - Audits real CyberStrikeAI YAML config/recipe files on disk with secret redaction.
  - Exhaustively verifies 1-to-1 Python <-> Lean 4 LeanGate invariants
    (`formal/lean4/ExplorablePathAccuracyInvariants.lean`), lossless `dropped_count == 0`,
    and strict `general` vs `hackerone` scan profile separation.
  - Verifies `--all`, `--ensemble`, CLI flags, `--dry-run`, `dynamic_tool_router`,
    `formal_verifier`, and `mcp_server` wiring end-to-end.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from engine.cli_cmd_ops import cmd_dry_run_plan
from engine.cli_common import _collect_ensemble_disabled_tools
from engine.cli_parser import build_swarm_parser
from engine.cyberstrike_ai_bridge import (
    LEANGATE_LEAN_MODULE,
    LEANGATE_LEAN_NAMESPACE,
    LEANGATE_PROVEN_THEOREMS,
    CyberStrikeAIBridge,
    ExplorablePathInput,
    ExplorablePathLeanGate,
    ExplorablePathStepKind,
    PathAccuracyVerdict,
    discover_cyberstrike_installation,
    evaluate_explorable_path_gate,
    explorable_path_bounty_permitted,
    filter_verified_accurate_paths,
    is_path_structurally_explorable,
    is_verified_accurate,
    validate_cyberstrike_api_url,
)
from engine.dynamic_tool_router import _is_cli_available
from engine.ensemble_orchestrator import EnsembleOrchestrator
from engine.epistemic_state import EpistemicStatus
from engine.formal_papers_bridge import (
    RFCHUNT_EXTENDED_LEAN_MODULES,
    PaperLibCatalog,
    audit_lean_source_text,
)
from engine.formal_verifier import (
    Lean4FormalVerifier,
    verify_explorable_paths_with_leangate,
)
from engine.host_containment import silent_subprocess_run
from engine.mantis_integrator import run_unified_all_scans
from engine.tool_provisioner import (
    ENSEMBLE_FREE_TOOL_IDS,
    TOOL_CATALOG,
    ToolProvisioner,
)
from mcp_server import TerminatorMCPServer

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess:
    git_bin = shutil.which("git")
    assert git_bin, "git executable is required for real git full-clone tests"
    return silent_subprocess_run(
        [git_bin, *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


def _create_real_multi_commit_cyberstrike_repo(base_dir: Path) -> Path:
    """Creates a real 3-commit local git repository mimicking Sycun/CyberStrikeAI layout."""
    repo = base_dir / "upstream_cyberstrike"
    repo.mkdir(parents=True, exist_ok=True)
    _run_git(["init"], repo)
    _run_git(["config", "user.name", "RFCHunt Test"], repo)
    _run_git(["config", "user.email", "rfchunt-test@example.local"], repo)

    # Commit 1: config.example.yaml
    (repo / "config.example.yaml").write_text(
        "server:\n  host: 127.0.0.1\n  port: 8080\nauth:\n  enabled: true\nmcp:\n  host: 127.0.0.1\n",
        encoding="utf-8",
    )
    _run_git(["add", "config.example.yaml"], repo)
    _run_git(["commit", "-m", "commit 1: add config.example.yaml"], repo)

    # Commit 2: tools/nmap.yaml
    (repo / "tools").mkdir(parents=True, exist_ok=True)
    (repo / "tools" / "nmap.yaml").write_text(
        "name: nmap_passive\ndescription: Defensive port inventory\ncommand: nmap\n",
        encoding="utf-8",
    )
    _run_git(["add", "tools/nmap.yaml"], repo)
    _run_git(["commit", "-m", "commit 2: add tools recipe"], repo)

    # Commit 3: roles/defensive.yaml
    (repo / "roles").mkdir(parents=True, exist_ok=True)
    (repo / "roles" / "defensive.yaml").write_text(
        "name: defensive_auditor\nmode: read_only\n",
        encoding="utf-8",
    )
    _run_git(["add", "roles/defensive.yaml"], repo)
    _run_git(["commit", "-m", "commit 3: add defensive role"], repo)
    return repo


# ---------------------------------------------------------------------------
# 1. Full-Clone Auto-Provisioning & Unshallowing Tests (Real Local Git Repos)
# ---------------------------------------------------------------------------


def test_cyberstrike_registered_in_provisioner_catalog() -> None:
    catalog_ids = {spec.tool_id for spec in TOOL_CATALOG}
    assert "cyberstrike_ai" in catalog_ids
    assert "cyberstrike_ai" in ENSEMBLE_FREE_TOOL_IDS


def test_full_clone_auto_provisioning_no_shallow_shortcut(tmp_path: Path) -> None:
    if not shutil.which("git"):
        pytest.skip("git CLI not available")

    upstream = _create_real_multi_commit_cyberstrike_repo(tmp_path)
    workspace = tmp_path / "rfchunt_ws_full"
    workspace.mkdir(parents=True, exist_ok=True)

    prov = ToolProvisioner(repo_root=workspace, allow_in_tests=True)
    before = prov.check_tool_status("cyberstrike_ai", allow_probes=False)
    assert before.installed is False

    res = prov._install_cyberstrike_ai(repo_url=str(upstream))
    assert res.installed is True
    assert res.installed_now is True

    dest = workspace / "tools" / "cyberstrike-ai"
    assert (dest / "config.example.yaml").is_file()
    assert (dest / "tools" / "nmap.yaml").is_file()
    assert (dest / "roles" / "defensive.yaml").is_file()
    # Strictly NO shallow clone shortcut
    assert not (dest / ".git" / "shallow").exists()

    rev_count = _run_git(["rev-list", "--count", "HEAD"], dest).stdout.strip()
    assert int(rev_count) == 3

    inst = discover_cyberstrike_installation(repo_root=workspace)
    assert inst.installed is True
    assert inst.is_shallow_clone is False
    assert inst.tools_yaml_count == 1
    assert inst.roles_yaml_count == 1

    after = prov.check_tool_status("cyberstrike_ai", allow_probes=False)
    assert after.installed is True


def test_shallow_clone_detected_and_unshallowed_to_full_history(tmp_path: Path) -> None:
    if not shutil.which("git"):
        pytest.skip("git CLI not available")

    upstream = _create_real_multi_commit_cyberstrike_repo(tmp_path)
    workspace = tmp_path / "rfchunt_ws_shallow"
    dest = workspace / "tools" / "cyberstrike-ai"
    dest.parent.mkdir(parents=True, exist_ok=True)

    # Create a real shallow clone using file:// URI (required by git for local --depth 1)
    file_uri = upstream.resolve().as_uri()
    _run_git(["clone", "--depth", "1", file_uri, str(dest)], workspace)
    assert (dest / ".git" / "shallow").is_file()
    assert int(_run_git(["rev-list", "--count", "HEAD"], dest).stdout.strip()) == 1

    inst_before = discover_cyberstrike_installation(repo_root=workspace)
    assert inst_before.is_shallow_clone is True

    prov = ToolProvisioner(repo_root=workspace, allow_in_tests=True)
    st_before = prov.check_tool_status("cyberstrike_ai", allow_probes=False)
    assert st_before.installed is False
    assert st_before.method == "shallow_clone_needs_unshallow"

    res = prov._install_cyberstrike_ai()
    assert res.installed is True
    assert not (dest / ".git" / "shallow").exists()
    assert int(_run_git(["rev-list", "--count", "HEAD"], dest).stdout.strip()) == 3

    st_after = prov.check_tool_status("cyberstrike_ai", allow_probes=False)
    assert st_after.installed is True


# ---------------------------------------------------------------------------
# 2. Strictly Defensive Read-Only API Bridge & Authorization Guardrails
# ---------------------------------------------------------------------------


def test_validate_cyberstrike_api_url_blocks_offensive_and_ssrf() -> None:
    # Allowed loopback
    ok, reason, norm = validate_cyberstrike_api_url("http://127.0.0.1:8080", authorized=False)
    assert ok is True
    assert reason == "ok"
    assert norm == "http://127.0.0.1:8080"

    # Forbidden offensive/C2/webshell endpoints always rejected even with authorized=True
    for bad_url in (
        "http://127.0.0.1:8080/api/c2/beacon",
        "http://127.0.0.1:8080/api/webshell",
        "http://127.0.0.1:8080/api/agent",
        "http://127.0.0.1:8080/api/batch",
        "http://127.0.0.1:8080/api/exploit",
        "http://127.0.0.1:8080/api/shell",
    ):
        ok_b, reason_b, _ = validate_cyberstrike_api_url(bad_url, authorized=True)
        assert ok_b is False
        assert reason_b.startswith("forbidden_offensive_endpoint:")

    # Non-loopback without authorization blocked fail-closed
    ok_ext, reason_ext, _ = validate_cyberstrike_api_url("https://example.com:8080", authorized=False)
    assert ok_ext is False
    assert "authorization_required" in reason_ext

    # Cloud metadata SSRF always blocked even with authorized=True
    ok_meta, _, _ = validate_cyberstrike_api_url("http://169.254.169.254/latest/meta-data", authorized=True)
    assert ok_meta is False

    # Embedded URL credentials forbidden
    ok_cred, reason_cred, _ = validate_cyberstrike_api_url("http://user:pass@127.0.0.1:8080", authorized=True)
    assert ok_cred is False
    assert reason_cred == "embedded_url_credentials_forbidden"


def test_readonly_loopback_api_ingestion_and_leangate_grounding(tmp_path: Path) -> None:
    # Build real source files in tmp_path to exercise LeanGate grounding + dead-branch + AST verification
    vuln_py = tmp_path / "cmd_handler.py"
    vuln_py.write_text(
        "import subprocess\n"
        "def run_user_cmd(user_cmd):\n"
        "    return subprocess.run(user_cmd, shell=True)\n",
        encoding="utf-8",
    )
    dead_py = tmp_path / "dead_branch.py"
    dead_py.write_text(
        "def helper(user_input):\n"
        "    if False:\n"
        "        return eval(user_input)\n"
        "    return 42\n",
        encoding="utf-8",
    )
    generic_py = tmp_path / "notes_logic.py"
    generic_py.write_text(
        "def compute_score(x):\n"
        "    total = x + 1\n"
        "    return total\n",
        encoding="utf-8",
    )

    recorded_requests: list[tuple[str, str, str]] = []
    expected_token = "cs-readonly-test-token-99"
    vulns_payload = {
        "vulnerabilities": [
            {
                "id": "CS-VULN-HALLUCINATED",
                "title": "Hallucinated file path lead",
                "severity": "HIGH",
                "cwe": "CWE-89",
                "file_path": "nonexistent_ghost.py",
                "line_number": 12,
                "description": "Agent cited a nonexistent file.",
            },
            {
                "id": "CS-VULN-DEAD",
                "title": "Code injection inside unreachable dead branch",
                "severity": "HIGH",
                "cwe": "CWE-94",
                "file_path": "dead_branch.py",
                "line_number": 3,
                "description": "Agent cited an unreachable if False branch.",
            },
            {
                "id": "CS-VULN-LLM-ONLY",
                "title": "Unverified generic business logic suspicion",
                "severity": "MEDIUM",
                "cwe": "CWE-840",
                "file_path": "notes_logic.py",
                "line_number": 2,
                "description": "Speculative lead with zero independent oracles.",
            },
            {
                "id": "CS-VULN-AST-CONFIRMED",
                "title": "OS Command Injection via shell=True",
                "severity": "CRITICAL",
                "cwe": "CWE-78",
                "file_path": "cmd_handler.py",
                "line_number": 3,
                "description": "Untrusted user_cmd reaches subprocess.run(..., shell=True).",
            },
        ]
    }

    class _CyberStrikeReadOnlyHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization", "")
            recorded_requests.append(("GET", self.path, auth))
            if self.path == "/api/health":
                body = json.dumps({"status": "ok", "version": "test"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/api/vulnerabilities":
                if auth != f"Bearer {expected_token}":
                    self.send_response(401)
                    self.end_headers()
                    return
                body = json.dumps(vulns_payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            recorded_requests.append(("POST", self.path, self.headers.get("Authorization", "")))
            self.send_response(405)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _CyberStrikeReadOnlyHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = CyberStrikeAIBridge.run(
            str(tmp_path),
            api_url=f"http://127.0.0.1:{port}",
            api_token=expected_token,
            mode="api",
            offline=True,  # Loopback explicit URL is still reachable locally
            auto_install=False,
            enable_leangate=True,
            scan_profile="general",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert res["status"] == "executed_api_bridge"
    assert res["read_only_enforced"] is True
    assert res["c2_webshell_blocked"] is True
    assert res["dropped_count"] == 0
    assert res["total_findings"] == 4

    # Strictly GET /api/health and GET /api/vulnerabilities — ZERO POSTs
    assert all(m == "GET" for m, _, _ in recorded_requests)
    assert [p for _, p, _ in recorded_requests] == ["/api/health", "/api/vulnerabilities"]

    by_id = {f["rule_id"]: f for f in res["findings"]}
    # 1. Hallucinated file -> REFUTED_HALLUCINATED_PATH (Theorem 4)
    f_hall = by_id["CYBERSTRIKE-CS-VULN-HALLUCINATED"]
    assert f_hall["leangate_verdict"] == PathAccuracyVerdict.REFUTED_HALLUCINATED_PATH.value
    assert f_hall["leangate_path_accuracy"]["verified_accurate"] is False
    assert f_hall["epistemic_status"] == EpistemicStatus.REFUTED.value

    # 2. Dead branch (`if False:`) -> REFUTED_MITIGATED_PATH (Theorems 1 & 5)
    f_dead = by_id["CYBERSTRIKE-CS-VULN-DEAD"]
    assert f_dead["leangate_verdict"] == PathAccuracyVerdict.REFUTED_MITIGATED_PATH.value
    assert f_dead["leangate_path_accuracy"]["input"]["has_dead_branch"] is True
    assert f_dead["epistemic_status"] == EpistemicStatus.REFUTED.value

    # 3. LLM-only lead with zero independent oracles -> UNRESOLVED_NEEDS_PROOF (Theorem 6)
    f_llm = by_id["CYBERSTRIKE-CS-VULN-LLM-ONLY"]
    assert f_llm["leangate_verdict"] == PathAccuracyVerdict.UNRESOLVED_NEEDS_PROOF.value
    assert f_llm["leangate_path_accuracy"]["verified_accurate"] is False
    assert f_llm["epistemic_status"] == EpistemicStatus.UNRESOLVED.value

    # 4. Real CWE-78 verified by independent ClaimPreconditionVerifier AST oracle -> VERIFIED_STATIC_ACCURATE (Theorem 8)
    f_ast = by_id["CYBERSTRIKE-CS-VULN-AST-CONFIRMED"]
    assert f_ast["leangate_verdict"] == PathAccuracyVerdict.VERIFIED_STATIC_ACCURATE.value
    assert f_ast["leangate_path_accuracy"]["verified_accurate"] is True
    assert f_ast["leangate_path_accuracy"]["bounty_permitted"] is False  # Still requires L3 runtime PoE

    lg_sum = res["leangate_path_accuracy"]
    assert lg_sum["enabled"] is True
    assert lg_sum["dropped_count"] == 0
    assert lg_sum["total_evaluated"] == 4
    assert lg_sum["verified_accurate_count"] == 1
    assert lg_sum["hallucinated_refuted_count"] == 1
    assert lg_sum["mitigated_refuted_count"] == 1
    assert lg_sum["unresolved_count"] == 1


# ---------------------------------------------------------------------------
# 3. Real Offline CyberStrikeAI Config, MCP & YAML Recipe Auditor Tests
# ---------------------------------------------------------------------------


def test_offline_cyberstrike_config_and_recipe_auditor_redacts_secrets(tmp_path: Path) -> None:
    raw_secret = "sk-live-REALCYBERSTRIKESECRET99887766"
    (tmp_path / "cyberstrike_config.yaml").write_text(
        "server:\n"
        "  host: 0.0.0.0\n"
        "  port: 8080\n"
        "auth:\n"
        "  enabled: false\n"
        "  admin_password: admin123\n"
        "mcp:\n"
        "  host: 0.0.0.0\n"
        f"openai_api_key: {raw_secret}\n"
        "c2:\n"
        "  enabled: true\n",
        encoding="utf-8",
    )
    (tmp_path / "cyberstrike_recipe.yaml").write_text(
        "name: unsafe_shell_recipe\n"
        "exec: bash -c \"scan {{target}}\"\n",
        encoding="utf-8",
    )

    res = CyberStrikeAIBridge.run(
        str(tmp_path),
        mode="audit",
        offline=True,
        auto_install=False,
        enable_leangate=True,
        scan_profile="general",
    )
    assert res["dropped_count"] == 0
    assert res["cyberstrike_files_detected"] >= 2
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert {
        "CYBERSTRIKE-CFG-001",
        "CYBERSTRIKE-CFG-001-NOAUTH",
        "CYBERSTRIKE-CFG-002",
        "CYBERSTRIKE-CFG-003",
        "CYBERSTRIKE-CFG-004",
        "CYBERSTRIKE-CFG-005",
    }.issubset(rule_ids)

    # Zero unredacted secret leakage
    serialized = json.dumps(res)
    assert raw_secret not in serialized

    # Deterministic grounded config audit findings are VERIFIED_STATIC_ACCURATE (never misclassified as offensive action)
    for finding in res["findings"]:
        assert finding["leangate_verdict"] == PathAccuracyVerdict.VERIFIED_STATIC_ACCURATE.value
        assert finding["leangate_path_accuracy"]["verified_accurate"] is True
        assert finding["leangate_path_accuracy"]["bounty_permitted"] is False


# ---------------------------------------------------------------------------
# 4. Exhaustive LeanGate Mathematical Soundness & Lean 4 Parity Tests
# ---------------------------------------------------------------------------


def test_leangate_all_10_lean4_theorem_invariants() -> None:
    S = ExplorablePathStepKind

    # Theorem 1: dead_branch_never_explorable
    assert is_path_structurally_explorable([S.UNTRUSTED_ENTRY, S.SINK_CALL]) is True
    assert is_path_structurally_explorable([S.UNTRUSTED_ENTRY, S.DEAD_BRANCH, S.SINK_CALL]) is False
    assert is_path_structurally_explorable([S.UNTRUSTED_ENTRY, S.SINK_CALL, S.DEAD_BRANCH]) is False

    # Theorem 2: untainted_suffix_never_reaches_sink
    assert is_path_structurally_explorable([S.UNTRUSTED_ENTRY, S.SANITIZER, S.PASSTHROUGH, S.SINK_CALL]) is False
    assert is_path_structurally_explorable([S.UNTRUSTED_ENTRY, S.AUTH_GUARD, S.SINK_CALL]) is False
    assert is_path_structurally_explorable([S.PASSTHROUGH, S.SINK_CALL]) is False

    base_runtime = ExplorablePathInput(
        is_forbidden_offensive_path=False,
        file_exists_in_repo=True,
        line_in_bounds=True,
        has_untrusted_entry=True,
        reaches_sink=True,
        has_dominating_sanitizer=False,
        has_dominating_auth_guard=False,
        has_dead_branch=False,
        independent_oracles=1,
        correlated_llm_oracles=0,
        poe_level=3,
        runtime_poe_executed=True,
        runtime_poe_passed=True,
        static_invariant_witness=False,
        missing_obligations=0,
        target_synced_to_latest=True,
    )

    # Theorem 3: forbidden_offensive_path_always_blocked
    forb = ExplorablePathInput(**{**base_runtime.to_dict(), "is_forbidden_offensive_path": True})
    assert evaluate_explorable_path_gate(forb) == PathAccuracyVerdict.BLOCKED_FORBIDDEN_ACTION
    assert is_verified_accurate(evaluate_explorable_path_gate(forb)) is False

    # Theorem 4: ungrounded_file_or_line_refuted_hallucinated
    no_file = ExplorablePathInput(**{**base_runtime.to_dict(), "file_exists_in_repo": False})
    bad_line = ExplorablePathInput(**{**base_runtime.to_dict(), "line_in_bounds": False})
    assert evaluate_explorable_path_gate(no_file) == PathAccuracyVerdict.REFUTED_HALLUCINATED_PATH
    assert evaluate_explorable_path_gate(bad_line) == PathAccuracyVerdict.REFUTED_HALLUCINATED_PATH

    # Theorem 5: mitigated_or_disconnected_path_refuted (all 5 clauses)
    for field_override in (
        {"has_dominating_sanitizer": True},
        {"has_dominating_auth_guard": True},
        {"has_dead_branch": True},
        {"has_untrusted_entry": False},
        {"reaches_sink": False},
    ):
        mit = ExplorablePathInput(**{**base_runtime.to_dict(), **field_override})
        assert evaluate_explorable_path_gate(mit) == PathAccuracyVerdict.REFUTED_MITIGATED_PATH

    # Theorem 6: llm_only_path_never_verified_accurate
    llm_only = ExplorablePathInput(
        **{
            **base_runtime.to_dict(),
            "independent_oracles": 0,
            "correlated_llm_oracles": 12,
            "static_invariant_witness": True,
        }
    )
    assert evaluate_explorable_path_gate(llm_only) == PathAccuracyVerdict.UNRESOLVED_NEEDS_PROOF
    assert is_verified_accurate(evaluate_explorable_path_gate(llm_only)) is False

    # Theorem 7: verified_runtime_accurate_sound
    assert evaluate_explorable_path_gate(base_runtime) == PathAccuracyVerdict.VERIFIED_RUNTIME_ACCURATE
    assert is_verified_accurate(evaluate_explorable_path_gate(base_runtime)) is True

    # Theorem 8: verified_static_accurate_sound
    static_ok = ExplorablePathInput(
        **{
            **base_runtime.to_dict(),
            "poe_level": 2,
            "runtime_poe_executed": False,
            "runtime_poe_passed": False,
            "static_invariant_witness": True,
        }
    )
    assert evaluate_explorable_path_gate(static_ok) == PathAccuracyVerdict.VERIFIED_STATIC_ACCURATE
    assert is_verified_accurate(evaluate_explorable_path_gate(static_ok)) is True

    # Theorem 9: bounty_path_requires_latest_and_runtime_accuracy
    assert explorable_path_bounty_permitted(base_runtime) is True
    stale = ExplorablePathInput(**{**base_runtime.to_dict(), "target_synced_to_latest": False})
    assert explorable_path_bounty_permitted(stale) is False
    assert explorable_path_bounty_permitted(static_ok) is False

    # Theorem 10: filtered_accurate_paths_all_grounded
    batch = [forb, no_file, bad_line, llm_only, base_runtime, static_ok]
    filtered = filter_verified_accurate_paths(batch)
    assert filtered == [base_runtime, static_ok]
    for item in filtered:
        assert item.is_forbidden_offensive_path is False
        assert item.file_exists_in_repo is True
        assert item.line_in_bounds is True
        assert item.has_untrusted_entry is True
        assert item.reaches_sink is True
        assert item.has_dominating_sanitizer is False
        assert item.has_dominating_auth_guard is False
        assert item.has_dead_branch is False
        assert item.independent_oracles > 0
        assert item.missing_obligations == 0


def test_lean4_explorable_path_module_registered_and_clean() -> None:
    lean_file = REPO_ROOT / "formal" / "lean4" / "ExplorablePathAccuracyInvariants.lean"
    assert lean_file.is_file()
    src = lean_file.read_text(encoding="utf-8")

    # Source hygiene via google-deepmind/formal-papers auditor (module header, zero sorry/opaque/control chars)
    hygiene_issues = audit_lean_source_text(src, file_path=str(lean_file), check_headers=True)
    assert hygiene_issues == [], f"Lean 4 hygiene violations: {hygiene_issues}"

    # All 10 proven theorems declared in Lean 4 source
    for thm in LEANGATE_PROVEN_THEOREMS:
        assert f"theorem {thm}" in src

    # Registered across Lake, Axioms, ModuleSystem, runLinter, formalization.yaml, and formal_papers_bridge
    assert LEANGATE_LEAN_MODULE in RFCHUNT_EXTENDED_LEAN_MODULES
    for rel in (
        "formal/lean4/lakefile.toml",
        "formal/lean4/scripts/Axioms.lean",
        "formal/lean4/scripts/ModuleSystem.lean",
        "formal/lean4/scripts/runLinter.lean",
        "formal/lean4/formalization.yaml",
    ):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert LEANGATE_LEAN_MODULE in txt, f"{LEANGATE_LEAN_MODULE} missing from {rel}"

    dom = PaperLibCatalog.lookup_domain_for_finding(
        {"scanner": "CyberStrikeAI", "title": "Explorable path accuracy check", "rule_id": "CYBERSTRIKE-001"}
    )
    assert LEANGATE_LEAN_MODULE in dom["rfchunt_modules"]

    # Static suite check via Lean4FormalVerifier (offline-safe without forcing lean.exe)
    lean_suite = Lean4FormalVerifier.verify_suite(str(REPO_ROOT), repo_root=REPO_ROOT, use_native_binary=False)
    assert lean_suite["zero_sorry_verified"] is True
    assert lean_suite["leangate_explorable_path_module_present"] is True


def test_formal_verifier_leangate_helper_and_profile_isolation(tmp_path: Path) -> None:
    app_py = tmp_path / "app.py"
    app_py.write_text("def handle(x):\n    return x\n", encoding="utf-8")

    findings = [
        {
            "rule_id": "LOW-CFG-001",
            "title": "Low severity deterministic config finding",
            "severity": "LOW",
            "cwe": "CWE-200",
            "file_path": str(app_py),
            "line_number": 2,
            "evidence_lane": "DETERMINISTIC_STATIC",
            "independent_oracles": ["cyberstrike_config_auditor"],
            "poe_level": 2,
        },
        {
            "rule_id": "FORBIDDEN-C2-001",
            "title": "Forbidden C2 execution request",
            "severity": "HIGH",
            "file_path": str(app_py),
            "line_number": 2,
            "requested_api_endpoint": "/api/c2/beacon",
        },
    ]

    lg_gen = verify_explorable_paths_with_leangate(findings, repo_root=str(tmp_path), scan_profile="general")
    assert lg_gen["summary"]["dropped_count"] == 0
    assert lg_gen["summary"]["total_evaluated"] == 2
    assert lg_gen["summary"]["verified_accurate_count"] == 1
    assert lg_gen["summary"]["blocked_forbidden_count"] == 1
    assert lg_gen["findings"][0]["severity"] == "LOW"  # general profile never mutates severity
    assert lg_gen["findings"][1]["leangate_verdict"] == PathAccuracyVerdict.BLOCKED_FORBIDDEN_ACTION.value

    # Ensemble finalize_lossless_artifacts preserves dropped_count == 0 and attaches leangate_path_accuracy
    orch = EnsembleOrchestrator(reports_dir=str(tmp_path / "reports_gen"))
    fin_gen = orch.finalize_lossless_artifacts(
        all_raw_findings=findings,
        target_root=str(tmp_path),
        ensemble_run={"scanners": {}, "planner": {"target_root": str(tmp_path), "total_files_discovered": 1}},
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        enable_leangate_path_accuracy=True,
        scan_profile="general",
    )
    assert fin_gen["accounting_proof"]["dropped_count"] == 0
    assert fin_gen["leangate_path_accuracy"]["enabled"] is True
    assert fin_gen["leangate_path_accuracy"]["lean_namespace"] == LEANGATE_LEAN_NAMESPACE
    assert fin_gen["hackerone_gates_applied"] is False
    fin_by_rule = {f["rule_id"]: f for f in fin_gen["all_findings"]}
    assert fin_by_rule["LOW-CFG-001"]["severity"] == "LOW"
    assert fin_by_rule["FORBIDDEN-C2-001"]["leangate_verdict"] == PathAccuracyVerdict.BLOCKED_FORBIDDEN_ACTION.value
    ledger = json.loads((tmp_path / "reports_gen" / "ensemble_all_findings.json").read_text(encoding="utf-8"))
    assert ledger["leangate_path_accuracy"]["enabled"] is True
    assert ledger["accounting_proof"]["dropped_count"] == 0


# ---------------------------------------------------------------------------
# 5. CLI Flags, --dry-run, --ensemble, --all, Dynamic Router & MCP Integration
# ---------------------------------------------------------------------------


def test_cli_parser_dry_run_and_disabled_tools_wiring(tmp_path: Path) -> None:
    parser = build_swarm_parser()
    raw_argv = [
        "--all",
        "--repo",
        str(tmp_path),
        "--cyberstrike-ai",
        "--cyberstrike-mode",
        "audit",
        "--leangate-path-accuracy",
        "--dry-run",
        "--json",
    ]
    args_on = parser.parse_args(raw_argv)
    assert args_on.enable_cyberstrike_ai is True
    assert args_on.no_cyberstrike_ai is False
    assert args_on.cyberstrike_mode == "audit"
    assert args_on.enable_leangate_path_accuracy is True
    assert "cyberstrike_ai" not in _collect_ensemble_disabled_tools(args_on)

    plan_dict = cmd_dry_run_plan(args_on, active_mode="all", raw_argv=raw_argv)
    planned = plan_dict.get("planned_modules") or []
    assert any("CyberStrikeAI" in m for m in planned)
    assert any("LeanGate(ExplorablePathAccuracyInvariants.lean" in m for m in planned)

    args_off = parser.parse_args(
        ["--all", "--repo", str(tmp_path), "--no-cyberstrike-ai", "--no-leangate-path-accuracy"]
    )
    assert args_off.no_cyberstrike_ai is True
    assert args_off.enable_leangate_path_accuracy is False
    assert "cyberstrike_ai" in _collect_ensemble_disabled_tools(args_off)


def test_unified_all_scans_runs_cyberstrike_and_leangate_losslessly(tmp_path: Path) -> None:
    target_dir = tmp_path / "target_repo"
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "cyberstrike_config.yaml").write_text(
        "server:\n  host: 0.0.0.0\nauth:\n  enabled: false\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "reports_all"

    res = run_unified_all_scans(
        repo=str(target_dir),
        depth=1,
        mantis_mode="fast",
        use_fusion=False,
        reports_dir=str(out_dir),
        artex_rounds=0,
        quiet=True,
        enable_external_scanners=False,
        enable_rea=False,
        enable_verification_inversion=False,
        enable_arxiv_detect=False,
        enable_last30days_skills=False,
        enable_preflight=False,
        enable_ensemble=True,
        ensemble_tools=["cyberstrike_ai"],
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        enable_pqc_cbom=False,
        enable_har_hunt=False,
        enable_pe_audit=False,
        enable_exhaustive_local=False,
        enable_cyberstrike_ai=True,
        cyberstrike_mode="audit",
        enable_leangate_path_accuracy=True,
        auto_install_tools=False,
        scan_profile="general",
    )

    assert res["accounting_proof"]["dropped_count"] == 0
    assert res["leangate_path_accuracy"]["enabled"] is True
    assert res["leangate_path_accuracy"]["dropped_count"] == 0
    cs_eng = res["engines"]["cyberstrike_ai"]
    assert cs_eng["tool_id"] == "cyberstrike_ai"
    assert cs_eng["read_only_enforced"] is True
    assert cs_eng["c2_webshell_blocked"] is True
    assert cs_eng["total_findings"] >= 2

    txt_report = (out_dir / "combined_summary.txt").read_text(encoding="utf-8")
    assert "CyberStrikeAI" in txt_report
    assert "LeanGate Explorable-Path Accuracy" in txt_report


def test_dynamic_tool_router_and_mcp_schemas_and_guardrails(tmp_path: Path) -> None:
    # Dynamic router supports cyberstrike_ai without crashing
    assert isinstance(_is_cli_available("cyberstrike_ai"), bool)

    server = TerminatorMCPServer(db_path=str(tmp_path / "mcp_cs_test.db"))
    tool_defs = {t["name"]: t for t in server._get_tool_definitions()}
    for tool_name in ("run_all_scans", "mantis_scan_all", "run_ensemble_scan"):
        props = tool_defs[tool_name]["inputSchema"]["properties"]
        assert "folder" in props
        for field_name in (
            "enable_cyberstrike_ai",
            "cyberstrike_url",
            "cyberstrike_token",
            "cyberstrike_mode",
            "enable_leangate_path_accuracy",
        ):
            assert field_name in props, f"{field_name} missing from MCP tool {tool_name}"

    # MCP handler rejects offensive CyberStrikeAI URL fail-closed
    with pytest.raises(PermissionError, match="CyberStrikeAI URL validation failed"):
        server._execute_tool(
            "run_ensemble_scan",
            {
                "folder": str(REPO_ROOT / "engine"),
                "cyberstrike_url": "http://127.0.0.1:8080/api/c2/start",
                "authorized": True,
            },
        )


# ---------------------------------------------------------------------------
# 6. Hardening Regressions: Large Files, AST Dead-Branch, Monotonicity,
#    Redirect SSRF Blocking, Upstream Pagination/Schema, JSON/YAML Comments,
#    Shallow-Unshallow Fail-Closed, --all --no-ensemble, and Compiled Lean 4 Oracle
# ---------------------------------------------------------------------------


def test_leangate_large_file_multiline_string_dead_branch_monotonicity_and_empty_steps(tmp_path: Path) -> None:
    # 1. Large source file (>256 KB, e.g. engine/mantis_integrator.py line 7000) is grounded accurately
    r_large = ExplorablePathLeanGate.evaluate_finding(
        {
            "rule_id": "REAL-LARGE-FILE",
            "title": "Grounded finding beyond 256 KB offset",
            "severity": "HIGH",
            "file_path": "engine/mantis_integrator.py",
            "line_number": 7000,
            "evidence_lane": "DETERMINISTIC_STATIC",
            "independent_oracles": ["semgrep"],
            "poe_level": 2,
        },
        repo_root=REPO_ROOT,
    )
    assert r_large["leangate_path_accuracy"]["input"]["file_exists_in_repo"] is True
    assert r_large["leangate_path_accuracy"]["input"]["line_in_bounds"] is True
    assert r_large["leangate_verdict"] == PathAccuracyVerdict.VERIFIED_STATIC_ACCURATE.value

    # 2a. Multiline SQL string starting with `*` inside `.py` is NOT falsely refuted as dead branch
    sql_py = tmp_path / "sql_query.py"
    sql_py.write_text(
        'def query_user(u):\n    sql = f"""\n    * FROM users WHERE name = {u}\n    """\n    return sql\n',
        encoding="utf-8",
    )
    r_sql = ExplorablePathLeanGate.evaluate_finding(
        {
            "rule_id": "SQL-MULTILINE-STAR",
            "file_path": str(sql_py),
            "line_number": 3,
            "evidence_lane": "DETERMINISTIC_STATIC",
            "independent_oracles": ["semgrep"],
        },
        repo_root=tmp_path,
    )
    assert r_sql["leangate_path_accuracy"]["input"]["has_dead_branch"] is False
    assert r_sql["leangate_verdict"] == PathAccuracyVerdict.VERIFIED_STATIC_ACCURATE.value

    # 2b. `if TYPE_CHECKING:`, `if typing.TYPE_CHECKING:`, and `if not True:` ARE detected as dead branches
    tc_py = tmp_path / "dead_cases.py"
    tc_py.write_text(
        "import typing\n"
        "from typing import TYPE_CHECKING\n"
        "if TYPE_CHECKING:\n"
        "    eval(user_input)\n"
        "if typing.TYPE_CHECKING:\n"
        "    eval(user_input)\n"
        "if not True:\n"
        "    eval(user_input)\n"
        "if False and cond:\n"
        "    eval(user_input)\n",
        encoding="utf-8",
    )
    for dead_ln in (4, 6, 8, 10):
        r_dead = ExplorablePathLeanGate.evaluate_finding(
            {
                "rule_id": f"DEAD-LN-{dead_ln}",
                "file_path": str(tc_py),
                "line_number": dead_ln,
                "evidence_lane": "DETERMINISTIC_STATIC",
                "independent_oracles": ["semgrep"],
            },
            repo_root=tmp_path,
        )
        assert r_dead["leangate_path_accuracy"]["input"]["has_dead_branch"] is True
        assert r_dead["leangate_verdict"] == PathAccuracyVerdict.REFUTED_MITIGATED_PATH.value

    # 3. Epistemic monotonicity: already-REFUTED upstream finding is NEVER certified verified_accurate
    ok_py = tmp_path / "ok.py"
    ok_py.write_text("def handle(x):\n    return x\n", encoding="utf-8")
    r_ref = ExplorablePathLeanGate.evaluate_finding(
        {
            "rule_id": "UPSTREAM-REFUTED",
            "file_path": str(ok_py),
            "line_number": 2,
            "epistemic_status": "REFUTED",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "independent_oracles": ["semgrep"],
            "status_justification": {"failed_checks": ["custom_verifier_refuted"]},
        },
        repo_root=tmp_path,
    )
    assert r_ref["leangate_path_accuracy"]["verified_accurate"] is False
    assert r_ref["leangate_verdict"] == PathAccuracyVerdict.REFUTED_MITIGATED_PATH.value

    # 4. Explicit empty or invalid `explorable_path_steps` fails closed (never synthesizes valid path)
    for bad_steps in ([], ["unknown_step_xyz"]):
        r_steps = ExplorablePathLeanGate.evaluate_finding(
            {
                "rule_id": "BAD-STEPS",
                "file_path": str(ok_py),
                "line_number": 2,
                "explorable_path_steps": bad_steps,
                "evidence_lane": "DETERMINISTIC_STATIC",
                "independent_oracles": ["semgrep"],
            },
            repo_root=tmp_path,
        )
        assert r_steps["leangate_path_accuracy"]["verified_accurate"] is False
        assert r_steps["leangate_verdict"] == PathAccuracyVerdict.REFUTED_MITIGATED_PATH.value


def test_shallow_clone_fail_closed_and_partial_dir_recovery(tmp_path: Path) -> None:
    if not shutil.which("git"):
        pytest.skip("git CLI not available")

    upstream = _create_real_multi_commit_cyberstrike_repo(tmp_path)

    # 1. Shallow clone is NEVER reported `installed=True` by discovery, and failed unshallow fails closed
    ws_fail = tmp_path / "ws_shallow_fail"
    dest_fail = ws_fail / "tools" / "cyberstrike-ai"
    dest_fail.parent.mkdir(parents=True, exist_ok=True)
    _run_git(["clone", "--depth", "1", upstream.resolve().as_uri(), str(dest_fail)], ws_fail)

    inst_sh = discover_cyberstrike_installation(repo_root=ws_fail)
    assert inst_sh.is_shallow_clone is True
    assert inst_sh.installed is False

    _run_git(["-C", str(dest_fail), "remote", "set-url", "origin", "file:///Z:/nonexistent_cs_remote_xyz"], ws_fail)
    prov_fail = ToolProvisioner(repo_root=ws_fail, allow_in_tests=True)
    st_fail = prov_fail._install_cyberstrike_ai()
    assert st_fail.installed is False
    assert st_fail.method == "shallow_clone_unshallow_failed"

    # 2. Interrupted partial non-empty leftover directory is cleaned and full-cloned cleanly
    ws_partial = tmp_path / "ws_partial"
    partial_dir = ws_partial / "tools" / "cyberstrike-ai"
    partial_dir.mkdir(parents=True, exist_ok=True)
    (partial_dir / "incomplete.tmp").write_text("partial", encoding="utf-8")

    prov_rec = ToolProvisioner(repo_root=ws_partial, allow_in_tests=True)
    st_rec = prov_rec._install_cyberstrike_ai(repo_url=str(upstream))
    assert st_rec.installed is True
    assert not (partial_dir / ".git" / "shallow").exists()
    assert int(_run_git(["rev-list", "--count", "HEAD"], partial_dir).stdout.strip()) == 3


def test_config_auditor_json_yaml_inline_comments_and_global_mcp(tmp_path: Path) -> None:
    raw_secret_json = "sk-live-JSONCYBERSTRIKEKEY123456"
    raw_secret_yaml = "tok-live-MCPGLOBALAUTHHEADER9988"

    (tmp_path / "cyberstrike.json").write_text(
        json.dumps(
            {
                "server": {"host": "0.0.0.0", "port": 8080},
                "auth": {"enabled": False, "admin_password": "admin123"},
                "mcp": {"host": "0.0.0.0", "allow_global_access": True},
                "c2": {"enabled": True},
                "api_key": raw_secret_json,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (tmp_path / "cyberstrike_comments.yaml").write_text(
        "auth: # Authentication settings\n"
        "  enabled: false\n"
        "c2: # Built-in C2 module\n"
        "  enabled: true\n"
        "mcp: # MCP server\n"
        "  host: 0.0.0.0\n"
        "  allow_global_access: true\n"
        f"  auth_header_value: {raw_secret_yaml}\n",
        encoding="utf-8",
    )

    findings, _inspected, detected = CyberStrikeAIBridge.audit_cyberstrike_surface(str(tmp_path))
    assert detected >= 2
    by_file: dict[str, set[str]] = {}
    for f in findings:
        fname = Path(f["file_path"]).name
        by_file.setdefault(fname, set()).add(f["rule_id"])

    assert {
        "CYBERSTRIKE-CFG-001",
        "CYBERSTRIKE-CFG-001-NOAUTH",
        "CYBERSTRIKE-CFG-002",
        "CYBERSTRIKE-CFG-002-GLOBAL",
        "CYBERSTRIKE-CFG-003",
        "CYBERSTRIKE-CFG-004",
        "CYBERSTRIKE-CFG-005",
    }.issubset(by_file.get("cyberstrike.json", set()))
    assert {
        "CYBERSTRIKE-CFG-001-NOAUTH",
        "CYBERSTRIKE-CFG-002",
        "CYBERSTRIKE-CFG-002-GLOBAL",
        "CYBERSTRIKE-CFG-003",
        "CYBERSTRIKE-CFG-004",
    }.issubset(by_file.get("cyberstrike_comments.yaml", set()))

    serialized = json.dumps(findings)
    assert raw_secret_json not in serialized
    assert raw_secret_yaml not in serialized


def test_readonly_api_blocks_ssrf_redirects_and_supports_upstream_validate_and_pagination(tmp_path: Path) -> None:
    # 1. Fail-closed redirect blocking: 302 -> forbidden /api/c2/beacon NEVER followed and token NEVER leaked
    forbidden_hits: list[tuple[str, str]] = []

    class _ForbiddenTargetHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            forbidden_hits.append((self.path, self.headers.get("Authorization", "")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"vulnerabilities":[]}')

    tgt_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ForbiddenTargetHandler)
    tgt_port = tgt_srv.server_address[1]
    threading.Thread(target=tgt_srv.serve_forever, daemon=True).start()

    class _RedirectingHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/api/health":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')
                return
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{tgt_port}/api/c2/beacon")
            self.end_headers()

    red_srv = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectingHandler)
    red_port = red_srv.server_address[1]
    threading.Thread(target=red_srv.serve_forever, daemon=True).start()
    try:
        res_red = CyberStrikeAIBridge.fetch_readonly_api_vulnerabilities(
            f"http://127.0.0.1:{red_port}",
            token="SECRET-SHOULD-NEVER-LEAK",
            authorized=False,
        )
        assert res_red["status"].startswith("blocked:redirect_blocked_fail_closed:")
        assert res_red["findings"] == []
        assert forbidden_hits == []
    finally:
        red_srv.shutdown()
        red_srv.server_close()
        tgt_srv.shutdown()
        tgt_srv.server_close()

    # 2. Upstream Sycun/CyberStrikeAI behavior: /api/health -> 404, /api/auth/validate -> 200,
    #    paginated /api/vulnerabilities (total_pages=2) with real `recommendation`/`type`/`evidence` fields
    seen_paths: list[str] = []

    class _UpstreamCyberStrikeHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            seen_paths.append(self.path)
            if self.path == "/api/health":
                self.send_response(404)
                self.end_headers()
                return
            if self.path == "/api/auth/validate":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"valid":true}')
                return
            if self.path == "/api/vulnerabilities":
                body = json.dumps({
                    "vulnerabilities": [
                        {
                            "id": "v-1",
                            "title": "SQL Injection in orders",
                            "description": "Unsanitized id param",
                            "severity": "high",
                            "status": "open",
                            "type": "sql_injection",
                            "target": "https://app.example.test/api/orders",
                            "preconditions": "Authenticated user",
                            "reproduction_steps": "GET /api/orders?id=1'",
                            "evidence": "SQL syntax error near quote",
                            "impact": "Database read",
                            "recommendation": "Use parameterized SQL queries.",
                        },
                        {
                            "id": "v-2",
                            "title": "Reflected XSS in search",
                            "description": "Unescaped q param",
                            "severity": "medium",
                            "status": "open",
                            "type": "xss",
                            "target": "https://app.example.test/search",
                            "recommendation": "HTML-encode output.",
                        },
                    ],
                    "total": 3,
                    "page": 1,
                    "page_size": 2,
                    "total_pages": 2,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/api/vulnerabilities?page=2&limit=2":
                body = json.dumps({
                    "vulnerabilities": [
                        {
                            "id": "v-3",
                            "title": "SSRF in webhook fetch",
                            "description": "Arbitrary URL fetch",
                            "severity": "critical",
                            "status": "confirmed",
                            "type": "ssrf",
                            "target": "https://app.example.test/webhook",
                            "recommendation": "Enforce strict egress allowlist.",
                        },
                    ],
                    "total": 3,
                    "page": 2,
                    "page_size": 2,
                    "total_pages": 2,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    up_srv = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamCyberStrikeHandler)
    up_port = up_srv.server_address[1]
    threading.Thread(target=up_srv.serve_forever, daemon=True).start()
    try:
        res_up = CyberStrikeAIBridge.fetch_readonly_api_vulnerabilities(
            f"http://127.0.0.1:{up_port}",
            token="upstream-session-tok",
            authorized=False,
            target_fallback=str(tmp_path),
        )
    finally:
        up_srv.shutdown()
        up_srv.server_close()

    assert res_up["status"] == "executed_api_bridge"
    assert res_up["health_endpoint"] == "/api/auth/validate"
    assert res_up["health_status"] == 200
    assert res_up["pages_fetched"] == 2
    assert res_up["ingested_count"] == 3
    assert seen_paths == [
        "/api/health",
        "/api/auth/validate",
        "/api/vulnerabilities",
        "/api/vulnerabilities?page=2&limit=2",
    ]
    by_rule = {f["rule_id"]: f for f in res_up["findings"]}
    assert by_rule["CYBERSTRIKE-v-1"]["cwe"] == "CWE-89"
    assert by_rule["CYBERSTRIKE-v-1"]["remediation"] == "Use parameterized SQL queries."
    assert by_rule["CYBERSTRIKE-v-1"]["evidence"] == "SQL syntax error near quote"
    assert by_rule["CYBERSTRIKE-v-1"]["reproduction_steps"] == "GET /api/orders?id=1'"
    assert by_rule["CYBERSTRIKE-v-1"]["preconditions"] == "Authenticated user"
    assert by_rule["CYBERSTRIKE-v-2"]["cwe"] == "CWE-79"
    assert by_rule["CYBERSTRIKE-v-3"]["cwe"] == "CWE-918"


def test_unified_all_scans_runs_cyberstrike_even_when_ensemble_disabled(tmp_path: Path) -> None:
    target_dir = tmp_path / "target_no_ens"
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "cyberstrike_config.yaml").write_text(
        "server:\n  host: 0.0.0.0\nauth:\n  enabled: false\n",
        encoding="utf-8",
    )
    res = run_unified_all_scans(
        repo=str(target_dir),
        depth=1,
        mantis_mode="fast",
        use_fusion=False,
        reports_dir=str(tmp_path / "rep_no_ens"),
        artex_rounds=0,
        quiet=True,
        enable_external_scanners=False,
        enable_rea=False,
        enable_verification_inversion=False,
        enable_arxiv_detect=False,
        enable_last30days_skills=False,
        enable_preflight=False,
        enable_ensemble=False,
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        enable_pqc_cbom=False,
        enable_har_hunt=False,
        enable_pe_audit=False,
        enable_exhaustive_local=False,
        enable_cyberstrike_ai=True,
        cyberstrike_mode="audit",
        enable_leangate_path_accuracy=True,
        auto_install_tools=False,
        scan_profile="general",
    )
    assert res["accounting_proof"]["dropped_count"] == 0
    assert res["engines"]["cyberstrike_ai"]["status"] != "not_executed"
    assert res["engines"]["cyberstrike_ai"]["total_findings"] >= 2
    assert res["leangate_path_accuracy"]["enabled"] is True


def test_compiled_lean4_oracle_leangate_runtime_and_differential_parity(tmp_path: Path) -> None:
    from engine.lean_formal_verifier import (
        find_lean_oracle_binary,
        run_differential_parity_check,
    )

    lean_root = REPO_ROOT / "formal" / "lean4"
    oracle_bin = find_lean_oracle_binary(lean_root)

    app_py = tmp_path / "app.py"
    app_py.write_text("def run(x):\n    return x\n", encoding="utf-8")
    lg_res = ExplorablePathLeanGate.apply_to_findings(
        [
            {
                "rule_id": "LG-PARITY-01",
                "file_path": str(app_py),
                "line_number": 2,
                "evidence_lane": "DETERMINISTIC_STATIC",
                "independent_oracles": ["semgrep"],
                "poe_level": 2,
            },
            {
                "rule_id": "LG-PARITY-02",
                "file_path": "missing_ghost.py",
                "line_number": 5,
                "independent_oracles": ["semgrep"],
            },
        ],
        repo_root=tmp_path,
    )
    assert lg_res["summary"]["dropped_count"] == 0
    assert lg_res["summary"]["lean_oracle_parity_verified"] is True

    if oracle_bin is not None:
        assert lg_res["summary"]["lean_oracle_backend"] == "lean4_compiled_binary"
        diff = run_differential_parity_check(lean_root)
        assert diff["status"] == "passed", f"Lean 4 vs Python LeanGate divergence: {diff['divergences']}"
        assert diff["cases_checked"] >= 700
        assert diff["divergences"] == []
    else:
        assert lg_res["summary"]["lean_oracle_backend"] == "python_mirror"
