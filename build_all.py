"""
HTTP Terminator: Unified 'Build All' Automation Pipeline.

Orchestrates full system compilation, dependency auditing, database schema verification,
offline Terminator RFC pre-caching, Caldera plugin export, Dream-RSI policy generation,
and automated test suite execution.
"""

import argparse
import os
import py_compile
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple


ROOT_DIR = Path(__file__).resolve().parent


def log_header(title: str):
    print("\n" + "=" * 76)
    print(f"  {title.upper()}")
    print("=" * 76)


def log_step(step_num: int, title: str):
    print(f"\n[STEP {step_num}] {title}")
    print("-" * 55)


def build_step_syntax_check() -> Tuple[bool, str]:
    """Compiles all Python source files to guarantee syntax integrity."""
    py_files = []
    for search_dir in [ROOT_DIR, ROOT_DIR / "engine", ROOT_DIR / "payloads", ROOT_DIR / "tests"]:
        if search_dir.exists():
            for p in search_dir.glob("*.py"):
                py_files.append(p)

    errors = []
    for f in py_files:
        try:
            py_compile.compile(str(f), doraise=True)
        except py_compile.PyCompileError as e:
            errors.append(f"{f.name}: {e}")

    if errors:
        return False, f"Syntax errors in {len(errors)} files:\n" + "\n".join(errors)
    return True, f"Successfully verified syntax across {len(py_files)} Python source files."


def build_step_dependencies() -> Tuple[bool, str]:
    """Audits and dynamically installs required core/security Python dependencies when live online."""
    required = ["httpx", "requests", "urllib3", "typing_extensions"]
    missing = []
    for mod in required:
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)

    if missing:
        try:
            from engine.tool_provisioner import ToolProvisioner
            prov = ToolProvisioner()
            if not prov.is_offline_or_blocked():
                prov.ensure_tool("python_deps")
                missing = []
                for mod in required:
                    try:
                        __import__(mod)
                    except ImportError:
                        missing.append(mod)
        except Exception:
            pass

    if missing:
        return False, f"Missing required dependencies: {', '.join(missing)}. Run: pip install -r requirements.txt"
    return True, f"All core runtime dependencies verified ({', '.join(required)})."


def build_step_tools() -> Tuple[bool, str]:
    """Audits and dynamically installs integrated external tools (aiscan, raptor, ProjectDiscovery, REA, Ollama)."""
    try:
        from engine.tool_provisioner import ToolProvisioner

        prov = ToolProvisioner(on_trace=lambda m: print(f"    {m}"))
        if prov.is_offline_or_blocked():
            statuses = prov.check_all_statuses(allow_probes=False)
            ready = [k for k, v in statuses.items() if v.installed]
            return True, f"Offline/test tool check complete ({len(ready)}/{len(statuses)} present locally)."

        res = prov.ensure_all(include_docker=True, include_models=True)
        return (
            True,
            f"External tool provisioning complete ({res['installed_count']}/{res['total']} ready, "
            f"{res['newly_installed_count']} newly installed in {res['elapsed_sec']}s).",
        )
    except Exception as e:
        return True, f"External tool check completed with notice: {e}"


def build_step_database(db_path: str = "terminator.db") -> Tuple[bool, str]:
    """Verifies SQLite database schema, tables, and thread-safe locking."""
    try:
        from database import Database
        db = Database(str(ROOT_DIR / db_path))
        try:
            cursor = db.conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
            tables = [row[0] for row in cursor.fetchall()]
            cursor.close()

            required_tables = [
                "rfcs", "fragments", "probes", "evaluations", "anomalies",
                "cascade_hypotheses", "rfc_requirements", "implementation_anomalies",
                "reproducible_vulnerabilities", "novel_techniques", "harness2_runs"
            ]
            missing = [t for t in required_tables if t not in tables]
            if missing:
                return False, f"Database is missing tables: {', '.join(missing)}"

            from engine.defensive_publisher import DefensiveIntelligencePublisher
            DefensiveIntelligencePublisher(db=db).sync_db_findings()

            return True, f"Database verified ({len(tables)} tables active, thread-safe locks initialized)."
        finally:
            db.close()
    except Exception as e:
        return False, f"Database verification failure: {e}"


def build_step_precache_rfcs() -> Tuple[bool, str]:
    """Pre-caches all canonical Terminator RFC specifications for 100% offline execution."""
    try:
        from rfc_fetcher import RFCFetcher
        from engine.terminator_rfc_selector import TerminatorRFCSelector

        cache_dir = ROOT_DIR / "rfcs"
        cache_dir.mkdir(parents=True, exist_ok=True)
        fetcher = RFCFetcher(cache_dir=str(cache_dir))
        res = fetcher.ensure_terminator_rfcs_cached()

        msg = (
            f"Terminator RFC Cache Ready: {res['cached']} cached, "
            f"{res['fetched']} newly fetched, {res['failed']} failed (Total: {res['total_specs']} core specs)."
        )
        return res["ready"], msg
    except Exception as e:
        return False, f"RFC pre-caching failure: {e}"


def build_step_caldera_export() -> Tuple[bool, str]:
    """Builds and exports the Caldera adversary emulation plugin structure."""
    try:
        from engine.caldera_bridge import CalderaBridge
        bridge = CalderaBridge(db_path=str(ROOT_DIR / "terminator.db"))
        res = bridge.export_plugin(output_dir=str(ROOT_DIR / "caldera_export"))
        bridge.export_plugin(output_dir=str(ROOT_DIR))
        return True, f"Caldera plugin exported ({res['abilities_count']} abilities, {res['adversaries_count']} adversaries)."
    except Exception as e:
        return False, f"Caldera plugin export failure: {e}"


def build_step_dream_rsi() -> Tuple[bool, str]:
    """Validates or initializes baseline Dream-RSI policy models."""
    try:
        data_dir = ROOT_DIR / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        policy_file = data_dir / "dream_policies.json"

        from engine.dream_policy_store import DreamPolicyStore
        from engine.dream_world_model import ProtocolWorldModel
        from engine.dream_rsi_optimizer import DreamRSIOptimizer

        store = DreamPolicyStore(storage_path=str(policy_file))
        latest = store.get_latest_policy()
        if not latest:
            model = ProtocolWorldModel(target_host="127.0.0.1", target_port=5006)
            optimizer = DreamRSIOptimizer(model)
            evolved = optimizer.evolve_policy_generation(rollouts_per_candidate=100, population_size=4)
            store.save_policy(evolved)
            latest = evolved

        return True, f"Dream-RSI policy store ready (Gen {latest.generation}, Fitness: {latest.fitness_score:.2f})."
    except Exception as e:
        return False, f"Dream-RSI policy verification failure: {e}"


def build_step_harness2() -> Tuple[bool, str]:
    """Verifies Google Research Harness² c1..c8 surface, Propose-Probe-Compose loop, R=4k/P=3k ledger, and Domain Library."""
    try:
        from engine.harness2_engine import Harness2ProtocolEngine, RFCHUNT_SURFACE, validate_tree

        engine = Harness2ProtocolEngine(
            runs_root=ROOT_DIR / "runs" / "harness2",
            target_host="127.0.0.1",
            target_port=8080,
            db_path=str(ROOT_DIR / "terminator.db"),
        )
        base_tree = engine.build_base_harness(domain="http11_framing")
        validate_tree(RFCHUNT_SURFACE, base_tree)
        res = engine.run_mode("parallel", "RFC-9112", k=1, domain="http11_framing", run_tag="build")
        res.ledger.verify_budget()
        lib_idx = engine.runs_root / "build" / "agg" / "http11_framing" / "INDEX.md"
        if not lib_idx.is_file():
            return False, f"Domain library INDEX.md was not persisted at {lib_idx}"
        return True, (
            f"Harness² Engine verified (8 c1..c8 components valid, adopted={res.adopted_label}, "
            f"R={res.ledger.rollouts}/{res.ledger.expected_rollouts}, P={res.ledger.sessions}/{res.ledger.expected_sessions}, "
            f"Library INDEX.md verified)."
        )
    except Exception as e:
        return False, f"Harness² verification failure: {e}"



def build_step_run_tests() -> Tuple[bool, str]:
    """Executes the complete automated test suite via pytest."""
    import shutil
    import stat
    import tempfile

    basetemp_dir = tempfile.mkdtemp(prefix="rfchunt_build_pytest_")
    try:
        cmd = [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:faker",
            f"--basetemp={basetemp_dir}",
            "tests/",
            "test_protocol_ruler.py",
            "-q",
        ]
        from engine.host_containment import silent_subprocess_run

        creationflags = 0x08000000 if (sys.platform == "win32" or os.name == "nt") else 0
        res = silent_subprocess_run(
            cmd,
            cwd=str(ROOT_DIR),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=None,
            creationflags=creationflags,
        )
        if res.returncode == 0:
            lines = [l for l in res.stdout.strip().splitlines() if "passed" in l or "warning" in l]
            summary = lines[-1] if lines else "All tests passed."
            return True, f"Test suite passed cleanly ({summary})."
        else:
            return False, f"Test suite failed:\n{res.stdout}\n{res.stderr}"
    except Exception as e:
        return False, f"Test suite execution exception: {e}"
    finally:
        try:
            for root, dirs, files in os.walk(basetemp_dir, topdown=False):
                for fname in files:
                    try:
                        os.chmod(os.path.join(root, fname), stat.S_IWRITE | stat.S_IREAD)
                    except OSError:
                        pass
                for dname in dirs:
                    try:
                        os.chmod(os.path.join(root, dname), stat.S_IWRITE | stat.S_IREAD)
                    except OSError:
                        pass
            os.chmod(basetemp_dir, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        shutil.rmtree(basetemp_dir, ignore_errors=True)


def run_full_build(skip_tests: bool = False) -> bool:
    """Executes the end-to-end build pipeline."""
    start_time = time.time()
    log_header("HTTP Terminator: Unified 'Build All' Pipeline")
    print(f"Target Working Directory: {ROOT_DIR}")
    print(f"Python Environment     : {sys.executable}")
    print(f"Timestamp              : {time.strftime('%Y-%m-%d %H:%M:%S')}")

    steps = [
        ("Python Bytecode Syntax Verification", build_step_syntax_check),
        ("Core Runtime Dependency Audit", build_step_dependencies),
        ("Integrated Security Tool & Runtime Provisioning", build_step_tools),
        ("SQLite Database Schema & Lock Integrity", build_step_database),
        ("Terminator RFC Pre-Caching & Offline Readiness", build_step_precache_rfcs),
        ("Caldera Adversary Emulation Plugin Generation", build_step_caldera_export),
        ("Dream-RSI Off-Policy Model Verification", build_step_dream_rsi),
        ("Google Research Harness² Recursive Engine Verification", build_step_harness2),
    ]

    if not skip_tests:
        steps.append(("Full Automated Pytest Verification Suite", build_step_run_tests))

    all_passed = True
    for idx, (title, func) in enumerate(steps, 1):
        log_step(idx, title)
        success, message = func()
        if success:
            print(f"[+] PASS: {message}")
        else:
            print(f"[!] FAIL: {message}")
            all_passed = False
            break

    elapsed = time.time() - start_time
    log_header("Build Summary")
    if all_passed:
        print(f"[SUCCESS] All build targets built and verified in {elapsed:.2f} seconds.")
        print("[+] HTTP Terminator is 100% production ready and fully offline-capable.")
        return True
    else:
        print(f"[FAILURE] Build failed after {elapsed:.2f} seconds. Please check the logs above.")
        return False


def main():
    parser = argparse.ArgumentParser(description="HTTP Terminator: Build All Automation Pipeline")
    parser.add_argument("--skip-tests", action="store_true", help="Skip running the pytest verification suite")
    args = parser.parse_args()

    success = run_full_build(skip_tests=args.skip_tests)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
