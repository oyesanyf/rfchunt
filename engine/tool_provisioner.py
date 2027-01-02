"""
Dynamic Cross-Platform Tool & Dependency Provisioner for RFCHunt
=================================================================
Inspects and dynamically installs EVERY external binary, repository, container
image, npm CLI, Python package, Ollama daemon, and abliterated AI model used
across RFCHunt (`aiscan`, `raptor`, `raptor_docker`, `httpx`, `katana`,
`nuclei`, `artex`, `rea-agents`, `semgrep`, `python_deps`, `ollama`,
`ollama_models`, `rfc_cache`, and ProjectDiscovery Docker images).

Design & Safety Invariants:
---------------------------
1. Zero Global Environment / Registry Mutation (`environment_safety.md`):
   - NEVER calls `setx`, `reg add`, or Windows Registry APIs to mutate user or
     system `PATH`.
   - Installs standalone binaries into repo-local `bin/`, repositories/npm
     packages into repo-local `tools/`, and updates ONLY process-scoped
     `os.environ["PATH"]`.
2. Safe Archive & Subprocess Execution (`shell=False`, Zip-Slip & SHA256):
   - Every subprocess uses `shell=False`, explicit argv arrays,
     `stdin=subprocess.DEVNULL`, and `CREATE_NO_WINDOW` (`0x08000000`) on Windows.
   - Official GitHub release zips/tarballs are verified against release
     SHA256 checksum manifests when provided and extracted only after validating
     every archive member path against traversal.
3. Offline / CI / Test Safety:
   - Respects `RFCHUNT_OFFLINE=1` and `RFCHUNT_AUTO_INSTALL_TOOLS=0`.
   - Never triggers live network downloads or subprocess installs inside pytest
     or CI environments unless explicitly requested with `allow_in_tests=True`.
4. Aggressively Parallelized:
   - Status checks and independent tool installations execute concurrently using
     bounded `ThreadPoolExecutor` pools.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
import gzip
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import logging
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.request
import zipfile

logger = logging.getLogger("terminator.tools")

CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
REPO_ROOT: Path = Path(__file__).resolve().parent.parent
LOCAL_TOOLS_DIR: Path = REPO_ROOT / "tools"
LOCAL_TOOLS_BIN_DIR: Path = LOCAL_TOOLS_DIR / "bin"
LOCAL_BIN_DIR: Path = LOCAL_TOOLS_BIN_DIR
LOCAL_LEGACY_BIN_DIR: Path = REPO_ROOT / "bin"
LOCAL_NPM_PREFIX: Path = LOCAL_TOOLS_DIR / "npm"
LOCAL_CARGO_ROOT: Path = LOCAL_TOOLS_DIR / "cargo"
LOCAL_GO_ROOT: Path = LOCAL_TOOLS_DIR / "go"

GITHUB_API_HEADERS = {
    "User-Agent": "RFCHunt-ToolProvisioner/1.0",
    "Accept": "application/vnd.github+json",
}

CORE_AND_SECURITY_PYTHON_PACKAGES: Tuple[Tuple[str, str], ...] = (
    ("httpx", "httpx>=0.28.1"),
    ("langgraph", "langgraph>=1.0.0"),
    ("requests", "requests>=2.32.0"),
    ("urllib3", "urllib3>=2.0.0"),
    ("typing_extensions", "typing_extensions>=4.12.0"),
    ("pytest", "pytest>=8.0.0"),
    ("yaml", "pyyaml>=6.0.0"),
    ("cryptography", "cryptography>=42.0.0"),
    ("rich", "rich>=13.0.0"),
    ("defusedxml", "defusedxml>=0.7.1"),
    ("bs4", "beautifulsoup4>=4.12.0"),
    ("h2", "h2>=4.1.0"),
    ("blake3", "blake3>=0.4.0"),
    ("pydantic", "pydantic>=2.0.0"),
    ("typer", "typer>=0.12.0"),
    ("openai", "openai>=1.50.0"),
    ("instructor", "instructor>=1.7.0"),
    ("tabulate", "tabulate>=0.9.0"),
)

OPTIONAL_SECURITY_PYTHON_PACKAGES: Tuple[Tuple[str, str], ...] = (
    ("pyelftools", "pyelftools>=0.31"),
    ("playwright", "playwright>=1.45.0"),
    ("hypothesis", "hypothesis>=6.100.0"),
)

GITHUB_RELEASE_TOOLS: Dict[str, Dict[str, str]] = {
    "httpx": {
        "repo": "projectdiscovery/httpx",
        "binary": "httpx",
        "url": "https://github.com/projectdiscovery/httpx",
    },
    "katana": {
        "repo": "projectdiscovery/katana",
        "binary": "katana",
        "url": "https://github.com/projectdiscovery/katana",
    },
    "nuclei": {
        "repo": "projectdiscovery/nuclei",
        "binary": "nuclei",
        "url": "https://github.com/projectdiscovery/nuclei",
    },
    "artex": {
        "repo": "BaaRai/ARTEX",
        "binary": "artex",
        "url": "https://github.com/BaaRai/ARTEX",
    },
    "aiscan": {
        "repo": "haasonsaas/aiscan",
        "binary": "aiscan",
        "url": "https://github.com/haasonsaas/aiscan",
    },
    "trivy": {
        "repo": "aquasecurity/trivy",
        "binary": "trivy",
        "url": "https://github.com/aquasecurity/trivy",
    },
    "trufflehog": {
        "repo": "trufflesecurity/trufflehog",
        "binary": "trufflehog",
        "url": "https://github.com/trufflesecurity/trufflehog",
    },
    "infisical": {
        "repo": "Infisical/cli",
        "binary": "infisical",
        "url": "https://github.com/Infisical/cli",
    },
    "bumblebee": {
        "repo": "perplexityai/bumblebee",
        "binary": "bumblebee",
        "url": "https://github.com/perplexityai/bumblebee",
    },
    # 8 Money-Making Tools (Workstream R5 / M7)
    "interactsh_client": {
        "repo": "projectdiscovery/interactsh",
        "binary": "interactsh-client",
        "url": "https://github.com/projectdiscovery/interactsh",
    },
    "subfinder": {
        "repo": "projectdiscovery/subfinder",
        "binary": "subfinder",
        "url": "https://github.com/projectdiscovery/subfinder",
    },
    "dnsx": {
        "repo": "projectdiscovery/dnsx",
        "binary": "dnsx",
        "url": "https://github.com/projectdiscovery/dnsx",
    },
    "naabu": {
        "repo": "projectdiscovery/naabu",
        "binary": "naabu",
        "url": "https://github.com/projectdiscovery/naabu",
    },
    "alterx": {
        "repo": "projectdiscovery/alterx",
        "binary": "alterx",
        "url": "https://github.com/projectdiscovery/alterx",
    },
    "gau": {
        "repo": "lc/gau",
        "binary": "gau",
        "url": "https://github.com/lc/gau",
    },
    "anew": {
        "repo": "tomnomnom/anew",
        "binary": "anew",
        "url": "https://github.com/tomnomnom/anew",
    },
    "notify": {
        "repo": "projectdiscovery/notify",
        "binary": "notify",
        "url": "https://github.com/projectdiscovery/notify",
    },
    "bbscope": {
        "repo": "sw33tLie/bbscope",
        "binary": "bbscope",
        "url": "https://github.com/sw33tLie/bbscope",
    },
    "ffuf": {
        "repo": "ffuf/ffuf",
        "binary": "ffuf",
        "url": "https://github.com/ffuf/ffuf",
    },
    "kiterunner": {
        "repo": "assetnote/kiterunner",
        "binary": "kr",
        "url": "https://github.com/assetnote/kiterunner",
    },
    "x8": {
        "repo": "Sh1Yo/x8",
        "binary": "x8",
        "url": "https://github.com/Sh1Yo/x8",
    },
    "smap": {
        "repo": "s0md3v/smap",
        "binary": "smap",
        "url": "https://github.com/s0md3v/smap",
    },
    "dalfox": {
        "repo": "hahwul/dalfox",
        "binary": "dalfox",
        "url": "https://github.com/hahwul/dalfox",
    },
}

TOOL_BINARY_STEM_OVERRIDES: Dict[str, str] = {
    "interactsh_client": "interactsh-client",
    "kiterunner": "kr",
}

ZAP_DOCKER_IMAGE: str = "ghcr.io/zaproxy/zaproxy:stable"

GO_INSTALL_TARGETS: Dict[str, str] = {
    "httpx": "github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "katana": "github.com/projectdiscovery/katana/cmd/katana@latest",
    "nuclei": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "bumblebee": "github.com/perplexityai/bumblebee/cmd/bumblebee@latest",
    "interactsh_client": "github.com/projectdiscovery/interactsh/v1/cmd/interactsh-client@latest",
    "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "dnsx": "github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    "naabu": "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
    "alterx": "github.com/projectdiscovery/alterx/cmd/alterx@latest",
    "gau": "github.com/lc/gau/v2/cmd/gau@latest",
    "anew": "github.com/tomnomnom/anew@latest",
    "notify": "github.com/projectdiscovery/notify/cmd/notify@latest",
    "bbscope": "github.com/sw33tLie/bbscope@latest",
    "ffuf": "github.com/ffuf/ffuf/v2@latest",
    "kiterunner": "github.com/assetnote/kiterunner/cmd/kiterunner@latest",
    "smap": "github.com/s0md3v/smap/cmd/smap@latest",
    "dalfox": "github.com/hahwul/dalfox/v2@latest",
}

PROJECTDISCOVERY_DOCKER_IMAGES: Tuple[Tuple[str, str], ...] = (
    ("httpx", "projectdiscovery/httpx:latest"),
    ("katana", "projectdiscovery/katana:latest"),
    ("nuclei", "projectdiscovery/nuclei:latest"),
)

RAPTOR_REPO_URL = "https://github.com/gadievron/raptor.git"
RAPTOR_ARCHIVE_ZIP_URL = "https://github.com/gadievron/raptor/archive/refs/heads/main.zip"
RAPTOR_DOCKER_IMAGE = "danielcuthbert/raptor:latest"
AISCAN_REPO_URL = "https://github.com/haasonsaas/aiscan.git"
AISCAN_LOCAL_SOURCE = Path(r"D:\harfile\aiscan")
CLOUDFLARE_AUDIT_SKILL_REPO_URL = "https://github.com/cloudflare/security-audit-skill.git"
CLOUDFLARE_AUDIT_SKILL_ZIP_URL = "https://github.com/cloudflare/security-audit-skill/archive/refs/heads/main.zip"
BUMBLEBEE_REPO_URL = "https://github.com/perplexityai/bumblebee.git"
BUMBLEBEE_ZIP_URL = "https://github.com/perplexityai/bumblebee/archive/refs/heads/main.zip"
CYBERSTRIKE_AI_REPO_URL = "https://github.com/Sycun/CyberStrikeAI.git"
CYBERSTRIKE_AI_ZIP_URL = "https://github.com/Sycun/CyberStrikeAI/archive/refs/heads/main.zip"
SKILLSPECTOR_REPO_URL = "https://github.com/NVIDIA/SkillSpector.git"
REA_NPM_PACKAGE = "rea-agents"
RAPTOR_DEFAULT_MODEL = "fenkohq/foundation-sec-8b:latest"
ELAN_INIT_PS1_URLS: Tuple[str, ...] = (
    "https://raw.githubusercontent.com/leanprover/elan/master/elan-init.ps1",
    "https://elan.lean-lang.org/elan-init.ps1",
)
ELAN_INIT_WIN_EXE_URLS: Tuple[str, ...] = (
    "https://github.com/leanprover/elan/releases/latest/download/elan-init-x86_64-pc-windows-msvc.zip",
    "https://elan.lean-lang.org/elan-init-x86_64-pc-windows-msvc.zip",
)
ELAN_INIT_SH_URLS: Tuple[str, ...] = (
    "https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh",
    "https://elan.lean-lang.org/elan-init.sh",
)
LEAN4_PINNED_TOOLCHAIN: str = "leanprover/lean4:v4.36.0"
FORMAL_PAPERS_REPO_URL: str = "https://github.com/google-deepmind/formal-papers.git"
SCILEAN_REPO_URL: str = "https://github.com/lecopivo/SciLean.git"
HACL_STAR_REPO_URL: str = "https://github.com/hacl-star/hacl-star.git"
AFP_REPO_URL: str = "https://github.com/isabelle-prover/mirror-afp-devel.git"
AFP_TARBALL_URL: str = "https://www.isa-afp.org/release/afp-current.tar.gz"
DAFNY_GITHUB_REPO: str = "dafny-lang/dafny"
VERUS_GITHUB_REPO: str = "verus-lang/verus"
KANI_DOCKER_IMAGE: str = "rfchunt-kani:latest"
AENEAS_CHARON_DOCKER_IMAGE: str = "rfchunt-aeneas-charon:latest"
ROCQ_MATHCOMP_DOCKER_IMAGE: str = "mathcomp/mathcomp:2.6.0-rocq-prover-9.0"
ROCQ_MATHCOMP_FALLBACK_IMAGES: Tuple[str, ...] = (
    "mathcomp/mathcomp:latest-rocq-prover-9.0",
    "mathcomp/mathcomp:latest-rocq-prover-9.3",
    "mathcomp/mathcomp:latest-coq-8.20",
)
ISABELLE_HOL_DOCKER_IMAGE: str = "makarius/isabelle:latest"
ISABELLE_HOL_FALLBACK_IMAGES: Tuple[str, ...] = (
    "makarius/isabelle:Isabelle2026",
    "makarius/isabelle:Isabelle2025",
    "makarius/isabelle:Isabelle2024",
)
FSTAR_DOCKER_IMAGE: str = "fstarlang/fstar:latest"


@dataclass(frozen=True)
class ToolSpec:
    tool_id: str
    display_name: str
    category: str  # python | binary | repo | docker | npm | ai | corpus
    description: str
    required_for_core: bool = True
    default_in_setup: bool = True


TOOL_CATALOG: Tuple[ToolSpec, ...] = (
    ToolSpec(
        "python_deps",
        "Core & Security Python Packages",
        "python",
        "Runtime, cryptography, AST/HTML/SARIF, and RAPTOR Python libraries",
    ),
    ToolSpec(
        "semgrep",
        "Semgrep SAST Engine",
        "python",
        "Static code pattern analyzer used across RAPTOR and source audits",
    ),
    ToolSpec(
        "cisco_mcp_scanner",
        "Cisco AI Defense MCP Scanner",
        "python",
        "Scans Model Context Protocol servers for tool poisoning, behavioral mismatches, and readiness",
    ),
    ToolSpec(
        "cisco_skill_scanner",
        "Cisco AI Defense Skill Scanner",
        "python",
        "Audits Agent Skills for prompt injection, hidden instructions, and data exfiltration",
    ),
    ToolSpec(
        "aiscan",
        "haasonsaas/aiscan Rust Scanner",
        "binary",
        "Module 18 native AI/LLM risk & credential scanner",
    ),
    ToolSpec(
        "raptor",
        "RAPTOR Framework Repository",
        "repo",
        "Module 15 Autonomous Offensive/Defensive Framework (gadievron/raptor)",
    ),
    ToolSpec(
        "raptor_docker",
        "RAPTOR Docker Engine Image",
        "docker",
        "Containerized RAPTOR engine (danielcuthbert/raptor:latest)",
        required_for_core=False,
    ),
    ToolSpec(
        "httpx",
        "ProjectDiscovery httpx",
        "binary",
        "HTTP probing & technology fingerprinting CLI",
    ),
    ToolSpec(
        "katana",
        "ProjectDiscovery katana",
        "binary",
        "JS-aware web crawler & endpoint discovery CLI",
    ),
    ToolSpec(
        "nuclei",
        "ProjectDiscovery nuclei",
        "binary",
        "Template-driven non-destructive vulnerability scanner CLI",
    ),
    ToolSpec(
        "artex",
        "BaaRai/ARTEX Dual-Graph Binary",
        "binary",
        "Module 17 headless ARTEX server & orchestrator",
        required_for_core=False,
    ),
    ToolSpec(
        "rea_agents",
        "morluto/rea (rea-agents CLI)",
        "npm",
        "Module 21 frontend/Electron/sourcemap bundle surface analyzer",
    ),
    ToolSpec(
        "ollama",
        "Ollama Local AI Runtime",
        "ai",
        "Zero-cost local LLM inference binary & daemon",
    ),
    ToolSpec(
        "ollama_models",
        "Abliterated ModelFusion Trio",
        "ai",
        "Gemma-4-12B-OBLITERATED, Foundation-Sec-8B, and GLM/DeepSeek-R1 arbiter models",
        required_for_core=False,
    ),
    ToolSpec(
        "rfc_cache",
        "Terminator IETF RFC Corpus Cache",
        "corpus",
        "Offline-cached canonical HTTP/TLS/PQC RFC specifications",
    ),
    ToolSpec(
        "trivy",
        "Aqua Security Trivy Scanner",
        "binary",
        "Free Apache-2.0 vulnerability, secret, and IaC/misconfiguration filesystem scanner",
    ),
    ToolSpec(
        "trufflehog",
        "TruffleHog Secret Scanner",
        "binary",
        "Free AGPL-3.0 credential and secret scanner (invoked with --no-verification)",
    ),
    ToolSpec(
        "infisical",
        "Infisical CLI Secret Scanner",
        "binary",
        "Free MIT standalone secret scanner CLI (`infisical scan`)",
    ),
    ToolSpec(
        "skillspector",
        "NVIDIA SkillSpector Skill Auditor",
        "python",
        "Free Apache-2.0 AI agent skill (`SKILL.md`) static security scanner",
        required_for_core=False,
    ),
    ToolSpec(
        "cloudflare_audit_skill",
        "Cloudflare Security Audit Skill",
        "repo",
        "Free MIT security audit skill, report schema, and coverage ledger methodology",
        required_for_core=False,
    ),
    ToolSpec(
        "bumblebee",
        "Perplexity AI Bumblebee Supply-Chain Scanner",
        "binary",
        "Free Apache-2.0 read-only lockfile, MCP config, extension & supply-chain exposure scanner (perplexityai/bumblebee)",
        required_for_core=False,
    ),
    ToolSpec(
        "z3_solver",
        "Z3 SMT Formal Verification Solver",
        "python",
        "Automated SMT solver for RBAC policy, RFC 9112 framing, bounds, SSRF CIDR & lattice proofs",
        required_for_core=False,
    ),
    ToolSpec(
        "lean4",
        "Lean 4 Formal Theorem Prover",
        "binary",
        "Machine-checked theorem prover verifying formal/lean4/*.lean security invariant proofs",
        required_for_core=False,
    ),
    ToolSpec(
        "docker_scanners",
        "ProjectDiscovery Docker Images",
        "docker",
        "Container images for isolated httpx/katana/nuclei execution",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "strix",
        "Strix Autonomous Security Agent (Resource-Gated Docker Opt-In)",
        "docker",
        "usestrix/strix Docker-sandboxed security agent; conditionally enabled only when host has Docker + >=12GB RAM (>=4GB free) + >=4 CPUs + >=10GB free disk",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "cyberstrike_ai",
        "Sycun/CyberStrikeAI Security Assessment Workbench",
        "repo",
        "Open-source Apache-2.0 Go/React security assessment workbench (Sycun/CyberStrikeAI) under tools/cyberstrike-ai/ with optional Go build into tools/bin/cyberstrike (read-only API ingestion & config/recipe audit; C2/webshell blocked)",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "android_studio_sdk",
        "Android Studio & Android SDK Toolchain (ADB + Bundled JBR Java 21)",
        "binary",
        "Auto-discovers installed Android Studio (bundled JBR Java 21) and Android SDK (adb, apkanalyzer, apksigner, sdkmanager), or provisions portable platform-tools into tools/android/",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "jadx",
        "JADX Android DEX-to-Java Decompiler",
        "binary",
        "Portable skylot/jadx v1.5.3 decompiler under tools/jadx/ used by Droid-LLM-Hunter",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "apktool",
        "Apktool Android Resource & Smali Disassembler",
        "binary",
        "Portable Apktool v2.12.1 under tools/apktool/ used by Droid-LLM-Hunter",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "droid_llm_hunter",
        "Droid-LLM-Hunter Android APK Security Scanner",
        "repo",
        "Conditional hybrid SAST + LLM Android APK analyzer (roomkangali/droid-llm-hunter) under tools/droid-llm-hunter/",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "openpipe_art",
        "OpenPipe ART GRPO Agent Reinforcement Trainer",
        "python",
        "Isolated uv Python 3.12 venv under tools/openpipe-art-venv/ for OpenPipe ART GRPO training (preserves global mcp==1.29.0)",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "formal_papers",
        "Google DeepMind Formal Papers & PaperLib",
        "repo",
        "Full google-deepmind/formal-papers (Lean v4.36.0 PaperLib, Meta gates & prebuilt .olean cache via lake_cache_fast_get.py)",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "scilean",
        "SciLean Lean 4 Scientific Computing Library",
        "repo",
        "Lean 4 scientific computing, tensor, and automatic differentiation library under tools/scilean/",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "dafny",
        "Dafny Verification-Aware Language",
        "binary",
        "Native Dafny SMT/Boogie verifier under tools/dafny/ or tools/dotnet/",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "verus",
        "Verus Rust SMT Verifier",
        "binary",
        "Native Verus linear-ghost-type Rust SMT verifier under tools/verus/",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "kani",
        "Kani Rust Bounded Model Checker",
        "docker",
        "Kani Rust bounded model checker — native cargo-kani or rfchunt-kani:latest Docker image from docker/Dockerfile.kani",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "aeneas_charon",
        "Aeneas & Charon Rust-to-Lean 4 Verifier",
        "docker",
        "Charon MIR->LLBC + Aeneas LLBC->Lean 4 translator — native charon/aeneas or rfchunt-aeneas-charon:latest Docker image",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "rocq_mathcomp",
        "Rocq / Coq + MathComp Theorem Prover",
        "docker",
        "Rocq/Coq + MathComp + Opam/Dune — native rocq/coqc+dune or mathcomp/mathcomp Docker image",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "isabelle_hol",
        "Isabelle/HOL + Archive of Formal Proofs (AFP)",
        "docker",
        "Isabelle/HOL + AFP + isabelle build — native isabelle or makarius/isabelle Docker image + tools/afp/",
        required_for_core=False,
        default_in_setup=False,
    ),
    ToolSpec(
        "fstar_hacl",
        "F* + Z3 + HACL* / Low* Crypto Verifier",
        "docker",
        "F* + Z3 + HACL* + Low* — native fstar.exe or fstarlang/fstar Docker image + tools/hacl-star/",
        required_for_core=False,
        default_in_setup=False,
    ),
    # 8 Money-Making Tools (Workstream R5 / M7)
    ToolSpec(
        "owasp_zap",
        "OWASP ZAP Interactive Web/API Proxy & python-owasp-zap-v2.4",
        "binary",
        "Free OWASP ZAP CLI/JAR/Daemon proxy + python-owasp-zap-v2.4 (zapv2) + ghcr.io/zaproxy/zaproxy:stable Docker fallback",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "interactsh_client",
        "ProjectDiscovery interactsh-client OOB Callback Client",
        "binary",
        "Out-of-Band DNS/HTTP interaction client (`interactsh-client`) for authorized blind SSRF/XXE/webhook proof",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "subfinder",
        "ProjectDiscovery subfinder",
        "binary",
        "Fast passive subdomain enumeration CLI",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "dnsx",
        "ProjectDiscovery dnsx",
        "binary",
        "Fast multi-purpose DNS resolution & CNAME verification toolkit",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "naabu",
        "ProjectDiscovery naabu",
        "binary",
        "Fast port discovery CLI (connect-scan / passive mode on Windows)",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "alterx",
        "ProjectDiscovery alterx",
        "binary",
        "Customizable subdomain permutation & wordlist generator",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "gau",
        "lc/gau (GetAllUrls) Historical URL Collector",
        "binary",
        "Fetches known URLs from AlienVault OTX, Wayback Machine, and Common Crawl",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "anew",
        "tomnomnom/anew Delta Line Appender",
        "binary",
        "Appends only net-new lines for delta-only recon pipelines",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "notify",
        "ProjectDiscovery notify",
        "binary",
        "Streaming alert dispatcher for net-new recon findings",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "bbscope",
        "sw33tLie/bbscope Bug Bounty Scope Collector",
        "binary",
        "HackerOne/Bugcrowd/Intigriti program scope extractor CLI",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "ffuf",
        "ffuf/ffuf Fast Web & API Fuzzer",
        "binary",
        "High-speed authorized HTTP route & parameter fuzzer",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "kiterunner",
        "Assetnote Kiterunner (kr) API Endpoint Fuzzer",
        "binary",
        "Contextual API route discovery CLI (`kr`) paired with tools/wordlists/",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "x8",
        "Sh1Yo/x8 Hidden Parameter Discovery Suite",
        "binary",
        "Fast hidden HTTP query/header/body parameter discovery binary",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "arjun",
        "s0md3v/Arjun HTTP Parameter Discovery",
        "python",
        "Pin-safe Python HTTP parameter discovery suite",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "h2_single_packet",
        "HTTP/2 Single-Packet Race & Concurrency Engine",
        "python",
        "Built-in Python h2 / engine/h2_framing.py synchronized last-byte concurrency tester",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "frida_tools",
        "Frida Mobile Runtime Instrumentation (Isolated Venv)",
        "python",
        "frida-tools inside isolated tools/mobile-frida-venv/ (preserves Python 3.14 & mcp==1.30.0)",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "objection",
        "SensePost Objection Mobile Runtime Explorer (Isolated Venv)",
        "python",
        "objection inside isolated tools/mobile-frida-venv/ paired with USB-only ADB guard",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "smap",
        "s0md3v/smap Shodan-Backed Passive Port & Service Mapper",
        "binary",
        "Passive origin-IP & exposed service enumeration via Shodan InternetDB",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "dalfox",
        "hahwul/dalfox Parameter & DOM XSS Analyzer",
        "binary",
        "DOM/reflected XSS verification CLI paired with Playwright postMessage verifier",
        required_for_core=False,
        default_in_setup=True,
    ),
    ToolSpec(
        "playwright_dom",
        "Playwright Headless DOM-XSS / postMessage / CSPT Verifier",
        "python",
        "Headless browser canary verifier for postMessage listeners, CSPT, and DOM sinks",
        required_for_core=False,
        default_in_setup=True,
    ),
)

MONEY_TOOLKIT_LIGHT_TOOL_IDS: Tuple[str, ...] = (
    "interactsh_client",
    "subfinder",
    "dnsx",
    "naabu",
    "alterx",
    "gau",
    "anew",
    "notify",
    "bbscope",
    "ffuf",
    "kiterunner",
    "x8",
    "arjun",
    "h2_single_packet",
    "smap",
    "dalfox",
)

MONEY_TOOLKIT_HEAVY_TOOL_IDS: Tuple[str, ...] = (
    "owasp_zap",
    "frida_tools",
    "objection",
    "playwright_dom",
)

MONEY_TOOLKIT_TOOL_IDS: Tuple[str, ...] = MONEY_TOOLKIT_LIGHT_TOOL_IDS + MONEY_TOOLKIT_HEAVY_TOOL_IDS

FORMAL_VERIFICATION_TOOL_IDS: Tuple[str, ...] = (
    "z3_solver",
    "lean4",
    "formal_papers",
    "scilean",
    "dafny",
    "verus",
    "kani",
    "aeneas_charon",
    "rocq_mathcomp",
    "isabelle_hol",
    "fstar_hacl",
)

ALL_TOOL_IDS: Tuple[str, ...] = tuple(spec.tool_id for spec in TOOL_CATALOG)
ENSEMBLE_FREE_TOOL_IDS: Tuple[str, ...] = (
    "python_deps",
    "semgrep",
    "cisco_mcp_scanner",
    "cisco_skill_scanner",
    "aiscan",
    "raptor",
    "trivy",
    "trufflehog",
    "infisical",
    "bumblebee",
    "z3_solver",
    "lean4",
    "skillspector",
    "cloudflare_audit_skill",
    "cyberstrike_ai",
    "httpx",
    "katana",
    "nuclei",
    "artex",
    "rfc_cache",
)


@dataclass
class ToolStatus:
    tool_id: str
    display_name: str
    category: str
    installed: bool
    path_or_source: Optional[str] = None
    version: Optional[str] = None
    method: str = "missing"
    detail: str = ""
    installed_now: bool = False
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _creation_flags() -> int:
    return CREATE_NO_WINDOW if (sys.platform == "win32" or os.name == "nt") else 0


def _run_quiet_subprocess(
    argv: Sequence[str],
    *,
    timeout: Optional[int] = None,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess:
    """Executes an argv list with shell=False, hidden window on Windows, and closed stdin."""
    from engine.host_containment import get_silent_subprocess_kwargs

    silent_kw = get_silent_subprocess_kwargs(
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return subprocess.run([str(a) for a in argv], **silent_kw)


def register_process_bin_dir(bin_dir: Path) -> None:
    """Prepends a binary directory to process-scoped PATH only (never mutates registry/setx)."""
    if not bin_dir:
        return
    resolved = str(bin_dir.resolve()) if bin_dir.exists() else str(bin_dir)
    current = os.environ.get("PATH", "")
    parts = [p for p in current.split(os.pathsep) if p] if current else []
    norm_cmp = os.path.normcase(os.path.normpath(resolved))
    existing_norm = {os.path.normcase(os.path.normpath(p)) for p in parts}
    if norm_cmp not in existing_norm:
        os.environ["PATH"] = f"{resolved}{os.pathsep}{current}" if current else resolved


def resolve_default_raptor_root(repo_root: Optional[Path] = None) -> Path:
    """Returns cross-platform default location for the cloned RAPTOR framework."""
    env_override = os.environ.get("RFCHUNT_RAPTOR_ROOT", "").strip()
    if env_override:
        return Path(env_override)
    base = repo_root or REPO_ROOT
    if os.name == "nt":
        win_default = Path(r"D:\docker\raptor")
        if (win_default / "raptor.py").is_file() or Path("D:\\").exists():
            return win_default
    return base / "tools" / "raptor"


def is_automated_or_offline_env(*, allow_in_tests: bool = False) -> bool:
    """Returns True when offline mode or test/CI guards forbid background network/tool installs."""
    if os.environ.get("RFCHUNT_OFFLINE") == "1":
        return True
    if os.environ.get("RFCHUNT_AUTO_INSTALL_TOOLS") == "0":
        return True
    if not allow_in_tests and (
        "PYTEST_CURRENT_TEST" in os.environ
        or "pytest" in sys.modules
        or bool(os.environ.get("CI"))
        or bool(os.environ.get("GITHUB_ACTIONS"))
    ):
        return True
    return False


def _detect_os_arch_tokens() -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    if os.name == "nt" or sys.platform == "win32":
        # Avoid platform.system()/machine() on Windows Python 3.14 where _wmi queries can stall.
        sys_name = "windows"
        machine = (
            os.environ.get("PROCESSOR_ARCHITEW6432")
            or os.environ.get("PROCESSOR_ARCHITECTURE")
            or "amd64"
        ).strip().lower()
    else:
        sys_name = platform.system().lower()
        machine = platform.machine().lower()
    if sys_name.startswith("win"):
        os_tokens = ("windows", "win64", "win32", "win", "windown")
    elif sys_name == "darwin":
        os_tokens = ("darwin", "macos", "osx")
    else:
        os_tokens = ("linux",)

    if machine in ("x86_64", "amd64", "x64"):
        arch_tokens = ("amd64", "x86_64", "x64", "64bit")
    elif machine in ("aarch64", "arm64"):
        arch_tokens = ("arm64", "aarch64")
    elif machine in ("i386", "i686", "x86"):
        arch_tokens = ("386", "x86", "32bit")
    else:
        arch_tokens = (machine, "amd64", "64bit")
    return os_tokens, arch_tokens


def _select_release_asset(
    assets: List[Dict[str, Any]],
    *,
    preferred_exts: Optional[Tuple[str, ...]] = None,
) -> Optional[Dict[str, Any]]:
    """Selects the GitHub release asset matching host OS and CPU architecture via whole tokens."""
    os_tokens, arch_tokens = _detect_os_arch_tokens()
    if preferred_exts is None:
        preferred_exts = (
            (".zip", ".tar.gz", ".tgz", ".gz", ".exe")
            if os_tokens[0] == "windows"
            else (".zip", ".tar.gz", ".tgz", ".gz")
        )

    def _pick(
        require_arch: bool,
        *,
        allowed_arch_tokens: Tuple[str, ...] = arch_tokens,
    ) -> Optional[Dict[str, Any]]:
        local_conflicting = (
            {"386", "x86", "32bit", "arm64", "aarch64", "armv7", "armv6", "s390x", "ppc64le"}
            - set(allowed_arch_tokens)
        )
        best: Optional[Tuple[int, Dict[str, Any]]] = None
        for asset in assets:
            name = str(asset.get("name") or "")
            low = name.lower()
            if any(
                skip in low
                for skip in (
                    "checksum", "sha256", ".sig", ".pem", ".cdx.json", ".sbom",
                    ".msi", ".deb", ".rpm", ".apk", ".dmg", ".pkg", ".asc",
                    "installer", "setup",
                )
            ):
                continue
            if not any(low.endswith(ext) for ext in preferred_exts):
                continue
            parts = set(re.split(r"[-_.]", low)) | set(re.split(r"[-.]", low))
            if "x86_64" in low:
                parts.add("x86_64")
            if not parts.intersection(os_tokens):
                continue
            has_arch = bool(parts.intersection(allowed_arch_tokens)) or (
                "win64" in parts and "amd64" in allowed_arch_tokens
            )
            if require_arch and not has_arch:
                continue
            if not require_arch and parts.intersection(local_conflicting):
                continue
            score = 10
            if low.endswith(".zip") and os_tokens[0] == "windows":
                score += 5
            elif low.endswith((".tar.gz", ".tgz")):
                score += 3 if os_tokens[0] != "windows" else 2
            elif low.endswith(".gz"):
                score += 1
            if os_tokens[0] in parts:
                score += 4
            if allowed_arch_tokens and allowed_arch_tokens[0] in parts:
                score += 2
            if best is None or score > best[0]:
                best = (score, asset)
        return best[1] if best else None

    picked = _pick(require_arch=True) or _pick(require_arch=False)
    if picked is None and os_tokens[0] == "windows" and arch_tokens[0] == "amd64":
        # Windows x64 hosts run 32-bit x86 binaries natively via WoW64 (e.g. Sh1Yo/x8 `x86-windown-x8.zip`)
        picked = _pick(require_arch=True, allowed_arch_tokens=("x86", "386", "32bit"))
    return picked


def _is_python_httpx_binary(candidate: Path) -> bool:
    """Detects Python's `httpx[cli]` wrapper so it never shadows ProjectDiscovery `httpx`."""
    try:
        if not candidate.is_file():
            return False
        size = candidate.stat().st_size
        if size <= 0 or size > 2 * 1024 * 1024:
            return False
        with candidate.open("rb") as fh:
            if size <= 16384:
                chunk = fh.read(size)
            else:
                head = fh.read(256)
                if not head.startswith(b"MZ"):
                    return False
                fh.seek(max(0, size - 8192))
                chunk = fh.read(8192)
        low = chunk.lower()
        return bool(
            b"#!" in low
            and b"python" in low
            and (
                b"from httpx import main" in low
                or b"from httpx._main import main" in low
                or b"load_entry_point('httpx'" in low
                or b'load_entry_point("httpx"' in low
                or (b"__main__.py" in low and b"httpx" in low and b"sys.exit" in low)
            )
        )
    except OSError:
        return False


def _validate_archive_member_name(name: str) -> bool:
    """Rejects zip-slip path traversal or unsafe device/drive archive paths."""
    if not name or name.startswith(("/", "\\")) or ":" in name or "\x00" in name:
        return False
    norm = name.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    return not any(p == ".." for p in parts)


def _verify_sha256_against_manifest(
    payload: bytes,
    asset_name: str,
    checksum_text: str,
) -> Tuple[bool, str]:
    """Verifies `payload` against a release checksums file when the asset filename appears."""
    digest = hashlib.sha256(payload).hexdigest().lower()
    target_l = asset_name.lower()
    for line in checksum_text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        tokens = clean.replace("*", " ").split()
        if len(tokens) >= 2 and Path(tokens[-1]).name.lower() == target_l:
            expected = tokens[0].strip().lower()
            if expected == digest:
                return True, f"sha256 verified ({digest[:12]}...)"
            return False, f"SHA256 mismatch for {asset_name}: expected {expected}, got {digest}"
    return True, f"sha256={digest[:12]}... (asset not listed in manifest)"


def _extract_single_binary_from_archive(
    archive_bytes: bytes,
    archive_name: str,
    binary_stem: str,
    dest_dir: Path,
) -> Path:
    """Safely extracts `binary_stem(.exe)` from `.zip`, `.tar.gz`, `.tgz`, or `.gz` bytes into `dest_dir`."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    stem_l = binary_stem.lower()
    target_names = (
        {f"{stem_l}.exe", stem_l}
        if os.name == "nt"
        else {stem_l}
    )
    alt_stems = {stem_l}
    if stem_l == "kr":
        alt_stems.add("kiterunner")
    out_name = f"{binary_stem}.exe" if os.name == "nt" else binary_stem
    dest_path = dest_dir / out_name

    def _matches_fuzzy(leaf: str) -> bool:
        if any(leaf.endswith(ext) for ext in (".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".sha256", ".sig")):
            return False
        base = leaf[:-4] if leaf.endswith(".exe") else leaf
        if base in alt_stems:
            return True
        if os.name == "nt" and not leaf.endswith(".exe"):
            return False
        return any(base.startswith(f"{s}-") or base.startswith(f"{s}_") or base.endswith(f"-{s}") for s in alt_stems)

    low = archive_name.lower()
    if low.endswith(".zip"):
        fallback_entry: Optional[str] = None
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if not _validate_archive_member_name(info.filename):
                    raise ValueError(f"Unsafe archive path rejected: {info.filename!r}")
                leaf = Path(info.filename).name.lower()
                if leaf in target_names:
                    dest_path.write_bytes(zf.read(info.filename))
                    if os.name != "nt":
                        dest_path.chmod(dest_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                    return dest_path
                if fallback_entry is None and _matches_fuzzy(leaf):
                    fallback_entry = info.filename
            if fallback_entry is not None:
                dest_path.write_bytes(zf.read(fallback_entry))
                if os.name != "nt":
                    dest_path.chmod(dest_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                return dest_path
        raise FileNotFoundError(f"Binary {binary_stem!r} not found inside zip archive {archive_name!r}")

    if low.endswith((".tar.gz", ".tgz")):
        fallback_bytes: Optional[bytes] = None
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                if not _validate_archive_member_name(member.name):
                    raise ValueError(f"Unsafe archive path rejected: {member.name!r}")
                leaf = Path(member.name).name.lower()
                if leaf in target_names:
                    fobj = tf.extractfile(member)
                    if fobj is None:
                        continue
                    dest_path.write_bytes(fobj.read())
                    if os.name != "nt":
                        dest_path.chmod(dest_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                    return dest_path
                if fallback_bytes is None and _matches_fuzzy(leaf):
                    fobj = tf.extractfile(member)
                    if fobj is not None:
                        fallback_bytes = fobj.read()
        if fallback_bytes is not None:
            dest_path.write_bytes(fallback_bytes)
            if os.name != "nt":
                dest_path.chmod(dest_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            return dest_path
        raise FileNotFoundError(f"Binary {binary_stem!r} not found inside tar archive {archive_name!r}")

    if low.endswith(".gz"):
        raw_bin = gzip.decompress(archive_bytes)
        dest_path.write_bytes(raw_bin)
        if os.name != "nt":
            dest_path.chmod(dest_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return dest_path

    if low.endswith(".exe") and os.name == "nt":
        if not archive_bytes:
            raise ValueError(f"Empty executable download: {archive_name!r}")
        dest_path.write_bytes(archive_bytes)
        return dest_path

    raise ValueError(f"Unsupported archive format: {archive_name!r}")


class ToolProvisioner:
    """
    Centralized runtime/setup inspector and installer for all external binaries,
    repositories, Docker images, npm packages, Python libraries, and Ollama models
    required by RFCHunt.
    """

    _process_lock = threading.RLock()
    _mobile_venv_lock = threading.Lock()
    _cisco_venv_lock = threading.Lock()
    _uv_bootstrap_lock = threading.Lock()
    _attempted_installs: Dict[Tuple[str, str], ToolStatus] = {}

    def __init__(
        self,
        *,
        repo_root: Optional[Path] = None,
        raptor_root: Optional[Path] = None,
        bin_dir: Optional[Path] = None,
        on_trace: Optional[Callable[[str], None]] = None,
        allow_in_tests: bool = False,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.tools_dir = self.repo_root / "tools"
        self.bin_dir = Path(bin_dir) if bin_dir else (self.tools_dir / "bin")
        self.legacy_bin_dir = self.repo_root / "bin"
        self.npm_prefix = self.tools_dir / "npm"
        self.cargo_root = self.tools_dir / "cargo"
        self.go_root = self.tools_dir / "go"
        self.raptor_root = Path(raptor_root) if raptor_root else resolve_default_raptor_root(self.repo_root)
        self.cloudflare_skill_root = self.tools_dir / "cloudflare-security-audit-skill"
        self.bumblebee_root = self.tools_dir / "bumblebee"
        self.cyberstrike_ai_root = self.tools_dir / "cyberstrike-ai"
        self.formal_papers_root = self.tools_dir / "formal-papers"
        self.scilean_root = self.tools_dir / "scilean"
        self.dafny_dir = self.tools_dir / "dafny"
        self.dotnet_tools_dir = self.tools_dir / "dotnet"
        self.verus_dir = self.tools_dir / "verus"
        self.afp_root = self.tools_dir / "afp"
        self.hacl_star_root = self.tools_dir / "hacl-star"
        self.wordlists_dir = self.tools_dir / "wordlists"
        self.cisco_venv_dir = self.tools_dir / "cisco-scanner-venv"
        self.mobile_frida_venv = self.tools_dir / "mobile-frida-venv"
        self.on_trace = on_trace
        self.allow_in_tests = bool(allow_in_tests)

        # Register existing local tool dirs into process-scoped PATH if they exist
        # (legacy_bin_dir registered before bin_dir so tools/bin ends up first in PATH)
        py_bin_dir = Path(sys.executable).resolve().parent
        py_scripts_dir = py_bin_dir / ("Scripts" if os.name == "nt" else "bin")
        elan_home_env = os.environ.get("ELAN_HOME", "").strip()
        elan_bin_dir = (Path(elan_home_env) / "bin") if elan_home_env else (Path.home() / ".elan" / "bin")
        cisco_venv_bin = self.cisco_venv_dir / ("Scripts" if os.name == "nt" else "bin")
        frida_venv_bin = self.mobile_frida_venv / ("Scripts" if os.name == "nt" else "bin")
        for existing_dir in (
            py_scripts_dir,
            py_bin_dir,
            elan_bin_dir,
            Path.home() / ".elan" / "bin",
            self.tools_dir / "codeql",
            self.dafny_dir,
            self.dotnet_tools_dir,
            self.verus_dir,
            cisco_venv_bin,
            frida_venv_bin,
            self.cargo_root / "bin",
            Path.home() / ".cargo" / "bin",
            self.go_root / "bin",
            Path.home() / "go" / "bin",
            Path.home() / ".pdtm" / "go" / "bin",
            self.npm_prefix / "node_modules" / ".bin",
            self.legacy_bin_dir,
            self.bin_dir,
        ):
            if existing_dir.is_dir():
                register_process_bin_dir(existing_dir)

    def _trace(self, msg: str) -> None:
        if self.on_trace is not None:
            try:
                self.on_trace(msg)
            except Exception:
                pass
        logger.info(msg)

    def is_offline_or_blocked(self) -> bool:
        return is_automated_or_offline_env(allow_in_tests=self.allow_in_tests)

    def migrate_legacy_binaries_to_tools(self, *, overwrite: bool = False) -> Dict[str, Any]:
        """
        Idempotently copies binaries from legacy `bin/` into unified `tools/bin/`
        without deleting `bin/` so all callers stay backward compatible.
        """
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        migrated: List[str] = []
        skipped: List[str] = []
        if self.legacy_bin_dir.is_dir():
            for src in sorted(self.legacy_bin_dir.iterdir()):
                if not src.is_file():
                    continue
                dst = self.bin_dir / src.name
                if dst.exists() and not overwrite:
                    skipped.append(src.name)
                    continue
                shutil.copy2(src, dst)
                migrated.append(src.name)
        if self.bin_dir.is_dir():
            register_process_bin_dir(self.bin_dir)
        return {
            "tools_bin_dir": str(self.bin_dir),
            "legacy_bin_dir": str(self.legacy_bin_dir),
            "migrated": migrated,
            "skipped": skipped,
        }

    # ------------------------------------------------------------------
    # Binary / Tool Discovery Helpers (Pure Inspection)
    # ------------------------------------------------------------------

    def find_binary(self, tool_stem: str) -> Optional[Path]:
        """Searches tools/bin/ first, legacy bin/ second, Python Scripts/, tools/codeql, mobile-frida-venv, cargo/go dirs, D:\\tools, and process PATH."""
        resolved_stem = TOOL_BINARY_STEM_OVERRIDES.get(tool_stem, tool_stem)
        exe_names = (f"{resolved_stem}.exe", resolved_stem) if os.name == "nt" else (resolved_stem,)
        py_bin_dir = Path(sys.executable).resolve().parent
        cisco_venv_bin = self.cisco_venv_dir / ("Scripts" if os.name == "nt" else "bin")
        frida_venv_bin = self.mobile_frida_venv / ("Scripts" if os.name == "nt" else "bin")
        search_dirs: List[Path] = [
            self.bin_dir,
            self.legacy_bin_dir,
            cisco_venv_bin,
            frida_venv_bin,
            py_bin_dir / ("Scripts" if os.name == "nt" else "bin"),
            py_bin_dir,
            self.tools_dir / "codeql",
            self.dafny_dir,
            self.dotnet_tools_dir,
            self.verus_dir,
            self.cargo_root / "bin",
            Path.home() / ".cargo" / "bin",
            self.go_root / "bin",
            Path.home() / "go" / "bin",
            Path.home() / ".pdtm" / "go" / "bin",
            self.npm_prefix / "node_modules" / ".bin",
        ]
        if os.name == "nt":
            search_dirs.append(Path(r"D:\tools"))

        path_env = os.environ.get("PATH", "")
        for entry in path_env.split(os.pathsep):
            clean = entry.strip().strip('"')
            if clean:
                search_dirs.append(Path(clean))

        seen_dirs: set[str] = set()
        for directory in search_dirs:
            norm = os.path.normcase(os.path.normpath(str(directory)))
            if norm in seen_dirs:
                continue
            seen_dirs.add(norm)
            if not directory.is_dir():
                continue
            for name in exe_names:
                cand = directory / name
                try:
                    if not cand.is_file():
                        continue
                    if os.name != "nt" and not os.access(cand, os.X_OK):
                        continue
                    if tool_stem == "httpx" and _is_python_httpx_binary(cand):
                        continue
                    return cand.resolve()
                except OSError:
                    continue
        return None

    def find_rea_entrypoint(self) -> Optional[Dict[str, Any]]:
        """Resolves native `rea-agents` binary OR safe repo-managed `node` + `rea.mjs` entrypoint."""
        for bin_name in ("rea-agents", "rea"):
            found = shutil.which(bin_name)
            if found:
                p = Path(found)
                is_shim = p.suffix.lower() in (".cmd", ".bat", ".ps1", ".sh")
                if not is_shim and p.is_file():
                    return {
                        "installed": True,
                        "binary_path": str(p),
                        "binary_name": p.name,
                        "mode": "native",
                        "is_script_shim": False,
                    }

        mjs_path = self.npm_prefix / "node_modules" / "rea-agents" / "scripts" / "rea.mjs"
        if mjs_path.is_file():
            posix_bin = self.npm_prefix / "node_modules" / ".bin" / "rea-agents"
            if os.name != "nt" and posix_bin.is_file() and os.access(posix_bin, os.X_OK):
                return {
                    "installed": True,
                    "binary_path": str(posix_bin.resolve()),
                    "binary_name": posix_bin.name,
                    "mode": "native",
                    "is_script_shim": False,
                }
            node_bin = shutil.which("node")
            if node_bin and Path(node_bin).is_file():
                return {
                    "installed": True,
                    "binary_path": str(Path(node_bin).resolve()),
                    "script_path": str(mjs_path.resolve()),
                    "binary_name": f"{Path(node_bin).name} rea.mjs",
                    "mode": "node_mjs",
                    "is_script_shim": False,
                }
        return None

    @staticmethod
    def _docker_available() -> Optional[str]:
        found = shutil.which("docker")
        if found:
            return found
        try:
            from engine.docker_wsl_doctor import find_docker_binary

            return find_docker_binary()
        except Exception:
            return None

    def _docker_image_id(self, image_ref: str) -> Optional[str]:
        docker_bin = self._docker_available()
        if not docker_bin:
            return None
        try:
            proc = _run_quiet_subprocess(
                [docker_bin, "image", "inspect", image_ref, "--format", "{{.Id}}"],
                timeout=None,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip().splitlines()[0]
        except Exception:
            pass
        return None

    def _docker_daemon_responsive(self) -> bool:
        docker_bin = self._docker_available()
        if not docker_bin:
            return False
        try:
            proc = _run_quiet_subprocess([docker_bin, "info"], timeout=None)
            return proc.returncode == 0
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Status Checks
    # ------------------------------------------------------------------

    def check_tool_status(self, tool_id: str, *, allow_probes: bool = False) -> ToolStatus:
        """Checks current local installation status for a single tool without installing."""
        spec_map = {s.tool_id: s for s in TOOL_CATALOG}
        spec = spec_map.get(tool_id)
        if spec is None:
            return ToolStatus(
                tool_id=tool_id,
                display_name=tool_id,
                category="unknown",
                installed=False,
                method="unknown",
                error=f"Unknown tool_id '{tool_id}'",
            )

        if tool_id == "python_deps":
            missing = [
                pip_spec
                for mod_name, pip_spec in CORE_AND_SECURITY_PYTHON_PACKAGES
                if importlib.util.find_spec(mod_name) is None
            ]
            installed = len(missing) == 0
            return ToolStatus(
                tool_id="python_deps",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=sys.executable,
                method="pip" if installed else "missing",
                detail=(
                    f"{len(CORE_AND_SECURITY_PYTHON_PACKAGES)} core/security packages ready"
                    if installed
                    else f"Missing {len(missing)}: {', '.join(missing[:6])}"
                ),
            )

        if tool_id == "semgrep":
            from engine.standalone_runtime import resolve_python_script_executable

            has_pkg = importlib.util.find_spec("semgrep") is not None
            bin_found = self.find_binary("semgrep") or resolve_python_script_executable("semgrep", repo_root=self.repo_root)
            bin_path = str(bin_found) if bin_found else None
            installed = bool(has_pkg or bin_path)
            ver = None
            if has_pkg:
                try:
                    ver = importlib.metadata.version("semgrep")
                except Exception:
                    pass
            return ToolStatus(
                tool_id="semgrep",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=bin_path or (sys.executable if has_pkg else None),
                version=ver,
                method="binary" if bin_path else ("pip" if installed else "missing"),
                detail="Semgrep SAST ready" if installed else "Semgrep not installed",
            )

        if tool_id in ("aiscan", "httpx", "katana", "nuclei", "artex", "trivy", "trufflehog", "infisical"):
            bin_path = self.find_binary(tool_id)
            return ToolStatus(
                tool_id=tool_id,
                display_name=spec.display_name,
                category=spec.category,
                installed=bin_path is not None,
                path_or_source=str(bin_path) if bin_path else None,
                method="binary" if bin_path else "missing",
                detail=f"Found binary at {bin_path}" if bin_path else f"{tool_id} binary not found",
            )

        if tool_id in (
            "interactsh_client",
            "subfinder",
            "dnsx",
            "naabu",
            "alterx",
            "gau",
            "anew",
            "notify",
            "bbscope",
            "ffuf",
            "kiterunner",
            "x8",
            "smap",
            "dalfox",
        ):
            stem = TOOL_BINARY_STEM_OVERRIDES.get(tool_id, tool_id)
            bin_path = self.find_binary(stem)
            if bin_path is None and tool_id == "gau":
                bin_path = self.find_binary("waybackurls")
            if bin_path is None and tool_id == "kiterunner":
                bin_path = self.find_binary("kiterunner")
            wordlists_ready = (self.wordlists_dir / "api_routes.txt").is_file()
            wl_note = f"; wordlists={'ok' if wordlists_ready else 'none'}" if tool_id in ("ffuf", "kiterunner", "x8") else ""
            return ToolStatus(
                tool_id=tool_id,
                display_name=spec.display_name,
                category=spec.category,
                installed=bin_path is not None,
                path_or_source=str(bin_path) if bin_path else None,
                method="binary" if bin_path else "missing",
                detail=(
                    f"Found {stem} at {bin_path}{wl_note}"
                    if bin_path
                    else f"{stem} binary not found (install into bin/ via ensure_money_toolkit{wl_note})"
                ),
            )

        if tool_id == "owasp_zap":
            zap_info = self._discover_zap_installation()
            has_zapv2 = importlib.util.find_spec("zapv2") is not None
            docker_img = self._docker_image_id(ZAP_DOCKER_IMAGE) if allow_probes else None
            native_ok = bool(zap_info.get("found"))
            installed = bool(native_ok or docker_img or has_zapv2)
            path_src = (
                zap_info.get("jar_path")
                or zap_info.get("cli_path")
                or (ZAP_DOCKER_IMAGE if docker_img else None)
                or (sys.executable if has_zapv2 else None)
            )
            method = (
                str(zap_info.get("mode") or "native_zap")
                if native_ok
                else ("docker" if docker_img else ("zapv2_only" if has_zapv2 else "missing"))
            )
            detail_parts = [
                f"native_zap={'ok' if native_ok else 'missing'}",
                f"zapv2={'ok' if has_zapv2 else 'missing'}",
                f"docker={'ok' if docker_img else 'unchecked/missing'}",
            ]
            if zap_info.get("zap_home"):
                detail_parts.append(f"zap_home={zap_info['zap_home']}")
            return ToolStatus(
                tool_id="owasp_zap",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(path_src) if path_src else None,
                method=method,
                detail=", ".join(detail_parts),
            )

        if tool_id == "arjun":
            has_pkg = importlib.util.find_spec("arjun") is not None
            bin_path = self.find_binary("arjun")
            installed = bool(has_pkg or bin_path)
            return ToolStatus(
                tool_id="arjun",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(bin_path) if bin_path else (sys.executable if has_pkg else None),
                method="binary" if bin_path else ("pip" if has_pkg else "python_fallback"),
                detail="Arjun parameter discovery ready" if installed else "arjun not installed (pure-Python fallback active)",
            )

        if tool_id == "h2_single_packet":
            has_h2 = importlib.util.find_spec("h2") is not None
            has_framing = (self.repo_root / "engine" / "h2_framing.py").is_file() or (
                importlib.util.find_spec("engine.h2_framing") is not None
            )
            installed = bool(has_h2 and has_framing)
            ver = None
            if has_h2:
                try:
                    ver = importlib.metadata.version("h2")
                except Exception:
                    ver = "installed"
            return ToolStatus(
                tool_id="h2_single_packet",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(self.repo_root / "engine" / "h2_framing.py") if has_framing else None,
                version=ver,
                method="builtin_h2" if installed else "missing",
                detail="Built-in h2 + engine/h2_framing.py single-packet race engine ready" if installed else "h2 package missing",
            )

        if tool_id in ("frida_tools", "objection"):
            exe_stem = "frida" if tool_id == "frida_tools" else "objection"
            mod_name = "frida_tools" if tool_id == "frida_tools" else "objection"
            venv_bin_dir = self.mobile_frida_venv / ("Scripts" if os.name == "nt" else "bin")
            venv_py = venv_bin_dir / ("python.exe" if os.name == "nt" else "python")
            venv_exe = None
            for cand_name in ((f"{exe_stem}.exe", exe_stem) if os.name == "nt" else (exe_stem,)):
                p = venv_bin_dir / cand_name
                if p.is_file():
                    venv_exe = p
                    break
            host_exe = venv_exe or self.find_binary(exe_stem)
            has_mod = importlib.util.find_spec(mod_name) is not None
            installed = bool(host_exe is not None or has_mod)
            return ToolStatus(
                tool_id=tool_id,
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(host_exe) if host_exe else (str(venv_py) if venv_py.is_file() else (sys.executable if has_mod else None)),
                method="isolated_uv_venv" if venv_exe is not None else ("binary" if host_exe else ("pip" if has_mod else "missing")),
                detail=(
                    f"{exe_stem} ready at {host_exe}"
                    if host_exe
                    else (f"{mod_name} installed globally" if has_mod else f"Not installed in {self.mobile_frida_venv}")
                ),
            )

        if tool_id == "playwright_dom":
            has_pw = importlib.util.find_spec("playwright") is not None
            ver = None
            if has_pw:
                try:
                    ver = importlib.metadata.version("playwright")
                except Exception:
                    ver = "installed"
            return ToolStatus(
                tool_id="playwright_dom",
                display_name=spec.display_name,
                category=spec.category,
                installed=has_pw,
                path_or_source=sys.executable if has_pw else None,
                version=ver,
                method="pip" if has_pw else "missing",
                detail=f"Playwright {ver} DOM/postMessage verifier ready" if has_pw else "playwright not installed",
            )

        if tool_id in ("cisco_mcp_scanner", "cisco_skill_scanner"):
            venv_bin = self.cisco_venv_dir / ("Scripts" if os.name == "nt" else "bin")
            exe_stem = "mcp-scanner" if tool_id == "cisco_mcp_scanner" else "skill-scanner"
            exe_name = f"{exe_stem}.exe" if os.name == "nt" else exe_stem
            venv_exe = venv_bin / exe_name
            bin_exe = self.bin_dir / exe_name
            found_bin: Optional[Path] = None
            method = "missing"
            if venv_exe.is_file():
                found_bin = venv_exe
                method = "isolated_uv_venv"
            elif bin_exe.is_file():
                found_bin = bin_exe
                method = "binary"
            elif self.repo_root.resolve() == REPO_ROOT.resolve():
                from engine.cisco_defense_bridge import CiscoDefenseBridge

                bridge = CiscoDefenseBridge(repo_root=self.repo_root)
                found_bin = (
                    bridge.mcp_scanner_bin
                    if tool_id == "cisco_mcp_scanner"
                    else bridge.skill_scanner_bin
                )
                if found_bin is not None:
                    method = "binary"
            installed = found_bin is not None and found_bin.is_file()
            pkg_name = "cisco-ai-mcp-scanner" if tool_id == "cisco_mcp_scanner" else "cisco-ai-skill-scanner"
            label = "MCP Scanner CLI" if tool_id == "cisco_mcp_scanner" else "Skill Scanner CLI"
            return ToolStatus(
                tool_id=tool_id,
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(found_bin) if installed else None,
                method=method if installed else "missing",
                detail=f"Cisco AI Defense {label} ready" if installed else f"{pkg_name} not installed",
            )

        if tool_id == "skillspector":
            has_pkg = importlib.util.find_spec("skillspector") is not None
            bin_path = self.find_binary("skillspector") or (
                Path(shutil.which("skillspector")) if shutil.which("skillspector") else None
            )
            installed = bool(has_pkg or bin_path)
            return ToolStatus(
                tool_id="skillspector",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(bin_path) if bin_path else (sys.executable if has_pkg else None),
                method="pip" if installed else "python_fallback",
                detail=(
                    "NVIDIA SkillSpector CLI/package ready"
                    if installed
                    else "Upstream skillspector package not installed (embedded pure-Python SkillSpector fallback active)"
                ),
            )

        if tool_id == "cloudflare_audit_skill":
            cf_skill_md = self.cloudflare_skill_root / "skills" / "security-audit" / "SKILL.md"
            alt_md = self.cloudflare_skill_root / "SKILL.md"
            present = cf_skill_md.is_file() or alt_md.is_file() or (
                self.cloudflare_skill_root.is_dir() and any(self.cloudflare_skill_root.rglob("SKILL.md"))
            )
            return ToolStatus(
                tool_id="cloudflare_audit_skill",
                display_name=spec.display_name,
                category=spec.category,
                installed=present,
                path_or_source=str(self.cloudflare_skill_root) if present else None,
                method="git_repo" if present else "python_fallback",
                detail=(
                    f"Cloudflare Security Audit Skill ready at {self.cloudflare_skill_root}"
                    if present
                    else "Not cloned yet (embedded pure-Python coverage ledger & schema validator active)"
                ),
            )

        if tool_id == "bumblebee":
            bin_path = self.find_binary("bumblebee")
            ti_dir = self.bumblebee_root / "threat_intel"
            catalogs = list(ti_dir.glob("*.json")) if ti_dir.is_dir() else []
            installed = bool(bin_path is not None or len(catalogs) > 0)
            return ToolStatus(
                tool_id="bumblebee",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(bin_path) if bin_path else (str(self.bumblebee_root) if catalogs else None),
                method="binary" if bin_path else ("repo_threat_intel" if catalogs else "missing"),
                detail=(
                    f"Bumblebee binary ({bin_path}) + {len(catalogs)} threat_intel exposure catalogs"
                    if bin_path
                    else (
                        f"Bumblebee threat_intel ready ({len(catalogs)} catalogs at {ti_dir}; cross-platform NDJSON engine active)"
                        if catalogs
                        else "perplexityai/bumblebee not installed yet"
                    )
                ),
            )

        if tool_id == "z3_solver":
            has_z3 = importlib.util.find_spec("z3") is not None
            ver = None
            if has_z3:
                try:
                    ver = importlib.metadata.version("z3-solver")
                except Exception:
                    ver = "installed"
            return ToolStatus(
                tool_id="z3_solver",
                display_name=spec.display_name,
                category=spec.category,
                installed=has_z3,
                path_or_source=sys.executable if has_z3 else None,
                version=ver,
                method="pip" if has_z3 else "missing",
                detail=f"z3-solver {ver} SMT formal verification ready" if has_z3 else "z3-solver not installed",
            )

        if tool_id == "lean4":
            from engine.formal_verifier import discover_lean4_toolchain

            tc = discover_lean4_toolchain(self.repo_root)
            lean_bin = tc.get("lean")
            elan_bin = tc.get("elan")
            lake_bin = tc.get("lake")
            proofs_dir = self.repo_root / "formal" / "lean4"
            proof_cnt = len(list(proofs_dir.glob("*.lean"))) if proofs_dir.is_dir() else 0
            parts = []
            if lean_bin:
                parts.append(f"lean={lean_bin}")
            if elan_bin:
                parts.append(f"elan={elan_bin}")
            if lake_bin:
                parts.append(f"lake={lake_bin}")
            method = "elan" if (lean_bin and elan_bin) else ("binary" if lean_bin else ("proof_suite_static" if proof_cnt else "missing"))
            return ToolStatus(
                tool_id="lean4",
                display_name=spec.display_name,
                category=spec.category,
                installed=lean_bin is not None,
                path_or_source=lean_bin or (str(proofs_dir) if proof_cnt else None),
                method=method,
                detail=(
                    f"Lean 4 toolchain ready ({', '.join(parts)}; {proof_cnt} formal proof modules)"
                    if lean_bin
                    else f"Lean 4 binary not installed yet ({proof_cnt} formal proof modules in formal/lean4/ ready for verification)"
                ),
            )

        if tool_id == "strix":
            from engine.ensemble_orchestrator import StrixAdapter

            strix_bin = self.find_binary("strix")
            docker_ok = bool(self._docker_available() and allow_probes and self._docker_daemon_responsive())
            res_eval = StrixAdapter.evaluate_resources(
                docker_daemon=docker_ok,
                strix_binary=str(strix_bin) if strix_bin else None,
            )
            eligible = bool(res_eval["eligible"])
            reasons_s = ", ".join(res_eval["reasons"]) if res_eval["reasons"] else "all host resource thresholds met"
            return ToolStatus(
                tool_id="strix",
                display_name=spec.display_name,
                category=spec.category,
                installed=bool(strix_bin and eligible),
                path_or_source=str(strix_bin) if strix_bin else None,
                method="binary+docker" if (strix_bin and eligible) else ("resource_gated" if not eligible else "missing"),
                detail=(
                    f"Strix CLI ready at {strix_bin} (Docker + resources verified: {res_eval['resources']})"
                    if (strix_bin and eligible)
                    else f"Conditional resource gate ({reasons_s}; cli_installed={bool(strix_bin)})"
                ),
            )

        if tool_id == "cyberstrike_ai":
            from engine.cyberstrike_ai_bridge import discover_cyberstrike_installation

            cs_inst = discover_cyberstrike_installation(repo_root=self.repo_root)
            if cs_inst.is_shallow_clone:
                return ToolStatus(
                    tool_id="cyberstrike_ai",
                    display_name=spec.display_name,
                    category=spec.category,
                    installed=False,
                    path_or_source=cs_inst.repo_root,
                    method="shallow_clone_needs_unshallow",
                    detail=(
                        f"Shallow clone detected at {cs_inst.repo_root}; "
                        "auto-provisioning will unshallow to a full git clone (no --depth 1 shortcut)."
                    ),
                )
            if cs_inst.binary_path:
                method = "binary+repo" if cs_inst.repo_root else "binary"
                src_disp = cs_inst.binary_path
                detail = (
                    f"CyberStrikeAI binary ready at {cs_inst.binary_path}"
                    + (
                        f" (repo={cs_inst.repo_root}, tools={cs_inst.tools_yaml_count}, roles={cs_inst.roles_yaml_count})"
                        if cs_inst.repo_root
                        else ""
                    )
                )
            elif cs_inst.repo_root:
                method = "git_repo"
                src_disp = cs_inst.repo_root
                detail = (
                    f"CyberStrikeAI repo ready at {cs_inst.repo_root} "
                    f"(go_server_src={cs_inst.has_go_server_source}, tools={cs_inst.tools_yaml_count}, roles={cs_inst.roles_yaml_count})"
                )
            else:
                method = "missing"
                src_disp = None
                detail = f"Not provisioned yet at {self.cyberstrike_ai_root} (auto-provisions on online --all / --setup)"
            return ToolStatus(
                tool_id="cyberstrike_ai",
                display_name=spec.display_name,
                category=spec.category,
                installed=bool(cs_inst.installed),
                path_or_source=src_disp,
                method=method,
                detail=detail,
            )

        if tool_id == "raptor":
            raptor_py = self.raptor_root / "raptor.py"
            installed = raptor_py.is_file()
            return ToolStatus(
                tool_id="raptor",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(self.raptor_root) if installed else None,
                method="git_repo" if installed else "missing",
                detail=f"RAPTOR ready at {self.raptor_root}" if installed else f"Not cloned at {self.raptor_root}",
            )

        if tool_id == "raptor_docker":
            img_id = self._docker_image_id(RAPTOR_DOCKER_IMAGE) if allow_probes else None
            return ToolStatus(
                tool_id="raptor_docker",
                display_name=spec.display_name,
                category=spec.category,
                installed=bool(img_id),
                path_or_source=RAPTOR_DOCKER_IMAGE if img_id else None,
                version=img_id[:16] if img_id else None,
                method="docker" if img_id else "missing",
                detail=f"Docker image {RAPTOR_DOCKER_IMAGE} present" if img_id else "Image missing or Docker stopped",
            )

        if tool_id == "docker_scanners":
            if not allow_probes or not self._docker_available():
                return ToolStatus(
                    tool_id="docker_scanners",
                    display_name=spec.display_name,
                    category=spec.category,
                    installed=False,
                    detail="Docker probes skipped or Docker CLI unavailable",
                )
            present = []
            missing_imgs = []
            for t_name, img_ref in PROJECTDISCOVERY_DOCKER_IMAGES:
                if self._docker_image_id(img_ref):
                    present.append(t_name)
                else:
                    missing_imgs.append(img_ref)
            return ToolStatus(
                tool_id="docker_scanners",
                display_name=spec.display_name,
                category=spec.category,
                installed=len(missing_imgs) == 0,
                path_or_source=", ".join(present) or None,
                method="docker" if not missing_imgs else "partial",
                detail=f"Present: {len(present)}/3 ({', '.join(present)})",
            )

        if tool_id == "rea_agents":
            entry = self.find_rea_entrypoint()
            installed = bool(entry and entry.get("installed"))
            path_disp = None
            if entry:
                path_disp = entry.get("script_path") or entry.get("binary_path")
            return ToolStatus(
                tool_id="rea_agents",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=path_disp,
                method=str(entry.get("mode")) if entry else "missing",
                detail=f"REA CLI ready ({path_disp})" if installed else "rea-agents npm CLI not installed",
            )

        if tool_id == "ollama":
            try:
                from engine.paid_model_provider import load_paid_model_config

                paid_cfg = load_paid_model_config()
                if paid_cfg.enabled:
                    return ToolStatus(
                        tool_id="ollama",
                        display_name=spec.display_name,
                        category=spec.category,
                        installed=True,
                        path_or_source=paid_cfg.source_file or paid_cfg.provider,
                        method="bypassed_paid_env_local",
                        detail=f"Bypassed Ollama; using paid provider '{paid_cfg.provider}' from .env.local",
                    )
            except Exception:
                pass

            from ollama_manager import HEALTH_PROBE_MAX_TIMEOUT_SEC, OllamaLifecycleManager

            bin_path = OllamaLifecycleManager.find_ollama_binary()
            daemon_tags: Optional[List[str]] = None
            if allow_probes:
                daemon_tags = OllamaLifecycleManager.probe_ollama(fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC)
            installed = bool(bin_path or daemon_tags is not None)
            return ToolStatus(
                tool_id="ollama",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=bin_path or ("http://127.0.0.1:11434" if daemon_tags is not None else None),
                method="binary" if bin_path else ("daemon" if daemon_tags is not None else "missing"),
                detail=(
                    f"Ollama ready ({len(daemon_tags)} models)"
                    if daemon_tags is not None
                    else (f"Binary at {bin_path}" if bin_path else "Ollama not installed")
                ),
            )

        if tool_id == "ollama_models":
            try:
                from engine.paid_model_provider import load_paid_model_config

                paid_cfg = load_paid_model_config()
                if paid_cfg.enabled:
                    return ToolStatus(
                        tool_id="ollama_models",
                        display_name=spec.display_name,
                        category=spec.category,
                        installed=True,
                        path_or_source=", ".join(paid_cfg.panel_models[:4]) or paid_cfg.primary_model,
                        method="bypassed_paid_env_local",
                        detail=f"Bypassed Ollama pulls; paid models active ({', '.join(paid_cfg.panel_models[:3])})",
                    )
            except Exception:
                pass

            if not allow_probes:
                return ToolStatus(
                    tool_id="ollama_models",
                    display_name=spec.display_name,
                    category=spec.category,
                    installed=False,
                    detail="Skipped probe in offline/static check mode",
                )
            from ollama_manager import (
                HEALTH_PROBE_MAX_TIMEOUT_SEC,
                OllamaLifecycleManager,
                get_runtime_free_memory,
                size_qwen_for_free_memory,
            )

            tags = OllamaLifecycleManager.probe_ollama(fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC) or []
            gen_tags = OllamaLifecycleManager.filter_generative_tags(tags)
            free_ram_gb, free_vram_mb = get_runtime_free_memory(allow_in_tests=self.allow_in_tests)
            sized_qwen = size_qwen_for_free_memory(free_ram_gb, free_vram_mb)
            has_ablit_gemma = any("obliterat" in t.lower() or "abliterat" in t.lower() for t in gen_tags)
            has_sec = any("foundation-sec" in t.lower() or "cisco" in t.lower() for t in gen_tags)
            has_sized_qwen = any(
                t.lower() == sized_qwen.lower() or t.lower().startswith(sized_qwen.lower() + ":")
                for t in gen_tags
            )
            if free_ram_gb >= 10.0 or free_vram_mb >= 8192.0:
                installed = bool(gen_tags and has_ablit_gemma)
            else:
                installed = bool(gen_tags and (has_ablit_gemma or has_sized_qwen))
            return ToolStatus(
                tool_id="ollama_models",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=", ".join(gen_tags[:4]) if gen_tags else None,
                method="ollama" if installed else ("partial" if gen_tags else "missing"),
                detail=(
                    f"Generative models: {len(gen_tags)} (abliterated={has_ablit_gemma}, "
                    f"sec={has_sec}, free_ram={free_ram_gb:.1f}GB, free_vram={free_vram_mb:.0f}MB, sized={sized_qwen})"
                ),
            )

        if tool_id == "rfc_cache":
            rfcs_dir = self.repo_root / "rfcs"
            try:
                from engine.terminator_rfc_selector import TerminatorRFCSelector

                specs = TerminatorRFCSelector.get_terminator_specs()
                total = len(specs)
                cached = 0
                for sp in specs:
                    num_str = str(getattr(sp, "num", "") or str(getattr(sp, "rfc_id", "")).upper().replace("RFC", "")).strip()
                    if (rfcs_dir / f"rfc{num_str}.txt").is_file() or (rfcs_dir / f"rfc{sp.rfc_id}.txt").is_file():
                        cached += 1
            except Exception:
                total = 25
                cached = len(list(rfcs_dir.glob("rfc*.txt"))) if rfcs_dir.is_dir() else 0
            ready = cached >= min(20, total)
            return ToolStatus(
                tool_id="rfc_cache",
                display_name=spec.display_name,
                category=spec.category,
                installed=ready,
                path_or_source=str(rfcs_dir),
                method="local_cache" if ready else "partial",
                detail=f"{cached}/{total} Terminator RFCs cached",
            )

        if tool_id == "android_studio_sdk":
            from engine.android_studio_bridge import discover_android_studio_toolchain

            tc = discover_android_studio_toolchain(repo_root=self.repo_root)
            installed = bool(tc.has_adb or tc.has_android_studio)
            bits = []
            if tc.android_studio_dir:
                bits.append(f"studio={tc.android_studio_dir}")
            if tc.java_exe:
                bits.append("jbr_java=ok")
            if tc.adb_exe:
                bits.append(f"adb={tc.adb_exe}")
            if tc.apkanalyzer_exe:
                bits.append("apkanalyzer=ok")
            if tc.emulator_exe:
                bits.append("emulator=ok (resource-gated on <12GB RAM)")
            return ToolStatus(
                tool_id="android_studio_sdk",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=tc.adb_exe or tc.sdk_root or tc.android_studio_dir or None,
                method="android_studio_sdk" if tc.has_android_studio else ("portable_platform_tools" if tc.has_adb else "missing"),
                detail=", ".join(bits) if bits else "Android Studio / SDK not detected yet (install from developer.android.com/studio or run --setup --tools android_studio_sdk)",
            )

        if tool_id == "jadx":
            from engine.android_studio_bridge import discover_android_studio_toolchain

            tc = discover_android_studio_toolchain(repo_root=self.repo_root)
            return ToolStatus(
                tool_id="jadx",
                display_name=spec.display_name,
                category=spec.category,
                installed=bool(tc.jadx_exe),
                path_or_source=tc.jadx_exe or None,
                method="portable_tools" if tc.jadx_exe else "missing",
                detail="JADX ready" if tc.jadx_exe else "Not provisioned under tools/jadx/",
            )

        if tool_id == "apktool":
            from engine.android_studio_bridge import discover_android_studio_toolchain

            tc = discover_android_studio_toolchain(repo_root=self.repo_root)
            ok = bool(tc.apktool_exe or tc.apktool_jar)
            return ToolStatus(
                tool_id="apktool",
                display_name=spec.display_name,
                category=spec.category,
                installed=ok,
                path_or_source=tc.apktool_exe or tc.apktool_jar or None,
                method="portable_tools" if ok else "missing",
                detail="Apktool ready" if ok else "Not provisioned under tools/apktool/",
            )

        if tool_id == "droid_llm_hunter":
            from engine.android_studio_bridge import discover_android_studio_toolchain

            tc = discover_android_studio_toolchain(repo_root=self.repo_root)
            has_loguru = importlib.util.find_spec("loguru") is not None
            ok = bool(tc.dlh_script)
            return ToolStatus(
                tool_id="droid_llm_hunter",
                display_name=spec.display_name,
                category=spec.category,
                installed=ok,
                path_or_source=tc.dlh_script or None,
                method="repo_clone" if ok else "missing",
                detail=(
                    f"dlh.py ready (loguru={'ok' if has_loguru else 'missing'}, java={'ok' if tc.has_java else 'missing'}, "
                    f"jadx={'ok' if tc.jadx_exe else 'missing'}, apktool={'ok' if (tc.apktool_exe or tc.apktool_jar) else 'missing'})"
                    if ok
                    else "Not cloned under tools/droid-llm-hunter/"
                ),
            )

        if tool_id == "openpipe_art":
            from engine.openpipe_art_bridge import OpenPipeArtBridge

            bridge = OpenPipeArtBridge(repo_root=self.repo_root)
            venv_py = bridge.find_venv_python()
            st_info = bridge.get_status(probe_endpoints=False)
            tier_mode = str((st_info.get("training_tier") or {}).get("mode", "export_only"))
            return ToolStatus(
                tool_id="openpipe_art",
                display_name=spec.display_name,
                category=spec.category,
                installed=bool(venv_py),
                path_or_source=venv_py or str(bridge.worker_script),
                method="isolated_uv_venv" if venv_py else "bridge_export_only",
                detail=(
                    f"Isolated openpipe-art venv ready (tier={tier_mode})"
                    if venv_py
                    else f"Pure-Python trajectory exporter ready (tier={tier_mode}); run `--setup --tools openpipe_art` for isolated uv venv"
                ),
            )

        if tool_id == "formal_papers":
            fp_root = self.formal_papers_root
            adapted_root = self.repo_root / "formal" / "lean4"
            has_lakefile = (fp_root / "lakefile.toml").is_file()
            has_paperlib = (fp_root / "PaperLib.lean").is_file()
            has_axioms = (fp_root / "scripts" / "Axioms.lean").is_file()
            has_upstream = has_lakefile and has_paperlib and has_axioms
            has_cache = (fp_root / ".lake" / "build").is_dir() or (fp_root / ".lake" / "packages").is_dir()
            has_adapted = (
                (adapted_root / "lakefile.toml").is_file()
                and (adapted_root / "PaperLib.lean").is_file()
                and (adapted_root / "scripts" / "Axioms.lean").is_file()
            )
            method = (
                "git_repo_with_cache"
                if (has_upstream and has_cache)
                else ("git_repo" if has_upstream else ("adapted_lean4_core_only" if has_adapted else "missing"))
            )
            return ToolStatus(
                tool_id="formal_papers",
                display_name=spec.display_name,
                category=spec.category,
                installed=has_upstream,
                path_or_source=str(fp_root) if has_upstream else (str(adapted_root) if has_adapted else None),
                version=LEAN4_PINNED_TOOLCHAIN if has_upstream else None,
                method=method,
                detail=(
                    f"formal-papers ready at {fp_root} (cache={'present' if has_cache else 'none'}, adapted_core={has_adapted})"
                    if has_upstream
                    else (
                        f"tools/formal-papers not cloned (adapted zero-Mathlib PaperLib core active at {adapted_root})"
                        if has_adapted
                        else f"Not cloned at {fp_root}"
                    )
                ),
            )

        if tool_id == "scilean":
            sl_root = self.scilean_root
            has_lake = (sl_root / "lakefile.toml").is_file() or (sl_root / "lakefile.lean").is_file()
            has_src = (sl_root / "SciLean.lean").is_file() or (sl_root / "SciLean").is_dir()
            has_repo = has_lake and has_src
            lib_dir = sl_root / ".lake" / "build" / "lib"
            mathlib_lib_dir = sl_root / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib"
            has_scilean_oleans = lib_dir.is_dir() and any(lib_dir.rglob("*.olean"))
            has_mathlib_oleans = mathlib_lib_dir.is_dir() and any(mathlib_lib_dir.rglob("*.olean"))
            has_cache = has_scilean_oleans or has_mathlib_oleans
            installed = bool(has_repo and has_cache)
            return ToolStatus(
                tool_id="scilean",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(sl_root) if installed else None,
                method="git_repo_with_cache" if installed else ("git_repo_no_cache" if has_repo else "missing"),
                detail=(
                    f"SciLean ready at {sl_root} (scilean_oleans={'ok' if has_scilean_oleans else 'none'}, mathlib_oleans={'ok' if has_mathlib_oleans else 'none'})"
                    if has_repo
                    else f"SciLean not cloned at {sl_root}"
                ),
            )

        if tool_id == "dafny":
            exe_name = "dafny.exe" if os.name == "nt" else "dafny"
            cands = [
                self.dafny_dir / exe_name,
                self.dafny_dir / "dafny" / exe_name,
                self.dotnet_tools_dir / exe_name,
            ]
            found = next((p for p in cands if p.is_file()), None) or self.find_binary("dafny")
            if found is None:
                w = shutil.which("dafny")
                found = Path(w) if w else None
            if found is None and (self.dafny_dir / "Dafny.dll").is_file():
                found = self.dafny_dir / "Dafny.dll"
            return ToolStatus(
                tool_id="dafny",
                display_name=spec.display_name,
                category=spec.category,
                installed=found is not None,
                path_or_source=str(found) if found else None,
                method="binary" if found else "missing",
                detail=f"Dafny ready at {found}" if found else "Dafny not installed under tools/dafny/ or tools/dotnet/",
            )

        if tool_id == "verus":
            exe_name = "verus.exe" if os.name == "nt" else "verus"
            cands = [self.verus_dir / exe_name]
            if self.verus_dir.is_dir():
                cands.extend(sorted(self.verus_dir.glob(f"*/{exe_name}")))
            found = next((p for p in cands if p.is_file()), None) or self.find_binary("verus")
            if found is None:
                w = shutil.which("verus")
                found = Path(w) if w else None
            return ToolStatus(
                tool_id="verus",
                display_name=spec.display_name,
                category=spec.category,
                installed=found is not None,
                path_or_source=str(found) if found else None,
                method="binary" if found else "missing",
                detail=f"Verus ready at {found}" if found else "Verus not installed under tools/verus/",
            )

        if tool_id == "kani":
            native = self.find_binary("cargo-kani") or (Path(shutil.which("cargo-kani")) if shutil.which("cargo-kani") else None)
            img_id = (
                self._docker_image_id(KANI_DOCKER_IMAGE)
                if (native is None and allow_probes and not self.is_offline_or_blocked())
                else None
            )
            installed = bool(native is not None or img_id)
            return ToolStatus(
                tool_id="kani",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(native) if native else (KANI_DOCKER_IMAGE if img_id else None),
                version=img_id[:16] if img_id else None,
                method="native" if native else ("docker" if img_id else "missing"),
                detail=(
                    f"Kani native ready at {native}"
                    if native
                    else (f"Kani Docker image {KANI_DOCKER_IMAGE} ready" if img_id else "Kani not installed (native cargo-kani or rfchunt-kani:latest missing)")
                ),
            )

        if tool_id == "aeneas_charon":
            charon_bin = self.find_binary("charon") or (Path(shutil.which("charon")) if shutil.which("charon") else None)
            aeneas_bin = self.find_binary("aeneas") or (Path(shutil.which("aeneas")) if shutil.which("aeneas") else None)
            native_ok = bool(charon_bin and aeneas_bin)
            img_id = (
                self._docker_image_id(AENEAS_CHARON_DOCKER_IMAGE)
                if (not native_ok and allow_probes and not self.is_offline_or_blocked())
                else None
            )
            installed = bool(native_ok or img_id)
            return ToolStatus(
                tool_id="aeneas_charon",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(aeneas_bin) if native_ok else (AENEAS_CHARON_DOCKER_IMAGE if img_id else None),
                version=img_id[:16] if img_id else None,
                method="native" if native_ok else ("docker" if img_id else "missing"),
                detail=(
                    f"Charon ({charon_bin}) + Aeneas ({aeneas_bin}) ready"
                    if native_ok
                    else (
                        f"Aeneas+Charon Docker image {AENEAS_CHARON_DOCKER_IMAGE} ready"
                        if img_id
                        else "Aeneas/Charon not installed (native or rfchunt-aeneas-charon:latest missing)"
                    )
                ),
            )

        if tool_id == "rocq_mathcomp":
            rocq_bin = (
                self.find_binary("rocq")
                or self.find_binary("coqc")
                or (Path(shutil.which("rocq")) if shutil.which("rocq") else None)
                or (Path(shutil.which("coqc")) if shutil.which("coqc") else None)
            )
            img_ref: Optional[str] = None
            img_id: Optional[str] = None
            if rocq_bin is None and allow_probes and not self.is_offline_or_blocked():
                for cand_img in (ROCQ_MATHCOMP_DOCKER_IMAGE, *ROCQ_MATHCOMP_FALLBACK_IMAGES):
                    found_id = self._docker_image_id(cand_img)
                    if found_id:
                        img_ref = cand_img
                        img_id = found_id
                        break
            installed = bool(rocq_bin is not None or img_id)
            return ToolStatus(
                tool_id="rocq_mathcomp",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(rocq_bin) if rocq_bin else img_ref,
                version=img_id[:16] if img_id else None,
                method="native" if rocq_bin else ("docker" if img_id else "missing"),
                detail=(
                    f"Rocq/Coq ready at {rocq_bin}"
                    if rocq_bin
                    else (f"Rocq/MathComp Docker image {img_ref} ready" if img_id else "Rocq/MathComp not installed")
                ),
            )

        if tool_id == "isabelle_hol":
            isa_bin = self.find_binary("isabelle") or (Path(shutil.which("isabelle")) if shutil.which("isabelle") else None)
            afp_ready = (self.afp_root / "thys").is_dir()
            img_ref: Optional[str] = None
            img_id: Optional[str] = None
            if isa_bin is None and allow_probes and not self.is_offline_or_blocked():
                for cand_img in (ISABELLE_HOL_DOCKER_IMAGE, *ISABELLE_HOL_FALLBACK_IMAGES):
                    found_id = self._docker_image_id(cand_img)
                    if found_id:
                        img_ref = cand_img
                        img_id = found_id
                        break
            runtime_ok = bool(isa_bin is not None or img_id)
            installed = bool(runtime_ok and afp_ready)
            return ToolStatus(
                tool_id="isabelle_hol",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(isa_bin) if isa_bin else img_ref,
                version=img_id[:16] if img_id else None,
                method="native" if isa_bin else ("docker" if img_id else "missing"),
                detail=(
                    f"Isabelle ready at {isa_bin} (afp={'ok' if afp_ready else 'missing'})"
                    if isa_bin
                    else (
                        f"Isabelle Docker image {img_ref} ready (afp={'ok' if afp_ready else 'missing'})"
                        if img_id
                        else f"Isabelle/HOL not installed (afp={'ok' if afp_ready else 'missing'})"
                    )
                ),
            )

        if tool_id == "fstar_hacl":
            fstar_bin = (
                self.find_binary("fstar.exe")
                or self.find_binary("fstar")
                or (Path(shutil.which("fstar.exe")) if shutil.which("fstar.exe") else None)
                or (Path(shutil.which("fstar")) if shutil.which("fstar") else None)
            )
            hacl_ready = (self.hacl_star_root / "Makefile").is_file() or (self.hacl_star_root / "code").is_dir()
            img_id = (
                self._docker_image_id(FSTAR_DOCKER_IMAGE)
                if (fstar_bin is None and allow_probes and not self.is_offline_or_blocked())
                else None
            )
            runtime_ok = bool(fstar_bin is not None or img_id)
            installed = bool(runtime_ok and hacl_ready)
            return ToolStatus(
                tool_id="fstar_hacl",
                display_name=spec.display_name,
                category=spec.category,
                installed=installed,
                path_or_source=str(fstar_bin) if fstar_bin else (FSTAR_DOCKER_IMAGE if img_id else None),
                version=img_id[:16] if img_id else None,
                method="native" if fstar_bin else ("docker" if img_id else "missing"),
                detail=(
                    f"F* ready at {fstar_bin} (hacl_star={'ok' if hacl_ready else 'missing'})"
                    if fstar_bin
                    else (
                        f"F* Docker image {FSTAR_DOCKER_IMAGE} ready (hacl_star={'ok' if hacl_ready else 'missing'})"
                        if img_id
                        else f"F* not installed (hacl_star={'ok' if hacl_ready else 'missing'})"
                    )
                ),
            )

        return ToolStatus(tool_id=tool_id, display_name=spec.display_name, category=spec.category, installed=False)

    def check_all_statuses(
        self,
        *,
        tool_ids: Optional[Sequence[str]] = None,
        allow_probes: Optional[bool] = None,
    ) -> Dict[str, ToolStatus]:
        """Checks all (or specified) tools concurrently using a bounded ThreadPoolExecutor."""
        targets = list(tool_ids or ALL_TOOL_IDS)
        if allow_probes is None:
            allow_probes = not self.is_offline_or_blocked()
        results: Dict[str, ToolStatus] = {}
        workers = min(8, max(2, len(targets)))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="tool-status") as pool:
            futs = {
                pool.submit(self.check_tool_status, tid, allow_probes=allow_probes): tid
                for tid in targets
            }
            for fut in as_completed(futs):
                tid = futs[fut]
                try:
                    results[tid] = fut.result()
                except Exception as exc:
                    results[tid] = ToolStatus(
                        tool_id=tid,
                        display_name=tid,
                        category="unknown",
                        installed=False,
                        error=str(exc),
                    )
        return {tid: results[tid] for tid in targets if tid in results}

    # ------------------------------------------------------------------
    # Individual Tool Installers
    # ------------------------------------------------------------------

    @staticmethod
    def _http_get_json(url: str, timeout: Optional[float] = None) -> Dict[str, Any]:
        req = urllib.request.Request(url, headers=GITHUB_API_HEADERS, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    @staticmethod
    def _http_download_bytes(url: str, timeout: Optional[float] = None) -> bytes:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": GITHUB_API_HEADERS["User-Agent"]},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()

    def _install_github_release_binary(self, tool_id: str) -> ToolStatus:
        """Downloads and checksum-verifies an official GitHub release binary into `bin/`."""
        meta = GITHUB_RELEASE_TOOLS[tool_id]
        repo_slug = meta["repo"]
        bin_stem = meta["binary"]
        release = self._http_get_json(f"https://api.github.com/repos/{repo_slug}/releases/latest")
        assets = release.get("assets") or []
        asset = _select_release_asset(assets)
        if not asset or not asset.get("browser_download_url"):
            raise FileNotFoundError(f"No matching OS/arch release asset in {repo_slug} ({release.get('tag_name')})")

        asset_name = str(asset["name"])
        self._trace(f"[*] Downloading {tool_id} ({release.get('tag_name')}) from {repo_slug}: {asset_name}")
        archive_bytes = self._http_download_bytes(str(asset["browser_download_url"]))

        checksum_note = ""
        checksum_asset = next(
            (
                a
                for a in assets
                if any(tok in str(a.get("name", "")).lower() for tok in ("checksum", "sha256"))
                and str(a.get("browser_download_url", ""))
            ),
            None,
        )
        if checksum_asset:
            try:
                csum_txt = self._http_download_bytes(str(checksum_asset["browser_download_url"])).decode(
                    "utf-8", errors="replace"
                )
                ok_sum, checksum_note = _verify_sha256_against_manifest(archive_bytes, asset_name, csum_txt)
                if not ok_sum:
                    raise ValueError(checksum_note)
            except ValueError:
                raise
            except Exception as exc:
                checksum_note = f"checksum fetch skipped ({exc})"

        extracted = _extract_single_binary_from_archive(archive_bytes, asset_name, bin_stem, self.bin_dir)
        register_process_bin_dir(self.bin_dir)
        return ToolStatus(
            tool_id=tool_id,
            display_name=tool_id,
            category="binary",
            installed=True,
            path_or_source=str(extracted),
            version=str(release.get("tag_name") or ""),
            method="github_release",
            detail=f"Installed {extracted.name} ({checksum_note or 'verified'})",
            installed_now=True,
        )

    def _find_go_binary(self) -> Optional[str]:
        go_bin = shutil.which("go")
        if go_bin:
            return go_bin
        exe_s = ".exe" if os.name == "nt" else ""
        cands: List[Path] = [self.go_root / "bin" / f"go{exe_s}"]
        if os.name == "nt":
            cands.extend([Path(r"C:\Program Files\Go\bin\go.exe"), Path(r"C:\Go\bin\go.exe")])
        else:
            cands.extend([Path("/usr/local/go/bin/go"), Path("/usr/bin/go")])
        for cand in cands:
            if cand.is_file():
                return str(cand)
        return None

    def _install_go_tool(self, tool_id: str) -> Optional[ToolStatus]:
        go_bin = self._find_go_binary()
        pkg_target = GO_INSTALL_TARGETS.get(tool_id)
        if not go_bin or not pkg_target:
            return None
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.go_root.mkdir(parents=True, exist_ok=True)
        (self.go_root / "cache").mkdir(parents=True, exist_ok=True)
        go_env = dict(os.environ)
        go_env["GOBIN"] = str(self.bin_dir.resolve())
        go_env["GOPATH"] = str(self.go_root.resolve())
        go_env["GOCACHE"] = str((self.go_root / "cache").resolve())
        self._trace(f"[*] Installing {tool_id} via `go install {pkg_target}`...")
        proc = _run_quiet_subprocess([go_bin, "install", "-v", pkg_target], env=go_env)
        if proc.returncode != 0:
            self._trace(f"[!] go install {tool_id} failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[-200:]}")
            return None
        for cand_dir in (self.bin_dir, self.go_root / "bin", Path.home() / "go" / "bin", Path.home() / ".pdtm" / "go" / "bin"):
            if cand_dir.is_dir():
                register_process_bin_dir(cand_dir)
        stem = TOOL_BINARY_STEM_OVERRIDES.get(tool_id, tool_id)
        found = self.find_binary(stem)
        if found is None and tool_id == "kiterunner":
            found = self.find_binary("kiterunner")
        if found:
            target_name = f"{stem}.exe" if (os.name == "nt" and not stem.endswith(".exe")) else stem
            copied = self.bin_dir / target_name
            if not copied.exists():
                shutil.copy2(found, copied)
                register_process_bin_dir(self.bin_dir)
            return ToolStatus(
                tool_id=tool_id,
                display_name=tool_id,
                category="binary",
                installed=True,
                path_or_source=str(copied if copied.exists() else found),
                method="go_install",
                detail=f"Installed via go install ({pkg_target})",
                installed_now=True,
            )
        return None

    def _install_kiterunner(self) -> ToolStatus:
        """Installs Assetnote Kiterunner (`kr`) into `tools/bin/` via release, `go install`, or shallow `git clone` + `go build`."""
        spec_name = "Assetnote Kiterunner (kr) API Endpoint Fuzzer"
        self.ensure_api_wordlists()
        errors: List[str] = []
        try:
            res = self._install_github_release_binary("kiterunner")
            res.display_name = spec_name
            return res
        except Exception as exc:
            errors.append(f"release: {exc}")

        go_res = self._install_go_tool("kiterunner")
        if go_res is not None:
            go_res.display_name = spec_name
            return go_res

        go_bin = self._find_go_binary()
        git_bin = shutil.which("git")
        if go_bin and git_bin:
            kr_src = self.tools_dir / "src" / "kiterunner"
            kr_src.parent.mkdir(parents=True, exist_ok=True)
            if not (kr_src / "go.mod").is_file():
                self._trace(f"[*] Cloning assetnote/kiterunner into {kr_src}...")
                p_clone = _run_quiet_subprocess(
                    [git_bin, "clone", "--depth", "1", "https://github.com/assetnote/kiterunner.git", str(kr_src)],
                )
                if p_clone.returncode != 0:
                    errors.append(f"git clone: {(p_clone.stderr or p_clone.stdout).strip()[-180:]}")
            if (kr_src / "go.mod").is_file():
                self.bin_dir.mkdir(parents=True, exist_ok=True)
                self.go_root.mkdir(parents=True, exist_ok=True)
                (self.go_root / "cache").mkdir(parents=True, exist_ok=True)
                out_name = "kr.exe" if os.name == "nt" else "kr"
                out_bin = self.bin_dir / out_name
                go_env = dict(os.environ)
                go_env["GOPATH"] = str(self.go_root.resolve())
                go_env["GOCACHE"] = str((self.go_root / "cache").resolve())
                self._trace(f"[*] Building Kiterunner into {out_bin} via `go build ./cmd/kiterunner`...")
                p_build = _run_quiet_subprocess(
                    [go_bin, "build", "-o", str(out_bin), "./cmd/kiterunner"],
                    cwd=kr_src,
                    env=go_env,
                )
                if p_build.returncode == 0 and out_bin.is_file():
                    register_process_bin_dir(self.bin_dir)
                    return ToolStatus(
                        tool_id="kiterunner",
                        display_name=spec_name,
                        category="binary",
                        installed=True,
                        path_or_source=str(out_bin),
                        method="go_build_src",
                        detail=f"Built kr binary into {out_bin}",
                        installed_now=True,
                    )
                errors.append(f"go build: {(p_build.stderr or p_build.stdout).strip()[-200:]}")
        else:
            errors.append(f"go_or_git_missing (go={bool(go_bin)}, git={bool(git_bin)})")

        return ToolStatus(
            tool_id="kiterunner",
            display_name=spec_name,
            category="binary",
            installed=False,
            method="failed",
            detail="Kiterunner unavailable (ffuf + pure-Python API route fuzzer fallback remains active)",
            error="; ".join(errors),
        )

    def _install_cargo_tool(
        self,
        tool_id: str,
        crate_name: str,
        *,
        git_url: Optional[str] = None,
    ) -> Optional[ToolStatus]:
        cargo_bin = shutil.which("cargo") or (
            str(Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo"))
            if (Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")).is_file()
            else None
        )
        if not cargo_bin:
            return None
        self.cargo_root.mkdir(parents=True, exist_ok=True)
        cargo_env = dict(os.environ)
        cargo_env["CARGO_BUILD_JOBS"] = "2"
        cargo_env.setdefault("CARGO_TARGET_DIR", str((self.cargo_root / "target").resolve()))

        attempts: List[Tuple[str, List[str]]] = [
            (
                f"cargo install --locked {crate_name}",
                [cargo_bin, "install", "--locked", crate_name, "--root", str(self.cargo_root)],
            )
        ]
        if git_url:
            attempts.append(
                (
                    f"cargo install --locked --git {git_url}",
                    [cargo_bin, "install", "--locked", "--git", git_url, "--root", str(self.cargo_root)],
                )
            )

        used_label = ""
        built_ok = False
        for label, argv in attempts:
            self._trace(f"[*] Building/installing {tool_id} via `{label}`...")
            try:
                proc = _run_quiet_subprocess(argv, env=cargo_env)
            except (OSError, subprocess.SubprocessError) as exc:
                self._trace(f"[!] {label} raised exception: {exc}")
                continue
            if proc.returncode == 0:
                built_ok = True
                used_label = label
                break
            self._trace(f"[!] {label} failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[-200:]}")
        if not built_ok:
            return None

        cargo_bin_dir = self.cargo_root / "bin"
        register_process_bin_dir(cargo_bin_dir)
        found = self.find_binary(tool_id)
        if not found:
            exe_name = f"{tool_id}.exe" if os.name == "nt" else tool_id
            cand = cargo_bin_dir / exe_name
            if cand.is_file():
                found = cand
        if found:
            self.bin_dir.mkdir(parents=True, exist_ok=True)
            dest = self.bin_dir / found.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not dest.exists():
                shutil.copy2(found, dest)
            register_process_bin_dir(self.bin_dir)
            return ToolStatus(
                tool_id=tool_id,
                display_name=tool_id,
                category="binary",
                installed=True,
                path_or_source=str(dest),
                method="cargo_install",
                detail=f"Installed via {used_label}",
                installed_now=True,
            )
        return None

    def _install_x8(self) -> ToolStatus:
        """Installs `Sh1Yo/x8` into `tools/bin/` via GitHub release or `cargo install --locked` / `--git`."""
        spec_name = "Sh1Yo/x8 Hidden Parameter Discovery Suite"
        self.ensure_api_wordlists()
        errors: List[str] = []
        try:
            res = self._install_github_release_binary("x8")
            res.display_name = spec_name
            return res
        except Exception as exc:
            errors.append(f"release: {exc}")

        cargo_res = self._install_cargo_tool("x8", "x8", git_url="https://github.com/Sh1Yo/x8.git")
        if cargo_res is not None:
            cargo_res.display_name = spec_name
            return cargo_res

        return ToolStatus(
            tool_id="x8",
            display_name=spec_name,
            category="binary",
            installed=False,
            method="failed",
            detail="x8 unavailable (arjun + pure-Python parameter discovery fallback remains active)",
            error="; ".join(errors),
        )

    def _install_aiscan(self) -> ToolStatus:
        spec_name = "haasonsaas/aiscan Rust Scanner"
        cargo_bin = shutil.which("cargo") or (
            str(Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo"))
            if (Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")).is_file()
            else None
        )
        errors: List[str] = []

        if cargo_bin:
            self.cargo_root.mkdir(parents=True, exist_ok=True)
            # Prefer local source checkout if present on host, otherwise upstream GitHub
            if (AISCAN_LOCAL_SOURCE / "Cargo.toml").is_file():
                argv = [cargo_bin, "install", "--path", str(AISCAN_LOCAL_SOURCE), "--root", str(self.cargo_root)]
                src_label = f"cargo install --path {AISCAN_LOCAL_SOURCE}"
            else:
                argv = [cargo_bin, "install", "--git", AISCAN_REPO_URL, "--root", str(self.cargo_root)]
                src_label = f"cargo install --git {AISCAN_REPO_URL}"
            self._trace(f"[*] Building/installing aiscan ({src_label})...")
            proc = _run_quiet_subprocess(argv)
            if proc.returncode == 0:
                register_process_bin_dir(self.cargo_root / "bin")
                found = self.find_binary("aiscan")
                if found:
                    self.bin_dir.mkdir(parents=True, exist_ok=True)
                    dest = self.bin_dir / found.name
                    if not dest.exists():
                        shutil.copy2(found, dest)
                    register_process_bin_dir(self.bin_dir)
                    return ToolStatus(
                        tool_id="aiscan",
                        display_name=spec_name,
                        category="binary",
                        installed=True,
                        path_or_source=str(dest),
                        method="cargo_install",
                        detail=f"Built and installed via {src_label}",
                        installed_now=True,
                    )
            errors.append(f"cargo install failed (exit {proc.returncode}): {(proc.stderr or proc.stdout)[-240:]}")

        # Fallback: try GitHub releases if ever published
        try:
            res = self._install_github_release_binary("aiscan")
            res.display_name = spec_name
            return res
        except Exception as exc:
            errors.append(f"release lookup: {exc}")

        return ToolStatus(
            tool_id="aiscan",
            display_name=spec_name,
            category="binary",
            installed=False,
            method="python_fallback",
            detail="Native aiscan binary not built (PythonAIScanner fallback remains active)",
            error="; ".join(errors),
        )

    def _install_raptor_repo(self) -> ToolStatus:
        spec_name = "RAPTOR Framework Repository"
        self.raptor_root.parent.mkdir(parents=True, exist_ok=True)
        errors: List[str] = []

        if not (self.raptor_root / "raptor.py").is_file():
            git_bin = shutil.which("git")
            cloned = False
            if git_bin:
                self._trace(f"[*] Cloning {RAPTOR_REPO_URL} into {self.raptor_root}...")
                target_tmp = self.raptor_root
                proc = _run_quiet_subprocess(
                    [git_bin, "clone", "--depth", "1", RAPTOR_REPO_URL, str(target_tmp)],
                    timeout=None,
                )
                cloned = proc.returncode == 0 and (self.raptor_root / "raptor.py").is_file()
                if not cloned:
                    errors.append(f"git clone exit {proc.returncode}: {(proc.stderr or '')[:200]}")

            if not cloned:
                try:
                    self._trace(f"[*] Downloading RAPTOR archive from {RAPTOR_ARCHIVE_ZIP_URL}...")
                    zbytes = self._http_download_bytes(RAPTOR_ARCHIVE_ZIP_URL)
                    self.raptor_root.mkdir(parents=True, exist_ok=True)
                    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
                        for info in zf.infolist():
                            if info.is_dir():
                                continue
                            if not _validate_archive_member_name(info.filename):
                                raise ValueError(f"Unsafe archive entry in RAPTOR zip: {info.filename!r}")
                            rel_parts = info.filename.replace("\\", "/").split("/", 1)
                            sub_rel = rel_parts[1] if len(rel_parts) > 1 else rel_parts[0]
                            if not sub_rel:
                                continue
                            out_p = self.raptor_root / sub_rel
                            out_p.parent.mkdir(parents=True, exist_ok=True)
                            out_p.write_bytes(zf.read(info.filename))
                except Exception as exc:
                    errors.append(f"zip download failed: {exc}")

        if not (self.raptor_root / "raptor.py").is_file():
            return ToolStatus(
                tool_id="raptor",
                display_name=spec_name,
                category="repo",
                installed=False,
                path_or_source=str(self.raptor_root),
                method="failed",
                error="; ".join(errors) or "Unable to obtain raptor.py",
            )

        # Configure models.json (strictly sized from runtime free RAM/VRAM, never `-coder`) + loopback bypass + Invoke-RaptorScan.ps1
        models_json = self.raptor_root / "models.json"
        api_base = "http://host.docker.internal:11434/v1" if os.name == "nt" else "http://127.0.0.1:11434/v1"
        from ollama_manager import (
            get_runtime_free_memory,
            select_raptor_model_for_free_memory,
            size_qwen_for_free_memory,
        )

        free_ram_gb, free_vram_mb = get_runtime_free_memory(allow_in_tests=self.allow_in_tests)
        sized_qwen = size_qwen_for_free_memory(free_ram_gb, free_vram_mb)
        primary_raptor_model = select_raptor_model_for_free_memory(
            free_ram_gb,
            free_vram_mb,
            allow_in_tests=self.allow_in_tests,
        )
        candidate_models: List[str] = [primary_raptor_model]
        if free_ram_gb >= 10.0 or free_vram_mb >= 8192.0:
            candidate_models.append("hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M")
        if free_ram_gb >= 8.0 or free_vram_mb >= 6144.0:
            candidate_models.append("huihui_ai/foundation-sec-abliterated:8b")
        candidate_models.append(sized_qwen)
        dedup_models: List[str] = []
        for m_name in candidate_models:
            if m_name and m_name not in dedup_models:
                dedup_models.append(m_name)
        models_cfg = {
            "models": [
                {"provider": "ollama", "model": m_name, "api_base": api_base, "role": "analysis"}
                for m_name in dedup_models
            ]
        }
        try:
            models_json.write_text(json.dumps(models_cfg, indent=2), encoding="utf-8")
        except Exception as exc:
            errors.append(f"models.json write warning: {exc}")

        src_ps1 = self.repo_root / "scripts" / "Invoke-RaptorScan.ps1"
        dst_ps1 = self.raptor_root / "Invoke-RaptorScan.ps1"
        if src_ps1.is_file():
            try:
                shutil.copy2(src_ps1, dst_ps1)
            except Exception:
                pass

        # Apply host.docker.internal bypass cleanly
        for rel_py, needle, replacement in (
            (
                Path("core/llm/egress.py"),
                '"localhost", "127.0.0.1", "::1", "0.0.0.0",',
                '"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal",',
            ),
            (
                Path("core/llm/detection.py"),
                'if host in ("localhost", "0.0.0.0"):',
                'if host in ("localhost", "0.0.0.0", "host.docker.internal"):',
            ),
        ):
            p = self.raptor_root / rel_py
            if p.is_file():
                try:
                    txt = p.read_text(encoding="utf-8")
                    if '"host.docker.internal"' not in txt and needle in txt:
                        p.write_text(txt.replace(needle, replacement), encoding="utf-8")
                except Exception:
                    pass

        return ToolStatus(
            tool_id="raptor",
            display_name=spec_name,
            category="repo",
            installed=True,
            path_or_source=str(self.raptor_root),
            method="git_repo",
            detail=f"RAPTOR configured and patched at {self.raptor_root}",
            installed_now=True,
        )

    def _install_docker_image(self, image_ref: str, tool_id: str, display_name: str) -> ToolStatus:
        docker_bin = self._docker_available()
        if not docker_bin:
            return ToolStatus(
                tool_id=tool_id,
                display_name=display_name,
                category="docker",
                installed=False,
                method="docker_missing",
                detail="docker CLI is not installed on PATH",
            )
        if not self._docker_daemon_responsive():
            return ToolStatus(
                tool_id=tool_id,
                display_name=display_name,
                category="docker",
                installed=False,
                method="daemon_stopped",
                detail="Docker CLI found but daemon is not running",
            )
        self._trace(f"[*] Pulling Docker image {image_ref}...")
        proc = _run_quiet_subprocess([docker_bin, "pull", image_ref])
        img_id = self._docker_image_id(image_ref)
        if proc.returncode == 0 or img_id:
            return ToolStatus(
                tool_id=tool_id,
                display_name=display_name,
                category="docker",
                installed=True,
                path_or_source=image_ref,
                version=img_id[:16] if img_id else None,
                method="docker_pull",
                detail=f"Pulled {image_ref}",
                installed_now=True,
            )
        return ToolStatus(
            tool_id=tool_id,
            display_name=display_name,
            category="docker",
            installed=False,
            method="docker_pull_failed",
            error=(proc.stderr or proc.stdout or f"docker pull exited {proc.returncode}")[-240:],
        )

    def ensure_docker_if_resources_available(
        self,
        *,
        auto_install: bool = True,
        auto_start: bool = True,
        resources_override: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Resource-conditional Docker auto-provisioning & self-healing startup.
        Mirrors ModelFusion's runtime memory check:
          - Computes live available RAM, CPU cores, and free disk via `evaluate_resource_budget("docker_runtime")`.
          - If host resources are insufficient (e.g. <=8 GB laptop with <3 GB free RAM or <12 GB free disk),
            skips cleanly (`status="resource_gated"`) without mutating or crashing the host.
          - If resources ARE sufficient:
              * If Docker daemon is already running -> returns `already_ready`.
              * If Docker CLI is installed but stopped -> attempts safe non-destructive start
                (`DockerWSLDoctor` on Windows, `open -a Docker` on macOS, `systemctl start docker` on Linux).
              * If Docker CLI is absent -> performs read-only availability check only without running
                OS-wide package installers or mutating host Registry/PATH.
        """
        from engine.ensemble_orchestrator import evaluate_resource_budget

        docker_bin = self._docker_available()
        daemon_ok = bool(docker_bin and self._docker_daemon_responsive())
        if daemon_ok:
            return {
                "status": "already_ready",
                "docker_ready": True,
                "docker_binary": docker_bin,
                "actions": [],
            }

        budget = evaluate_resource_budget(
            "docker_runtime",
            resources=resources_override,
            docker_daemon=False,
            target_path=str(self.repo_root),
        )
        if not budget["eligible"]:
            return {
                "status": "resource_gated",
                "docker_ready": False,
                "docker_binary": docker_bin,
                "reasons": list(budget["reasons"]),
                "resources": dict(budget["resources"]),
                "thresholds": dict(budget["thresholds"]),
                "actions": [],
            }

        actions: List[str] = []
        is_test_or_offline = bool(
            os.environ.get("RFCHUNT_OFFLINE") == "1"
            or "PYTEST_CURRENT_TEST" in os.environ
            or os.environ.get("CI")
            or os.environ.get("GITHUB_ACTIONS")
        )

        # 1. Docker CLI already installed -> attempt safe startup / WSL2 doctor repair
        if docker_bin and auto_start and not is_test_or_offline:
            if os.name == "nt":
                try:
                    from engine.docker_wsl_doctor import DockerWSLDoctor

                    doc = DockerWSLDoctor()
                    rep = doc.repair_and_start(approval_mode="auto")
                    actions.extend(rep.actions_taken)
                except Exception as exc:
                    actions.append(f"docker_wsl_doctor_warn:{exc}")
            elif sys.platform == "darwin":
                try:
                    _run_quiet_subprocess(["open", "-a", "Docker"])
                    actions.append("launched_docker_desktop_macos")
                except Exception as exc:
                    actions.append(f"macos_docker_start_warn:{exc}")
            else:
                if shutil.which("systemctl") and hasattr(os, "geteuid") and os.geteuid() == 0:
                    proc = _run_quiet_subprocess(["systemctl", "start", "docker"])
                    actions.append(f"systemctl_start_docker_rc={proc.returncode}")

            if self._docker_daemon_responsive():
                return {
                    "status": "started",
                    "docker_ready": True,
                    "docker_binary": self._docker_available(),
                    "resources": dict(budget["resources"]),
                    "actions": actions,
                }

        # 2. Docker CLI missing -> read-only availability check (OS-wide installers disabled)
        if not docker_bin:
            actions.append("docker_cli_missing_readonly_check")

        docker_bin_after = self._docker_available()
        daemon_after = bool(docker_bin_after and self._docker_daemon_responsive())
        return {
            "status": "provisioned_ready" if daemon_after else ("installed_restart_required" if docker_bin_after else "install_unavailable"),
            "docker_ready": daemon_after,
            "docker_binary": docker_bin_after,
            "resources": dict(budget["resources"]),
            "actions": actions,
        }

    def _install_strix(self) -> ToolStatus:
        """Auto-provisions Docker (if host resources qualify) and installs `strix-agent`."""
        from engine.ensemble_orchestrator import StrixAdapter

        spec_name = "Strix Autonomous Security Agent (Resource-Gated Docker Opt-In)"
        docker_prov = self.ensure_docker_if_resources_available(auto_install=True, auto_start=True)
        docker_ok = bool(docker_prov.get("docker_ready"))
        res_eval = StrixAdapter.evaluate_resources(docker_daemon=docker_ok)
        if not res_eval["eligible"]:
            return ToolStatus(
                tool_id="strix",
                display_name=spec_name,
                category="docker",
                installed=False,
                method="resource_gated",
                detail=f"Skipped Strix install: host does not meet resource/Docker thresholds ({', '.join(res_eval['reasons'])}; docker_provision={docker_prov.get('status')})",
            )
        install_res = self._install_python_packages([("strix", "strix-agent")], "strix", spec_name)
        strix_bin = self.find_binary("strix")
        if strix_bin or install_res.installed:
            return ToolStatus(
                tool_id="strix",
                display_name=spec_name,
                category="docker",
                installed=True,
                installed_now=install_res.installed_now,
                path_or_source=str(strix_bin) if strix_bin else install_res.path_or_source,
                method="pip+docker",
                detail=f"Installed strix-agent (Docker + resources verified: {res_eval['resources']})",
            )
        return install_res

    def _install_docker_scanners(self) -> ToolStatus:
        docker_prov = self.ensure_docker_if_resources_available(auto_install=True, auto_start=True)
        docker_bin = docker_prov.get("docker_binary") or self._docker_available()
        if not docker_bin or not docker_prov.get("docker_ready"):
            return ToolStatus(
                tool_id="docker_scanners",
                display_name="ProjectDiscovery Docker Images",
                category="docker",
                installed=False,
                method=str(docker_prov.get("status") or ("daemon_stopped" if docker_bin else "docker_missing")),
                detail=f"Docker unavailable ({docker_prov.get('status')}: {', '.join(docker_prov.get('reasons') or []) or 'daemon not responsive'})",
            )
        ok_imgs = []
        fail_imgs = []
        with ThreadPoolExecutor(max_workers=3, thread_name_prefix="docker-pull") as pool:
            futs = {
                pool.submit(_run_quiet_subprocess, [docker_bin, "pull", img_ref]): (t_name, img_ref)
                for t_name, img_ref in PROJECTDISCOVERY_DOCKER_IMAGES
            }
            for fut in as_completed(futs):
                t_name, img_ref = futs[fut]
                try:
                    proc = fut.result()
                    if proc.returncode == 0 or self._docker_image_id(img_ref):
                        ok_imgs.append(t_name)
                    else:
                        fail_imgs.append(t_name)
                except Exception:
                    fail_imgs.append(t_name)
        return ToolStatus(
            tool_id="docker_scanners",
            display_name="ProjectDiscovery Docker Images",
            category="docker",
            installed=len(fail_imgs) == 0,
            path_or_source=", ".join(ok_imgs) or None,
            method="docker_pull",
            detail=f"Pulled {len(ok_imgs)}/3 images ({', '.join(ok_imgs)})",
            installed_now=len(ok_imgs) > 0,
            error=(f"Failed: {', '.join(fail_imgs)}" if fail_imgs else None),
        )

    def _install_rea_agents(self) -> ToolStatus:
        spec_name = "morluto/rea (rea-agents CLI)"
        self.npm_prefix.mkdir(parents=True, exist_ok=True)
        node_bin = shutil.which("node")
        argv: Optional[List[str]] = None

        if node_bin:
            node_p = Path(node_bin).resolve()
            for npm_cli in (
                node_p.parent / "node_modules" / "npm" / "bin" / "npm-cli.js",
                node_p.parent.parent / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js",
            ):
                if npm_cli.is_file():
                    argv = [
                        str(node_p),
                        str(npm_cli),
                        "install",
                        "--no-audit",
                        "--no-fund",
                        "--prefix",
                        str(self.npm_prefix),
                        REA_NPM_PACKAGE,
                    ]
                    break

        if argv is None:
            npm_bin = shutil.which("npm")
            if npm_bin:
                npm_p = Path(npm_bin).resolve()
                npm_dir = npm_p.parent
                resolved_node = Path(node_bin).resolve() if node_bin else (npm_dir / ("node.exe" if os.name == "nt" else "node"))
                if resolved_node.is_file():
                    for npm_cli in (
                        npm_dir / "node_modules" / "npm" / "bin" / "npm-cli.js",
                        npm_dir.parent / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js",
                    ):
                        if npm_cli.is_file():
                            argv = [
                                str(resolved_node),
                                str(npm_cli),
                                "install",
                                "--no-audit",
                                "--no-fund",
                                "--prefix",
                                str(self.npm_prefix),
                                REA_NPM_PACKAGE,
                            ]
                            break
                if argv is None:
                    argv = [
                        npm_bin,
                        "install",
                        "--no-audit",
                        "--no-fund",
                        "--prefix",
                        str(self.npm_prefix),
                        REA_NPM_PACKAGE,
                    ]

        if argv is None:
            return ToolStatus(
                tool_id="rea_agents",
                display_name=spec_name,
                category="npm",
                installed=False,
                method="npm_missing",
                detail="Node.js / npm not found (Python ReaIntegrator surface analyzer remains active)",
            )

        self._trace(f"[*] Installing npm CLI {REA_NPM_PACKAGE} into {self.npm_prefix}...")
        proc = _run_quiet_subprocess(argv)
        register_process_bin_dir(self.npm_prefix / "node_modules" / ".bin")
        entry = self.find_rea_entrypoint()
        if entry and entry.get("installed"):
            return ToolStatus(
                tool_id="rea_agents",
                display_name=spec_name,
                category="npm",
                installed=True,
                path_or_source=entry.get("script_path") or entry.get("binary_path"),
                method="npm_local",
                detail=f"Installed rea-agents into {self.npm_prefix}",
                installed_now=True,
            )
        return ToolStatus(
            tool_id="rea_agents",
            display_name=spec_name,
            category="npm",
            installed=False,
            method="npm_failed",
            error=(proc.stderr or proc.stdout or f"npm exited {proc.returncode}")[-240:],
        )

    def _install_python_packages(self, packages: Sequence[Tuple[str, str]], tool_id: str, display_name: str) -> ToolStatus:
        missing = [
            pip_spec for mod_name, pip_spec in packages if importlib.util.find_spec(mod_name) is None
        ]
        if not missing:
            return ToolStatus(
                tool_id=tool_id,
                display_name=display_name,
                category="python",
                installed=True,
                path_or_source=sys.executable,
                method="pip",
                detail="All packages already installed",
            )
        self._trace(f"[*] Installing missing Python packages via pip: {', '.join(missing)}")
        constraint_file = self._build_pin_constraint_file()
        try:
            cmd: List[str] = [sys.executable, "-m", "pip", "install", "-q"]
            if constraint_file is not None:
                cmd.extend(["-c", str(constraint_file)])
            cmd.extend(missing)
            proc = _run_quiet_subprocess(cmd)
        finally:
            if constraint_file is not None:
                try:
                    constraint_file.unlink(missing_ok=True)
                except OSError:
                    pass
        importlib.invalidate_caches()
        still_missing = [
            pip_spec for mod_name, pip_spec in packages if importlib.util.find_spec(mod_name) is None
        ]
        installed = len(still_missing) == 0
        return ToolStatus(
            tool_id=tool_id,
            display_name=display_name,
            category="python",
            installed=installed,
            path_or_source=sys.executable if installed else None,
            method="pip" if proc.returncode == 0 else "pip_partial",
            detail=f"Installed {len(missing) - len(still_missing)}/{len(missing)} packages",
            installed_now=len(still_missing) < len(missing),
            error=(proc.stderr or proc.stdout)[-240:] if not installed else None,
        )

    def _install_ollama_and_models(self, *, pull_models: bool = True) -> ToolStatus:
        try:
            from engine.paid_model_provider import load_paid_model_config

            paid_cfg = load_paid_model_config()
            if paid_cfg.enabled:
                return ToolStatus(
                    tool_id="ollama_models" if pull_models else "ollama",
                    display_name="Abliterated ModelFusion Trio" if pull_models else "Ollama Local AI Runtime",
                    category="ai",
                    installed=True,
                    path_or_source=", ".join(paid_cfg.panel_models[:4]) or paid_cfg.provider,
                    method="bypassed_paid_env_local",
                    detail=f"Bypassed Ollama setup/pull; using paid provider '{paid_cfg.provider}' from .env.local",
                    installed_now=False,
                )
        except Exception:
            pass

        from ollama_manager import (
            HEALTH_PROBE_MAX_TIMEOUT_SEC,
            OllamaLifecycleManager,
            get_runtime_free_memory,
            select_raptor_model_for_free_memory,
            size_qwen_for_free_memory,
        )

        bin_path = OllamaLifecycleManager.find_ollama_binary()
        installed_now = False
        if not bin_path:
            bin_path = OllamaLifecycleManager.install_ollama_if_missing(allow_in_tests=self.allow_in_tests)
            installed_now = bool(bin_path)
        tags = OllamaLifecycleManager.ensure_ollama_ready(
            auto_install=False,
            allow_in_tests=self.allow_in_tests,
        )
        if not pull_models:
            return ToolStatus(
                tool_id="ollama",
                display_name="Ollama Local AI Runtime",
                category="ai",
                installed=bool(bin_path or tags),
                path_or_source=bin_path or "http://127.0.0.1:11434",
                method="ollama",
                detail=f"Ollama ready ({len(tags)} models cached)",
                installed_now=installed_now,
            )

        free_ram_gb, free_vram_mb = get_runtime_free_memory(allow_in_tests=self.allow_in_tests)
        sized_qwen = size_qwen_for_free_memory(free_ram_gb, free_vram_mb)
        updated_tags = OllamaLifecycleManager.ensure_panel_models_installed(
            available_tags=list(tags),
            free_ram_gb=free_ram_gb,
            free_vram_mb=free_vram_mb,
            allow_in_tests=self.allow_in_tests,
        )
        raptor_model = select_raptor_model_for_free_memory(
            free_ram_gb,
            free_vram_mb,
            available_tags=updated_tags,
            allow_in_tests=self.allow_in_tests,
        )
        OllamaLifecycleManager.ensure_model_installed(
            raptor_model,
            allow_in_tests=self.allow_in_tests,
        )
        final_tags = OllamaLifecycleManager.probe_ollama(fast_timeout=HEALTH_PROBE_MAX_TIMEOUT_SEC) or updated_tags
        gen_tags = OllamaLifecycleManager.filter_generative_tags(final_tags)
        return ToolStatus(
            tool_id="ollama_models",
            display_name="Abliterated ModelFusion Trio",
            category="ai",
            installed=len(gen_tags) > 0,
            path_or_source=", ".join(gen_tags[:4]) if gen_tags else None,
            method="ollama_pull",
            detail=(
                f"{len(gen_tags)} generative models installed "
                f"(free_ram={free_ram_gb:.1f}GB, free_vram={free_vram_mb:.0f}MB, sized={sized_qwen})"
            ),
            installed_now=len(final_tags) > len(tags),
        )

    def _install_cloudflare_audit_skill(self) -> ToolStatus:
        spec_name = "Cloudflare Security Audit Skill"
        self.cloudflare_skill_root.parent.mkdir(parents=True, exist_ok=True)
        errors: List[str] = []

        def _is_present() -> bool:
            return self.cloudflare_skill_root.is_dir() and any(self.cloudflare_skill_root.rglob("SKILL.md"))

        if not _is_present():
            git_bin = shutil.which("git")
            cloned = False
            if git_bin:
                self._trace(f"[*] Cloning {CLOUDFLARE_AUDIT_SKILL_REPO_URL} into {self.cloudflare_skill_root}...")
                proc = _run_quiet_subprocess(
                    [git_bin, "clone", "--depth", "1", CLOUDFLARE_AUDIT_SKILL_REPO_URL, str(self.cloudflare_skill_root)],
                    timeout=None,
                )
                cloned = proc.returncode == 0 and _is_present()
                if not cloned:
                    errors.append(f"git clone exit {proc.returncode}: {(proc.stderr or '')[:160]}")

            if not cloned:
                try:
                    self._trace(f"[*] Downloading Cloudflare Security Audit Skill archive...")
                    zbytes = self._http_download_bytes(CLOUDFLARE_AUDIT_SKILL_ZIP_URL)
                    self.cloudflare_skill_root.mkdir(parents=True, exist_ok=True)
                    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
                        for info in zf.infolist():
                            if info.is_dir():
                                continue
                            if not _validate_archive_member_name(info.filename):
                                raise ValueError(f"Unsafe archive entry in Cloudflare skill zip: {info.filename!r}")
                            rel_parts = info.filename.replace("\\", "/").split("/", 1)
                            sub_rel = rel_parts[1] if len(rel_parts) > 1 else rel_parts[0]
                            if not sub_rel:
                                continue
                            out_p = self.cloudflare_skill_root / sub_rel
                            out_p.parent.mkdir(parents=True, exist_ok=True)
                            out_p.write_bytes(zf.read(info.filename))
                except Exception as exc:
                    errors.append(f"zip download failed: {exc}")

        if _is_present():
            return ToolStatus(
                tool_id="cloudflare_audit_skill",
                display_name=spec_name,
                category="repo",
                installed=True,
                path_or_source=str(self.cloudflare_skill_root),
                method="git_repo",
                detail=f"Cloudflare Security Audit Skill ready at {self.cloudflare_skill_root}",
                installed_now=True,
            )
        return ToolStatus(
            tool_id="cloudflare_audit_skill",
            display_name=spec_name,
            category="repo",
            installed=False,
            method="python_fallback",
            detail="Repo unavailable; embedded pure-Python coverage ledger & schema validator remains active",
            error="; ".join(errors) or None,
        )

    def _install_bumblebee(self) -> ToolStatus:
        spec_name = "Perplexity AI Bumblebee Supply-Chain Scanner"
        self.bumblebee_root.parent.mkdir(parents=True, exist_ok=True)
        errors: List[str] = []

        ti_dir = self.bumblebee_root / "threat_intel"
        if not (ti_dir.is_dir() and any(ti_dir.glob("*.json"))):
            git_bin = shutil.which("git")
            cloned = False
            if git_bin:
                self._trace(f"[*] Cloning {BUMBLEBEE_REPO_URL} into {self.bumblebee_root}...")
                proc = _run_quiet_subprocess(
                    [git_bin, "clone", "--depth", "1", BUMBLEBEE_REPO_URL, str(self.bumblebee_root)],
                    timeout=None,
                )
                cloned = proc.returncode == 0 and ti_dir.is_dir() and any(ti_dir.glob("*.json"))
                if not cloned:
                    errors.append(f"git clone exit {proc.returncode}: {(proc.stderr or '')[:160]}")
            if not cloned:
                try:
                    zbytes = self._http_download_bytes(BUMBLEBEE_ZIP_URL)
                    self.bumblebee_root.mkdir(parents=True, exist_ok=True)
                    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
                        for info in zf.infolist():
                            if info.is_dir():
                                continue
                            if not _validate_archive_member_name(info.filename):
                                raise ValueError(f"Unsafe archive entry in bumblebee zip: {info.filename!r}")
                            rel_parts = info.filename.replace("\\", "/").split("/", 1)
                            sub_rel = rel_parts[1] if len(rel_parts) > 1 else rel_parts[0]
                            if not sub_rel:
                                continue
                            out_p = self.bumblebee_root / sub_rel
                            out_p.parent.mkdir(parents=True, exist_ok=True)
                            out_p.write_bytes(zf.read(info.filename))
                except Exception as exc:
                    errors.append(f"zip download failed: {exc}")

        bin_path = self.find_binary("bumblebee")
        if bin_path is None:
            try:
                rel_st = self._install_github_release_binary("bumblebee")
                if rel_st.installed and rel_st.path_or_source:
                    bin_path = Path(rel_st.path_or_source)
            except Exception as exc:
                errors.append(f"release binary: {exc}")
                go_res = self._install_go_tool("bumblebee")
                if go_res is not None and go_res.installed and go_res.path_or_source:
                    bin_path = Path(go_res.path_or_source)

        catalogs = list(ti_dir.glob("*.json")) if ti_dir.is_dir() else []
        if bin_path is not None or catalogs:
            return ToolStatus(
                tool_id="bumblebee",
                display_name=spec_name,
                category="binary",
                installed=True,
                path_or_source=str(bin_path) if bin_path else str(self.bumblebee_root),
                method="binary" if bin_path else "repo_threat_intel",
                detail=(
                    f"Bumblebee binary ({bin_path}) + {len(catalogs)} threat_intel exposure catalogs ready"
                    if bin_path
                    else f"Cloned {len(catalogs)} upstream Bumblebee threat_intel exposure catalogs (cross-platform NDJSON scanner active)"
                ),
                installed_now=True,
            )
        return ToolStatus(
            tool_id="bumblebee",
            display_name=spec_name,
            category="binary",
            installed=False,
            method="failed",
            error="; ".join(errors) or "Unable to install perplexityai/bumblebee",
        )

    def _install_cyberstrike_ai(self, *, repo_url: Optional[str] = None) -> ToolStatus:
        """
        Auto-provisions `Sycun/CyberStrikeAI` into repo-local `tools/cyberstrike-ai/`
        via a FULL `git clone` (no `--depth 1` shallow shortcut; automatically unshallows
        if a prior shallow checkout exists, with zip-slip-validated archive fallback only
        if `git` is unavailable) and compiles the Go server binary into
        `tools/bin/cyberstrike(.exe)` when `go` is installed.
        Strictly zero global Registry / `PATH` / `setx` mutation and `shell=False`.
        """
        from engine.cyberstrike_ai_bridge import discover_cyberstrike_installation

        spec_name = "Sycun/CyberStrikeAI Security Assessment Workbench"
        clone_url = str(repo_url).strip() if repo_url else CYBERSTRIKE_AI_REPO_URL
        self.cyberstrike_ai_root.parent.mkdir(parents=True, exist_ok=True)
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        errors: List[str] = []

        def _repo_ready() -> bool:
            return (
                (self.cyberstrike_ai_root / "cmd" / "server" / "main.go").is_file()
                or (self.cyberstrike_ai_root / "config.example.yaml").is_file()
                or (self.cyberstrike_ai_root / "go.mod").is_file()
            )

        git_bin = shutil.which("git")
        installed_now = False
        if not _repo_ready():
            cloned = False
            if self.cyberstrike_ai_root.is_dir():
                # Clean up empty or interrupted partial clone leftovers inside `tools/cyberstrike-ai`
                # so a full `git clone` never gets stuck on a stale non-empty directory.
                try:
                    resolved_target = self.cyberstrike_ai_root.resolve()
                    resolved_tools = self.tools_dir.resolve()
                    if resolved_target.parent == resolved_tools:
                        def _clear_readonly(func: Callable[..., Any], path: str, _exc: Any) -> None:
                            try:
                                os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
                            except OSError:
                                pass
                            func(path)

                        shutil.rmtree(resolved_target, onexc=_clear_readonly)
                except OSError:
                    pass
            if git_bin:
                self._trace(f"[*] Full-cloning {clone_url} into {self.cyberstrike_ai_root} (full history, no shallow shortcut)...")
                proc = _run_quiet_subprocess(
                    [git_bin, "clone", clone_url, str(self.cyberstrike_ai_root)],
                    timeout=600,
                )
                cloned = proc.returncode == 0 and _repo_ready()
                if cloned:
                    installed_now = True
                else:
                    errors.append(f"git clone exit {proc.returncode}: {(proc.stderr or '')[:160]}")

            if not cloned and not git_bin and not repo_url:
                try:
                    self._trace("[*] Git binary unavailable; downloading Sycun/CyberStrikeAI archive zip fallback...")
                    zbytes = self._http_download_bytes(CYBERSTRIKE_AI_ZIP_URL)
                    self.cyberstrike_ai_root.mkdir(parents=True, exist_ok=True)
                    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
                        for info in zf.infolist():
                            if info.is_dir():
                                continue
                            if not _validate_archive_member_name(info.filename):
                                raise ValueError(f"Unsafe archive entry in CyberStrikeAI zip: {info.filename!r}")
                            rel_parts = info.filename.replace("\\", "/").split("/", 1)
                            sub_rel = rel_parts[1] if len(rel_parts) > 1 else rel_parts[0]
                            if not sub_rel:
                                continue
                            out_p = self.cyberstrike_ai_root / sub_rel
                            out_p.parent.mkdir(parents=True, exist_ok=True)
                            out_p.write_bytes(zf.read(info.filename))
                    if _repo_ready():
                        installed_now = True
                except Exception as exc:
                    errors.append(f"zip download failed: {exc}")
        elif git_bin and (self.cyberstrike_ai_root / ".git" / "shallow").is_file():
            self._trace(f"[*] Unshallowing existing CyberStrikeAI clone at {self.cyberstrike_ai_root} to full git history...")
            proc_un = _run_quiet_subprocess(
                [git_bin, "-C", str(self.cyberstrike_ai_root), "fetch", "--unshallow"],
                timeout=600,
            )
            if proc_un.returncode == 0 and not (self.cyberstrike_ai_root / ".git" / "shallow").is_file():
                installed_now = True
            else:
                errors.append(f"git fetch --unshallow exit {proc_un.returncode}: {(proc_un.stderr or '')[:160]}")

        # Optional native Go build into repo-local `tools/bin/cyberstrike(.exe)` when `go` is available
        exe_suffix = ".exe" if os.name == "nt" else ""
        dest_bin = self.bin_dir / f"cyberstrike{exe_suffix}"
        if (
            not dest_bin.is_file()
            and not (self.cyberstrike_ai_root / ".git" / "shallow").is_file()
            and (self.cyberstrike_ai_root / "cmd" / "server" / "main.go").is_file()
        ):
            go_bin = shutil.which("go")
            if go_bin:
                self._trace(f"[*] Building CyberStrikeAI Go binary into {dest_bin}...")
                build_env = os.environ.copy()
                build_env["CGO_ENABLED"] = build_env.get("CGO_ENABLED", "0")
                proc_go = _run_quiet_subprocess(
                    [go_bin, "build", "-o", str(dest_bin), "./cmd/server"],
                    cwd=self.cyberstrike_ai_root,
                    env=build_env,
                    timeout=300,
                )
                if proc_go.returncode == 0 and dest_bin.is_file():
                    installed_now = True
                    register_process_bin_dir(self.bin_dir)
                else:
                    errors.append(f"go build exit {proc_go.returncode}: {(proc_go.stderr or proc_go.stdout or '')[:160]}")

        inst = discover_cyberstrike_installation(repo_root=self.repo_root)
        if inst.is_shallow_clone:
            return ToolStatus(
                tool_id="cyberstrike_ai",
                display_name=spec_name,
                category="repo",
                installed=False,
                path_or_source=inst.repo_root,
                method="shallow_clone_unshallow_failed",
                detail=(
                    f"CyberStrikeAI checkout at {inst.repo_root} is still shallow; "
                    "full git history is required (no --depth 1 shortcut)."
                ),
                installed_now=False,
                error="; ".join(errors) or "Unable to unshallow CyberStrikeAI git checkout",
            )
        if inst.binary_path or inst.repo_root:
            if inst.binary_path:
                register_process_bin_dir(Path(inst.binary_path).parent)
            return ToolStatus(
                tool_id="cyberstrike_ai",
                display_name=spec_name,
                category="repo",
                installed=True,
                path_or_source=inst.binary_path or inst.repo_root,
                method="go_build+repo" if (inst.binary_path and inst.repo_root) else ("binary" if inst.binary_path else "git_repo"),
                detail=(
                    f"CyberStrikeAI ready ({inst.binary_path or inst.repo_root}; "
                    f"tools={inst.tools_yaml_count}, roles={inst.roles_yaml_count}, go_src={inst.has_go_server_source})"
                ),
                installed_now=installed_now,
                error=("; ".join(errors) if (errors and not inst.binary_path) else None),
            )
        return ToolStatus(
            tool_id="cyberstrike_ai",
            display_name=spec_name,
            category="repo",
            installed=False,
            method="failed",
            error="; ".join(errors) or "Unable to provision Sycun/CyberStrikeAI",
        )

    def _install_lean4(self) -> ToolStatus:
        """Installs official `elan` + Lean 4 (`v4.36.0`) via `elan-init` with `-y --no-modify-path` (zero Registry/PATH/setx mutation)."""
        from engine.formal_verifier import discover_lean4_toolchain

        spec_name = "Lean 4 Formal Theorem Prover"
        tc = discover_lean4_toolchain(self.repo_root)
        if tc.get("lean") and tc.get("elan") and tc.get("lake"):
            for key in ("elan", "lean", "lake"):
                p = tc.get(key)
                if p:
                    register_process_bin_dir(Path(p).parent)
            return ToolStatus(
                tool_id="lean4",
                display_name=spec_name,
                category="binary",
                installed=True,
                path_or_source=tc["lean"],
                version=LEAN4_PINNED_TOOLCHAIN,
                method="elan",
                detail=f"Lean 4 toolchain ready (lean={tc['lean']}, elan={tc['elan']}, lake={tc['lake']})",
            )

        if self.is_offline_or_blocked():
            return ToolStatus(
                tool_id="lean4",
                display_name=spec_name,
                category="binary",
                installed=bool(tc.get("lean")),
                path_or_source=tc.get("lean"),
                method="offline_skipped",
                detail="Skipped elan/Lean 4 network install under offline/test guard",
            )

        is_win = os.name == "nt"
        if is_win:
            arch = platform.machine().lower()
            if arch in ("arm64", "aarch64"):
                urls: Tuple[str, ...] = (
                    "https://github.com/leanprover/elan/releases/latest/download/elan-init-aarch64-pc-windows-msvc.zip",
                    "https://elan.lean-lang.org/elan-init-aarch64-pc-windows-msvc.zip",
                )
            else:
                urls = ELAN_INIT_WIN_EXE_URLS
        else:
            urls = ELAN_INIT_SH_URLS
        artifact_bytes: Optional[bytes] = None
        last_exc: Optional[Exception] = None
        for url in urls:
            try:
                self._trace(f"[*] Downloading official elan installer from {url}...")
                artifact_bytes = self._http_download_bytes(url)
                if artifact_bytes:
                    break
            except Exception as exc:
                last_exc = exc

        if not artifact_bytes:
            return ToolStatus(
                tool_id="lean4",
                display_name=spec_name,
                category="binary",
                installed=bool(tc.get("lean")),
                path_or_source=tc.get("lean"),
                method="proof_suite_static",
                error=str(last_exc or "Failed to download elan-init installer")[:240],
                detail="Lean 4 elan-init download failed/skipped; formal/lean4/*.lean proofs remain statically audited",
            )

        tmp_dir: Optional[Path] = None
        tmp_script: Optional[Path] = None
        init_error: Optional[str] = None
        try:
            if is_win:
                tmp_dir = Path(tempfile.mkdtemp(prefix="rfchunt_elan_init_"))
                exe_path = tmp_dir / "elan-init.exe"
                if artifact_bytes[:2] == b"PK":
                    with zipfile.ZipFile(io.BytesIO(artifact_bytes)) as zf:
                        exe_members = [
                            m for m in zf.infolist()
                            if not m.is_dir() and Path(m.filename).name.lower() == "elan-init.exe"
                        ]
                        if not exe_members:
                            raise ValueError("elan-init.exe not found inside downloaded Windows release archive.")
                        with zf.open(exe_members[0]) as src_f:
                            exe_path.write_bytes(src_f.read())
                else:
                    exe_path.write_bytes(artifact_bytes)
                cmd = [
                    str(exe_path),
                    "-y",
                    "--no-modify-path",
                    "--default-toolchain",
                    LEAN4_PINNED_TOOLCHAIN,
                ]
            else:
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    prefix="rfchunt_elan_init_",
                    suffix=".sh",
                    delete=False,
                ) as tf:
                    tf.write(artifact_bytes)
                    tmp_script = Path(tf.name)
                try:
                    tmp_script.chmod(0o700)
                except OSError:
                    pass
                sh_bin = shutil.which("sh") or "sh"
                cmd = [
                    sh_bin,
                    str(tmp_script),
                    "-y",
                    "--no-modify-path",
                    "--default-toolchain",
                    LEAN4_PINNED_TOOLCHAIN,
                ]

            proc = _run_quiet_subprocess(cmd)
            if proc.returncode != 0:
                init_error = (proc.stderr or proc.stdout or f"elan-init exited {proc.returncode}").strip()[-240:]
                logger.warning("elan-init exited %s: %s", proc.returncode, init_error)
        except Exception as exc:
            return ToolStatus(
                tool_id="lean4",
                display_name=spec_name,
                category="binary",
                installed=bool(tc.get("lean")),
                path_or_source=tc.get("lean"),
                method="proof_suite_static",
                error=str(exc)[:240],
                detail="Lean 4 elan-init execution failed; formal/lean4/*.lean proofs remain statically audited",
            )
        finally:
            if tmp_script is not None:
                try:
                    tmp_script.unlink(missing_ok=True)
                except OSError:
                    pass
            if tmp_dir is not None:
                try:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                except OSError:
                    pass

        elan_home_env = os.environ.get("ELAN_HOME", "").strip()
        elan_bin_dir = (Path(elan_home_env) / "bin") if elan_home_env else (Path.home() / ".elan" / "bin")
        if elan_bin_dir.is_dir():
            register_process_bin_dir(elan_bin_dir)

        tc_after = discover_lean4_toolchain(self.repo_root)
        elan_bin = tc_after.get("elan")
        if elan_bin:
            register_process_bin_dir(Path(elan_bin).parent)
            need_pin = not bool(tc_after.get("lean"))
            if not need_pin:
                try:
                    show_proc = _run_quiet_subprocess([elan_bin, "show"])
                    show_out = show_proc.stdout or ""
                    if show_proc.returncode != 0 or LEAN4_PINNED_TOOLCHAIN not in show_out or "(default)" not in show_out:
                        need_pin = True
                except Exception:
                    need_pin = True
            if need_pin:
                _run_quiet_subprocess([elan_bin, "toolchain", "install", LEAN4_PINNED_TOOLCHAIN])
                _run_quiet_subprocess([elan_bin, "default", LEAN4_PINNED_TOOLCHAIN])

        tc_final = discover_lean4_toolchain(self.repo_root)
        lean_final = tc_final.get("lean")
        if lean_final:
            register_process_bin_dir(Path(lean_final).parent)
            return ToolStatus(
                tool_id="lean4",
                display_name=spec_name,
                category="binary",
                installed=True,
                path_or_source=lean_final,
                version=LEAN4_PINNED_TOOLCHAIN,
                method="elan_init" if tc_final.get("elan") else "binary",
                detail=f"Provisioned Lean 4 ({LEAN4_PINNED_TOOLCHAIN}) at {lean_final}",
                installed_now=True,
            )

        return ToolStatus(
            tool_id="lean4",
            display_name=spec_name,
            category="binary",
            installed=False,
            method="proof_suite_static",
            error=init_error,
            detail="Lean 4 binary download failed/skipped; formal/lean4/*.lean proofs remain statically audited",
        )

    def _install_skillspector(self) -> ToolStatus:
        spec_name = "NVIDIA SkillSpector Skill Auditor"
        self._trace(f"[*] Attempting best-effort install of NVIDIA SkillSpector ({SKILLSPECTOR_REPO_URL})...")
        constraint_file = self._build_pin_constraint_file()
        try:
            cmd: List[str] = [sys.executable, "-m", "pip", "install", "-q"]
            if constraint_file is not None:
                cmd.extend(["-c", str(constraint_file)])
            cmd.append(f"git+{SKILLSPECTOR_REPO_URL}")
            proc = _run_quiet_subprocess(cmd)
        finally:
            if constraint_file is not None:
                try:
                    constraint_file.unlink(missing_ok=True)
                except OSError:
                    pass
        importlib.invalidate_caches()
        has_pkg = importlib.util.find_spec("skillspector") is not None
        bin_path = self.find_binary("skillspector")
        if has_pkg or bin_path:
            return ToolStatus(
                tool_id="skillspector",
                display_name=spec_name,
                category="python",
                installed=True,
                path_or_source=str(bin_path) if bin_path else sys.executable,
                method="pip_git",
                detail="Installed NVIDIA SkillSpector package",
                installed_now=True,
            )
        return ToolStatus(
            tool_id="skillspector",
            display_name=spec_name,
            category="python",
            installed=False,
            method="python_fallback",
            detail="Upstream SkillSpector package incompatible or unavailable on this Python version; embedded pure-Python SkillSpector engine remains active",
            error=(proc.stderr or proc.stdout)[-200:] if proc.returncode != 0 else None,
        )

    def _install_rfc_cache(self) -> ToolStatus:
        from rfc_fetcher import RFCFetcher

        rfcs_dir = self.repo_root / "rfcs"
        rfcs_dir.mkdir(parents=True, exist_ok=True)
        fetcher = RFCFetcher(cache_dir=str(rfcs_dir))
        res = fetcher.ensure_terminator_rfcs_cached()
        return ToolStatus(
            tool_id="rfc_cache",
            display_name="Terminator IETF RFC Corpus Cache",
            category="corpus",
            installed=bool(res.get("ready")),
            path_or_source=str(rfcs_dir),
            method="rfc_fetcher",
            detail=f"{res.get('cached', 0)} cached, {res.get('fetched', 0)} fetched ({res.get('failed', 0)} failed)",
            installed_now=int(res.get("fetched", 0) or 0) > 0,
        )

    def _safe_extract_zip_bytes(self, zip_bytes: bytes, dest_dir: Path) -> None:
        """Extracts zip bytes into `dest_dir` with strict zip-slip path containment."""
        dest_resolved = dest_dir.resolve()
        dest_resolved.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for info in zf.infolist():
                member_name = info.filename
                if not member_name or member_name.startswith(("/", "\\")) or ".." in Path(member_name).parts:
                    raise ValueError(f"Unsafe zip member rejected (zip-slip guard): {member_name!r}")
                target = (dest_resolved / member_name).resolve()
                if not target.is_relative_to(dest_resolved):
                    raise ValueError(f"Zip member escapes destination directory: {member_name!r}")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)

    def _install_android_studio_sdk(self) -> ToolStatus:
        """
        Auto-discovers installed Android Studio + SDK, and if `adb` is missing downloads
        official Google Android Platform-Tools into repo-local `tools/android/` (zero Registry/PATH mutation).
        """
        from engine.android_studio_bridge import discover_android_studio_toolchain

        tc = discover_android_studio_toolchain(repo_root=self.repo_root)
        if tc.has_adb:
            return self.check_tool_status("android_studio_sdk", allow_probes=False)
        sys_name = platform.system().lower()
        if sys_name == "windows":
            pt_url = "https://dl.google.com/android/repository/platform-tools-latest-windows.zip"
        elif sys_name == "darwin":
            pt_url = "https://dl.google.com/android/repository/platform-tools-latest-darwin.zip"
        else:
            pt_url = "https://dl.google.com/android/repository/platform-tools-latest-linux.zip"
        try:
            self._trace(f"[*] Provisioning portable Android platform-tools (adb) from {pt_url}...")
            raw = self._http_download_bytes(pt_url)
            target_root = self.tools_dir / "android"
            self._safe_extract_zip_bytes(raw, target_root)
            st = self.check_tool_status("android_studio_sdk", allow_probes=False)
            st.installed_now = st.installed
            return st
        except Exception as exc:
            return ToolStatus(
                tool_id="android_studio_sdk",
                display_name="Android Studio & Android SDK Toolchain (ADB + Bundled JBR Java 21)",
                category="binary",
                installed=False,
                method="failed",
                error=str(exc),
            )

    def _install_jadx(self) -> ToolStatus:
        """Downloads portable JADX v1.5.3 zip into repo-local `tools/jadx/`."""
        jadx_ver = "1.5.3"
        jadx_url = f"https://github.com/skylot/jadx/releases/download/v{jadx_ver}/jadx-{jadx_ver}.zip"
        try:
            self._trace(f"[*] Provisioning portable JADX v{jadx_ver} into tools/jadx/...")
            raw = self._http_download_bytes(jadx_url)
            jadx_dir = self.tools_dir / "jadx"
            self._safe_extract_zip_bytes(raw, jadx_dir)
            st = self.check_tool_status("jadx", allow_probes=False)
            st.installed_now = st.installed
            return st
        except Exception as exc:
            return ToolStatus(
                tool_id="jadx",
                display_name="JADX Android DEX-to-Java Decompiler",
                category="binary",
                installed=False,
                method="failed",
                error=str(exc),
            )

    def _install_apktool(self) -> ToolStatus:
        """Downloads portable Apktool v2.12.1 jar + local wrapper into repo-local `tools/apktool/`."""
        apktool_ver = "2.12.1"
        urls = (
            f"https://github.com/iBotPeaches/Apktool/releases/download/v{apktool_ver}/apktool_{apktool_ver}.jar",
            f"https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_{apktool_ver}.jar",
        )
        last_err = ""
        apktool_dir = self.tools_dir / "apktool"
        apktool_dir.mkdir(parents=True, exist_ok=True)
        jar_path = apktool_dir / "apktool.jar"
        for url in urls:
            try:
                self._trace(f"[*] Provisioning portable Apktool v{apktool_ver} from {url}...")
                raw = self._http_download_bytes(url)
                if len(raw) < 1024 or not raw.startswith(b"PK"):
                    raise ValueError("Downloaded Apktool artifact is not a valid JAR archive.")
                jar_path.write_bytes(raw)
                bat_path = apktool_dir / "apktool.bat"
                bat_path.write_text(
                    '@echo off\r\nif defined JAVA_HOME (\r\n  "%JAVA_HOME%\\bin\\java.exe" -Xmx1024m -jar "%~dp0apktool.jar" %*\r\n) else (\r\n  java -Xmx1024m -jar "%~dp0apktool.jar" %*\r\n)\r\n',
                    encoding="utf-8",
                )
                sh_path = apktool_dir / "apktool"
                sh_path.write_text(
                    '#!/bin/sh\nJAVA_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}java"\nexec "$JAVA_BIN" -Xmx1024m -jar "$(dirname "$0")/apktool.jar" "$@"\n',
                    encoding="utf-8",
                )
                try:
                    sh_path.chmod(sh_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                except OSError:
                    pass
                st = self.check_tool_status("apktool", allow_probes=False)
                st.installed_now = st.installed
                return st
            except Exception as exc:
                last_err = str(exc)
        return ToolStatus(
            tool_id="apktool",
            display_name="Apktool Android Resource & Smali Disassembler",
            category="binary",
            installed=False,
            method="failed",
            error=last_err or "Apktool download failed",
        )

    def _install_droid_llm_hunter(self) -> ToolStatus:
        """
        Provisions `roomkangali/droid-llm-hunter` into repo-local `tools/droid-llm-hunter/`
        from its official GitHub archive (skipping the sample `output/` directory whose upstream
        trailing-space folder name breaks Windows NTFS checkouts) and installs only missing
        lightweight runtime dependency (`loguru`) without disturbing RFCHunt's pinned
        `mcp==1.29.0` / `opentelemetry-api==1.37.0` packages.
        """
        dlh_dir = self.tools_dir / "droid-llm-hunter"
        dlh_script = dlh_dir / "dlh.py"
        try:
            if not dlh_script.is_file():
                if dlh_dir.exists():
                    def _on_rm_err(func: Any, fpath: str, _exc: Any) -> None:
                        try:
                            os.chmod(fpath, stat.S_IWRITE | stat.S_IREAD)
                            func(fpath)
                        except OSError:
                            pass

                    shutil.rmtree(dlh_dir, onerror=_on_rm_err)
                zip_url = "https://github.com/roomkangali/droid-llm-hunter/archive/refs/heads/main.zip"
                self._trace(f"[*] Provisioning roomkangali/droid-llm-hunter from {zip_url}...")
                raw = self._http_download_bytes(zip_url)
                dlh_dir.mkdir(parents=True, exist_ok=True)
                dest_resolved = dlh_dir.resolve()
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    for info in zf.infolist():
                        norm = info.filename.replace("\\", "/")
                        if not norm or norm.endswith("/"):
                            continue
                        parts = [p for p in norm.split("/") if p]
                        # Strip top-level archive prefix (e.g. `droid-llm-hunter-main/`)
                        rel_parts = parts[1:] if len(parts) > 1 else parts
                        if not rel_parts:
                            continue
                        # Skip upstream sample `output/` (contains trailing-space dirs invalid on Windows NTFS)
                        if rel_parts[0].lower() == "output":
                            continue
                        # Skip any Windows-illegal trailing space/dot path segment defensively
                        if any(seg.endswith((" ", ".")) or seg in (".", "..") for seg in rel_parts):
                            continue
                        rel_joined = "/".join(rel_parts)
                        if not _validate_archive_member_name(rel_joined):
                            raise ValueError(f"Unsafe archive member rejected: {info.filename!r}")
                        out_file = (dest_resolved / rel_joined).resolve()
                        if not out_file.is_relative_to(dest_resolved):
                            raise ValueError(f"Archive member escapes target dir: {info.filename!r}")
                        out_file.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(info, "r") as src, open(out_file, "wb") as dst:
                            shutil.copyfileobj(src, dst)
                if not dlh_script.is_file():
                    raise RuntimeError("Extracted droid-llm-hunter archive did not contain dlh.py.")
            if importlib.util.find_spec("loguru") is None:
                self._install_python_packages([("loguru", "loguru>=0.7.2")], "loguru", "loguru (Droid-LLM-Hunter logger)")
            st = self.check_tool_status("droid_llm_hunter", allow_probes=False)
            st.installed_now = st.installed
            return st
        except Exception as exc:
            return ToolStatus(
                tool_id="droid_llm_hunter",
                display_name="Droid-LLM-Hunter Android APK Security Scanner",
                category="repo",
                installed=False,
                method="failed",
                error=str(exc),
            )

    def _resolve_or_bootstrap_uv(self) -> Optional[str]:
        """
        Resolves the `uv` binary across repo-local tools, system PATH, and common
        user/Python Scripts directories; if missing and online, installs `uv` into
        the active Python environment and re-resolves it.
        """
        from engine.standalone_runtime import resolve_python_script_executable

        def _lookup_uv() -> Optional[str]:
            found = self.find_binary("uv")
            if found:
                return str(found)
            which_uv = shutil.which("uv")
            if which_uv:
                return str(which_uv)
            local_app = os.environ.get("LOCALAPPDATA", "").strip()
            extra_dirs: List[Path] = [
                Path.home() / ".local" / "bin",
                Path.home() / ".cargo" / "bin",
                Path(r"C:\Python314\Scripts"),
            ]
            if local_app:
                extra_dirs.extend([
                    Path(local_app) / "Python" / "pythoncore-3.14-64" / "Scripts",
                    Path(local_app) / "Programs" / "Python" / "Python312" / "Scripts",
                ])
            resolved = resolve_python_script_executable(
                "uv",
                repo_root=self.repo_root,
                extra_dirs=tuple(extra_dirs),
            )
            return str(resolved) if resolved else None

        existing = _lookup_uv()
        if existing:
            return existing
        if self.is_offline_or_blocked():
            return None

        with self._uv_bootstrap_lock:
            existing = _lookup_uv()
            if existing:
                return existing
            self._trace("[*] Bootstrapping `uv` into active Python via pip...")
            try:
                proc = _run_quiet_subprocess(
                    [sys.executable, "-m", "pip", "install", "-q", "uv"],
                    timeout=180,
                )
                importlib.invalidate_caches()
                if proc.returncode == 0:
                    return _lookup_uv()
            except Exception as exc:
                self._trace(f"[!] `uv` bootstrap via pip failed: {exc}")
            return _lookup_uv()

    def _find_python312_executable(self) -> Optional[str]:
        """Finds a Python 3.12 interpreter for isolated venv creation when `uv` is unavailable or fails."""
        if sys.version_info[:2] == (3, 12):
            return sys.executable
        if os.name == "nt":
            candidates: List[Path] = []
            local_app = os.environ.get("LOCALAPPDATA", "").strip()
            if local_app:
                candidates.append(Path(local_app) / "Programs" / "Python" / "Python312" / "python.exe")
            candidates.extend([
                Path(r"C:\Python312\python.exe"),
                Path(r"C:\Program Files\Python312\python.exe"),
            ])
            for cand in candidates:
                if cand.is_file():
                    return str(cand)
            py_launcher = shutil.which("py")
            if py_launcher:
                try:
                    proc = _run_quiet_subprocess(
                        [py_launcher, "-3.12", "-c", "import sys; print(sys.executable)"],
                        timeout=10,
                    )
                    if proc.returncode == 0 and proc.stdout:
                        resolved = proc.stdout.strip().splitlines()[0].strip()
                        if resolved and Path(resolved).is_file():
                            return resolved
                except Exception:
                    pass
            return None
        return shutil.which("python3.12")

    def _install_cisco_scanners(self, tool_id: str) -> ToolStatus:
        """
        Installs `cisco-ai-mcp-scanner` and `cisco-ai-skill-scanner` inside an isolated
        Python 3.12 venv (`tools/cisco-scanner-venv/`), trying `uv` first and cleanly
        falling back to native Python 3.12 `-m venv` + `pip` if `uv` is unavailable or fails.
        """
        spec_name = (
            "Cisco AI Defense MCP Scanner"
            if tool_id == "cisco_mcp_scanner"
            else "Cisco AI Defense Skill Scanner"
        )
        exe_stem = "mcp-scanner" if tool_id == "cisco_mcp_scanner" else "skill-scanner"
        exe_name = f"{exe_stem}.exe" if os.name == "nt" else exe_stem
        venv_bin = self.cisco_venv_dir / ("Scripts" if os.name == "nt" else "bin")
        venv_py = venv_bin / ("python.exe" if os.name == "nt" else "python")
        pip_exe = venv_bin / ("pip.exe" if os.name == "nt" else "pip")
        pkgs = ("cisco-ai-mcp-scanner", "cisco-ai-skill-scanner")

        self.tools_dir.mkdir(parents=True, exist_ok=True)
        self.bin_dir.mkdir(parents=True, exist_ok=True)

        with self._cisco_venv_lock:
            src_exe = venv_bin / exe_name
            dst_exe = self.bin_dir / exe_name
            if src_exe.is_file():
                register_process_bin_dir(venv_bin)
                if not dst_exe.is_file():
                    try:
                        shutil.copy2(src_exe, dst_exe)
                    except OSError:
                        pass
                register_process_bin_dir(self.bin_dir)
                cached_method = getattr(self, "_cisco_venv_method", None) or (
                    "isolated_uv_venv" if self._resolve_or_bootstrap_uv() else "isolated_py312_venv"
                )
                return ToolStatus(
                    tool_id=tool_id,
                    display_name=spec_name,
                    category="python",
                    installed=True,
                    path_or_source=str(src_exe),
                    method=cached_method,
                    detail=(
                        f"Installed {exe_stem} in isolated Python 3.12 venv "
                        "(global mcp==1.30.0 & opentelemetry pins preserved)"
                    ),
                    installed_now=True,
                )

            install_method = "isolated_uv_venv"
            installed_via_uv = False
            last_error = ""

            uv_bin = self._resolve_or_bootstrap_uv()
            if uv_bin:
                uv_venv_ok = venv_py.is_file()
                if not uv_venv_ok:
                    self._trace("[*] Creating isolated Python 3.12 venv at tools/cisco-scanner-venv/ via uv...")
                    p_venv = _run_quiet_subprocess(
                        [uv_bin, "venv", "--python", "3.12", str(self.cisco_venv_dir)],
                        timeout=300,
                    )
                    uv_venv_ok = p_venv.returncode == 0 and venv_py.is_file()
                    if not uv_venv_ok:
                        last_error = (p_venv.stderr or p_venv.stdout or f"uv venv exited {p_venv.returncode}").strip()[-240:]
                        if self.cisco_venv_dir.exists() and not venv_py.is_file():
                            shutil.rmtree(self.cisco_venv_dir, ignore_errors=True)
                if uv_venv_ok:
                    self._trace("[*] Installing cisco-ai-mcp-scanner & cisco-ai-skill-scanner in isolated venv via uv...")
                    p_ins = _run_quiet_subprocess(
                        [uv_bin, "pip", "install", "--python", str(venv_py), "--upgrade", *pkgs],
                        timeout=600,
                    )
                    if p_ins.returncode == 0:
                        installed_via_uv = True
                    else:
                        last_error = (p_ins.stderr or p_ins.stdout or f"uv pip install exited {p_ins.returncode}").strip()[-240:]

            if not installed_via_uv:
                install_method = "isolated_py312_venv"
                if not venv_py.is_file():
                    py312 = self._find_python312_executable() or sys.executable
                    self._trace(f"[*] Creating isolated Python 3.12 venv at tools/cisco-scanner-venv/ via {py312}...")
                    if self.cisco_venv_dir.exists():
                        shutil.rmtree(self.cisco_venv_dir, ignore_errors=True)
                    p_venv = _run_quiet_subprocess([py312, "-m", "venv", str(self.cisco_venv_dir)], timeout=300)
                    if p_venv.returncode != 0 or not venv_py.is_file():
                        err_msg = (p_venv.stderr or p_venv.stdout or last_error or "python -m venv failed").strip()[-240:]
                        return ToolStatus(
                            tool_id=tool_id,
                            display_name=spec_name,
                            category="python",
                            installed=False,
                            method="venv_failed",
                            error=err_msg,
                        )

                if not pip_exe.is_file():
                    _run_quiet_subprocess([str(venv_py), "-m", "ensurepip", "--upgrade"], timeout=180)

                self._trace("[*] Installing cisco-ai-mcp-scanner & cisco-ai-skill-scanner in isolated venv via pip...")
                p_ins = _run_quiet_subprocess(
                    [str(venv_py), "-m", "pip", "install", "-q", "--upgrade", *pkgs],
                    timeout=600,
                )
                if p_ins.returncode != 0:
                    err_msg = (p_ins.stderr or p_ins.stdout or last_error or "pip install failed").strip()[-240:]
                    return ToolStatus(
                        tool_id=tool_id,
                        display_name=spec_name,
                        category="python",
                        installed=False,
                        method="pip_failed",
                        error=err_msg,
                    )

            self._cisco_venv_method = install_method
            register_process_bin_dir(venv_bin)
            if src_exe.is_file():
                try:
                    shutil.copy2(src_exe, dst_exe)
                except OSError:
                    pass
                register_process_bin_dir(self.bin_dir)

            final_bin = src_exe if src_exe.is_file() else (dst_exe if dst_exe.is_file() else None)

        return ToolStatus(
            tool_id=tool_id,
            display_name=spec_name,
            category="python",
            installed=final_bin is not None,
            path_or_source=str(final_bin) if final_bin else None,
            method=install_method,
            detail=(
                f"Installed {exe_stem} in isolated Python 3.12 venv "
                "(global mcp==1.30.0 & opentelemetry pins preserved)"
            ),
            installed_now=final_bin is not None,
        )

    def _install_openpipe_art(self) -> ToolStatus:
        """
        Provisions `openpipe-art` strictly inside an isolated repo-local Python 3.12 venv
        (`tools/openpipe-art-venv/`) so global Python 3.14 and pinned `mcp==1.30.0` /
        `opentelemetry-api>=1.37` (`semgrep`) are never mutated. Uses `uv` when available
        and cleanly falls back to native Python 3.12 `-m venv` + `pip` if `uv` is
        unavailable or fails.
        """
        from engine.openpipe_art_bridge import OpenPipeArtBridge, select_art_training_tier

        bridge = OpenPipeArtBridge(repo_root=self.repo_root)
        venv_dir = bridge.venv_dir
        venv_bin = venv_dir / ("Scripts" if os.name == "nt" else "bin")
        pip_exe = venv_bin / ("pip.exe" if os.name == "nt" else "pip")
        try:
            self.tools_dir.mkdir(parents=True, exist_ok=True)
            uv_bin = self._resolve_or_bootstrap_uv()
            tier = select_art_training_tier()
            pkg_spec = (
                "openpipe-art[backend]"
                if (tier.get("local_gpu_capable") and sys.platform.startswith("linux"))
                else "openpipe-art"
            )

            installed_via_uv = False
            last_error = ""
            if uv_bin:
                uv_venv_ok = bool(bridge.find_venv_python())
                if not uv_venv_ok:
                    self._trace("[*] Creating isolated Python 3.12 uv venv at tools/openpipe-art-venv/...")
                    p_venv = _run_quiet_subprocess(
                        [uv_bin, "venv", "--python", "3.12", str(venv_dir)],
                        timeout=300,
                    )
                    uv_venv_ok = p_venv.returncode == 0 and bool(bridge.find_venv_python())
                    if not uv_venv_ok:
                        last_error = (p_venv.stderr or p_venv.stdout or f"uv venv exited {p_venv.returncode}").strip()[:240]
                        if venv_dir.exists() and not bridge.find_venv_python():
                            shutil.rmtree(venv_dir, ignore_errors=True)
                if uv_venv_ok:
                    venv_py = bridge.find_venv_python()
                    self._trace(f"[*] Installing `{pkg_spec}` inside isolated tools/openpipe-art-venv/ via uv...")
                    p_ins = _run_quiet_subprocess(
                        [uv_bin, "pip", "install", "--python", venv_py, pkg_spec],
                        timeout=600,
                    )
                    if p_ins.returncode == 0:
                        installed_via_uv = True
                    else:
                        last_error = (p_ins.stderr or p_ins.stdout or f"uv pip install exited {p_ins.returncode}").strip()[:240]

            if not installed_via_uv:
                venv_py = bridge.find_venv_python()
                if not venv_py:
                    py312 = self._find_python312_executable() or sys.executable
                    self._trace(f"[*] Creating isolated Python 3.12 venv at tools/openpipe-art-venv/ via {py312}...")
                    if venv_dir.exists():
                        shutil.rmtree(venv_dir, ignore_errors=True)
                    p_venv = _run_quiet_subprocess([py312, "-m", "venv", str(venv_dir)], timeout=300)
                    if p_venv.returncode != 0:
                        raise RuntimeError(f"python -m venv failed: {(p_venv.stderr or p_venv.stdout or last_error).strip()[:240]}")
                    venv_py = bridge.find_venv_python()
                if not venv_py:
                    raise RuntimeError("Isolated openpipe-art venv created but python binary not found.")
                if not pip_exe.is_file():
                    _run_quiet_subprocess([venv_py, "-m", "ensurepip", "--upgrade"], timeout=180)
                self._trace(f"[*] Installing `{pkg_spec}` inside isolated tools/openpipe-art-venv/ via pip...")
                p_ins = _run_quiet_subprocess([venv_py, "-m", "pip", "install", "-q", pkg_spec], timeout=600)
                if p_ins.returncode != 0:
                    raise RuntimeError(f"pip install {pkg_spec} failed: {(p_ins.stderr or p_ins.stdout or last_error).strip()[:240]}")

            st = self.check_tool_status("openpipe_art", allow_probes=False)
            if not installed_via_uv and st.installed:
                st.method = "isolated_py312_venv"
            st.installed_now = st.installed
            return st
        except Exception as exc:
            return ToolStatus(
                tool_id="openpipe_art",
                display_name="OpenPipe ART GRPO Agent Reinforcement Trainer",
                category="python",
                installed=False,
                method="failed",
                error=str(exc),
            )

    def _install_formal_papers(self) -> ToolStatus:
        """
        Clones `google-deepmind/formal-papers` (`--depth 1`) into repo-local
        `tools/formal-papers` and fetches prebuilt `.olean` caches via Windows-safe
        Python (`lake_cache_fast_get.py` / `lake exe cache get`, NEVER `bash` and
        NEVER compiling Mathlib/PaperLib from source) when host resources satisfy
        `RESOURCE_BUDGET_PROFILES["formal_papers_mathlib_cache"]`.
        """
        from engine.ensemble_orchestrator import evaluate_resource_budget
        from engine.formal_verifier import find_lake_binary

        spec_name = "Google DeepMind Formal Papers & PaperLib"
        fp_dir = self.formal_papers_root
        has_repo = (
            (fp_dir / "lakefile.toml").is_file()
            and (fp_dir / "PaperLib.lean").is_file()
            and (fp_dir / "scripts" / "Axioms.lean").is_file()
        )

        if self.is_offline_or_blocked():
            return ToolStatus(
                tool_id="formal_papers",
                display_name=spec_name,
                category="repo",
                installed=has_repo,
                path_or_source=str(fp_dir) if has_repo else None,
                method="offline_skipped",
                detail="Skipped formal-papers git/cache network operations under offline/test guard",
            )

        errors: List[str] = []
        installed_now = False
        if not has_repo:
            git_bin = shutil.which("git")
            if not git_bin:
                return ToolStatus(
                    tool_id="formal_papers",
                    display_name=spec_name,
                    category="repo",
                    installed=False,
                    method="git_missing",
                    error="git executable not found",
                )
            fp_dir.parent.mkdir(parents=True, exist_ok=True)
            self._trace(f"[*] Cloning {FORMAL_PAPERS_REPO_URL} (--depth 1) into {fp_dir}...")
            proc = _run_quiet_subprocess(
                [git_bin, "clone", "--depth", "1", FORMAL_PAPERS_REPO_URL, str(fp_dir)],
            )
            has_repo = (
                proc.returncode == 0
                and (fp_dir / "lakefile.toml").is_file()
                and (fp_dir / "PaperLib.lean").is_file()
                and (fp_dir / "scripts" / "Axioms.lean").is_file()
            )
            if has_repo:
                installed_now = True
            else:
                errors.append(f"git clone exit {proc.returncode}: {(proc.stderr or proc.stdout)[-240:]}")
                return ToolStatus(
                    tool_id="formal_papers",
                    display_name=spec_name,
                    category="repo",
                    installed=False,
                    path_or_source=str(fp_dir),
                    method="failed",
                    error="; ".join(errors),
                )

        # Gate heavy Mathlib/TauCeti/PaperLib .olean cache fetch dynamically (never compile from source)
        budget = evaluate_resource_budget("formal_papers_mathlib_cache", target_path=str(fp_dir))
        cache_note = "cache_not_fetched"
        if not budget.get("eligible"):
            reasons = ", ".join(budget.get("reasons") or [])
            cache_note = f"mathlib_cache_resource_gated ({reasons}; zero-Mathlib adapted core active)"
        else:
            fast_get = fp_dir / "scripts" / "lake_cache_fast_get.py"
            lake_bin = find_lake_binary(self.repo_root)
            fetched_ok = False
            if fast_get.is_file():
                self._trace("[*] Fetching prebuilt formal-papers .olean cache via lake_cache_fast_get.py...")
                p_fast = _run_quiet_subprocess(
                    [sys.executable, str(fast_get), "--root", str(fp_dir)],
                    cwd=fp_dir,
                )
                if p_fast.returncode == 0:
                    fetched_ok = True
                    cache_note = "prebuilt_cache_fast_get_ok"
                else:
                    errors.append(f"lake_cache_fast_get exit {p_fast.returncode}: {(p_fast.stderr or p_fast.stdout)[-180:]}")
            if not fetched_ok and lake_bin is not None:
                for sub_cmd in ([str(lake_bin), "exe", "mathlib/cache", "get"], [str(lake_bin), "exe", "cache", "get"]):
                    p_lake = _run_quiet_subprocess(sub_cmd, cwd=fp_dir)
                    if p_lake.returncode == 0:
                        fetched_ok = True
                        cache_note = f"prebuilt_cache_{'_'.join(sub_cmd[2:])}_ok"
                        break
                    errors.append(f"{' '.join(sub_cmd[1:])} exit {p_lake.returncode}")

        return ToolStatus(
            tool_id="formal_papers",
            display_name=spec_name,
            category="repo",
            installed=has_repo,
            path_or_source=str(fp_dir),
            version=LEAN4_PINNED_TOOLCHAIN,
            method="git_repo_prebuilt_cache" if "ok" in cache_note else "git_repo",
            detail=f"formal-papers ready at {fp_dir} ({cache_note})",
            installed_now=installed_now,
            error="; ".join(errors) if errors and "ok" not in cache_note else None,
        )

    # ------------------------------------------------------------------
    # Multi-Prover Formal Verification Stack Installers (Workstream B1)
    # ------------------------------------------------------------------

    def _safe_extract_zip_preserving_layout(self, zip_bytes: bytes, dest_dir: Path) -> None:
        """Extracts zip bytes into `dest_dir` preserving side-by-side layout with strict Zip-Slip checks."""
        dest_resolved = dest_dir.resolve()
        dest_resolved.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for info in zf.infolist():
                member_name = info.filename
                if not _validate_archive_member_name(member_name):
                    raise ValueError(f"Unsafe zip member rejected (zip-slip guard): {member_name!r}")
                target = (dest_resolved / member_name.replace("\\", "/")).resolve()
                if not (target == dest_resolved or target.is_relative_to(dest_resolved)):
                    raise ValueError(f"Zip member escapes destination directory: {member_name!r}")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    if os.name != "nt" and target.suffix == "":
                        try:
                            target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP)
                        except OSError:
                            pass

    def _safe_extract_targz_preserving_layout(
        self,
        archive_bytes: bytes,
        dest_dir: Path,
        *,
        strip_top_dir: bool = True,
    ) -> None:
        """Extracts `.tar.gz` bytes into `dest_dir` with Zip-Slip and symlink containment checks."""
        dest_resolved = dest_dir.resolve()
        dest_resolved.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                raw_name = member.name.lstrip("./")
                if not raw_name:
                    continue
                if not _validate_archive_member_name(raw_name):
                    raise ValueError(f"Unsafe tar member rejected (zip-slip guard): {member.name!r}")
                if member.issym() or member.islnk():
                    # Reject symlinks/hardlinks that could escape dest_dir
                    raise ValueError(f"Unsafe link member rejected in tar archive: {member.name!r}")
                norm = raw_name.replace("\\", "/")
                if strip_top_dir and "/" in norm:
                    norm = norm.split("/", 1)[1]
                elif strip_top_dir:
                    continue
                if not norm:
                    continue
                target = (dest_resolved / norm).resolve()
                if not (target == dest_resolved or target.is_relative_to(dest_resolved)):
                    raise ValueError(f"Tar member escapes destination directory: {member.name!r}")
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    fobj = tf.extractfile(member)
                    if fobj is None:
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with fobj, open(target, "wb") as dst:
                        shutil.copyfileobj(fobj, dst)

    def _download_verified_github_release_zip(
        self,
        repo_slug: str,
        tool_id: str,
    ) -> Tuple[bytes, str, str, str]:
        """Fetches latest GitHub release archive for host OS/arch and verifies SHA-256 when manifest exists."""
        release = self._http_get_json(f"https://api.github.com/repos/{repo_slug}/releases/latest")
        assets = release.get("assets") or []
        asset = _select_release_asset(assets, preferred_exts=(".zip", ".tar.gz", ".tgz"))
        if not asset or not asset.get("browser_download_url"):
            raise FileNotFoundError(f"No matching OS/arch archive asset in {repo_slug} ({release.get('tag_name')})")
        asset_name = str(asset["name"])
        tag_name = str(release.get("tag_name") or "")
        self._trace(f"[*] Downloading {tool_id} ({tag_name}) from {repo_slug}: {asset_name}")
        archive_bytes = self._http_download_bytes(str(asset["browser_download_url"]))
        checksum_note = "sha256_unlisted"
        checksum_asset = next(
            (
                a
                for a in assets
                if any(tok in str(a.get("name", "")).lower() for tok in ("checksum", "sha256"))
                and str(a.get("browser_download_url", ""))
            ),
            None,
        )
        if checksum_asset:
            try:
                csum_txt = self._http_download_bytes(str(checksum_asset["browser_download_url"])).decode(
                    "utf-8", errors="replace"
                )
                ok_sum, checksum_note = _verify_sha256_against_manifest(archive_bytes, asset_name, csum_txt)
                if not ok_sum:
                    raise ValueError(checksum_note)
            except ValueError:
                raise
            except Exception as exc:
                checksum_note = f"checksum fetch skipped ({exc})"
        return archive_bytes, asset_name, tag_name, checksum_note

    def _flatten_single_subdir(self, target_dir: Path, expected_file: str) -> Path:
        """Flattens a single nested wrapper directory (e.g. `dafny/` or `verus-x86_64-win/`) in-place."""
        if (target_dir / expected_file).is_file():
            return target_dir
        subdirs = [d for d in target_dir.iterdir() if d.is_dir()]
        if len(subdirs) == 1 and (subdirs[0] / expected_file).is_file():
            inner = subdirs[0]
            for item in list(inner.iterdir()):
                dst = target_dir / item.name
                if not dst.exists():
                    shutil.move(str(item), str(dst))
            try:
                inner.rmdir()
            except OSError:
                pass
        return target_dir

    def _install_scilean(self) -> ToolStatus:
        """Shallow-clones `lecopivo/SciLean` into `tools/scilean/` and fetches prebuilt `.olean` cache cleanly."""
        from engine.formal_verifier import find_lake_binary

        spec_name = "SciLean Lean 4 Scientific Computing Library"
        sl_dir = self.scilean_root
        has_repo = ((sl_dir / "lakefile.toml").is_file() or (sl_dir / "lakefile.lean").is_file()) and (
            (sl_dir / "SciLean.lean").is_file() or (sl_dir / "SciLean").is_dir()
        )
        if self.is_offline_or_blocked():
            st = self.check_tool_status("scilean", allow_probes=False)
            st.method = "offline_skipped"
            st.detail = "Skipped SciLean clone/cache fetch under offline/test guard"
            return st
        installed_now = False
        errors: List[str] = []
        if not has_repo:
            if sl_dir.exists():
                self._trace(f"[*] Removing incomplete SciLean directory at {sl_dir}...")
                shutil.rmtree(sl_dir, ignore_errors=True)
            git_bin = shutil.which("git")
            if not git_bin:
                return ToolStatus(
                    tool_id="scilean",
                    display_name=spec_name,
                    category="repo",
                    installed=False,
                    method="git_missing",
                    error="git executable not found",
                )
            sl_dir.parent.mkdir(parents=True, exist_ok=True)
            self._trace(f"[*] Cloning {SCILEAN_REPO_URL} (--depth 1) into {sl_dir}...")
            proc = _run_quiet_subprocess([git_bin, "clone", "--depth", "1", SCILEAN_REPO_URL, str(sl_dir)])
            has_repo = proc.returncode == 0 and (
                (sl_dir / "lakefile.toml").is_file() or (sl_dir / "lakefile.lean").is_file()
            ) and ((sl_dir / "SciLean.lean").is_file() or (sl_dir / "SciLean").is_dir())
            if has_repo:
                installed_now = True
            else:
                return ToolStatus(
                    tool_id="scilean",
                    display_name=spec_name,
                    category="repo",
                    installed=False,
                    path_or_source=str(sl_dir),
                    method="failed",
                    error=(proc.stderr or proc.stdout or f"git clone exit {proc.returncode}")[-240:],
                )

        def _has_olean_tree(base: Path) -> bool:
            return base.is_dir() and any(base.rglob("*.olean"))

        lib_dir = sl_dir / ".lake" / "build" / "lib"
        mathlib_lib_dir = sl_dir / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib"
        cache_ok = _has_olean_tree(lib_dir) or _has_olean_tree(mathlib_lib_dir)
        cache_note = "prebuilt_cache_ok" if cache_ok else "cache_not_fetched"
        lake_bin = find_lake_binary(self.repo_root)
        if not cache_ok and lake_bin is not None:
            self._trace("[*] Fetching prebuilt Mathlib/SciLean .olean cache via `lake exe cache get` (never building Mathlib from source)...")
            p_cache = _run_quiet_subprocess([str(lake_bin), "exe", "cache", "get"], cwd=sl_dir)
            if p_cache.returncode == 0:
                cache_note = "prebuilt_cache_ok"
            else:
                cache_note = f"cache_get_rc={p_cache.returncode}"
                errors.append((p_cache.stderr or p_cache.stdout)[-180:])
            cache_ok = _has_olean_tree(lib_dir) or _has_olean_tree(mathlib_lib_dir)
        return ToolStatus(
            tool_id="scilean",
            display_name=spec_name,
            category="repo",
            installed=bool(has_repo and cache_ok),
            path_or_source=str(sl_dir) if (has_repo and cache_ok) else None,
            method="git_repo_prebuilt_cache" if cache_ok else "git_repo_no_cache",
            detail=f"SciLean ready at {sl_dir} ({cache_note})" if cache_ok else f"SciLean cloned at {sl_dir} but .olean cache missing ({cache_note})",
            installed_now=installed_now,
            error="; ".join(errors) if (not cache_ok and errors) else None,
        )

    def _install_dafny(self) -> ToolStatus:
        """Installs native Dafny from `dafny-lang/dafny` GitHub releases into `tools/dafny/` (or `dotnet tool install`)."""
        spec_name = "Dafny Verification-Aware Language"
        if self.is_offline_or_blocked():
            st = self.check_tool_status("dafny", allow_probes=False)
            st.method = "offline_skipped"
            st.detail = "Skipped Dafny network install under offline/test guard"
            return st

        exe_name = "dafny.exe" if os.name == "nt" else "dafny"
        errors: List[str] = []
        try:
            archive_bytes, asset_name, tag_name, checksum_note = self._download_verified_github_release_zip(
                DAFNY_GITHUB_REPO, "dafny"
            )
            if asset_name.lower().endswith(".zip"):
                self._safe_extract_zip_preserving_layout(archive_bytes, self.dafny_dir)
            elif asset_name.lower().endswith((".tar.gz", ".tgz")):
                self._safe_extract_targz_preserving_layout(archive_bytes, self.dafny_dir, strip_top_dir=False)
            else:
                raise ValueError(f"Unsupported Dafny release archive format: {asset_name!r}")
            self._flatten_single_subdir(self.dafny_dir, exe_name)
            register_process_bin_dir(self.dafny_dir)
            found = self.dafny_dir / exe_name
            if not found.is_file():
                found = self.find_binary("dafny") or (self.dafny_dir / "Dafny.dll")
            if found and Path(found).exists():
                register_process_bin_dir(Path(found).parent)
                return ToolStatus(
                    tool_id="dafny",
                    display_name=spec_name,
                    category="binary",
                    installed=True,
                    path_or_source=str(found),
                    version=tag_name,
                    method="github_release",
                    detail=f"Installed Dafny into {self.dafny_dir} ({checksum_note})",
                    installed_now=True,
                )
            errors.append("Dafny executable not found after archive extraction")
        except Exception as exc:
            errors.append(f"github_release: {exc}")

        dotnet_bin = shutil.which("dotnet")
        if dotnet_bin:
            self.dotnet_tools_dir.mkdir(parents=True, exist_ok=True)
            self._trace(f"[*] Falling back to `dotnet tool install --tool-path {self.dotnet_tools_dir} dafny`...")
            proc = _run_quiet_subprocess(
                [dotnet_bin, "tool", "install", "--tool-path", str(self.dotnet_tools_dir), "dafny"]
            )
            if proc.returncode == 0 or (self.dotnet_tools_dir / exe_name).is_file():
                register_process_bin_dir(self.dotnet_tools_dir)
                cand = self.dotnet_tools_dir / exe_name
                return ToolStatus(
                    tool_id="dafny",
                    display_name=spec_name,
                    category="binary",
                    installed=cand.is_file(),
                    path_or_source=str(cand) if cand.is_file() else str(self.dotnet_tools_dir),
                    method="dotnet_tool",
                    detail=f"Installed Dafny via dotnet tool into {self.dotnet_tools_dir}",
                    installed_now=True,
                )
            errors.append(f"dotnet_tool: {(proc.stderr or proc.stdout)[-200:]}")

        return ToolStatus(
            tool_id="dafny",
            display_name=spec_name,
            category="binary",
            installed=False,
            method="failed",
            error="; ".join(errors) or "Unable to install Dafny",
        )

    def _install_verus(self) -> ToolStatus:
        """Installs native Verus from `verus-lang/verus` GitHub releases into `tools/verus/` preserving side-by-side binaries."""
        spec_name = "Verus Rust SMT Verifier"
        if self.is_offline_or_blocked():
            st = self.check_tool_status("verus", allow_probes=False)
            st.method = "offline_skipped"
            st.detail = "Skipped Verus network install under offline/test guard"
            return st

        exe_name = "verus.exe" if os.name == "nt" else "verus"
        try:
            archive_bytes, asset_name, tag_name, checksum_note = self._download_verified_github_release_zip(
                VERUS_GITHUB_REPO, "verus"
            )
            if asset_name.lower().endswith(".zip"):
                self._safe_extract_zip_preserving_layout(archive_bytes, self.verus_dir)
            elif asset_name.lower().endswith((".tar.gz", ".tgz")):
                self._safe_extract_targz_preserving_layout(archive_bytes, self.verus_dir, strip_top_dir=False)
            else:
                raise ValueError(f"Unsupported Verus release archive format: {asset_name!r}")
            self._flatten_single_subdir(self.verus_dir, exe_name)
            register_process_bin_dir(self.verus_dir)
            found = self.verus_dir / exe_name
            if not found.is_file() and self.verus_dir.is_dir():
                nested = sorted(self.verus_dir.glob(f"*/{exe_name}"))
                if nested:
                    found = nested[0]
                    register_process_bin_dir(found.parent)
            if found.is_file():
                return ToolStatus(
                    tool_id="verus",
                    display_name=spec_name,
                    category="binary",
                    installed=True,
                    path_or_source=str(found),
                    version=tag_name,
                    method="github_release",
                    detail=f"Installed Verus + Z3 + vstd side-by-side at {found.parent} ({checksum_note})",
                    installed_now=True,
                )
            return ToolStatus(
                tool_id="verus",
                display_name=spec_name,
                category="binary",
                installed=False,
                path_or_source=str(self.verus_dir),
                method="failed",
                error=f"{exe_name} not found inside Verus archive {asset_name}",
            )
        except Exception as exc:
            return ToolStatus(
                tool_id="verus",
                display_name=spec_name,
                category="binary",
                installed=False,
                method="failed",
                error=str(exc),
            )

    def _install_kani(self) -> ToolStatus:
        """Uses native `cargo-kani` if present, or resource-gated builds `rfchunt-kani:latest` from `docker/Dockerfile.kani`."""
        from engine.ensemble_orchestrator import evaluate_resource_budget

        spec_name = "Kani Rust Bounded Model Checker"
        native = self.find_binary("cargo-kani") or (Path(shutil.which("cargo-kani")) if shutil.which("cargo-kani") else None)
        if native is not None:
            return ToolStatus(
                tool_id="kani",
                display_name=spec_name,
                category="docker",
                installed=True,
                path_or_source=str(native),
                method="already_installed",
                detail=f"Native cargo-kani already installed at {native}",
            )
        if self.is_offline_or_blocked():
            return ToolStatus(
                tool_id="kani",
                display_name=spec_name,
                category="docker",
                installed=False,
                method="offline_skipped",
                detail="Skipped Kani Docker build under offline/test guard",
            )
        docker_bin = self._docker_available()
        docker_ok = bool(docker_bin and self._docker_daemon_responsive())
        budget = evaluate_resource_budget("kani", docker_daemon=docker_ok, target_path=str(self.repo_root))
        if not docker_ok or not budget.get("eligible", True):
            reasons = list(budget.get("reasons") or [])
            if not docker_ok and "docker_daemon_unavailable" not in reasons:
                reasons.append("docker_daemon_unavailable" if docker_bin else "docker_cli_missing")
            return ToolStatus(
                tool_id="kani",
                display_name=spec_name,
                category="docker",
                installed=False,
                method="resource_gated",
                detail=f"Kani Docker build gated ({', '.join(reasons)})",
            )
        dockerfile = self.repo_root / "docker" / "Dockerfile.kani"
        if not dockerfile.is_file():
            return ToolStatus(
                tool_id="kani",
                display_name=spec_name,
                category="docker",
                installed=False,
                method="dockerfile_missing",
                error=f"Dockerfile not found at {dockerfile}",
            )
        self._trace(f"[*] Building Docker image {KANI_DOCKER_IMAGE} from {dockerfile}...")
        proc = _run_quiet_subprocess(
            [str(docker_bin), "build", "-t", KANI_DOCKER_IMAGE, "-f", str(dockerfile), "."],
            cwd=self.repo_root,
        )
        img_id = self._docker_image_id(KANI_DOCKER_IMAGE)
        if proc.returncode == 0 or img_id:
            return ToolStatus(
                tool_id="kani",
                display_name=spec_name,
                category="docker",
                installed=True,
                path_or_source=KANI_DOCKER_IMAGE,
                version=img_id[:16] if img_id else None,
                method="docker_build",
                detail=f"Built {KANI_DOCKER_IMAGE}",
                installed_now=True,
            )
        return ToolStatus(
            tool_id="kani",
            display_name=spec_name,
            category="docker",
            installed=False,
            method="docker_build_failed",
            error=(proc.stderr or proc.stdout or f"docker build exited {proc.returncode}")[-240:],
        )

    def _install_aeneas_charon(self) -> ToolStatus:
        """Uses native `charon`+`aeneas` if present, or resource-gated builds `rfchunt-aeneas-charon:latest`."""
        from engine.ensemble_orchestrator import evaluate_resource_budget

        spec_name = "Aeneas & Charon Rust-to-Lean 4 Verifier"
        charon_bin = self.find_binary("charon") or (Path(shutil.which("charon")) if shutil.which("charon") else None)
        aeneas_bin = self.find_binary("aeneas") or (Path(shutil.which("aeneas")) if shutil.which("aeneas") else None)
        if charon_bin and aeneas_bin:
            return ToolStatus(
                tool_id="aeneas_charon",
                display_name=spec_name,
                category="docker",
                installed=True,
                path_or_source=str(aeneas_bin),
                method="already_installed",
                detail=f"Native charon ({charon_bin}) & aeneas ({aeneas_bin}) already installed",
            )
        if self.is_offline_or_blocked():
            return ToolStatus(
                tool_id="aeneas_charon",
                display_name=spec_name,
                category="docker",
                installed=False,
                method="offline_skipped",
                detail="Skipped Aeneas/Charon Docker build under offline/test guard",
            )
        docker_bin = self._docker_available()
        docker_ok = bool(docker_bin and self._docker_daemon_responsive())
        budget = evaluate_resource_budget("aeneas_charon", docker_daemon=docker_ok, target_path=str(self.repo_root))
        if not docker_ok or not budget.get("eligible", True):
            reasons = list(budget.get("reasons") or [])
            if not docker_ok:
                reasons.append("docker_daemon_unavailable" if docker_bin else "docker_cli_missing")
            return ToolStatus(
                tool_id="aeneas_charon",
                display_name=spec_name,
                category="docker",
                installed=False,
                method="resource_gated",
                detail=f"Aeneas/Charon Docker build gated ({', '.join(reasons)})",
            )
        dockerfile = self.repo_root / "docker" / "Dockerfile.aeneas-charon"
        if not dockerfile.is_file():
            return ToolStatus(
                tool_id="aeneas_charon",
                display_name=spec_name,
                category="docker",
                installed=False,
                method="dockerfile_missing",
                error=f"Dockerfile not found at {dockerfile}",
            )
        self._trace(f"[*] Building Docker image {AENEAS_CHARON_DOCKER_IMAGE} from {dockerfile}...")
        proc = _run_quiet_subprocess(
            [str(docker_bin), "build", "-t", AENEAS_CHARON_DOCKER_IMAGE, "-f", str(dockerfile), "."],
            cwd=self.repo_root,
        )
        img_id = self._docker_image_id(AENEAS_CHARON_DOCKER_IMAGE)
        if proc.returncode == 0 or img_id:
            return ToolStatus(
                tool_id="aeneas_charon",
                display_name=spec_name,
                category="docker",
                installed=True,
                path_or_source=AENEAS_CHARON_DOCKER_IMAGE,
                version=img_id[:16] if img_id else None,
                method="docker_build",
                detail=f"Built {AENEAS_CHARON_DOCKER_IMAGE}",
                installed_now=True,
            )
        return ToolStatus(
            tool_id="aeneas_charon",
            display_name=spec_name,
            category="docker",
            installed=False,
            method="docker_build_failed",
            error=(proc.stderr or proc.stdout or f"docker build exited {proc.returncode}")[-240:],
        )

    def _install_rocq_mathcomp(self) -> ToolStatus:
        """Uses native `rocq`/`coqc` if present, or resource-gated pulls `mathcomp/mathcomp` Docker image."""
        from engine.ensemble_orchestrator import evaluate_resource_budget

        spec_name = "Rocq / Coq + MathComp Theorem Prover"
        rocq_bin = (
            self.find_binary("rocq")
            or self.find_binary("coqc")
            or (Path(shutil.which("rocq")) if shutil.which("rocq") else None)
            or (Path(shutil.which("coqc")) if shutil.which("coqc") else None)
        )
        if rocq_bin is not None:
            return ToolStatus(
                tool_id="rocq_mathcomp",
                display_name=spec_name,
                category="docker",
                installed=True,
                path_or_source=str(rocq_bin),
                method="already_installed",
                detail=f"Native Rocq/Coq already installed at {rocq_bin}",
            )
        if self.is_offline_or_blocked():
            return ToolStatus(
                tool_id="rocq_mathcomp",
                display_name=spec_name,
                category="docker",
                installed=False,
                method="offline_skipped",
                detail="Skipped Rocq/MathComp Docker pull under offline/test guard",
            )
        docker_bin = self._docker_available()
        docker_ok = bool(docker_bin and self._docker_daemon_responsive())
        budget = evaluate_resource_budget("rocq_mathcomp", docker_daemon=docker_ok, target_path=str(self.repo_root))
        if not docker_ok or not budget.get("eligible", True):
            reasons = list(budget.get("reasons") or [])
            if not docker_ok:
                reasons.append("docker_daemon_unavailable" if docker_bin else "docker_cli_missing")
            return ToolStatus(
                tool_id="rocq_mathcomp",
                display_name=spec_name,
                category="docker",
                installed=False,
                method="resource_gated",
                detail=f"Rocq/MathComp Docker pull gated ({', '.join(reasons)})",
            )
        last_err = ""
        for image_ref in (ROCQ_MATHCOMP_DOCKER_IMAGE, *ROCQ_MATHCOMP_FALLBACK_IMAGES):
            res = self._install_docker_image(image_ref, "rocq_mathcomp", spec_name)
            if res.installed:
                return res
            last_err = res.error or res.detail or ""
        return ToolStatus(
            tool_id="rocq_mathcomp",
            display_name=spec_name,
            category="docker",
            installed=False,
            method="docker_pull_failed",
            error=last_err or "Failed to pull Rocq/MathComp Docker image",
        )

    def _install_isabelle_hol(self) -> ToolStatus:
        """Pulls `makarius/isabelle` Docker image (when not native) and populates `tools/afp/` (`thys/`)."""
        from engine.ensemble_orchestrator import evaluate_resource_budget

        spec_name = "Isabelle/HOL + Archive of Formal Proofs (AFP)"
        if self.is_offline_or_blocked():
            st = self.check_tool_status("isabelle_hol", allow_probes=False)
            st.method = "offline_skipped"
            st.detail = "Skipped Isabelle/AFP install under offline/test guard"
            return st

        isa_bin = self.find_binary("isabelle") or (Path(shutil.which("isabelle")) if shutil.which("isabelle") else None)
        runtime_ok = isa_bin is not None
        runtime_src: Optional[str] = str(isa_bin) if isa_bin else None
        runtime_ver: Optional[str] = None
        runtime_method = "already_installed" if isa_bin else "missing"
        installed_now = False
        errors: List[str] = []

        if not runtime_ok:
            docker_bin = self._docker_available()
            docker_ok = bool(docker_bin and self._docker_daemon_responsive())
            if docker_ok:
                for image_ref in (ISABELLE_HOL_DOCKER_IMAGE, *ISABELLE_HOL_FALLBACK_IMAGES):
                    img_id = self._docker_image_id(image_ref)
                    if img_id:
                        runtime_ok = True
                        runtime_src = image_ref
                        runtime_ver = img_id[:16]
                        runtime_method = "docker"
                        break
            if not runtime_ok:
                budget = evaluate_resource_budget("isabelle_hol", docker_daemon=docker_ok, target_path=str(self.repo_root))
                if not docker_ok or not budget.get("eligible", True):
                    reasons = list(budget.get("reasons") or [])
                    if not docker_ok:
                        reasons.append("docker_daemon_unavailable" if docker_bin else "docker_cli_missing")
                    runtime_method = "resource_gated"
                    errors.append(f"Isabelle Docker pull gated ({', '.join(reasons)})")
                else:
                    for image_ref in (ISABELLE_HOL_DOCKER_IMAGE, *ISABELLE_HOL_FALLBACK_IMAGES):
                        res = self._install_docker_image(image_ref, "isabelle_hol", spec_name)
                        if res.installed:
                            runtime_ok = True
                            runtime_src = image_ref
                            runtime_ver = res.version
                            runtime_method = "docker_pull"
                            installed_now = True
                            break
                        errors.append(res.error or f"docker pull failed for {image_ref}")

        # Populate tools/afp/ (thys/) via shallow git clone or afp-current.tar.gz fallback
        afp_thys = self.afp_root / "thys"
        if not afp_thys.is_dir():
            if self.afp_root.exists():
                self._trace(f"[*] Removing incomplete AFP directory at {self.afp_root}...")
                shutil.rmtree(self.afp_root, ignore_errors=True)
            git_bin = shutil.which("git")
            cloned = False
            if git_bin:
                self.afp_root.parent.mkdir(parents=True, exist_ok=True)
                self._trace(f"[*] Cloning AFP mirror ({AFP_REPO_URL}) into {self.afp_root}...")
                p_afp = _run_quiet_subprocess([git_bin, "clone", "--depth", "1", AFP_REPO_URL, str(self.afp_root)])
                cloned = p_afp.returncode == 0 and afp_thys.is_dir()
                if cloned:
                    installed_now = True
                else:
                    errors.append(f"afp git clone exit {p_afp.returncode}: {(p_afp.stderr or '')[-160:]}")
            if not cloned:
                try:
                    self._trace(f"[*] Downloading AFP tarball from {AFP_TARBALL_URL}...")
                    tar_bytes = self._http_download_bytes(AFP_TARBALL_URL)
                    self._safe_extract_targz_preserving_layout(tar_bytes, self.afp_root, strip_top_dir=True)
                    if afp_thys.is_dir():
                        installed_now = True
                except Exception as exc:
                    errors.append(f"afp tarball failed: {exc}")

        afp_ok = afp_thys.is_dir()
        overall_ok = bool(runtime_ok and afp_ok)
        return ToolStatus(
            tool_id="isabelle_hol",
            display_name=spec_name,
            category="docker",
            installed=overall_ok,
            path_or_source=runtime_src if overall_ok else None,
            version=runtime_ver,
            method=runtime_method,
            detail=f"Isabelle runtime={'ok' if runtime_ok else 'missing'} ({runtime_src or 'none'}), AFP thys={'ok' if afp_ok else 'missing'}",
            installed_now=installed_now,
            error="; ".join(errors) if (not overall_ok and errors) else None,
        )

    def _install_fstar_hacl(self) -> ToolStatus:
        """Pulls `fstarlang/fstar:latest` (when not native) and shallow-clones `hacl-star/hacl-star` into `tools/hacl-star/`."""
        from engine.ensemble_orchestrator import evaluate_resource_budget

        spec_name = "F* + Z3 + HACL* / Low* Crypto Verifier"
        if self.is_offline_or_blocked():
            st = self.check_tool_status("fstar_hacl", allow_probes=False)
            st.method = "offline_skipped"
            st.detail = "Skipped F*/HACL* install under offline/test guard"
            return st

        fstar_bin = (
            self.find_binary("fstar.exe")
            or self.find_binary("fstar")
            or (Path(shutil.which("fstar.exe")) if shutil.which("fstar.exe") else None)
            or (Path(shutil.which("fstar")) if shutil.which("fstar") else None)
        )
        runtime_ok = fstar_bin is not None
        runtime_src: Optional[str] = str(fstar_bin) if fstar_bin else None
        runtime_ver: Optional[str] = None
        runtime_method = "already_installed" if fstar_bin else "missing"
        installed_now = False
        errors: List[str] = []

        if not runtime_ok:
            docker_bin = self._docker_available()
            docker_ok = bool(docker_bin and self._docker_daemon_responsive())
            if docker_ok:
                img_id = self._docker_image_id(FSTAR_DOCKER_IMAGE)
                if img_id:
                    runtime_ok = True
                    runtime_src = FSTAR_DOCKER_IMAGE
                    runtime_ver = img_id[:16]
                    runtime_method = "docker"
            if not runtime_ok:
                budget = evaluate_resource_budget("fstar_hacl", docker_daemon=docker_ok, target_path=str(self.repo_root))
                if not docker_ok or not budget.get("eligible", True):
                    reasons = list(budget.get("reasons") or [])
                    if not docker_ok:
                        reasons.append("docker_daemon_unavailable" if docker_bin else "docker_cli_missing")
                    runtime_method = "resource_gated"
                    errors.append(f"F* Docker pull gated ({', '.join(reasons)})")
                else:
                    res = self._install_docker_image(FSTAR_DOCKER_IMAGE, "fstar_hacl", spec_name)
                    if res.installed:
                        runtime_ok = True
                        runtime_src = FSTAR_DOCKER_IMAGE
                        runtime_ver = res.version
                        runtime_method = "docker_pull"
                        installed_now = True
                    elif res.error:
                        errors.append(res.error)

        # Shallow-clone hacl-star/hacl-star into tools/hacl-star/
        hacl_ready = (self.hacl_star_root / "Makefile").is_file() or (self.hacl_star_root / "code").is_dir()
        if not hacl_ready:
            if self.hacl_star_root.exists():
                self._trace(f"[*] Removing incomplete HACL* directory at {self.hacl_star_root}...")
                shutil.rmtree(self.hacl_star_root, ignore_errors=True)
            git_bin = shutil.which("git")
            if git_bin:
                self.hacl_star_root.parent.mkdir(parents=True, exist_ok=True)
                self._trace(f"[*] Cloning {HACL_STAR_REPO_URL} (--depth 1) into {self.hacl_star_root}...")
                p_hacl = _run_quiet_subprocess([git_bin, "clone", "--depth", "1", HACL_STAR_REPO_URL, str(self.hacl_star_root)])
                if p_hacl.returncode == 0 and ((self.hacl_star_root / "Makefile").is_file() or (self.hacl_star_root / "code").is_dir()):
                    hacl_ready = True
                    installed_now = True
                else:
                    errors.append(f"hacl-star clone exit {p_hacl.returncode}: {(p_hacl.stderr or '')[-160:]}")
            else:
                errors.append("git executable missing for hacl-star clone")

        overall_ok = bool(runtime_ok and hacl_ready)
        return ToolStatus(
            tool_id="fstar_hacl",
            display_name=spec_name,
            category="docker",
            installed=overall_ok,
            path_or_source=runtime_src if overall_ok else None,
            version=runtime_ver,
            method=runtime_method,
            detail=f"F* runtime={'ok' if runtime_ok else 'missing'} ({runtime_src or 'none'}), hacl-star={'ok' if hacl_ready else 'missing'}",
            installed_now=installed_now,
            error="; ".join(errors) if (not overall_ok and errors) else None,
        )

    # ------------------------------------------------------------------
    # 8 Money-Making Tools Provisioners (Workstream R5 / M7)
    # ------------------------------------------------------------------

    def _discover_zap_installation(self) -> Dict[str, Any]:
        """Auto-discovers native OWASP ZAP CLI, JAR, and Java runtime without mutating Registry/PATH."""
        is_win = os.name == "nt" or sys.platform == "win32"
        cli_names = ("zap.bat", "zap.sh", "zaproxy") if is_win else ("zap.sh", "zaproxy", "zap")
        search_roots: List[Path] = []
        zap_home_env = os.environ.get("ZAP_HOME", "").strip()
        if zap_home_env:
            search_roots.append(Path(zap_home_env))
        search_roots.extend([
            self.tools_dir / "zap",
            self.tools_dir / "zaproxy",
        ])
        if is_win:
            pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
            pf86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
            local_app = Path(os.environ.get("LOCALAPPDATA", "")) if os.environ.get("LOCALAPPDATA") else None
            search_roots.extend([
                pf / "ZAP" / "Zed Attack Proxy",
                pf / "Zed Attack Proxy",
                pf86 / "ZAP" / "Zed Attack Proxy",
                pf86 / "Zed Attack Proxy",
            ])
            if local_app:
                search_roots.extend([
                    local_app / "Programs" / "ZAP",
                    local_app / "Programs" / "ZAP" / "Zed Attack Proxy",
                ])
            search_roots.append(Path.home() / "ZAP")
        else:
            search_roots.extend([
                Path("/Applications/ZAP.app/Contents/Java"),
                Path("/Applications/OWASP ZAP.app/Contents/Java"),
                Path("/usr/share/zaproxy"),
                Path("/opt/zaproxy"),
                Path.home() / "ZAP",
            ])

        cli_path: Optional[Path] = None
        jar_path: Optional[Path] = None
        zap_home: Optional[Path] = None

        for root in search_roots:
            if not root.is_dir():
                continue
            for cname in cli_names:
                cand = root / cname
                if cand.is_file():
                    cli_path = cand.resolve()
                    zap_home = root.resolve()
                    break
            jars = sorted(root.glob("zap-*.jar"), reverse=True)
            if not jars and (root / "ZAP.jar").is_file():
                jars = [root / "ZAP.jar"]
            if jars:
                jar_path = jars[0].resolve()
                zap_home = zap_home or root.resolve()
            if cli_path is not None or jar_path is not None:
                break

        if cli_path is None:
            for cname in cli_names:
                w = shutil.which(cname)
                if w:
                    p = Path(w).resolve()
                    cli_path = p
                    zap_home = zap_home or p.parent
                    if jar_path is None:
                        jars = sorted(p.parent.glob("zap-*.jar"), reverse=True)
                        if jars:
                            jar_path = jars[0].resolve()
                    break

        java_cands: List[Path] = []
        exe_s = ".exe" if is_win else ""
        if zap_home is not None:
            java_cands.extend([
                zap_home / "jre" / "bin" / f"java{exe_s}",
                zap_home / "jbr" / "bin" / f"java{exe_s}",
            ])
        if os.environ.get("JAVA_HOME"):
            java_cands.append(Path(os.environ["JAVA_HOME"]) / "bin" / f"java{exe_s}")
        try:
            from engine.android_studio_bridge import discover_android_studio_toolchain

            tc = discover_android_studio_toolchain(repo_root=self.repo_root)
            if tc.java_exe:
                java_cands.append(Path(tc.java_exe))
        except Exception:
            pass
        w_java = shutil.which("java")
        if w_java:
            java_cands.append(Path(w_java))
        java_exe = next((str(p) for p in java_cands if p.is_file()), None)

        mode = "missing"
        if jar_path is not None and java_exe is not None:
            mode = "jar_java"
        elif cli_path is not None:
            mode = "native_cli"
        return {
            "found": bool((jar_path is not None and java_exe is not None) or cli_path is not None),
            "mode": mode,
            "cli_path": str(cli_path) if cli_path else None,
            "jar_path": str(jar_path) if jar_path else None,
            "java_exe": java_exe,
            "zap_home": str(zap_home) if zap_home else None,
        }

    @staticmethod
    def _parse_version_prefix(ver: str) -> Optional[Tuple[int, ...]]:
        m = re.match(r"^\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(ver or ""))
        if not m:
            return None
        return tuple(int(g) for g in m.groups() if g is not None)

    def _build_pin_constraint_file(self) -> Path:
        """
        Writes a temporary pip constraints file preserving `mcp` 1.x (`<2.0.0`,
        defaulting to `mcp==1.30.0` when missing/out-of-range) and
        `opentelemetry-api>=1.37` (defaulting to `>=1.45.2` when missing/older).
        """
        pins: List[str] = []

        mcp_ver: Optional[str] = None
        try:
            mcp_ver = importlib.metadata.version("mcp")
        except Exception:
            mcp_ver = None
        mcp_parts = self._parse_version_prefix(mcp_ver or "")
        if mcp_ver and mcp_parts is not None and (1, 29) <= mcp_parts[:2] < (2, 0):
            pins.append(f"mcp=={mcp_ver}")
        else:
            pins.append("mcp==1.30.0")

        otel_api_ver: Optional[str] = None
        try:
            otel_api_ver = importlib.metadata.version("opentelemetry-api")
        except Exception:
            otel_api_ver = None
        otel_api_parts = self._parse_version_prefix(otel_api_ver or "")
        if otel_api_ver and otel_api_parts is not None and otel_api_parts[:2] >= (1, 37):
            pins.append(f"opentelemetry-api=={otel_api_ver}")
        else:
            pins.append("opentelemetry-api>=1.45.2")

        try:
            otel_sdk_ver = importlib.metadata.version("opentelemetry-sdk")
            otel_sdk_parts = self._parse_version_prefix(otel_sdk_ver or "")
            if otel_sdk_ver and otel_sdk_parts is not None and otel_sdk_parts[:2] >= (1, 37):
                pins.append(f"opentelemetry-sdk=={otel_sdk_ver}")
        except Exception:
            pass

        with tempfile.NamedTemporaryFile(
            mode="w",
            prefix="rfchunt_pins_",
            suffix=".txt",
            encoding="utf-8",
            delete=False,
        ) as tf:
            tf.write("\n".join(pins) + "\n")
            return Path(tf.name)

    def _install_python_packages_constrained(
        self,
        packages: Sequence[Tuple[str, str]],
        tool_id: str,
        display_name: str,
    ) -> ToolStatus:
        """Installs Python packages via pip while preserving mcp==1.30.0 and opentelemetry-api pins."""
        missing = [
            pip_spec for mod_name, pip_spec in packages if importlib.util.find_spec(mod_name) is None
        ]
        if not missing:
            return ToolStatus(
                tool_id=tool_id,
                display_name=display_name,
                category="python",
                installed=True,
                path_or_source=sys.executable,
                method="pip",
                detail="All packages already installed",
            )
        constraint_file = self._build_pin_constraint_file()
        try:
            cmd: List[str] = [sys.executable, "-m", "pip", "install", "-q"]
            if constraint_file is not None:
                cmd.extend(["-c", str(constraint_file)])
            cmd.extend(missing)
            self._trace(f"[*] Pin-safe pip install for {tool_id}: {', '.join(missing)}")
            proc = _run_quiet_subprocess(cmd)
        finally:
            if constraint_file is not None:
                try:
                    constraint_file.unlink(missing_ok=True)
                except OSError:
                    pass
        importlib.invalidate_caches()
        still_missing = [
            pip_spec for mod_name, pip_spec in packages if importlib.util.find_spec(mod_name) is None
        ]
        installed = len(still_missing) == 0
        return ToolStatus(
            tool_id=tool_id,
            display_name=display_name,
            category="python",
            installed=installed,
            path_or_source=sys.executable if installed else None,
            method="pip_constrained" if proc.returncode == 0 else "pip_partial",
            detail=f"Installed {len(missing) - len(still_missing)}/{len(missing)} packages (pins preserved)",
            installed_now=len(still_missing) < len(missing),
            error=(proc.stderr or proc.stdout)[-240:] if not installed else None,
        )

    def _install_owasp_zap(self) -> ToolStatus:
        """Installs python-owasp-zap-v2.4 (pin-safe) and checks/provisions native OWASP ZAP or Docker fallback."""
        spec_name = "OWASP ZAP Interactive Web/API Proxy & python-owasp-zap-v2.4"
        zapv2_res = self._install_python_packages_constrained(
            [("zapv2", "python-owasp-zap-v2.4>=0.0.21")],
            "owasp_zap",
            spec_name,
        )
        zap_info = self._discover_zap_installation()
        if not zap_info.get("found") and not self.is_offline_or_blocked():
            # Best-effort GitHub cross-platform portable ZAP extraction into tools/zap/
            try:
                release = self._http_get_json("https://api.github.com/repos/zaproxy/zaproxy/releases/latest")
                assets = release.get("assets") or []
                cand = next(
                    (
                        a for a in assets
                        if "crossplatform" in str(a.get("name", "")).lower()
                        and str(a.get("name", "")).lower().endswith(".zip")
                        and a.get("browser_download_url")
                    ),
                    None,
                )
                if cand:
                    self._trace(f"[*] Downloading portable OWASP ZAP archive: {cand['name']}...")
                    raw = self._http_download_bytes(str(cand["browser_download_url"]))
                    zap_dir = self.tools_dir / "zap"
                    self._safe_extract_zip_bytes(raw, zap_dir)
                    # Flatten single top-level ZAP_* directory if needed
                    sub_dirs = [d for d in zap_dir.iterdir() if d.is_dir() and d.name.upper().startswith("ZAP_")]
                    if sub_dirs and not any(zap_dir.glob("zap-*.jar")):
                        inner = sub_dirs[0]
                        for item in inner.iterdir():
                            dst = zap_dir / item.name
                            if not dst.exists():
                                shutil.move(str(item), str(dst))
                    zap_info = self._discover_zap_installation()
            except Exception as exc:
                self._trace(f"[!] Portable ZAP download skipped/failed: {exc}")

        if not zap_info.get("found") and self._docker_available() and self._docker_daemon_responsive():
            self._install_docker_image(ZAP_DOCKER_IMAGE, "owasp_zap", spec_name)

        st = self.check_tool_status("owasp_zap", allow_probes=not self.is_offline_or_blocked())
        st.installed_now = bool(zapv2_res.installed_now or st.installed)
        if not st.installed and zapv2_res.error:
            st.error = zapv2_res.error
        return st

    def _install_mobile_frida_tools(self, tool_id: str) -> ToolStatus:
        """
        Provisions `frida-tools` and `objection` inside an isolated repo-local venv
        (`tools/mobile-frida-venv/`) so Python 3.14 and pinned `mcp==1.30.0` / `opentelemetry-api>=1.37`
        are never mutated. Uses `uv` when available with clean `python -m venv` + `pip` fallback.
        """
        spec_name = (
            "Frida Mobile Runtime Instrumentation (Isolated Venv)"
            if tool_id == "frida_tools"
            else "SensePost Objection Mobile Runtime Explorer (Isolated Venv)"
        )
        venv_dir = self.mobile_frida_venv
        venv_bin = venv_dir / ("Scripts" if os.name == "nt" else "bin")
        venv_py = venv_bin / ("python.exe" if os.name == "nt" else "python")
        exe_s = ".exe" if os.name == "nt" else ""
        try:
            with self._mobile_venv_lock:
                self.tools_dir.mkdir(parents=True, exist_ok=True)
                uv_bin = self._resolve_or_bootstrap_uv() or ""
                if not venv_py.is_file():
                    created_with_uv = False
                    if uv_bin:
                        self._trace("[*] Creating isolated uv venv at tools/mobile-frida-venv/...")
                        p_venv = _run_quiet_subprocess([uv_bin, "venv", "--seed", str(venv_dir)], timeout=300)
                        created_with_uv = p_venv.returncode == 0 and venv_py.is_file()
                        if not created_with_uv and venv_dir.exists() and not venv_py.is_file():
                            shutil.rmtree(venv_dir, ignore_errors=True)
                    if not created_with_uv:
                        p_venv = _run_quiet_subprocess([sys.executable, "-m", "venv", str(venv_dir)], timeout=300)
                        if p_venv.returncode != 0:
                            raise RuntimeError(f"python -m venv failed: {(p_venv.stderr or p_venv.stdout).strip()[:240]}")

                pkgs = ["frida-tools", "objection"]
                installed_with_uv = False
                if uv_bin:
                    self._trace("[*] Installing frida-tools & objection inside tools/mobile-frida-venv/ via uv...")
                    p_ins = _run_quiet_subprocess(
                        [uv_bin, "pip", "install", "--python", str(venv_py), *pkgs],
                        timeout=600,
                    )
                    installed_with_uv = p_ins.returncode == 0

                if not installed_with_uv:
                    if not (venv_bin / f"pip{exe_s}").is_file():
                        _run_quiet_subprocess([str(venv_py), "-m", "ensurepip", "--upgrade"], timeout=180)
                    constraint_file = self._build_pin_constraint_file()
                    try:
                        cmd = [str(venv_py), "-m", "pip", "install", "-q"]
                        if constraint_file is not None:
                            cmd.extend(["-c", str(constraint_file)])
                        cmd.extend(pkgs)
                        p_ins = _run_quiet_subprocess(cmd, timeout=600)
                    finally:
                        if constraint_file is not None:
                            try:
                                constraint_file.unlink(missing_ok=True)
                            except OSError:
                                pass
                    if p_ins.returncode != 0:
                        raise RuntimeError((p_ins.stderr or p_ins.stdout).strip()[-240:])
                register_process_bin_dir(venv_bin)
            st = self.check_tool_status(tool_id, allow_probes=False)
            st.installed_now = st.installed
            return st
        except Exception as exc:
            return ToolStatus(
                tool_id=tool_id,
                display_name=spec_name,
                category="python",
                installed=False,
                method="failed",
                error=str(exc),
            )

    def _install_playwright_dom(self) -> ToolStatus:
        """Installs pin-safe `playwright` and Chromium browser binary when online."""
        spec_name = "Playwright Headless DOM-XSS / postMessage / CSPT Verifier"
        st = self._install_python_packages_constrained(
            [("playwright", "playwright>=1.45.0")],
            "playwright_dom",
            spec_name,
        )
        if st.installed and not self.is_offline_or_blocked():
            _run_quiet_subprocess([sys.executable, "-m", "playwright", "install", "chromium"])
        return st

    def ensure_api_wordlists(self) -> Path:
        """Ensures curated API route & parameter discovery wordlists exist under `tools/wordlists/`."""
        self.wordlists_dir.mkdir(parents=True, exist_ok=True)
        routes_path = self.wordlists_dir / "api_routes.txt"
        params_path = self.wordlists_dir / "api_params.txt"
        if not routes_path.is_file() or routes_path.stat().st_size == 0:
            routes_path.write_text(
                "\n".join([
                    "api", "api/v1", "api/v2", "api/v1/users", "api/v1/user", "api/v1/me",
                    "api/v1/admin", "api/v1/accounts", "api/v1/tenants", "api/v1/tokens",
                    "api/v1/keys", "api/v1/webhooks", "api/v1/settings", "api/v1/billing",
                    "api/v1/export", "api/v1/import", "api/v1/debug", "api/v1/health",
                    "api/v2/users", "api/v2/admin", "graphql", "graphiql", "api/graphql",
                    "swagger.json", "openapi.json", "v3/api-docs", "api-docs",
                    ".well-known/openid-configuration", ".well-known/jwks.json",
                    "oauth/token", "oauth/authorize", "auth/login", "auth/sso", "auth/refresh",
                    "internal/metrics", "actuator/health", "actuator/env", "debug/vars",
                ]) + "\n",
                encoding="utf-8",
            )
        if not params_path.is_file() or params_path.stat().st_size == 0:
            params_path.write_text(
                "\n".join([
                    "id", "user_id", "userId", "account_id", "accountId", "tenant_id", "tenantId",
                    "org_id", "orgId", "role", "is_admin", "admin", "scope", "permissions",
                    "redirect", "redirect_uri", "next", "url", "callback", "returnUrl",
                    "token", "api_key", "debug", "format", "fields", "include", "expand",
                    "filter", "sort", "limit", "offset", "cursor", "dry_run", "preview",
                ]) + "\n",
                encoding="utf-8",
            )
        return self.wordlists_dir

    def ensure_money_toolkit(
        self,
        *,
        include_heavy: bool = True,
        force: bool = False,
    ) -> Dict[str, Any]:
        """
        Provisions all 8 money-making tool groups into gitignored `bin/`, `tools/`,
        `tools/wordlists/`, and `tools/mobile-frida-venv/` while preserving `mcp==1.30.0`
        and `opentelemetry-api>=1.45.2` and respecting `RFCHUNT_OFFLINE=1`.
        """
        wordlists_path = self.ensure_api_wordlists()
        selected_ids = list(MONEY_TOOLKIT_TOOL_IDS if include_heavy else MONEY_TOOLKIT_LIGHT_TOOL_IDS)
        summary = self.ensure_all(
            tool_ids=selected_ids,
            include_docker=False,
            include_models=False,
            auto_fix_docker=False,
            force=force,
        )
        summary["toolkit"] = "money_making_8"
        summary["include_heavy"] = bool(include_heavy)
        summary["wordlists_dir"] = str(wordlists_path)
        return summary

    # ------------------------------------------------------------------
    # Public Provisioning Entrypoints
    # ------------------------------------------------------------------

    def ensure_tool(
        self,
        tool_id: str,
        *,
        force: bool = False,
    ) -> ToolStatus:
        """
        Inspects and dynamically installs `tool_id` if missing.
        Respects offline/test guards (`is_offline_or_blocked()`) cleanly.
        """
        cache_key = (str(self.repo_root.resolve()), tool_id)
        with self._process_lock:
            if not force and cache_key in self._attempted_installs and self._attempted_installs[cache_key].installed:
                return self._attempted_installs[cache_key]

        allow_probes = not self.is_offline_or_blocked()
        current = self.check_tool_status(tool_id, allow_probes=allow_probes)
        if current.installed and not force:
            with self._process_lock:
                self._attempted_installs[cache_key] = current
            return current

        if self.is_offline_or_blocked():
            return current

        with self._process_lock:
            if not force and cache_key in self._attempted_installs:
                return self._attempted_installs[cache_key]

        res: ToolStatus
        if tool_id == "python_deps":
            res = self._install_python_packages(
                CORE_AND_SECURITY_PYTHON_PACKAGES,
                "python_deps",
                "Core & Security Python Packages",
            )
            # Best-effort install optional packages individually without failing core deps
            for opt_mod, opt_spec in OPTIONAL_SECURITY_PYTHON_PACKAGES:
                if importlib.util.find_spec(opt_mod) is None:
                    self._install_python_packages([(opt_mod, opt_spec)], opt_mod, opt_spec)
        elif tool_id == "semgrep":
            res = self._install_python_packages([("semgrep", "semgrep>=1.90.0")], "semgrep", "Semgrep SAST Engine")
        elif tool_id in ("cisco_mcp_scanner", "cisco_skill_scanner"):
            res = self._install_cisco_scanners(tool_id)
        elif tool_id == "aiscan":
            res = self._install_aiscan()
        elif tool_id == "raptor":
            res = self._install_raptor_repo()
        elif tool_id == "raptor_docker":
            res = self._install_docker_image(RAPTOR_DOCKER_IMAGE, "raptor_docker", "RAPTOR Docker Engine Image")
        elif tool_id in ("httpx", "katana", "nuclei", "artex", "trivy", "trufflehog", "infisical"):
            try:
                res = self._install_github_release_binary(tool_id)
                if tool_id == "nuclei" and res.installed and res.path_or_source:
                    self._trace("[*] Updating Nuclei templates (-update-templates -silent)...")
                    try:
                        _run_quiet_subprocess([res.path_or_source, "-update-templates", "-silent"])
                    except subprocess.TimeoutExpired:
                        res.detail = f"{res.detail} (template update timed out; binary ready)"
                elif tool_id == "trivy" and res.installed and res.path_or_source:
                    self._trace("[*] Pre-warming Trivy vulnerability DB (image --download-db-only)...")
                    try:
                        _run_quiet_subprocess([res.path_or_source, "image", "--download-db-only", "--quiet"])
                    except subprocess.TimeoutExpired:
                        res.detail = f"{res.detail} (vuln DB download timed out; secret/misconfig native scan ready)"
            except Exception as exc:
                go_res = self._install_go_tool(tool_id)
                if go_res is not None:
                    res = go_res
                else:
                    res = ToolStatus(
                        tool_id=tool_id,
                        display_name=tool_id,
                        category="binary",
                        installed=False,
                        method="failed",
                        error=str(exc),
                    )
        elif tool_id == "kiterunner":
            res = self._install_kiterunner()
        elif tool_id == "x8":
            res = self._install_x8()
        elif tool_id in (
            "interactsh_client",
            "subfinder",
            "dnsx",
            "naabu",
            "alterx",
            "gau",
            "anew",
            "notify",
            "bbscope",
            "ffuf",
            "smap",
            "dalfox",
        ):
            if tool_id == "ffuf":
                self.ensure_api_wordlists()
            try:
                res = self._install_github_release_binary(tool_id)
            except Exception as exc:
                go_res = self._install_go_tool(tool_id)
                if go_res is not None:
                    res = go_res
                else:
                    res = ToolStatus(
                        tool_id=tool_id,
                        display_name=tool_id,
                        category="binary",
                        installed=False,
                        method="failed",
                        error=str(exc),
                    )
        elif tool_id == "owasp_zap":
            res = self._install_owasp_zap()
        elif tool_id == "arjun":
            res = self._install_python_packages_constrained([("arjun", "arjun>=2.2.0")], "arjun", "s0md3v/Arjun HTTP Parameter Discovery")
        elif tool_id == "h2_single_packet":
            res = self._install_python_packages_constrained([("h2", "h2>=4.1.0")], "h2_single_packet", "HTTP/2 Single-Packet Race & Concurrency Engine")
        elif tool_id in ("frida_tools", "objection"):
            res = self._install_mobile_frida_tools(tool_id)
        elif tool_id == "playwright_dom":
            res = self._install_playwright_dom()
        elif tool_id == "skillspector":
            res = self._install_skillspector()
        elif tool_id == "cloudflare_audit_skill":
            res = self._install_cloudflare_audit_skill()
        elif tool_id == "bumblebee":
            res = self._install_bumblebee()
        elif tool_id == "z3_solver":
            res = self._install_python_packages([("z3", "z3-solver>=4.12.0")], "z3_solver", "Z3 SMT Formal Verification Solver")
        elif tool_id == "lean4":
            res = self._install_lean4()
        elif tool_id == "rea_agents":
            res = self._install_rea_agents()
        elif tool_id == "ollama":
            res = self._install_ollama_and_models(pull_models=False)
        elif tool_id == "ollama_models":
            res = self._install_ollama_and_models(pull_models=True)
        elif tool_id == "rfc_cache":
            res = self._install_rfc_cache()
        elif tool_id == "docker_scanners":
            res = self._install_docker_scanners()
        elif tool_id == "strix":
            res = self._install_strix()
        elif tool_id == "cyberstrike_ai":
            res = self._install_cyberstrike_ai()
        elif tool_id == "android_studio_sdk":
            res = self._install_android_studio_sdk()
        elif tool_id == "jadx":
            res = self._install_jadx()
        elif tool_id == "apktool":
            res = self._install_apktool()
        elif tool_id == "droid_llm_hunter":
            res = self._install_droid_llm_hunter()
        elif tool_id == "openpipe_art":
            res = self._install_openpipe_art()
        elif tool_id == "formal_papers":
            res = self._install_formal_papers()
        elif tool_id == "scilean":
            res = self._install_scilean()
        elif tool_id == "dafny":
            res = self._install_dafny()
        elif tool_id == "verus":
            res = self._install_verus()
        elif tool_id == "kani":
            res = self._install_kani()
        elif tool_id == "aeneas_charon":
            res = self._install_aeneas_charon()
        elif tool_id == "rocq_mathcomp":
            res = self._install_rocq_mathcomp()
        elif tool_id == "isabelle_hol":
            res = self._install_isabelle_hol()
        elif tool_id == "fstar_hacl":
            res = self._install_fstar_hacl()
        else:
            res = current

        with self._process_lock:
            self._attempted_installs[cache_key] = res
        return res

    def ensure_all(
        self,
        *,
        tool_ids: Optional[Sequence[str]] = None,
        include_docker: bool = True,
        include_models: bool = True,
        include_formal_stack: bool = False,
        auto_fix_docker: bool = True,
        force: bool = False,
        max_workers: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Concurrently checks and dynamically installs EVERY requested (or default) tool
        needed by RFCHunt using bounded parallelism and safe dependency ordering.
        """
        t0 = time.monotonic()
        formal_set = set(FORMAL_VERIFICATION_TOOL_IDS)
        if tool_ids is not None:
            requested = [tid for tid in tool_ids if include_models or tid != "ollama_models"]
            if include_formal_stack:
                spec_map = {s.tool_id: s for s in TOOL_CATALOG}
                for ftid in FORMAL_VERIFICATION_TOOL_IDS:
                    if ftid not in requested and (
                        include_docker or spec_map.get(ftid) is None or spec_map[ftid].category != "docker"
                    ):
                        requested.append(ftid)
            if "ollama_models" in requested and "ollama" not in requested:
                requested.insert(0, "ollama")
        else:
            requested = [
                spec.tool_id
                for spec in TOOL_CATALOG
                if (
                    spec.default_in_setup
                    or (include_formal_stack and spec.tool_id in formal_set)
                    or (include_docker and spec.category == "docker" and spec.tool_id not in formal_set)
                )
                and (include_models or spec.tool_id != "ollama_models")
                and (include_docker or spec.category != "docker")
            ]

        if self.is_offline_or_blocked():
            statuses = self.check_all_statuses(tool_ids=requested, allow_probes=False)
            return {
                "offline_or_test_skipped": True,
                "elapsed_sec": round(time.monotonic() - t0, 3),
                "total": len(statuses),
                "installed_count": sum(1 for s in statuses.values() if s.installed),
                "newly_installed_count": 0,
                "tools_dir": str(self.tools_dir),
                "bin_dir": str(self.bin_dir),
                "tools": {k: v.to_dict() for k, v in statuses.items()},
            }

        if self.legacy_bin_dir.is_dir():
            self.migrate_legacy_binaries_to_tools(overwrite=False)
        if tool_ids is None or any(tid in requested for tid in ("ffuf", "kiterunner", "x8")):
            self.ensure_api_wordlists()

        docker_wsl_health: Optional[Dict[str, Any]] = None
        if include_docker and auto_fix_docker and sys.platform.startswith("win"):
            try:
                from engine.docker_wsl_doctor import diagnose_docker_wsl, repair_docker_wsl

                diag = diagnose_docker_wsl(include_all_wsl=False)
                if not diag.daemon_running and (diag.docker_desktop_exe or diag.docker_binary):
                    self._trace(
                        "[provisioner] Windows Docker Desktop engine unavailable; running non-destructive Docker/WSL2 self-heal..."
                    )
                    rep = repair_docker_wsl(
                        include_all_wsl=False,
                        launch_docker=True,
                        wait_timeout_sec=None,
                        allow_in_tests=self.allow_in_tests,
                    )
                    docker_wsl_health = rep.to_dict()
                else:
                    docker_wsl_health = {"status": "healthy" if diag.healthy else "at_risk", "diagnosis": diag.to_dict()}
            except Exception as exc:
                docker_wsl_health = {"status": "error", "error": str(exc)}

        results: Dict[str, ToolStatus] = {}
        # Phase 1: Ensure Python dependencies & Ollama base binary first (quick / shared foundation)
        phase1 = [tid for tid in ("python_deps", "ollama") if tid in requested]
        for tid in phase1:
            results[tid] = self.ensure_tool(tid, force=force)

        # Phase 2: Fan out all independent tools concurrently under bounded workers
        phase2 = [tid for tid in requested if tid not in results]
        workers = max_workers or min(6, max(2, os.cpu_count() or 4))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="tool-install") as pool:
            futs = {pool.submit(self.ensure_tool, tid, force=force): tid for tid in phase2}
            for fut in as_completed(futs):
                tid = futs[fut]
                try:
                    results[tid] = fut.result()
                except Exception as exc:
                    results[tid] = ToolStatus(
                        tool_id=tid,
                        display_name=tid,
                        category="unknown",
                        installed=False,
                        method="error",
                        error=str(exc),
                    )

        ordered = {tid: results[tid].to_dict() for tid in requested if tid in results}
        summary: Dict[str, Any] = {
            "offline_or_test_skipped": False,
            "elapsed_sec": round(time.monotonic() - t0, 2),
            "total": len(ordered),
            "installed_count": sum(1 for v in ordered.values() if v.get("installed")),
            "newly_installed_count": sum(1 for v in ordered.values() if v.get("installed_now")),
            "tools_dir": str(self.tools_dir),
            "bin_dir": str(self.bin_dir),
            "tools": ordered,
        }
        if docker_wsl_health is not None:
            summary["docker_wsl_health"] = docker_wsl_health
        return summary


    def ensure_ensemble_tools(
        self,
        *,
        include_models: bool = True,
        include_docker: bool = False,
        force: bool = False,
    ) -> Dict[str, Any]:
        """Auto-provisions EVERY free local/OSS tool required for `--all` and `--essmble` / `--ensemble`."""
        ids = list(ENSEMBLE_FREE_TOOL_IDS)
        for tid in MONEY_TOOLKIT_TOOL_IDS:
            if tid not in ids:
                ids.append(tid)
        if include_models:
            ids.extend(["ollama", "ollama_models"])
        if include_docker and self._docker_available():
            ids.append("raptor_docker")
        return self.ensure_all(
            tool_ids=ids,
            include_docker=include_docker,
            include_models=include_models,
            force=force,
        )

    def ensure_formal_verification_stack(
        self,
        *,
        tool_ids: Optional[Sequence[str]] = None,
        include_docker: bool = True,
        parallel: bool = True,
        force: bool = False,
    ) -> Dict[str, Any]:
        """
        Checks and provisions the multi-prover formal verification stack
        (Z3, Lean 4, formal-papers, SciLean, Dafny, Verus, Kani, Aeneas/Charon,
        Rocq/MathComp, Isabelle/HOL+AFP, F*+HACL*).
        """
        spec_map = {s.tool_id: s for s in TOOL_CATALOG}
        base_ids = list(tool_ids or FORMAL_VERIFICATION_TOOL_IDS)
        selected = [
            tid
            for tid in base_ids
            if include_docker or spec_map.get(tid) is None or spec_map[tid].category != "docker"
        ]
        summary = self.ensure_all(
            tool_ids=selected,
            include_docker=include_docker,
            include_models=False,
            auto_fix_docker=include_docker,
            force=force,
            max_workers=None if parallel else 1,
        )
        summary["toolkit"] = "formal_verification_stack"
        summary["include_docker"] = bool(include_docker)
        return summary


_DEFAULT_PROVISIONER: Optional[ToolProvisioner] = None
_DEFAULT_LOCK = threading.Lock()


def get_tool_provisioner(
    *,
    allow_in_tests: bool = False,
    on_trace: Optional[Callable[[str], None]] = None,
) -> ToolProvisioner:
    global _DEFAULT_PROVISIONER
    with _DEFAULT_LOCK:
        if _DEFAULT_PROVISIONER is None or allow_in_tests or on_trace is not None:
            return ToolProvisioner(allow_in_tests=allow_in_tests, on_trace=on_trace)
        return _DEFAULT_PROVISIONER


def ensure_tool(tool_id: str, *, allow_in_tests: bool = False, force: bool = False) -> ToolStatus:
    return get_tool_provisioner(allow_in_tests=allow_in_tests).ensure_tool(tool_id, force=force)


def ensure_all_tools(
    *,
    tool_ids: Optional[Sequence[str]] = None,
    include_docker: bool = True,
    include_models: bool = True,
    include_formal_stack: bool = False,
    auto_fix_docker: bool = True,
    allow_in_tests: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    return get_tool_provisioner(allow_in_tests=allow_in_tests).ensure_all(
        tool_ids=tool_ids,
        include_docker=include_docker,
        include_models=include_models,
        include_formal_stack=include_formal_stack,
        auto_fix_docker=auto_fix_docker,
        force=force,
    )


def ensure_ensemble_tools(
    *,
    include_models: bool = True,
    include_docker: bool = False,
    allow_in_tests: bool = False,
    force: bool = False,
    on_trace: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    return get_tool_provisioner(allow_in_tests=allow_in_tests, on_trace=on_trace).ensure_ensemble_tools(
        include_models=include_models,
        include_docker=include_docker,
        force=force,
    )


def autoprovision_everything(
    *,
    include_docker: bool = True,
    include_models: bool = True,
    allow_in_tests: bool = False,
    force: bool = False,
    on_trace: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """One-call auto-provisioner ensuring EVERY RFCHunt dependency, binary, repo, skill, RFC cache, and model is ready."""
    prov = get_tool_provisioner(allow_in_tests=allow_in_tests, on_trace=on_trace)
    has_docker = bool(include_docker and prov._docker_available() and prov._docker_daemon_responsive())
    return prov.ensure_all(
        include_docker=has_docker,
        include_models=include_models,
        auto_fix_docker=has_docker,
        force=force,
    )


def get_all_tool_statuses(*, allow_probes: Optional[bool] = None) -> Dict[str, Dict[str, Any]]:
    prov = get_tool_provisioner()
    return {k: v.to_dict() for k, v in prov.check_all_statuses(allow_probes=allow_probes).items()}


def ensure_money_toolkit(
    *,
    include_heavy: bool = True,
    allow_in_tests: bool = False,
    force: bool = False,
    on_trace: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    return get_tool_provisioner(allow_in_tests=allow_in_tests, on_trace=on_trace).ensure_money_toolkit(
        include_heavy=include_heavy,
        force=force,
    )


def ensure_formal_verification_stack(
    *,
    tool_ids: Optional[Sequence[str]] = None,
    include_docker: bool = True,
    parallel: bool = True,
    allow_in_tests: bool = False,
    force: bool = False,
    on_trace: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    return get_tool_provisioner(allow_in_tests=allow_in_tests, on_trace=on_trace).ensure_formal_verification_stack(
        tool_ids=tool_ids,
        include_docker=include_docker,
        parallel=parallel,
        force=force,
    )
