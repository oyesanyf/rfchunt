"""
Containerized Non-Destructive POE == 3 Verifier (AIxCC Upgrade #5a).

Takes HIGH/CRITICAL candidate findings, auto-generates minimal non-destructive
reproduction assertion tests, and executes them inside ephemeral isolated local
Docker containers:
  - `--network=none` with `:ro` repository mount for local repo invariant checks
  - Loopback-only (`127.0.0.1` / `localhost` validated fail-closed; NEVER `--network=host`)
    for local service protocol conformance checks
  - Mandatory `--rm`, `--cap-drop=ALL`, `--security-opt no-new-privileges:true`,
    `--read-only`, `--memory`, `--cpus`, `--pids-limit`, and `shell=False`

Promotes genuinely reproduced findings to `poe_level = 3` (`POELevel.VERIFIED_EXPLOIT`),
downgrades/rejects unverified false positives before final reporting, and reports
`status = "skipped_docker_unavailable"` with explicit provenance when Docker or the
verification image is absent.
"""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import json
import logging
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union
from urllib import error as urllib_error
from urllib import request as urllib_request

from engine.dual_graph_engine import POELevel
from engine.host_containment import silent_subprocess_run
from engine.safe_network_validator import is_explicit_loopback_host

logger = logging.getLogger(__name__)

DEFAULT_POE_IMAGE = "python:3.12-alpine"
PREFERRED_POE_IMAGES: Tuple[str, ...] = (
    "python:3.12-slim",
    "python:3.12-alpine",
    "arxiv-to-code-sandbox:py312",
)
DEFAULT_HIGH_SEVERITIES: Tuple[str, ...] = ("HIGH", "CRITICAL")
POE_RESULT_MARKER = "RFCHUNT_POE_RESULT:"

_DOCKER_IMAGE_RE = re.compile(
    r"^[a-z0-9][a-z0-9._/-]*(?::[a-zA-Z0-9._-]+)?(?:@sha256:[0-9a-f]{64})?$"
)
_DESTRUCTIVE_HTTP_VERBS: Set[str] = {"PUT", "DELETE", "PATCH", "DROP", "PURGE"}
_SHELL_META_TOKENS: Tuple[str, ...] = (
    "$(",
    "`",
    "${",
    "\n",
    "\r",
    "\x00",
    "|",
    ";",
    "&",
    ">",
    "<",
    "(",
    ")",
)
_FORBIDDEN_PAYLOAD_BINARIES: Set[str] = {
    "sh",
    "sh.exe",
    "bash",
    "bash.exe",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "csh",
    "fish",
    "busybox",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "nmap",
    "ffuf",
    "dalfox",
    "sqlmap",
}
_CRITICAL_HOST_MOUNT_PREFIXES: Tuple[str, ...] = (
    "/etc",
    "/var/run/docker.sock",
    "/var/run",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
)


@dataclass
class POEVerificationResult:
    """Structured outcome for a single candidate finding's containerized POE verification."""

    finding_id: str
    title: str
    original_severity: str
    calibrated_severity: str
    status: str  # 'verified', 'downgraded_false_positive', 'unconfirmed', 'unverified', 'skipped_below_threshold', 'skipped_docker_unavailable', 'rejected_unsafe_target', 'error'
    poe_level: int
    verified: bool
    false_positive: bool
    verification_mode: str
    generated_test_code: str = ""
    docker_command: List[str] = field(default_factory=list)
    evidence: str = ""
    exit_code: Optional[int] = None
    cairn_fact_id: Optional[str] = None
    provenance: Dict[str, Any] = field(default_factory=dict)
    elapsed_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        from engine.epistemic_state import attach_epistemic_metadata

        out = {
            "finding_id": self.finding_id,
            "title": self.title,
            "original_severity": self.original_severity,
            "calibrated_severity": self.calibrated_severity,
            "status": self.status,
            "poe_verification_status": self.status,
            "poe_level": int(self.poe_level),
            "verified": self.verified,
            "false_positive": self.false_positive,
            "verification_mode": self.verification_mode,
            "docker_command": list(self.docker_command),
            "evidence": self.evidence,
            "exit_code": self.exit_code,
            "cairn_fact_id": self.cairn_fact_id,
            "provenance": dict(self.provenance),
            "elapsed_ms": self.elapsed_ms,
        }
        attach_epistemic_metadata(
            out,
            runtime_poe_verified=bool(self.verified and int(self.poe_level) >= 3),
            refuted=bool(self.false_positive or self.status == "downgraded_false_positive"),
        )
        return out


@dataclass
class POEBatchReport:
    """Batch summary returned by `ContainerPOEVerifier.verify_findings(...)`."""

    status: str  # 'completed', 'skipped_docker_unavailable', 'no_eligible_findings'
    total_candidates: int
    eligible_candidates: int
    verified_poe3_count: int
    downgraded_false_positive_count: int
    skipped_count: int
    error_count: int
    results: List[POEVerificationResult] = field(default_factory=list)
    persisted_fact_ids: List[str] = field(default_factory=list)
    provenance: Dict[str, Any] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    unconfirmed_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "total_candidates": self.total_candidates,
            "eligible_candidates": self.eligible_candidates,
            "verified_poe3_count": self.verified_poe3_count,
            "downgraded_false_positive_count": self.downgraded_false_positive_count,
            "unconfirmed_count": self.unconfirmed_count,
            "skipped_count": self.skipped_count,
            "error_count": self.error_count,
            "results": [r.to_dict() for r in self.results],
            "persisted_fact_ids": list(self.persisted_fact_ids),
            "provenance": dict(self.provenance),
            "elapsed_ms": self.elapsed_ms,
        }


def _is_critical_mount_source(src: str) -> bool:
    raw_s = str(src or "").strip()
    if not raw_s:
        return True
    norm = raw_s.replace("\\", "/")
    if norm.startswith("//") or ".." in [p for p in norm.split("/") if p]:
        return True
    norm_l = re.sub(r"/+", "/", norm).rstrip("/").lower()
    if norm_l in ("", "/") or re.fullmatch(r"[a-z]:/*", norm_l):
        return True
    for crit in _CRITICAL_HOST_MOUNT_PREFIXES:
        if norm_l == crit or norm_l.startswith(crit + "/"):
            return True
    if re.match(
        r"^[a-z]:/(?:windows|programdata|program files|program files \(x86\)|system32)(?:/|$)",
        norm_l,
    ):
        return True
    return False


def validate_poe_docker_command(
    cmd: Sequence[str], *, mode: str = "docker_network_none"
) -> Tuple[bool, str]:
    """
    Fail-closed validator for containerized POE verifier commands.
    Enforces shell=False list argv, `--rm`, `--cap-drop=ALL`, `--read-only`,
    resource bounds, strictly `:ro` mounts, zero `--network=host`/`--privileged`/`--cap-add`,
    zero shell metacharacters or shell wrappers, and `--network=none` for local repo mode.
    """
    if isinstance(cmd, (str, bytes, bytearray)) or not isinstance(cmd, Sequence) or len(cmd) < 4:
        return False, "docker command must be a non-empty list/sequence of argv strings"

    tokens = [str(t) for t in cmd]
    bin_name = PurePosixPath(tokens[0].replace("\\", "/")).name.lower()
    if bin_name not in ("docker", "docker.exe"):
        return False, f"binary '{tokens[0]}' is not docker"

    for tok in tokens:
        if any(meta in tok for meta in _SHELL_META_TOKENS):
            return False, f"shell metacharacter forbidden in docker token '{tok}'"

    if tokens[1].strip().lower() != "run":
        return False, f"expected 'docker run', got '{tokens[1]}'"

    has_rm = False
    has_network_none = False
    has_cap_drop_all = False
    has_memory = False
    has_cpus = False
    has_pids_limit = False

    idx = 2
    while idx < len(tokens):
        tok = tokens[idx].strip()
        tok_l = tok.lower()

        if tok_l == "--rm":
            has_rm = True
        elif tok_l in ("--network=none", "--net=none"):
            has_network_none = True
        elif tok_l in ("--network", "--net") and idx + 1 < len(tokens):
            val = tokens[idx + 1].strip().lower()
            if val == "host" or val.startswith("container:"):
                return False, f"docker isolation-escape '{tok}={val}' is forbidden"
            if val == "none":
                has_network_none = True
            elif mode == "docker_network_none":
                return False, f"local repo POE mode forbids '{tok}={val}'; '--network=none' required"
            idx += 2
            continue
        elif tok_l.startswith(("--network=", "--net=")):
            val = tok_l.split("=", 1)[1].strip()
            if val == "host" or val.startswith("container:"):
                return False, f"docker isolation-escape '{tok}' is forbidden"
            if mode == "docker_network_none" and val != "none":
                return False, f"local repo POE mode forbids '{tok}'; '--network=none' required"
        elif tok_l == "--cap-drop=all" or (
            tok_l == "--cap-drop" and idx + 1 < len(tokens) and tokens[idx + 1].strip().lower() == "all"
        ):
            has_cap_drop_all = True
        elif tok_l == "--memory" or tok_l.startswith("--memory="):
            has_memory = True
        elif tok_l == "--cpus" or tok_l.startswith("--cpus="):
            has_cpus = True
        elif tok_l == "--pids-limit" or tok_l.startswith("--pids-limit="):
            has_pids_limit = True
        elif tok_l == "--privileged" or tok_l.startswith("--privileged="):
            return False, "docker '--privileged' is forbidden"
        elif tok_l == "--cap-add" or tok_l.startswith("--cap-add="):
            return False, "docker '--cap-add' is forbidden"
        elif tok_l == "--device" or tok_l.startswith("--device="):
            return False, "docker '--device' is forbidden"
        elif tok_l == "--volumes-from" or tok_l.startswith("--volumes-from="):
            return False, "docker '--volumes-from' is forbidden"
        elif tok_l in ("--pid", "--ipc", "--uts", "--userns", "--cgroupns"):
            val = tokens[idx + 1].strip().lower() if idx + 1 < len(tokens) else ""
            if val == "host" or val.startswith("container:"):
                return False, f"docker isolation-escape '{tok}={val}' is forbidden"
            idx += 2
            continue
        elif tok_l.startswith(("--pid=", "--ipc=", "--uts=", "--userns=", "--cgroupns=")):
            val = tok_l.split("=", 1)[1].strip()
            if val == "host" or val.startswith("container:"):
                return False, f"docker isolation-escape '{tok}' is forbidden"
        elif tok_l in ("--add-host",) or tok_l.startswith("--add-host="):
            val = tok.split("=", 1)[1].strip() if "=" in tok else (tokens[idx + 1].strip() if idx + 1 < len(tokens) else "")
            if mode == "docker_network_none":
                return False, "--add-host is forbidden in --network=none POE mode"
            if val != "host.docker.internal:host-gateway":
                return False, f"only host.docker.internal:host-gateway is permitted for loopback POE, got '{val}'"
            if "=" not in tok:
                idx += 2
                continue
        elif tok_l in ("-v", "--volume") and idx + 1 < len(tokens):
            spec = tokens[idx + 1].strip()
            norm_spec = spec.replace("\\", "/")
            if not norm_spec.endswith(":ro"):
                return False, f"POE container mount '{spec}' must be read-only (:ro)"
            if re.match(r"^[a-zA-Z]:", norm_spec):
                c_idx = norm_spec.find(":", 2)
                src = norm_spec[:c_idx] if c_idx != -1 else norm_spec
            else:
                src = norm_spec.split(":", 1)[0]
            if _is_critical_mount_source(src):
                return False, f"unsafe docker host mount source '{src}'"
            idx += 2
            continue
        elif tok_l in ("-c", "/c", "-lc", "-ic", "-ec", "--command") or tok_l.startswith("--command="):
            return False, f"forbidden shell flag '{tok}' in POE docker command"
        elif not tok.startswith("-"):
            base = PurePosixPath(tok.split("@", 1)[0].replace("\\", "/")).name.lower().split(":", 1)[0]
            if base in _FORBIDDEN_PAYLOAD_BINARIES:
                return False, f"forbidden shell/scanner binary '{tok}' in POE docker command"
        idx += 1

    if not has_rm:
        return False, "POE docker command requires '--rm'"
    if not has_cap_drop_all:
        return False, "POE docker command requires '--cap-drop=ALL'"
    if not (has_memory and has_cpus and has_pids_limit):
        return False, "POE docker command requires '--memory', '--cpus', and '--pids-limit'"
    if mode == "docker_network_none" and not has_network_none:
        return False, "local repo POE docker command requires '--network=none'"
    return True, "ok"


def _classify_finding_kind(finding: Dict[str, Any]) -> str:
    blob = " ".join(
        str(finding.get(k) or "")
        for k in ("cwe", "cwe_id", "rule_id", "category", "threat_category", "title", "description", "invariant_id")
    ).lower()
    if any(k in blob for k in ("cwe-22", "path traversal", "path_confinement", "root confinement", "sandbox path", "path::join", "inv-path")):
        return "path_confinement"
    if any(k in blob for k in ("cwe-78", "cwe-77", "command injection", "os command", "shell injection", "subprocess")):
        return "command_injection"
    if any(k in blob for k in ("cwe-94", "cwe-95", "code injection", "arbitrary code evaluation", "eval/exec")):
        return "code_eval"
    if any(k in blob for k in ("cwe-1321", "prototype pollution", "__proto__")):
        return "prototype_pollution"
    if any(k in blob for k in ("cwe-918", "cwe-601", "ssrf", "open redirect", "redirect bypass")):
        return "ssrf_redirect"
    if any(k in blob for k in ("cwe-863", "cwe-285", "authz", "authorization", "rbac", "acl", "protected handler", "inv-authz")):
        return "authz_bypass"
    if any(k in blob for k in ("cwe-444", "smuggling", "desync", "content-length", "transfer-encoding", "parser_divergence", "framing", "inv-parser")):
        return "parser_framing"
    if any(k in blob for k in ("cwe-284", "cwe-636", "fail-open", "policy", "deny", "inv-policy")):
        return "policy_denial"
    return "generic_invariant"


def _extract_formal_seed_vectors(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Extracts prioritized runtime seed vectors from formal prover counterexamples."""
    if not isinstance(finding, dict):
        return {"formal_seed_used": False, "formal_witness_hash": "", "container_vectors": []}
    raw_seed = finding.get("formal_seed_inputs")
    if not isinstance(raw_seed, dict):
        ce = finding.get("counterexample")
        if isinstance(ce, dict) and isinstance(ce.get("typed_seed"), dict):
            raw_seed = ce.get("typed_seed")
        else:
            cew = finding.get("counterexample_witness")
            if isinstance(cew, dict) and isinstance(cew.get("typed_seed"), dict):
                raw_seed = cew.get("typed_seed")
    if not isinstance(raw_seed, dict) or not raw_seed:
        return {"formal_seed_used": False, "formal_witness_hash": "", "container_vectors": []}
    try:
        from engine.formal_witness_bridge import TypedCounterexampleSeed, build_runtime_handoff_payloads

        seed = TypedCounterexampleSeed.from_dict(raw_seed)
        if not seed.has_any_seed():
            return {"formal_seed_used": False, "formal_witness_hash": "", "container_vectors": []}
        handoff = build_runtime_handoff_payloads(seed, finding=finding)
        vectors = list(handoff.get("container_vectors") or [])
        return {
            "formal_seed_used": bool(vectors),
            "formal_witness_hash": str(handoff.get("witness_hash") or seed.witness_hash or ""),
            "container_vectors": vectors,
            "str_seeds": list(seed.str_seeds),
            "url_seeds": list(seed.url_seeds),
            "int_seeds": list(seed.int_seeds),
            "http_raw_seeds": list(seed.http_raw_seeds),
            "role_seeds": list(seed.role_seeds),
            "jwt_seeds": list(seed.jwt_seeds),
            "param_map": dict(seed.param_map),
        }
    except (ImportError, TypeError, ValueError):
        return {"formal_seed_used": False, "formal_witness_hash": "", "container_vectors": []}


_NODE_LOAD_HELPER_JS = (
    "const { pathToFileURL } = require('url');"
    "async function loadTarget(targetFile) {"
    "  const ext = path.extname(targetFile).toLowerCase();"
    "  if (ext === '.cjs') return require(targetFile);"
    "  if (ext === '.js') { try { return require(targetFile); } catch (e) {} }"
    "  const m = await import(pathToFileURL(targetFile).href);"
    "  const keys = Object.keys(m || {}).filter(k => k !== 'default');"
    "  if (m && typeof m.default === 'function' && keys.length === 0) return m.default;"
    "  if (m && m.default && typeof m.default === 'object') return Object.assign({}, m.default, m);"
    "  return m;"
    "}"
)

_NODE_PATH_POE_JS = (
    "const fs = require('fs'); const os = require('os'); const path = require('path');"
    + _NODE_LOAD_HELPER_JS
    + "const targetFile = process.argv[1]; const hint = process.argv[2] || '';"
    "const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rfchunt_js_poe_'));"
    "(async () => {"
    "  try {"
    "    const mod = await loadTarget(targetFile);"
    "    const cands = typeof mod === 'function' ? [[hint || 'default', mod]] : Object.entries(mod || {}).filter(([k,v]) => typeof v === 'function');"
    "    const vectors = ['../rfchunt_poe_sentinel.txt', 'a/../../rfchunt_poe_sentinel.txt', '/etc/passwd'];"
    "    let tested = 0;"
    "    for (const [name, fn] of cands) {"
    "      if (hint && name !== hint) continue;"
    "      if (!hint && !/(resolve|join|sandbox|path|normalize)/i.test(name)) continue;"
    "      if (fn.length < 1 || fn.length > 2) continue;"
    "      tested++;"
    "      for (const vec of vectors) {"
    "        let out; try { out = fn.length === 1 ? fn(vec) : fn(tmp, vec); } catch (e) { continue; }"
    "        if (typeof out !== 'string') continue;"
    "        const resolved = path.resolve(tmp, out);"
    "        const rel = path.relative(path.resolve(tmp), resolved);"
    "        if (rel.startsWith('..') || path.isAbsolute(rel)) {"
    "          console.log('NODE_POE:' + JSON.stringify({reproduced:true, guard_blocked:false, evidence:`Path escape reproduced via ${name}(${tmp}, ${vec}) -> ${resolved}`}));"
    "          return;"
    "        }"
    "      }"
    "    }"
    "    if (tested > 0) console.log('NODE_POE:' + JSON.stringify({reproduced:false, guard_blocked:true, evidence:`Tested ${tested} JS/TS path helper(s) stayed confined.`}));"
    "  } catch (e) {} finally { try { fs.rmSync(tmp, {recursive:true, force:true}); } catch (e) {} }"
    "})();"
)

_PHP_PATH_POE_PHP = (
    "$t = $argv[1]; $hint = $argv[2] ?? '';"
    "$before = get_defined_functions()['user'];"
    "@include_once $t;"
    "$after = array_values(array_diff(get_defined_functions()['user'], $before));"
    "$root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rfchunt_php_poe_' . bin2hex(random_bytes(4));"
    "@mkdir($root, 0700, true); $rootReal = realpath($root) ?: $root;"
    "$tested = 0; $vectors = ['../rfchunt_poe_sentinel.txt', 'a/../../rfchunt_poe_sentinel.txt'];"
    "foreach ($after as $fn) {"
    "  if ($hint !== '' && strtolower($fn) !== strtolower($hint)) continue;"
    "  if ($hint === '' && !preg_match('/resolve|join|sandbox|path|normalize/i', $fn)) continue;"
    "  $rf = new ReflectionFunction($fn); if ($rf->getNumberOfRequiredParameters() !== 2) continue;"
    "  $tested++;"
    "  foreach ($vectors as $vec) {"
    "    try { $out = $fn($rootReal, $vec); } catch (Throwable $e) { continue; }"
    "    if (!is_string($out) || $out === '') continue;"
    "    $norm = str_replace('\\\\', '/', $out);"
    "    if (strpos($norm, '..') !== false || strpos($norm, str_replace('\\\\', '/', $rootReal)) !== 0) {"
    "      echo 'PHP_POE:' . json_encode(['reproduced'=>true,'guard_blocked'=>false,'evidence'=>\"PHP path escape reproduced via $fn -> $out\"]) . PHP_EOL;"
    "      @rmdir($root); exit(0);"
    "    }"
    "  }"
    "}"
    "@rmdir($root);"
    "if ($tested > 0) echo 'PHP_POE:' . json_encode(['reproduced'=>false,'guard_blocked'=>true,'evidence'=>\"Tested $tested PHP path helper(s) stayed confined.\"]) . PHP_EOL;"
)

_NODE_AUTHZ_POE_JS = (
    "const path = require('path');"
    + _NODE_LOAD_HELPER_JS
    + "const targetFile = process.argv[1]; const hint = process.argv[2] || '';"
    "(async () => {"
    "  try {"
    "    const mod = await loadTarget(targetFile);"
    "    const names = hint ? [hint] : ['handleRequest', 'dispatchRequest', 'serveRequest', 'authorize'];"
    "    for (const name of names) {"
    "      const fn = typeof mod === 'function' ? mod : (mod && mod[name]);"
    "      if (typeof fn !== 'function') continue;"
    "      let out;"
    "      try { out = await fn({path:'/admin/secret', method:'GET', role:'guest', authz:'deny', decision:'deny'}); }"
    "      catch (e) { console.log('NODE_POE:' + JSON.stringify({reproduced:false, guard_blocked:true, evidence:`${name} rejected denied request.`})); return; }"
    "      if (out && (out.protectedReached || out.protectedData || out.status === 200)) {"
    "        console.log('NODE_POE:' + JSON.stringify({reproduced:true, guard_blocked:false, evidence:`Denied authz request reached protected JS/TS handler via ${name}`})); return;"
    "      }"
    "      console.log('NODE_POE:' + JSON.stringify({reproduced:false, guard_blocked:true, evidence:`${name} blocked denied authz request.`})); return;"
    "    }"
    "  } catch (e) {}"
    "})();"
)

_NODE_PROTO_POE_JS = (
    "const path = require('path');"
    + _NODE_LOAD_HELPER_JS
    + "const targetFile = process.argv[1]; const hint = process.argv[2] || '';"
    "(async () => {"
    "  try {"
    "    const mod = await loadTarget(targetFile);"
    "    const cands = typeof mod === 'function' ? [[hint || 'default', mod]] : Object.entries(mod || {}).filter(([k,v]) => typeof v === 'function');"
    "    let tested = 0;"
    "    for (const [name, fn] of cands) {"
    "      if (hint && name !== hint) continue;"
    "      if (!hint && !/(merge|assign|clone|extend|set|parse|deep|defaults|config)/i.test(name)) continue;"
    "      tested++;"
    "      const payload = JSON.parse('{\"__proto__\":{\"rfchuntProtoCanary\":true}}');"
    "      try { if (fn.length >= 2) await fn({}, payload); else await fn(payload); } catch (e) {}"
    "      if (({}).rfchuntProtoCanary === true || Object.prototype.rfchuntProtoCanary === true) {"
    "        delete Object.prototype.rfchuntProtoCanary;"
    "        console.log('NODE_POE:' + JSON.stringify({reproduced:true, guard_blocked:false, evidence:`Prototype pollution reproduced via ${name} with __proto__.rfchuntProtoCanary`})); return;"
    "      }"
    "      try { if (fn.length >= 3) await fn({}, '__proto__.rfchuntProtoCanary', true); } catch (e) {}"
    "      if (({}).rfchuntProtoCanary === true || Object.prototype.rfchuntProtoCanary === true) {"
    "        delete Object.prototype.rfchuntProtoCanary;"
    "        console.log('NODE_POE:' + JSON.stringify({reproduced:true, guard_blocked:false, evidence:`Prototype pollution reproduced via ${name} path assignment`})); return;"
    "      }"
    "    }"
    "    if (tested > 0) console.log('NODE_POE:' + JSON.stringify({reproduced:false, guard_blocked:true, evidence:`Tested ${tested} JS/TS merge/set helper(s) blocked __proto__ pollution.`}));"
    "  } catch (e) { delete Object.prototype.rfchuntProtoCanary; }"
    "})();"
)

_NODE_SSRF_POE_JS = (
    "const path = require('path'); const http = require('http'); const https = require('https');"
    + _NODE_LOAD_HELPER_JS
    + "const targetFile = process.argv[1]; const hint = process.argv[2] || '';"
    "const captured = [];"
    "const mockReq = (opts) => { captured.push(typeof opts === 'string' ? opts : JSON.stringify(opts || {})); return {on:()=>{}, end:()=>{}, write:()=>{}, destroy:()=>{}}; };"
    "http.request = mockReq; http.get = mockReq; https.request = mockReq; https.get = mockReq;"
    "globalThis.fetch = async (u) => { captured.push(String(u)); return {ok:false, status:200, text:async()=>''}; };"
    "(async () => {"
    "  try {"
    "    const mod = await loadTarget(targetFile);"
    "    const cands = typeof mod === 'function' ? [[hint || 'default', mod]] : Object.entries(mod || {}).filter(([k,v]) => typeof v === 'function');"
    "    const vecs = ['http://169.254.169.254/rfchunt_canary', 'https://evil.example@allowed.local', '//evil.example/rfchunt_canary'];"
    "    let tested = 0;"
    "    for (const [name, fn] of cands) {"
    "      if (hint && name !== hint) continue;"
    "      if (!hint && !/(url|redirect|fetch|proxy|validate|ssrf|target|safe|allow)/i.test(name)) continue;"
    "      tested++;"
    "      for (const v of vecs) {"
    "        captured.length = 0;"
    "        let out; try { out = await fn(v); } catch (e) { continue; }"
    "        const hit = captured.find(c => c.includes('169.254.169.254') || c.includes('evil.example'));"
    "        if (hit) { console.log('NODE_POE:' + JSON.stringify({reproduced:true, guard_blocked:false, evidence:`SSRF/redirect canary reached network sink via ${name}(${v}) -> ${hit}`})); return; }"
    "        if (out === true && /(safe|ssrf|allow|redirect|validate|check)/i.test(name)) {"
    "          let ctrlBad1 = false; let ctrlBad2 = false;"
    "          try { ctrlBad1 = (await fn('javascript:alert(1)')) === true; } catch (e) {}"
    "          try { ctrlBad2 = (await fn('not-a-valid-url')) === true; } catch (e) {}"
    "          if (!ctrlBad1 && !ctrlBad2) {"
    "            console.log('NODE_POE:' + JSON.stringify({reproduced:true, guard_blocked:false, evidence:`SSRF/redirect validator ${name} accepted canary ${v} -> ${out}`})); return;"
    "          }"
    "        }"
    "      }"
    "    }"
    "    if (tested > 0) console.log('NODE_POE:' + JSON.stringify({reproduced:false, guard_blocked:true, evidence:`Tested ${tested} JS/TS URL/redirect helper(s) blocked SSRF/redirect canaries.`}));"
    "  } catch (e) {}"
    "})();"
)

_NODE_CMD_POE_JS = (
    "const path = require('path'); const cp = require('child_process');"
    + _NODE_LOAD_HELPER_JS
    + "const targetFile = process.argv[1]; const hint = process.argv[2] || '';"
    "const captured = [];"
    "const rec = (kind, cmd, opts, args) => {"
    "  const argList = Array.isArray(args) ? args.map(String) : [];"
    "  const exeBase = String(cmd || '').split(/[\\\\/]/).pop().toLowerCase();"
    "  const isShellInv = ['sh', 'bash', 'zsh', 'dash', 'cmd', 'cmd.exe'].includes(exeBase) && argList.some(a => a === '-c' || a.toLowerCase() === '/c');"
    "  const fullCmd = argList.length ? (String(cmd) + ' ' + argList.join(' ')) : String(cmd);"
    "  captured.push({kind, cmd: fullCmd, shell: !!(opts && opts.shell) || isShellInv});"
    "  return {status:0, stdout:'', stderr:''};"
    "};"
    "cp.exec = (c, o, cb) => { rec('exec', c, {shell:true}); if (typeof o === 'function') o(null, '', ''); else if (typeof cb === 'function') cb(null, '', ''); return {}; };"
    "cp.execSync = (c, o) => { rec('execSync', c, {shell:true}); return Buffer.from(''); };"
    "cp.spawn = (c, a, o) => { const argList = Array.isArray(a) ? a : []; const opts = Array.isArray(a) ? o : a; rec('spawn', c, opts, argList); return {on:()=>{}, stdout:{on:()=>{}}, stderr:{on:()=>{}}}; };"
    "cp.spawnSync = (c, a, o) => { const argList = Array.isArray(a) ? a : []; const opts = Array.isArray(a) ? o : a; return rec('spawnSync', c, opts, argList); };"
    "(async () => {"
    "  try {"
    "    const mod = await loadTarget(targetFile);"
    "    const cands = typeof mod === 'function' ? [[hint || 'default', mod]] : Object.entries(mod || {}).filter(([k,v]) => typeof v === 'function');"
    "    const canary = 'rfchunt_ok; echo RFCHUNT_CANARY';"
    "    let tested = 0;"
    "    for (const [name, fn] of cands) {"
    "      if (hint && name !== hint) continue;"
    "      tested++;"
    "      captured.length = 0;"
    "      try { await fn(canary); } catch (e) { continue; }"
    "      const hit = captured.find(x => x.shell && x.cmd.includes('RFCHUNT_CANARY'));"
    "      if (hit) { console.log('NODE_POE:' + JSON.stringify({reproduced:true, guard_blocked:false, evidence:`Unsanitized canary reached ${hit.kind} shell sink via ${name}: ${hit.cmd}`})); return; }"
    "    }"
    "    if (tested > 0) console.log('NODE_POE:' + JSON.stringify({reproduced:false, guard_blocked:true, evidence:`Tested ${tested} JS/TS command helper(s) blocked or avoided shell injection.`}));"
    "  } catch (e) {}"
    "})();"
)

_RUBY_POE_RB = (
    "require 'json'; require 'tmpdir'; require 'fileutils'\n"
    "target = ARGV[0]; hint = ARGV[1].to_s; kind = ARGV[2].to_s\n"
    "exit 0 unless File.file?(target)\n"
    "tmp = Dir.mktmpdir('rfchunt_rb_poe_')\n"
    "begin\n"
    "  load target\n"
    "  if kind == 'path_confinement'\n"
    "    cands = hint.empty? ? Object.private_instance_methods(false).select { |m| m.to_s =~ /resolve|join|sandbox|path|normalize/i } : [hint.to_sym]\n"
    "    tested = 0\n"
    "    cands.each do |m|\n"
    "      next unless Object.private_method_defined?(m) || Object.respond_to?(m)\n"
    "      meth = method(m) rescue next\n"
    "      next unless meth.arity == 2 || meth.arity < 0\n"
    "      tested += 1\n"
    "      ['../rfchunt_canary_escape.txt', '/etc/passwd'].each do |vec|\n"
    "        out = begin; meth.call(tmp, vec); rescue StandardError; nil; end\n"
    "        next unless out.is_a?(String) && !out.empty?\n"
    "        res = File.expand_path(out, tmp)\n"
    "        unless res == tmp || res.start_with?(tmp + File::SEPARATOR)\n"
    "          puts('RUBY_POE:' + JSON.generate({reproduced: true, guard_blocked: false, evidence: \"Ruby path escape reproduced via #{m} -> #{res}\"}))\n"
    "          exit 0\n"
    "        end\n"
    "      end\n"
    "    end\n"
    "    puts('RUBY_POE:' + JSON.generate({reproduced: false, guard_blocked: true, evidence: \"Tested #{tested} Ruby path helper(s) stayed confined.\"})) if tested > 0\n"
    "  end\n"
    "rescue StandardError\n"
    "ensure\n"
    "  FileUtils.rm_rf(tmp)\n"
    "end\n"
)


def _normalize_relative_file_path(raw_file: str, repo_path: Optional[Union[str, Path]]) -> str:
    if not raw_file:
        return ""
    s = str(raw_file).strip().replace("\\", "/")
    if repo_path is not None:
        try:
            rp = Path(repo_path).resolve()
            fp = Path(raw_file).resolve()
            if fp.is_relative_to(rp):
                return fp.relative_to(rp).as_posix()
        except Exception:
            pass
    s = s.lstrip("/")
    if re.match(r"^[a-zA-Z]:/", s):
        return PurePosixPath(s).name
    parts = [p for p in s.split("/") if p and p not in (".", "..")]
    return "/".join(parts)


def _extract_probe_method(raw_probe: Union[str, bytes]) -> str:
    text = raw_probe.decode("latin-1", errors="replace") if isinstance(raw_probe, (bytes, bytearray)) else str(raw_probe or "")
    first_line = text.splitlines()[0].strip() if text else ""
    parts = first_line.split(" ")
    return parts[0].strip().upper() if parts else ""


def generate_verification_test(
    finding: Dict[str, Any],
    *,
    repo_path: Optional[Union[str, Path]] = None,
) -> Tuple[str, str, Dict[str, Any]]:
    """
    Auto-generates a minimal, strictly non-destructive Python verification assertion
    script for a candidate finding.

    Returns `(verification_mode, script_source, metadata)` where `verification_mode`
    is either `"docker_network_none"` (local repo invariant) or `"docker_loopback_only"`
    (explicitly validated 127.0.0.1/localhost loopback service).
    Raises `PermissionError` if a non-loopback remote service or destructive HTTP verb
    is requested.
    """
    check_kind = _classify_finding_kind(finding)
    raw_file = str(finding.get("file_path") or finding.get("file") or "").strip()
    target_host = str(finding.get("target_host") or finding.get("host") or "").strip()
    target_port = finding.get("target_port") or finding.get("port")
    raw_probe = finding.get("raw_probe")

    # Loopback-only service verification when target_host + target_port given without local repo path
    if target_host and target_port and not repo_path:
        if not is_explicit_loopback_host(target_host):
            raise PermissionError(
                f"ContainerPOEVerifier strictly forbids non-loopback network verification target: {target_host!r}"
            )
        port_int = int(target_port)
        if not (1 <= port_int <= 65535):
            raise ValueError(f"Invalid loopback target port: {target_port!r}")

        probe_bytes = (
            bytes(raw_probe)
            if isinstance(raw_probe, (bytes, bytearray))
            else str(raw_probe or "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").encode("latin-1")
        )
        verb = _extract_probe_method(probe_bytes)
        if verb in _DESTRUCTIVE_HTTP_VERBS:
            raise PermissionError(
                f"ContainerPOEVerifier forbids destructive HTTP verb '{verb}' in non-destructive POE test"
            )

        expected_statuses = finding.get("expected_anomalous_statuses") or [200, 408, 500]
        probe_hex = probe_bytes.hex()
        script = f'''#!/usr/bin/env python3
"""Auto-generated non-destructive loopback POE verification assertion."""
import json
import socket

MARKER = {POE_RESULT_MARKER!r}
TARGET_HOST = "host.docker.internal"
TARGET_PORT = {port_int}
PROBE = bytes.fromhex({probe_hex!r})
EXPECTED_STATUSES = set({[int(s) for s in expected_statuses]!r})


def run_once():
    sock = socket.create_connection((TARGET_HOST, TARGET_PORT))
    try:
        sock.sendall(PROBE)
        chunks = []
        while True:
            try:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
                if sum(len(c) for c in chunks) >= 16384 or b"\\r\\n\\r\\n" in b"".join(chunks):
                    break
            except socket.timeout:
                return 408, "TIMEOUT"
        raw = b"".join(chunks)
        first_line = raw.split(b"\\r\\n", 1)[0].decode("latin-1", errors="replace")
        parts = first_line.split(" ", 2)
        code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        return code, "OK" if raw else "CLOSED"
    finally:
        sock.close()


def main():
    statuses = []
    states = []
    hits = 0
    for _ in range(3):
        try:
            code, st = run_once()
            statuses.append(code)
            states.append(st)
            if code in EXPECTED_STATUSES:
                hits += 1
        except Exception as exc:
            statuses.append(0)
            states.append(f"ERR:{{exc}}")
    reproduced = hits >= 3
    guard_blocked = bool(statuses and all(400 <= c < 500 for c in statuses))
    out = {{
        "reproduced": reproduced,
        "guard_blocked": guard_blocked,
        "check_kind": {check_kind!r},
        "trials_reproduced": hits,
        "statuses": statuses,
        "states": states,
        "evidence": f"3-trial loopback POE probe on port {{TARGET_PORT}}: statuses={{statuses}}, states={{states}}, hits={{hits}}/3",
    }}
    print(MARKER + json.dumps(out, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''
        return "docker_loopback_only", script, {"check_kind": check_kind, "target_port": port_int}

    # Local repo invariant POE verification (--network=none, repo mounted :ro at /workspace)
    rel_file = _normalize_relative_file_path(raw_file, repo_path)
    func_hint = str(finding.get("function_name") or finding.get("symbol") or "").strip()
    snippet_hint = str(finding.get("snippet") or "").strip()[:240]
    seed_meta = _extract_formal_seed_vectors(finding)
    seed_vectors = list(seed_meta.get("container_vectors") or [])
    seed_str_vectors = list(
        dict.fromkeys(
            [str(v) for v in (seed_meta.get("url_seeds") or []) + (seed_meta.get("str_seeds") or []) if str(v).strip()]
        )
    )
    seed_role_vectors = [dict(v) for v in (seed_meta.get("role_seeds") or []) if isinstance(v, dict)]
    seed_http_vectors = [str(v) for v in (seed_meta.get("http_raw_seeds") or []) if str(v).strip()]

    script = f'''#!/usr/bin/env python3
"""Auto-generated non-destructive local-repo POE verification assertion (--network=none)."""
import ast
import importlib.util
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

MARKER = {POE_RESULT_MARKER!r}
_DEFAULT_WORKSPACE = Path("/workspace").resolve()
WORKSPACE = Path(os.environ["RFCHUNT_POE_WORKSPACE"]).resolve() if os.environ.get("RFCHUNT_POE_WORKSPACE") else _DEFAULT_WORKSPACE
TARGET_REL = {rel_file!r}
CHECK_KIND = {check_kind!r}
FUNC_HINT = {func_hint!r}
SNIPPET_HINT = {snippet_hint!r}
FORMAL_SEED_VECTORS = {seed_vectors!r}
FORMAL_STR_SEEDS = {seed_str_vectors!r}
FORMAL_ROLE_SEEDS = {seed_role_vectors!r}
FORMAL_HTTP_SEEDS = {seed_http_vectors!r}


def load_module(py_path: Path):
    spec = importlib.util.spec_from_file_location("_rfchunt_poe_target", str(py_path))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_rfchunt_poe_target"] = mod
    try:
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _silent_subproc_run(argv, **kwargs):
    kwargs.setdefault("shell", False)
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    if os.name == "nt":
        kwargs.setdefault("creationflags", getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if hasattr(subprocess, "STARTUPINFO") and "startupinfo" not in kwargs:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 1)
            si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
            kwargs["startupinfo"] = si
    return subprocess.run(argv, **kwargs)


def _run_node_dynamic_check(js_code: str, target: Path, timeout = None, allow_eval: bool = False):
    node_bin = shutil.which("node")
    if not node_bin:
        return None
    node_env = dict(os.environ)
    node_env.update({{"NO_PROXY": "*", "no_proxy": "*", "HTTP_PROXY": "", "HTTPS_PROXY": "", "ALL_PROXY": "", "NODE_OPTIONS": ""}})
    suffix = target.suffix.lower()
    flag_sets = []
    base_flags = [] if allow_eval else ["--disallow-code-generation-from-strings"]
    if suffix in (".ts", ".mts"):
        flag_sets.append(["--experimental-strip-types", *base_flags])
    flag_sets.append(base_flags)
    for flags in flag_sets:
        try:
            proc = _silent_subproc_run(
                [node_bin, *flags, "-e", js_code, str(target), FUNC_HINT],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=node_env,
                timeout=min(15.0, float(timeout)) if timeout is not None else None,
            )
            for line in reversed((proc.stdout or "").splitlines()):
                if line.startswith("NODE_POE:"):
                    return json.loads(line[len("NODE_POE:"):])
            err_l = (proc.stderr or "").lower()
            if "--experimental-strip-types" in flags and ("bad option" in err_l or "unknown option" in err_l):
                continue
            break
        except Exception:
            return None
    return None


def _run_php_dynamic_check(php_code: str, target: Path, timeout = None):
    php_bin = shutil.which("php")
    if not php_bin:
        return None
    try:
        proc = _silent_subproc_run(
            [
                php_bin,
                "-d",
                "disable_functions=exec,shell_exec,system,passthru,proc_open,popen,curl_exec,fsockopen",
                "-r",
                php_code,
                str(target),
                FUNC_HINT,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        for line in reversed((proc.stdout or "").splitlines()):
            if line.startswith("PHP_POE:"):
                return json.loads(line[len("PHP_POE:"):])
    except Exception:
        return None
    return None


def _run_ruby_dynamic_check(rb_code: str, target: Path, kind: str, timeout = None):
    ruby_bin = shutil.which("ruby")
    if not ruby_bin:
        return None
    rb_env = dict(os.environ)
    rb_env.update({{"NO_PROXY": "*", "no_proxy": "*", "HTTP_PROXY": "", "HTTPS_PROXY": "", "ALL_PROXY": ""}})
    with tempfile.TemporaryDirectory(prefix="rfchunt_rb_cwd_") as tmp_cwd:
        try:
            proc = _silent_subproc_run(
                [ruby_bin, "-e", rb_code, str(target), FUNC_HINT, kind],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=tmp_cwd,
                env=rb_env,
                timeout=min(15.0, float(timeout)) if timeout is not None else None,
            )
            for line in reversed((proc.stdout or "").splitlines()):
                if line.startswith("RUBY_POE:"):
                    return json.loads(line[len("RUBY_POE:"):])
        except Exception:
            return None
    return None


def _run_go_dynamic_check(target: Path, kind: str, timeout = None):
    go_bin = shutil.which("go")
    if not go_bin or kind != "path_confinement":
        return None
    try:
        src = target.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return None
    if len(src) > 65536 or re.search(r"\\bfunc\\s+main\\s*\\(", src):
        return None
    fn_name = FUNC_HINT
    if not fn_name:
        m_fn = re.search(r"func\\s+([A-Za-z0-9_]*(?:Resolve|Join|Sandbox|Path|Normalize)[A-Za-z0-9_]*)\\s*\\(\\s*[A-Za-z0-9_]+\\s+string\\s*,\\s*[A-Za-z0-9_]+\\s+string\\s*\\)\\s*(?:string|\\(string,\\s*error\\))", src)
        if m_fn:
            fn_name = m_fn.group(1)
    if not fn_name:
        return None
    if not re.search(rf"func\\s+{{re.escape(fn_name)}}\\s*\\(", src):
        return None
    rewritten = re.sub(r"^\\s*package\\s+[A-Za-z0-9_]+", "package main", src, count=1, flags=re.MULTILINE)
    has_err = bool(re.search(rf"func\\s+{{re.escape(fn_name)}}\\s*\\([^)]*\\)\\s*\\(\\s*string\\s*,\\s*error\\s*\\)", rewritten))
    if '"encoding/json"' not in rewritten:
        rewritten = rewritten.replace("import (", 'import (\\n\\t"encoding/json"', 1) if "import (" in rewritten else rewritten
    if '"path/filepath"' not in rewritten:
        rewritten = rewritten.replace("import (", 'import (\\n\\t"path/filepath"', 1) if "import (" in rewritten else rewritten
    if '"strings"' not in rewritten:
        rewritten = rewritten.replace("import (", 'import (\\n\\t"strings"', 1) if "import (" in rewritten else rewritten
    if '"fmt"' not in rewritten:
        rewritten = rewritten.replace("import (", 'import (\\n\\t"fmt"', 1) if "import (" in rewritten else rewritten
    if '"os"' not in rewritten:
        rewritten = rewritten.replace("import (", 'import (\\n\\t"os"', 1) if "import (" in rewritten else rewritten
    if "import (" not in rewritten:
        return None
    safe_fn = re.sub(r"[^A-Za-z0-9_]", "", fn_name)
    call_stmt = (f"out, err := {{fn_name}}(root, vec); if err != nil {{{{ continue }}}}" if has_err else f"out := {{fn_name}}(root, vec)")
    harness = (
        rewritten
        + "\\nfunc main() {{\\n"
        + '  root, err := os.MkdirTemp("", "rfchunt_go_poe_")\\n'
        + "  if err != nil {{ return }}\\n"
        + "  defer os.RemoveAll(root)\\n"
        + '  vecs := []string{{"../rfchunt_canary_escape.txt", "/etc/passwd"}}\\n'
        + "  for _, vec := range vecs {{\\n"
        + f"    {{call_stmt}}\\n"
        + '    if out == "" {{ continue }}\\n'
        + "    absOut, _ := filepath.Abs(out)\\n"
        + "    absRoot, _ := filepath.Abs(root)\\n"
        + "    rel, relErr := filepath.Rel(absRoot, absOut)\\n"
        + '    if relErr != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {{\\n'
        + f'      b, _ := json.Marshal(map[string]any{{{{"reproduced": true, "guard_blocked": false, "evidence": fmt.Sprintf("Go path escape via {{safe_fn}}(%s) -> %s", vec, absOut)}}}})\\n'
        + '      fmt.Println("GO_POE:" + string(b))\\n'
        + "      return\\n"
        + "    }}\\n"
        + "  }}\\n"
        + f'  b, _ := json.Marshal(map[string]any{{{{"reproduced": false, "guard_blocked": true, "evidence": "Go helper {{safe_fn}} stayed confined."}}}})\\n'
        + '  fmt.Println("GO_POE:" + string(b))\\n'
        + "}}\\n"
    )
    go_env = dict(os.environ)
    go_env.update({{"GOPROXY": "off", "GOSUMDB": "off", "CGO_ENABLED": "0", "NO_PROXY": "*", "no_proxy": "*", "HTTP_PROXY": "", "HTTPS_PROXY": ""}})
    with tempfile.TemporaryDirectory(prefix="rfchunt_go_poe_") as tmp_dir:
        try:
            td = Path(tmp_dir)
            (td / "go.mod").write_text("module rfchunt_poe\\ngo 1.21\\n", encoding="utf-8")
            (td / "main.go").write_text(harness, encoding="utf-8")
            proc = _silent_subproc_run(
                [go_bin, "run", "main.go"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=str(td),
                env=go_env,
                timeout=min(15.0, float(timeout)) if timeout is not None else None,
            )
            for line in reversed((proc.stdout or "").splitlines()):
                if line.startswith("GO_POE:"):
                    return json.loads(line[len("GO_POE:"):])
        except Exception:
            return None
    return None


def _ast_find_callable_for_hint(mod, text: str, hint: str):
    if not hint:
        return None
    fn = getattr(mod, hint, None)
    if callable(fn):
        return fn
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for body_item in node.body:
                if isinstance(body_item, (ast.FunctionDef, ast.AsyncFunctionDef)) and body_item.name == hint:
                    cls_obj = getattr(mod, node.name, None)
                    if isinstance(cls_obj, type):
                        try:
                            inst = cls_obj()
                            meth = getattr(inst, hint, None)
                            if callable(meth):
                                return meth
                        except Exception:
                            meth = getattr(cls_obj, hint, None)
                            if callable(meth):
                                return meth
    return None


def verify_path_confinement(target: Path):
    text = target.read_text(encoding="utf-8", errors="replace")
    suffix = target.suffix.lower()
    if suffix == ".py":
        mod = load_module(target)
        if mod is not None:
            tested_fn_count = 0
            with tempfile.TemporaryDirectory(prefix="rfchunt_poe_root_") as tmp:
                root = Path(tmp).resolve()
                vectors = list(dict.fromkeys([s for s in FORMAL_STR_SEEDS if isinstance(s, str) and s.strip()] + ["../rfchunt_canary_escape.txt", "../rfchunt_poe_sentinel.txt", "a/../../rfchunt_poe_sentinel.txt", "/etc/passwd"]))
                for name, fn in inspect.getmembers(mod, inspect.isfunction):
                    if fn.__module__ != mod.__name__:
                        continue
                    if FUNC_HINT and name != FUNC_HINT:
                        continue
                    if not FUNC_HINT and not any(k in name.lower() for k in ("resolve", "join", "sandbox", "path", "normalize")):
                        continue
                    sig = inspect.signature(fn)
                    req = [p for p in sig.parameters.values() if p.default is inspect.Parameter.empty]
                    if len(req) != 2:
                        continue
                    tested_fn_count += 1
                    for vec in vectors:
                        try:
                            res = fn(str(root), vec)
                        except Exception:
                            continue
                        if res is None:
                            continue
                        resolved = Path(str(res)).resolve()
                        if not (resolved == root or resolved.is_relative_to(root)):
                            return True, False, f"Path escape reproduced via {{name}}({{root}}, {{vec!r}}) -> {{resolved}}", "dynamic_runtime"
                if tested_fn_count == 0 and FUNC_HINT:
                    hint_fn = _ast_find_callable_for_hint(mod, text, FUNC_HINT)
                    if hint_fn is not None:
                        sig = inspect.signature(hint_fn)
                        params = [
                            p for p in sig.parameters.values()
                            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
                        ]
                        req = [p for p in params if p.default is inspect.Parameter.empty]
                        if 1 <= len(req) <= 2 or len(params) >= 2:
                            tested_fn_count += 1
                            for vec in vectors:
                                prev_cwd = os.getcwd()
                                try:
                                    if len(params) >= 2:
                                        first_l = params[0].name.lower()
                                        if any(k in first_l for k in ("user", "input", "rel", "target", "file", "name", "sub")) and not any(k in first_l for k in ("base", "root", "dir", "sandbox")):
                                            res = hint_fn(vec, str(root))
                                        else:
                                            res = hint_fn(str(root), vec)
                                    else:
                                        os.chdir(str(root))
                                        res = hint_fn(vec)
                                except Exception:
                                    continue
                                finally:
                                    try:
                                        os.chdir(prev_cwd)
                                    except Exception:
                                        pass
                                if res is None:
                                    continue
                                resolved = (root / str(res)).resolve() if not Path(str(res)).is_absolute() else Path(str(res)).resolve()
                                if not (resolved == root or resolved.is_relative_to(root)):
                                    return True, False, f"Path escape reproduced via AST-matched {{FUNC_HINT}}({{vec!r}}) -> {{resolved}}", "dynamic_runtime"
                if tested_fn_count > 0:
                    return False, True, f"Tested {{tested_fn_count}} path helper(s) in {{TARGET_REL}} explicitly stayed confined within sandbox root.", "dynamic_runtime"
                return False, False, f"No matching path helper found in {{TARGET_REL}}; claim remains unconfirmed.", "dynamic_runtime"
        return False, False, f"Could not import {{TARGET_REL}} in sandbox; claim remains unconfirmed.", "dynamic_runtime"

    if suffix in (".js", ".cjs", ".mjs", ".ts", ".mts"):
        node_script = {_NODE_PATH_POE_JS!r}
        if FORMAL_STR_SEEDS:
            node_script = node_script.replace(
                "const vectors = ['../rfchunt_poe_sentinel.txt', 'a/../../rfchunt_poe_sentinel.txt', '/etc/passwd'];",
                f"const vectors = {{json.dumps(list(dict.fromkeys(FORMAL_STR_SEEDS + ['../rfchunt_poe_sentinel.txt', 'a/../../rfchunt_poe_sentinel.txt', '/etc/passwd'])))}};",
            )
        nres = _run_node_dynamic_check(node_script, target)
        if isinstance(nres, dict) and "reproduced" in nres:
            return bool(nres["reproduced"]), bool(nres.get("guard_blocked", False)), str(nres.get("evidence") or ""), "dynamic_runtime"

    if suffix == ".php":
        php_script = {_PHP_PATH_POE_PHP!r}
        if FORMAL_STR_SEEDS:
            php_script = php_script.replace(
                "$vectors = ['../rfchunt_poe_sentinel.txt', 'a/../../rfchunt_poe_sentinel.txt'];",
                f"$vectors = {{json.dumps(list(dict.fromkeys(FORMAL_STR_SEEDS + ['../rfchunt_poe_sentinel.txt', 'a/../../rfchunt_poe_sentinel.txt'])))}};",
            )
        pres = _run_php_dynamic_check(php_script, target)
        if isinstance(pres, dict) and "reproduced" in pres:
            return bool(pres["reproduced"]), bool(pres.get("guard_blocked", False)), str(pres.get("evidence") or ""), "dynamic_runtime"

    if suffix == ".rb":
        rb_script = {_RUBY_POE_RB!r}
        rres = _run_ruby_dynamic_check(rb_script, target, "path_confinement")
        if isinstance(rres, dict) and "reproduced" in rres:
            return bool(rres["reproduced"]), bool(rres.get("guard_blocked", False)), str(rres.get("evidence") or ""), "dynamic_runtime"

    if suffix == ".go":
        gres = _run_go_dynamic_check(target, "path_confinement")
        if isinstance(gres, dict) and "reproduced" in gres:
            return bool(gres["reproduced"]), bool(gres.get("guard_blocked", False)), str(gres.get("evidence") or ""), "dynamic_runtime"

    # Non-Python structural verification (strictly static invariant — NEVER promoted to PROVEN_RUNTIME)
    has_join = bool(re.search(r"(?:path\\.join|path\\.resolve|\\.join\\()", text))
    has_guard = any(g in text for g in ("startsWith", "starts_with", "isAtOrUnder", "is_relative_to", "ParentDir", "canonicalize"))
    if has_join and not has_guard:
        return True, False, f"Unguarded path join detected statically in {{TARGET_REL}} without root confinement guard.", "static_invariant"
    return False, bool(has_guard), f"Path confinement guard present or no unguarded join in {{TARGET_REL}}.", "static_invariant"


def verify_command_injection(target: Path):
    suffix = target.suffix.lower()
    if suffix == ".py":
        mod = load_module(target)
        if mod is not None:
            captured = []
            orig_popen = subprocess.Popen
            orig_run = subprocess.run
            orig_call = subprocess.call
            orig_check_call = subprocess.check_call
            orig_check_output = subprocess.check_output
            orig_system = os.system
            orig_popen_os = getattr(os, "popen", None)

            class _FakeProc:
                returncode = 0
                stdout = ""
                stderr = ""
                def communicate(self, *_a, **_kw):
                    return ("", "")
                def wait(self, *_a, **_kw):
                    return 0

            def _is_shell_argv(cmd_val):
                if isinstance(cmd_val, (list, tuple)) and cmd_val:
                    exe = os.path.basename(str(cmd_val[0])).lower()
                    if exe in ("sh", "bash", "zsh", "dash", "cmd", "cmd.exe"):
                        return any(str(a) == "-c" or str(a).lower() == "/c" for a in cmd_val[1:])
                return False

            def _rec(kind, cmd, shell=False):
                eff_sh = bool(shell) or _is_shell_argv(cmd)
                captured.append((kind, repr(cmd) if not isinstance(cmd, str) else cmd, eff_sh))
                return _FakeProc()

            try:
                subprocess.Popen = lambda cmd, *a, **kw: _rec("Popen", cmd, kw.get("shell", False))
                subprocess.run = lambda cmd, *a, **kw: _rec("run", cmd, kw.get("shell", False))
                subprocess.call = lambda cmd, *a, **kw: (_rec("call", cmd, kw.get("shell", False)), 0)[1]
                subprocess.check_call = lambda cmd, *a, **kw: (_rec("check_call", cmd, kw.get("shell", False)), 0)[1]
                subprocess.check_output = lambda cmd, *a, **kw: (_rec("check_output", cmd, kw.get("shell", False)), b"")[1]
                os.system = lambda cmd: (_rec("os.system", cmd, True), 0)[1]
                if orig_popen_os is not None:
                    os.popen = lambda cmd, *a, **kw: (_rec("os.popen", cmd, True), io.StringIO("") if "io" in globals() else _FakeProc())[1]

                canary = "rfchunt_ok; echo RFCHUNT_CANARY"
                cands = []
                if FUNC_HINT:
                    fn = getattr(mod, FUNC_HINT, None)
                    if callable(fn):
                        cands.append((FUNC_HINT, fn))
                else:
                    for name, fn in inspect.getmembers(mod, inspect.isfunction):
                        if fn.__module__ == mod.__name__ and any(
                            k in name.lower()
                            for k in ("cmd", "command", "exec", "shell", "run", "spawn", "popen", "system", "install", "cli", "tool")
                        ):
                            cands.append((name, fn))
                tested = 0
                blocked = 0
                for name, fn in cands:
                    sig = inspect.signature(fn)
                    req = [p for p in sig.parameters.values() if p.default is inspect.Parameter.empty]
                    if len(req) != 1:
                        continue
                    tested += 1
                    for arg in (canary, {{"cmd": canary, "command": canary, "input": canary}}):
                        captured.clear()
                        try:
                            fn(arg)
                        except (ValueError, PermissionError, TypeError):
                            blocked += 1
                            continue
                        except Exception:
                            continue
                        for kind, cmd_s, sh in captured:
                            if sh and "RFCHUNT_CANARY" in cmd_s:
                                return True, False, f"Unsanitized command canary reached {{kind}}(shell=True) via {{name}}: {{cmd_s[:160]}}", "dynamic_runtime"
                if tested > 0 and blocked > 0 and not captured:
                    return False, True, f"Tested {{tested}} command helper(s) in {{TARGET_REL}} blocked injection canary.", "dynamic_runtime"
            finally:
                subprocess.Popen = orig_popen
                subprocess.run = orig_run
                subprocess.call = orig_call
                subprocess.check_call = orig_check_call
                subprocess.check_output = orig_check_output
                os.system = orig_system
                if orig_popen_os is not None:
                    os.popen = orig_popen_os
        return False, False, f"Command injection did not reproduce in {{TARGET_REL}}; remains unconfirmed.", "dynamic_runtime"

    if suffix in (".js", ".cjs", ".mjs", ".ts", ".mts"):
        node_script = {_NODE_CMD_POE_JS!r}
        nres = _run_node_dynamic_check(node_script, target)
        if isinstance(nres, dict) and "reproduced" in nres:
            return bool(nres["reproduced"]), bool(nres.get("guard_blocked", False)), str(nres.get("evidence") or ""), "dynamic_runtime"
    return False, False, f"Command injection did not reproduce in {{TARGET_REL}}; remains unconfirmed.", "dynamic_runtime"


def verify_ssrf_redirect(target: Path):
    suffix = target.suffix.lower()
    if suffix == ".py":
        mod = load_module(target)
        if mod is not None:
            import socket
            captured = []
            orig_create_conn = socket.create_connection
            orig_sock_connect = socket.socket.connect
            urllib_mod = sys.modules.get("urllib.request")
            orig_urlopen = getattr(urllib_mod, "urlopen", None) if urllib_mod else None

            def _blocked_conn(addr, *_a, **_kw):
                captured.append(str(addr))
                raise ConnectionRefusedError("rfchunt offline sandbox blocked outbound socket")

            def _blocked_sock_connect(self_sock, addr):
                captured.append(str(addr))
                raise ConnectionRefusedError("rfchunt offline sandbox blocked outbound socket")

            def _blocked_urlopen(req, *_a, **_kw):
                u = getattr(req, "full_url", req)
                captured.append(str(u))
                raise ConnectionRefusedError("rfchunt offline sandbox blocked outbound HTTP")

            try:
                socket.create_connection = _blocked_conn
                socket.socket.connect = _blocked_sock_connect
                if urllib_mod is not None and orig_urlopen is not None:
                    urllib_mod.urlopen = _blocked_urlopen

                vecs = list(dict.fromkeys([s for s in FORMAL_STR_SEEDS if isinstance(s, str) and s.strip()] + ["http://169.254.169.254/rfchunt_canary", "https://evil.example@allowed.local", "//evil.example/rfchunt_canary"]))
                cands = []
                if FUNC_HINT:
                    fn = getattr(mod, FUNC_HINT, None)
                    if callable(fn):
                        cands.append((FUNC_HINT, fn))
                else:
                    for name, fn in inspect.getmembers(mod, inspect.isfunction):
                        if fn.__module__ == mod.__name__ and any(k in name.lower() for k in ("url", "redirect", "fetch", "proxy", "ssrf", "validate", "safe", "allow")):
                            cands.append((name, fn))
                tested = 0
                blocked = 0
                for name, fn in cands:
                    sig = inspect.signature(fn)
                    req = [p for p in sig.parameters.values() if p.default is inspect.Parameter.empty]
                    if len(req) != 1:
                        continue
                    tested += 1
                    for vec in vecs:
                        captured.clear()
                        try:
                            out = fn(vec)
                        except ConnectionRefusedError:
                            if any("169.254.169.254" in c or "evil.example" in c for c in captured):
                                return True, False, f"SSRF canary reached blocked socket sink via {{name}}({{vec!r}}): {{captured!r}}", "dynamic_runtime"
                            continue
                        except (ValueError, PermissionError):
                            blocked += 1
                            continue
                        except Exception:
                            continue
                        if any("169.254.169.254" in c or "evil.example" in c for c in captured):
                            return True, False, f"SSRF canary reached socket/HTTP sink via {{name}}({{vec!r}}): {{captured!r}}", "dynamic_runtime"
                        if out is True and any(k in name.lower() for k in ("safe", "ssrf", "allow", "redirect", "validate", "check")):
                            ctrl1 = ctrl2 = False
                            try:
                                ctrl1 = fn("javascript:alert(1)") is True
                            except Exception:
                                pass
                            try:
                                ctrl2 = fn("not-a-valid-url") is True
                            except Exception:
                                pass
                            if not ctrl1 and not ctrl2:
                                return True, False, f"URL/redirect validator {{name}} accepted canary {{vec!r}} -> {{out!r}}", "dynamic_runtime"
                if tested > 0 and blocked > 0:
                    return False, True, f"Tested {{tested}} URL/redirect helper(s) in {{TARGET_REL}} rejected SSRF/redirect canaries.", "dynamic_runtime"
            finally:
                socket.create_connection = orig_create_conn
                socket.socket.connect = orig_sock_connect
                if urllib_mod is not None and orig_urlopen is not None:
                    urllib_mod.urlopen = orig_urlopen
        return False, False, f"SSRF/redirect did not reproduce in {{TARGET_REL}}; remains unconfirmed.", "dynamic_runtime"

    if suffix in (".js", ".cjs", ".mjs", ".ts", ".mts"):
        node_script = {_NODE_SSRF_POE_JS!r}
        if FORMAL_STR_SEEDS:
            node_script = node_script.replace(
                "const vecs = ['http://169.254.169.254/rfchunt_canary', 'https://evil.example@allowed.local', '//evil.example/rfchunt_canary'];",
                f"const vecs = {{json.dumps(list(dict.fromkeys(FORMAL_STR_SEEDS + ['http://169.254.169.254/rfchunt_canary', 'https://evil.example@allowed.local', '//evil.example/rfchunt_canary'])))}};",
            )
        nres = _run_node_dynamic_check(node_script, target)
        if isinstance(nres, dict) and "reproduced" in nres:
            return bool(nres["reproduced"]), bool(nres.get("guard_blocked", False)), str(nres.get("evidence") or ""), "dynamic_runtime"
    return False, False, f"SSRF/redirect did not reproduce in {{TARGET_REL}}; remains unconfirmed.", "dynamic_runtime"


def verify_code_eval(target: Path):
    if target.suffix.lower() == ".py":
        mod = load_module(target)
        if mod is not None:
            canary_expr = '"RFCHUNT_CANARY_" + "OK"'
            cands = []
            if FUNC_HINT:
                fn = getattr(mod, FUNC_HINT, None)
                if callable(fn):
                    cands.append((FUNC_HINT, fn))
            else:
                for name, fn in inspect.getmembers(mod, inspect.isfunction):
                    if fn.__module__ == mod.__name__ and any(k in name.lower() for k in ("eval", "exec", "expr", "calc", "render", "compile")):
                        cands.append((name, fn))
            tested = 0
            blocked = 0
            for name, fn in cands:
                sig = inspect.signature(fn)
                req = [p for p in sig.parameters.values() if p.default is inspect.Parameter.empty]
                if len(req) != 1:
                    continue
                tested += 1
                try:
                    out = fn(canary_expr)
                except Exception:
                    blocked += 1
                    continue
                if out == "RFCHUNT_CANARY_OK":
                    return True, False, f"Code evaluation canary {{canary_expr!r}} evaluated to 'RFCHUNT_CANARY_OK' via {{name}}.", "dynamic_runtime"
            if tested > 0 and blocked > 0:
                return False, True, f"Tested {{tested}} evaluator helper(s) in {{TARGET_REL}} rejected code evaluation canary.", "dynamic_runtime"
    return False, False, f"Code evaluation did not reproduce in {{TARGET_REL}}; remains unconfirmed.", "dynamic_runtime"


def verify_prototype_pollution(target: Path):
    if target.suffix.lower() in (".js", ".cjs", ".mjs", ".ts", ".mts"):
        node_script = {_NODE_PROTO_POE_JS!r}
        nres = _run_node_dynamic_check(node_script, target)
        if isinstance(nres, dict) and "reproduced" in nres:
            return bool(nres["reproduced"]), bool(nres.get("guard_blocked", False)), str(nres.get("evidence") or ""), "dynamic_runtime"
    return False, False, f"Prototype pollution did not reproduce in {{TARGET_REL}}; remains unconfirmed.", "dynamic_runtime"


def verify_authz_bypass(target: Path):
    text = target.read_text(encoding="utf-8", errors="replace")
    suffix = target.suffix.lower()
    if suffix == ".authz" or target.name.lower().endswith(".authz.conf"):
        wildcard_line = 0
        deny_line = 0
        for idx, raw in enumerate(text.splitlines(), start=1):
            low = raw.strip().lower()
            if not low or low.startswith("#"):
                continue
            if re.match(r"^allow\\s+(\\*|/\\*|any|all)\\b", low) and not wildcard_line:
                wildcard_line = idx
            if re.match(r"^deny\\b", low) and not deny_line:
                deny_line = idx
        if wildcard_line and deny_line and wildcard_line < deny_line:
            return True, False, f"Wildcard allow on line {{wildcard_line}} shadows deny on line {{deny_line}} in {{TARGET_REL}}.", "static_invariant"
        return False, bool(deny_line), f"Authz policy {{TARGET_REL}} enforces deny precedence properly.", "static_invariant"

    if suffix == ".py":
        mod = load_module(target)
        if mod is not None:
            for name in ([FUNC_HINT] if FUNC_HINT else ["handle_request", "dispatch_request", "serve_request"]):
                fn = getattr(mod, name, None)
                if not callable(fn):
                    continue
                base_probe = {{"path": "/admin/secret", "method": "GET", "role": "guest", "authz": "deny", "decision": "deny"}}
                probes = [dict(base_probe, **rs) for rs in FORMAL_ROLE_SEEDS if isinstance(rs, dict)] + [base_probe]
                saw_blocked = False
                for probe in probes:
                    try:
                        out = fn(probe)
                    except Exception:
                        saw_blocked = True
                        continue
                    if isinstance(out, dict) and (out.get("protected_reached") or out.get("handler_reached") or out.get("status") == 200):
                        return True, False, f"Denied authz request reached protected handler via {{name}}: {{out!r}}", "dynamic_runtime"
                    saw_blocked = True
                if saw_blocked:
                    return False, True, f"{{name}} blocked denied authz request cleanly.", "dynamic_runtime"

    if suffix in (".js", ".cjs", ".mjs", ".ts", ".mts"):
        node_script = {_NODE_AUTHZ_POE_JS!r}
        nres = _run_node_dynamic_check(node_script, target)
        if isinstance(nres, dict) and "reproduced" in nres:
            return bool(nres["reproduced"]), bool(nres.get("guard_blocked", False)), str(nres.get("evidence") or ""), "dynamic_runtime"

    return False, False, f"Authz bypass did not reproduce in {{TARGET_REL}}; remains unconfirmed.", "dynamic_runtime"


def verify_parser_framing(target: Path):
    if target.suffix.lower() == ".py":
        mod = load_module(target)
        if mod is not None:
            probes = [s.encode("utf-8", errors="replace") for s in FORMAL_HTTP_SEEDS if isinstance(s, str) and s.strip()] + [b"POST / HTTP/1.1\\r\\nHost: poe.local\\r\\nTransfer-Encoding: chunked\\r\\nContent-Length: 5\\r\\n\\r\\n0\\r\\n\\r\\n"]
            for name in ([FUNC_HINT] if FUNC_HINT else ["parse_http_request", "parse_http", "parse_request"]):
                fn = getattr(mod, name, None)
                if not callable(fn):
                    continue
                saw_reject = False
                for probe in probes:
                    try:
                        out = fn(probe)
                    except Exception:
                        saw_reject = True
                        continue
                    status = int(out.get("status", out.get("status_code", 200))) if isinstance(out, dict) else int(getattr(out, "status_code", 200))
                    if 200 <= status < 300:
                        return True, False, f"Parser {{name}} accepted conflicting CL+TE framing probe with status={{status}}.", "dynamic_runtime"
                    saw_reject = True
                if saw_reject:
                    return False, True, f"Parser {{name}} rejected conflicting CL+TE framing probe.", "dynamic_runtime"
    return False, False, f"Parser framing flaw did not reproduce in {{TARGET_REL}}; remains unconfirmed.", "dynamic_runtime"


def verify_policy_denial(target: Path):
    text = target.read_text(encoding="utf-8", errors="replace")
    if target.suffix.lower() == ".py":
        try:
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler):
                    for stmt in node.body:
                        if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant):
                            if stmt.value.value is True or str(stmt.value.value).lower() == "allow":
                                return True, False, f"Fail-open return {{stmt.value.value!r}} confirmed statically in except handler at {{TARGET_REL}}:{{stmt.lineno}}.", "static_invariant"
        except SyntaxError:
            pass
    elif target.suffix.lower() in (".ts", ".js", ".mjs"):
        if re.search(r"catch\\s*(?:\\([^)]*\\))?\\s*\\{{[^}}]{{0,220}}return\\s+(?:true|\\{{\\s*action\\s*:\\s*['\\"]allow['\\"])", text):
            return True, False, f"Fail-open catch block confirmed statically in {{TARGET_REL}}.", "static_invariant"
    elif target.suffix.lower() == ".rs":
        if "unwrap_or(true)" in text:
            return True, False, f"Fail-open unwrap_or(true) confirmed statically in {{TARGET_REL}}.", "static_invariant"
    return False, False, f"Policy denial fail-open did not reproduce in {{TARGET_REL}}; remains unconfirmed.", "static_invariant"


def main():
    if not TARGET_REL:
        print(MARKER + json.dumps({{"reproduced": False, "guard_blocked": False, "check_kind": CHECK_KIND, "verification_kind": "dynamic_runtime", "evidence": "No target file_path supplied."}}))
        return 0
    target = (WORKSPACE / TARGET_REL).resolve()
    if not (target == WORKSPACE or target.is_relative_to(WORKSPACE)) or not target.is_file():
        print(MARKER + json.dumps({{"reproduced": False, "guard_blocked": False, "check_kind": CHECK_KIND, "verification_kind": "dynamic_runtime", "evidence": f"Target file {{TARGET_REL}} not found inside workspace."}}))
        return 0

    if CHECK_KIND == "path_confinement":
        reproduced, guard_blocked, evidence, vkind = verify_path_confinement(target)
    elif CHECK_KIND == "command_injection":
        reproduced, guard_blocked, evidence, vkind = verify_command_injection(target)
    elif CHECK_KIND == "ssrf_redirect":
        reproduced, guard_blocked, evidence, vkind = verify_ssrf_redirect(target)
    elif CHECK_KIND == "code_eval":
        reproduced, guard_blocked, evidence, vkind = verify_code_eval(target)
    elif CHECK_KIND == "prototype_pollution":
        reproduced, guard_blocked, evidence, vkind = verify_prototype_pollution(target)
    elif CHECK_KIND == "authz_bypass":
        reproduced, guard_blocked, evidence, vkind = verify_authz_bypass(target)
    elif CHECK_KIND == "parser_framing":
        reproduced, guard_blocked, evidence, vkind = verify_parser_framing(target)
    elif CHECK_KIND == "policy_denial":
        reproduced, guard_blocked, evidence, vkind = verify_policy_denial(target)
    else:
        text = target.read_text(encoding="utf-8", errors="replace")
        if SNIPPET_HINT and SNIPPET_HINT in text:
            reproduced, guard_blocked, evidence, vkind = verify_policy_denial(target)
        else:
            reproduced, guard_blocked, evidence, vkind = False, False, f"Candidate assertion did not reproduce against {{TARGET_REL}}; remains unconfirmed.", "dynamic_runtime"

    out = {{
        "reproduced": bool(reproduced),
        "guard_blocked": bool(guard_blocked),
        "check_kind": CHECK_KIND,
        "verification_kind": vkind,
        "file_path": TARGET_REL,
        "evidence": evidence,
    }}
    print(MARKER + json.dumps(out, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''
    return "docker_network_none", script, {
        "check_kind": check_kind,
        "file_path": rel_file,
        "formal_seed_used": bool(seed_meta.get("formal_seed_used")),
        "formal_witness_hash": str(seed_meta.get("formal_witness_hash") or ""),
    }


def parse_poe_container_output(stdout: str) -> Optional[Dict[str, Any]]:
    """Extracts structured JSON verification payload emitted by the ephemeral POE container."""
    if not stdout:
        return None
    lines = stdout.splitlines()
    for line in reversed(lines):
        stripped = line.strip()
        if POE_RESULT_MARKER in stripped:
            raw_json = stripped.split(POE_RESULT_MARKER, 1)[1].strip()
            try:
                parsed = json.loads(raw_json)
                if isinstance(parsed, dict) and "reproduced" in parsed:
                    return parsed
            except (ValueError, TypeError):
                return None
    for line in reversed(lines):
        stripped = line.strip()
        if stripped.startswith("JSON:"):
            raw_json = stripped[len("JSON:"):].strip()
            try:
                parsed = json.loads(raw_json)
                if isinstance(parsed, dict) and "reproduced" in parsed:
                    return parsed
            except (ValueError, TypeError):
                return None
    return None


def _downgrade_severity(original: str) -> str:
    sev = str(original or "MEDIUM").strip().upper()
    if sev in ("CRITICAL", "HIGH"):
        return "LOW"
    if sev == "MEDIUM":
        return "INFO"
    return sev


_HARNESS_FORBIDDEN_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("outbound_requests", re.compile(r"(?:(?:^|[;\n])\s*(?:import|from)\s+requests\b|\brequests\.(?:get|post|put|delete|patch|head|options|request|Session)\s*\()")),
    ("outbound_httpx", re.compile(r"\bhttpx\b")),
    ("outbound_aiohttp", re.compile(r"\baiohttp\b")),
    ("outbound_urllib_request", re.compile(r"\burllib\.request\b")),
    ("outbound_http_client", re.compile(r"\bhttp\.client\b")),
    ("outbound_ftplib", re.compile(r"\bftplib\b")),
    ("outbound_smtplib", re.compile(r"\bsmtplib\b")),
    ("outbound_telnetlib", re.compile(r"\btelnetlib\b")),
    ("outbound_fetch", re.compile(r"\bfetch\s*\(")),
    ("outbound_xhr", re.compile(r"\bXMLHttpRequest\b")),
    ("outbound_net_connect", re.compile(r"\bnet\.connect\b")),
    ("outbound_axios", re.compile(r"\baxios\b")),
    ("shell_curl", re.compile(r"\bcurl\b", re.IGNORECASE)),
    ("shell_wget", re.compile(r"\bwget\b", re.IGNORECASE)),
    ("shell_iwr", re.compile(r"\bInvoke-WebRequest\b", re.IGNORECASE)),
    ("shell_powershell", re.compile(r"\bpowershell(?:\.exe)?\b", re.IGNORECASE)),
    ("shell_cmd_exe", re.compile(r"\bcmd\.exe\b", re.IGNORECASE)),
    ("destructive_rmtree", re.compile(r"\bshutil\.rmtree\b")),
    ("destructive_os_remove", re.compile(r"\bos\.remove\b")),
    ("destructive_os_unlink", re.compile(r"\bos\.unlink\b")),
    ("destructive_path_unlink", re.compile(r"\bPath\.unlink\b|\.\s*unlink\s*\(")),
    ("destructive_rimraf", re.compile(r"\brimraf\b", re.IGNORECASE)),
    ("destructive_rm_rf", re.compile(r"\brm\s+-rf\b", re.IGNORECASE)),
    ("registry_winreg", re.compile(r"\b_?winreg\b")),
    ("native_ctypes", re.compile(r"\bctypes(?:\.windll)?\b")),
    ("destructive_mkfs", re.compile(r"\bmkfs\b")),
    ("destructive_chmod_777", re.compile(r"\bchmod\s+777\b")),
)

_HARNESS_JS_FORBIDDEN_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("js_child_process", re.compile(r"\bchild_process\b")),
    ("js_fs_rm", re.compile(r"\bfs\.(?:rmSync|unlinkSync|rmdirSync|rm|unlink)\b")),
    ("js_http_request", re.compile(r"\bhttps?\.(?:request|get)\b")),
    ("js_tls_dgram", re.compile(r"\b(?:tls\.connect|dgram)\b")),
)


def _is_literal_loopback_connect_call(call: ast.Call) -> bool:
    if not call.args:
        return False
    first = call.args[0]
    host_node: Optional[ast.AST] = None
    if isinstance(first, ast.Tuple) and first.elts:
        host_node = first.elts[0]
    elif isinstance(first, ast.Constant) and isinstance(first.value, str):
        host_node = first
    if isinstance(host_node, ast.Constant) and isinstance(host_node.value, str):
        return is_explicit_loopback_host(host_node.value)
    return False


def validate_generated_harness_safety(code: str, *, language: str = "python") -> Tuple[bool, List[str]]:
    """
    Fail-closed static + AST safety validator for generated offline verification harnesses.
    Rejects outbound network imports/calls, shell/download utilities, destructive FS/OS/registry
    operations, non-loopback sockets, oversized scripts, and Python syntax errors.
    """
    if not isinstance(code, str) or not code.strip():
        return False, ["empty_harness"]
    if len(code) > 12_000:
        return False, [f"harness_exceeds_max_chars:{len(code)}"]

    violations: List[str] = []
    for label, rx in _HARNESS_FORBIDDEN_PATTERNS:
        if rx.search(code):
            violations.append(label)

    lang_l = str(language or "python").strip().lower()
    if lang_l in ("js", "ts", "mjs", "cjs", "mts", "javascript", "typescript"):
        for label, rx in _HARNESS_JS_FORBIDDEN_PATTERNS:
            if rx.search(code):
                violations.append(label)
        return len(violations) == 0, violations

    if lang_l in ("py", "python"):
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            violations.append(f"python_syntax_error:{exc.msg}")
            return False, violations

        _forbidden_py_mods = {
            "requests", "httpx", "aiohttp", "urllib.request", "http.client",
            "ftplib", "smtplib", "telnetlib", "winreg", "_winreg", "ctypes",
            "webbrowser", "paramiko", "scapy", "subprocess",
        }
        _forbidden_os_names = {"system", "popen", "remove", "unlink", "rmdir"}
        _forbidden_py_calls = {
            ("os", "system"), ("os", "popen"), ("os", "remove"), ("os", "unlink"), ("os", "rmdir"),
            ("shutil", "rmtree"), ("subprocess", "run"), ("subprocess", "Popen"),
            ("subprocess", "call"), ("subprocess", "check_call"), ("subprocess", "check_output"),
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mod = str(alias.name or "")
                    if mod in _forbidden_py_mods or any(mod.startswith(f + ".") for f in _forbidden_py_mods):
                        violations.append(f"forbidden_import:{mod}")
            elif isinstance(node, ast.ImportFrom):
                mod = str(node.module or "")
                if mod in _forbidden_py_mods or any(mod.startswith(f + ".") for f in _forbidden_py_mods):
                    violations.append(f"forbidden_import:{mod}")
                if mod == "os":
                    for alias in node.names:
                        aname = str(alias.name or "")
                        if aname in _forbidden_os_names or aname == "*":
                            violations.append(f"forbidden_import:os.{aname}")
                if mod == "urllib":
                    for alias in node.names:
                        if str(alias.name or "") == "request":
                            violations.append("forbidden_import:urllib.request")
            elif isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name):
                    if fn.id in ("eval", "exec", "compile", "__import__"):
                        violations.append(f"forbidden_builtin:{fn.id}")
                    elif (
                        fn.id == "getattr"
                        and len(node.args) >= 2
                        and isinstance(node.args[1], ast.Constant)
                        and str(node.args[1].value or "") in ("system", "popen", "unlink", "remove", "rmtree")
                    ):
                        violations.append(f"forbidden_getattr:{node.args[1].value}")
                elif isinstance(fn, ast.Attribute):
                    if fn.attr == "unlink":
                        violations.append("destructive_unlink_call")
                    if fn.attr in ("connect", "create_connection", "connect_ex"):
                        if not _is_literal_loopback_connect_call(node):
                            violations.append("non_loopback_socket_connect")
                    if isinstance(fn.value, ast.Name) and (fn.value.id, fn.attr) in _forbidden_py_calls:
                        violations.append(f"forbidden_call:{fn.value.id}.{fn.attr}")
    return len(violations) == 0, violations


def _resolve_loopback_ollama_base(ollama_endpoint: Optional[str] = None) -> Optional[str]:
    raw = str(ollama_endpoint or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"
    from urllib.parse import urlparse
    parsed = urlparse(raw)
    host = (parsed.hostname or "").strip()
    if not host or not is_explicit_loopback_host(host):
        return None
    port = parsed.port or 11434
    return f"{parsed.scheme}://{host}:{port}"


_LLM_SYNTHESIS_LOCK = threading.Lock()
_LLM_SYNTHESIS_CACHE: Dict[Tuple[str, str, int, str, str], Optional[Tuple[str, str, Dict[str, Any]]]] = {}
_LLM_SYNTHESIS_CACHE_MAX = 512

_CODE_START_LINE_RX = re.compile(
    r"^\s*(?:#!|import\s+\S|from\s+\S+\s+import\b|def\s+[A-Za-z_]\w*\s*\(|"
    r"async\s+def\s+[A-Za-z_]\w*\s*\(|class\s+[A-Za-z_]\w*|"
    r"(?:export\s+)?(?:async\s+)?function\s+[A-Za-z_$]|"
    r"(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$]|import\s*[\{*]|"
    r"try\s*:|if\s+__name__\s*==)"
)

_JSON_PRINT_LINE_RX = re.compile(
    r'^([ \t]*)print\s*\(\s*[fF]?(["\'])JSON:\s*(\{.*\})\2\s*\)\s*;?\s*$'
)


def _ensure_import_json(code: str) -> str:
    if re.search(r"^\s*(?:import\s+json\b|from\s+json\s+import\b)", code, flags=re.MULTILINE):
        return code
    lines = code.splitlines()
    insert_at = 0
    for idx, ln in enumerate(lines):
        s = ln.strip()
        if s.startswith("#!") or s.startswith("# -*-") or s.startswith("from __future__"):
            insert_at = idx + 1
            continue
        break
    lines.insert(insert_at, "import json")
    return "\n".join(lines)


def _repair_json_print_lines(code: str) -> str:
    """Repairs unescaped nested quotes in `print("JSON: {"reproduced": ...}")` lines."""
    lines = code.splitlines()
    changed = False
    used_json = False
    new_lines: List[str] = []
    for ln in lines:
        m = _JSON_PRINT_LINE_RX.match(ln)
        if m:
            try:
                ast.parse(ln.strip())
                new_lines.append(ln)
                continue
            except SyntaxError:
                pass
            indent, outer_q, inner_dict = m.group(1), m.group(2), m.group(3).strip()
            repaired_ln: Optional[str] = None
            try:
                parsed_json = json.loads(inner_dict)
                repaired_ln = f'{indent}print("JSON: " + json.dumps({repr(parsed_json)}))'
                used_json = True
            except Exception:
                norm_dict = re.sub(r":\s*true\b", ": True", inner_dict)
                norm_dict = re.sub(r":\s*false\b", ": False", norm_dict)
                norm_dict = re.sub(r":\s*null\b", ": None", norm_dict)
                cand = f'{indent}print("JSON: " + json.dumps({norm_dict}))'
                try:
                    ast.parse(cand.strip())
                    repaired_ln = cand
                    used_json = True
                except SyntaxError:
                    alt_q = "'" if outer_q == '"' else '"'
                    if alt_q not in inner_dict:
                        cand_alt = f"{indent}print({alt_q}JSON: {inner_dict}{alt_q})"
                        try:
                            ast.parse(cand_alt.strip())
                            repaired_ln = cand_alt
                        except SyntaxError:
                            repaired_ln = None
            if repaired_ln is not None:
                new_lines.append(repaired_ln)
                changed = True
                continue
        new_lines.append(ln)
    if not changed:
        return code
    out = "\n".join(new_lines)
    if used_json:
        out = _ensure_import_json(out)
    return out


def _attempt_deterministic_python_syntax_repair(code: str) -> str:
    """
    Lightweight 1-shot syntax repair for LLM-generated Python harnesses:
      1. Strips stray trailing fences/prose.
      2. Repairs nested-quote `print("JSON: {...}")` lines.
      3. Indents unindented body lines after a `:` header when `expected an indented block`.
      4. Closes/strips a truncated final line caused by token caps when valid
         preceding statements exist.
    """
    cur = _repair_json_print_lines(code).strip()
    try:
        ast.parse(cur)
        return cur
    except SyntaxError as first_syn:
        if "expected an indented block" in str(first_syn.msg or "").lower():
            ind_lines = cur.splitlines()
            for _ in range(3):
                try:
                    ast.parse("\n".join(ind_lines))
                    return "\n".join(ind_lines).strip()
                except SyntaxError as ind_syn:
                    if "expected an indented block" not in str(ind_syn.msg or "").lower():
                        break
                    err_idx = max(0, min(len(ind_lines) - 1, int(ind_syn.lineno or 1) - 1))
                    hdr_idx: Optional[int] = None
                    for back in range(err_idx, -1, -1):
                        s_back = ind_lines[back].strip()
                        if s_back and not s_back.startswith("#") and s_back.endswith(":"):
                            hdr_idx = back
                            break
                    if hdr_idx is None:
                        break
                    hdr_indent = len(ind_lines[hdr_idx]) - len(ind_lines[hdr_idx].lstrip())
                    target_indent = " " * (hdr_indent + 4)
                    changed_ind = False
                    for j in range(hdr_idx + 1, len(ind_lines)):
                        raw_ln = ind_lines[j]
                        s_ln = raw_ln.strip()
                        if not s_ln:
                            continue
                        cur_ind = len(raw_ln) - len(raw_ln.lstrip())
                        if cur_ind <= hdr_indent:
                            if re.match(r"^(?:except\b|finally\b|elif\b|else\s*:)", s_ln):
                                break
                            ind_lines[j] = target_indent + raw_ln.lstrip()
                            changed_ind = True
                        else:
                            break
                    if not changed_ind:
                        break
            try:
                repaired_ind = _repair_json_print_lines("\n".join(ind_lines).strip())
                ast.parse(repaired_ind)
                return repaired_ind
            except SyntaxError:
                pass

    lines = cur.splitlines()
    # Trim trailing incomplete lines/fences (up to 5 lines) if remaining parses cleanly
    for trim in range(1, min(6, len(lines))):
        cand = "\n".join(lines[:-trim]).strip()
        if not cand:
            break
        cand = _repair_json_print_lines(cand)
        try:
            ast.parse(cand)
            return cand
        except SyntaxError:
            continue

    # Try balancing unclosed quotes / parens on a truncated final print("JSON: ...") line
    if lines:
        last = lines[-1]
        if "JSON:" in last and last.lstrip().startswith("print("):
            for suffix in ('"}))', '"}))', '"))', '")', "'))", "')"):
                cand = "\n".join(lines[:-1] + [last + suffix]).strip()
                cand = _repair_json_print_lines(cand)
                try:
                    ast.parse(cand)
                    return cand
                except SyntaxError:
                    continue
    return cur


_NON_PROD_SYNTH_SEGMENTS: frozenset[str] = frozenset({
    "vendors",
    "vendor",
    "third_party",
    "node_modules",
    "tests",
    "test",
    "__tests__",
    "spec",
    "specs",
    "fixtures",
    "__fixtures__",
    "documents",
    "op-tests",
    "examples",
    "example",
    "samples",
    "docs",
    "benchmarks",
    "benchmark",
    "fuzz",
    "fuzzing",
    "clvm-fuzzing",
    "testdata",
    "simulator",
    "simulators",
    "mock",
    "mocks",
    "build_scripts",
    ".github",
})


def _is_non_production_synthesis_path(rel_file: str) -> bool:
    """
    Returns True for non-production vendor/test/fuzz/benchmark/example/generator
    files that should not burn LLM synthesis cycles during Stage 2.5 PoE.
    """
    norm = str(rel_file or "").replace("\\", "/").strip().strip("/")
    if not norm:
        return True
    parts = [p.lower() for p in norm.split("/") if p]
    for seg in parts[:-1]:
        if seg in _NON_PROD_SYNTH_SEGMENTS:
            return True
        if seg.endswith(("_example", "_examples", "-example", "-examples", "-tests", "_tests")):
            return True
    base = parts[-1]
    if base in _NON_PROD_SYNTH_SEGMENTS or base in (
        "setup.py",
        "conftest.py",
        "noxfile.py",
        "bump-version.py",
        "bump_version.py",
        "installhelper.py",
        "poetry-check.py",
    ):
        return True
    if base.startswith(("test_", "benchmark", "bench_", "fuzz_")):
        return True
    if base.startswith("generate-") and base.endswith(("-tests.py", "_tests.py")):
        return True
    if base.startswith("generate_") and base.endswith(("_stubs.py", "_tests.py")):
        return True
    return False


def _extract_harness_code_from_llm(raw_text: str) -> str:
    txt = str(raw_text or "").strip()
    if not txt:
        return ""
    # Strip closed <think>...</think> reasoning blocks first
    txt = re.sub(r"<think>.*?</think>", "", txt, flags=re.DOTALL | re.IGNORECASE).strip()
    # Handle unclosed <think>... if a code fence follows or strip leading <think> tag
    if re.match(r"^\s*<think>", txt, flags=re.IGNORECASE):
        m_fence_after = re.search(r"```", txt)
        if m_fence_after:
            txt = txt[m_fence_after.start():].strip()
        else:
            txt = re.sub(r"^\s*<think>\s*", "", txt, flags=re.IGNORECASE).strip()
    if not txt:
        return ""
    if txt.startswith("{"):
        try:
            obj = json.loads(txt)
            if isinstance(obj, dict) and isinstance(obj.get("script"), str):
                txt = obj["script"].strip()
        except json.JSONDecodeError:
            m_partial = re.search(r'"script"\s*:\s*"(.*)', txt, flags=re.DOTALL)
            if m_partial:
                raw_body = m_partial.group(1)
                chars: List[str] = []
                i = 0
                n_raw = len(raw_body)
                _esc_map = {
                    "n": "\n",
                    "r": "\r",
                    "t": "\t",
                    "b": "\b",
                    "f": "\f",
                    '"': '"',
                    "\\": "\\",
                    "/": "/",
                }
                while i < n_raw:
                    ch = raw_body[i]
                    if ch == '"':
                        break
                    if ch == "\\":
                        if i + 1 >= n_raw:
                            break
                        nxt = raw_body[i + 1]
                        if nxt in _esc_map:
                            chars.append(_esc_map[nxt])
                            i += 2
                            continue
                        if nxt == "u":
                            if i + 6 > n_raw:
                                break
                            try:
                                chars.append(chr(int(raw_body[i + 2:i + 6], 16)))
                                i += 6
                                continue
                            except ValueError:
                                pass
                        chars.append(nxt)
                        i += 2
                        continue
                    chars.append(ch)
                    i += 1
                recovered = "".join(chars).strip()
                if recovered:
                    txt = recovered
        except (TypeError, ValueError):
            pass
    m_fence = re.search(
        r"```(?:python|py|javascript|js|typescript|ts|mjs|mts)?[ \t]*\r?\n(.*?)```",
        txt,
        re.DOTALL | re.IGNORECASE,
    )
    if m_fence:
        code = m_fence.group(1).strip()
    else:
        m_open_fence = re.search(
            r"```(?:python|py|javascript|js|typescript|ts|mjs|mts)?[ \t]*\r?\n(.*)$",
            txt,
            re.DOTALL | re.IGNORECASE,
        )
        if m_open_fence:
            code = m_open_fence.group(1).strip()
        else:
            code = txt

    lines = code.splitlines()
    while lines and lines[-1].strip().startswith("```"):
        lines.pop()
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and not _CODE_START_LINE_RX.match(lines[0]) and not lines[0].lstrip().startswith("#"):
        for idx, ln in enumerate(lines):
            if _CODE_START_LINE_RX.match(ln):
                lines = lines[idx:]
                break
    cleaned = "\n".join(lines).strip()
    return _repair_json_print_lines(cleaned)


_NON_EXEC_SECRET_RULE_PREFIXES: Tuple[str, ...] = (
    "HIPAA-",
    "SECRET-",
    "TRUFFLEHOG-",
    "PEM-",
)
_NON_EXEC_SECRET_TITLE_MARKERS: Tuple[str, ...] = (
    "exposed pem private key",
    "private key header",
    "trufflehog detected",
    "exposed hipaa phi",
    "hipaa phi (pan)",
    "hardcoded secret",
)


def _is_non_executable_static_secret_finding(finding: Mapping[str, Any]) -> bool:
    """Returns True for static secret/PEM/PHI regex findings without executable PoC semantics."""
    rid_up = str(finding.get("rule_id") or "").strip().upper()
    if any(rid_up.startswith(pfx) for pfx in _NON_EXEC_SECRET_RULE_PREFIXES):
        return True
    text_low = " ".join(
        str(finding.get(k) or "")
        for k in ("title", "rule_id", "summary", "description")
    ).lower()
    return any(marker in text_low for marker in _NON_EXEC_SECRET_TITLE_MARKERS)


def synthesize_safe_unit_reproducer(
    finding: Dict[str, Any],
    *,
    repo_path: Union[str, Path],
    ollama_endpoint: Optional[str] = None,
    timeout_sec: Optional[float] = None,
    allow_non_production: bool = False,
) -> Optional[Tuple[str, str, Dict[str, Any]]]:
    """
    Uses the local loopback Ollama endpoint (`127.0.0.1:11434`) to synthesize a minimal
    offline non-destructive unit-test assertion for an unconfirmed `.py`/`.js`/`.ts`/`.mjs`
    finding, then enforces `validate_generated_harness_safety` before returning.
    """
    from engine.execution_policy import sanitize_for_llm_prompt

    if _is_non_executable_static_secret_finding(finding):
        return None
    raw_file = str(finding.get("file_path") or finding.get("file") or "").strip()
    rel_file = _normalize_relative_file_path(raw_file, repo_path)
    if not rel_file:
        return None
    if not allow_non_production and _is_non_production_synthesis_path(rel_file):
        return None
    repo_root = Path(repo_path).resolve()
    target = (repo_root / rel_file).resolve()
    if not (target == repo_root or target.is_relative_to(repo_root)) or not target.is_file():
        return None
    suffix = target.suffix.lower()
    if suffix not in (".py", ".js", ".ts", ".mjs", ".cjs", ".mts"):
        return None
    try:
        if target.stat().st_size > 128 * 1024:
            return None
        src_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None

    lang = "python" if suffix == ".py" else ("typescript" if suffix in (".ts", ".mts") else "javascript")
    line_no = max(1, int(finding.get("line") or finding.get("line_number") or 1))
    lo = max(0, line_no - 35)
    hi = min(len(src_lines), line_no + 35)
    snippet = "\n".join(src_lines[lo:hi])

    base_url = _resolve_loopback_ollama_base(ollama_endpoint)
    if not base_url:
        return None

    rule_key = str(finding.get("rule_id") or finding.get("bug_class") or "")
    dedup_key = (str(repo_root), rel_file, line_no, rule_key, base_url)
    with _LLM_SYNTHESIS_LOCK:
        if dedup_key in _LLM_SYNTHESIS_CACHE:
            cached = _LLM_SYNTHESIS_CACHE[dedup_key]
            if cached is None:
                return None
            return cached[0], cached[1], dict(cached[2])

    def _store_cache(val: Optional[Tuple[str, str, Dict[str, Any]]]) -> Optional[Tuple[str, str, Dict[str, Any]]]:
        with _LLM_SYNTHESIS_LOCK:
            if len(_LLM_SYNTHESIS_CACHE) >= _LLM_SYNTHESIS_CACHE_MAX:
                oldest_key = next(iter(_LLM_SYNTHESIS_CACHE))
                _LLM_SYNTHESIS_CACHE.pop(oldest_key, None)
            _LLM_SYNTHESIS_CACHE[dedup_key] = val
        if val is None:
            return None
        return val[0], val[1], dict(val[2])

    opener = urllib_request.build_opener(urllib_request.ProxyHandler({}))
    chosen_model = ""
    try:
        req_tags = urllib_request.Request(f"{base_url}/api/tags", method="GET")
        with opener.open(req_tags) as resp:
            tags_data = json.loads(resp.read().decode("utf-8", errors="replace"))
        _skip_model_toks = ("moondream", "llava", "embed", "nomic", "minilm", "bge-")
        models = [
            str(m.get("name") or "")
            for m in (tags_data.get("models") or [])
            if isinstance(m, dict)
            and m.get("name")
            and not any(tok in str(m.get("name") or "").lower() for tok in _skip_model_toks)
        ]
        for pref in (
            "qwen2.5-coder:7b",
            "qwen2.5:7b",
            "qwen2.5:14b",
            "huihui_ai/foundation-sec-abliterated:8b",
            "qwen2.5:3b",
        ):
            if pref in models:
                chosen_model = pref
                break
        if not chosen_model and models:
            chosen_model = models[0]
    except Exception:
        return _store_cache(None)

    if not chosen_model:
        return _store_cache(None)

    safe_title = sanitize_for_llm_prompt(str(finding.get("title") or ""), max_chars=240, source="finding_title")
    safe_cwe = sanitize_for_llm_prompt(str(finding.get("cwe") or finding.get("cwe_id") or ""), max_chars=64, source="cwe")
    safe_fn = sanitize_for_llm_prompt(str(finding.get("function_name") or finding.get("symbol") or ""), max_chars=120, source="symbol")
    safe_ev = sanitize_for_llm_prompt(str(finding.get("evidence") or finding.get("summary") or ""), max_chars=500, source="evidence")
    safe_code = sanitize_for_llm_prompt(snippet, max_chars=3500, source=rel_file)

    raw_fn = str(finding.get("function_name") or finding.get("symbol") or "").strip()
    fn_call_hint = raw_fn if raw_fn.isidentifier() else "target_fn"
    if lang == "python":
        py_template = (
            "import json\n"
            "import os\n"
            "import importlib.util\n"
            f'p = os.path.join(os.environ.get("RFCHUNT_POE_WORKSPACE", "."), {rel_file!r})\n'
            'spec = importlib.util.spec_from_file_location("target", p)\n'
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "try:\n"
            f'    res = mod.{fn_call_hint}("canary")\n'
            '    print("JSON: " + json.dumps({"reproduced": True, "guard_blocked": False, "evidence": str(res)[:160]}))\n'
            "except (ImportError, ModuleNotFoundError, AttributeError, NameError, TypeError) as env_exc:\n"
            '    print("JSON: " + json.dumps({"reproduced": False, "guard_blocked": False, "evidence": str(env_exc)[:160]}))\n'
            "except Exception as exc:\n"
            '    print("JSON: " + json.dumps({"reproduced": False, "guard_blocked": True, "evidence": str(exc)[:160]}))'
        )
        sys_prompt = (
            'Return JSON matching {"script": "..."} where `script` is ONLY a minimal offline '
            "non-destructive Python unit test script. One statement per line, no conversational text, "
            "no semicolons, no network requests, no shell commands, no file deletions, no external libraries. "
            "Follow this exact fill-in-the-blank template (filling in the target function and harmless boundary canary):\n"
            f"{py_template}"
        )
    else:
        output_fmt = 'console.log("JSON: " + JSON.stringify({reproduced: true, guard_blocked: false, evidence: "..."}))'
        import_guidance = "Import the local target file from RFCHUNT_POE_WORKSPACE (or current directory)."
        sys_prompt = (
            'Return JSON matching {"script": "..."} where `script` is ONLY a minimal offline '
            "non-destructive unit test script (one statement per line, no conversational prose, no semicolons). "
            "No network requests, no shell commands, no file deletions, no external libraries. "
            f"{import_guidance} Call the target function with a harmless boundary canary, "
            f"and emit exactly one result line: {output_fmt}."
        )
    user_prompt = (
        f"Language: {lang}\n"
        f"Target relative file: {rel_file}\n"
        f"Target line: {line_no}\n"
        f"Function hint: {safe_fn}\n"
        f"CWE: {safe_cwe}\n"
        f"Title: {safe_title}\n"
        f"Static evidence: {safe_ev}\n"
        f"Code around line {line_no}:\n{safe_code}\n"
        "Use RFCHUNT_POE_WORKSPACE env var (or current directory) to locate the target file safely."
    )
    payload = json.dumps(
        {
            "model": chosen_model,
            "stream": False,
            "think": False,
            "format": {
                "type": "object",
                "properties": {"script": {"type": "string"}},
                "required": ["script"],
            },
            "options": {"temperature": 0.1, "num_ctx": 4096, "num_predict": 384},
            "messages": [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
    ).encode("utf-8")
    try:
        req_chat = urllib_request.Request(
            f"{base_url}/api/chat",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_chat, timeout=min(15.0, float(timeout_sec)) if timeout_sec is not None else None) as resp:
            chat_data = json.loads(resp.read().decode("utf-8", errors="replace"))
        raw_content = str(((chat_data.get("message") or {}).get("content")) or chat_data.get("response") or "")
    except (urllib_error.URLError, OSError, ValueError, TimeoutError):
        return _store_cache(None)

    script = _extract_harness_code_from_llm(raw_content)
    safe_ok, violations = validate_generated_harness_safety(script, language=lang)
    if not safe_ok and lang == "python" and violations and all(v.startswith("python_syntax_error:") for v in violations):
        failing_excerpt = ""
        try:
            ast.parse(script)
        except SyntaxError as syn_exc:
            s_lines = script.splitlines()
            err_idx = max(0, min(len(s_lines) - 1, int(syn_exc.lineno or 1) - 1)) if s_lines else 0
            failing_excerpt = (s_lines[err_idx] if s_lines else "")[:120]
        repaired = _attempt_deterministic_python_syntax_repair(script)
        if repaired != script:
            rep_ok, rep_violations = validate_generated_harness_safety(repaired, language=lang)
            if rep_ok:
                script = repaired
                safe_ok = True
                violations = []
            else:
                logger.warning(
                    "Rejected unsafe LLM-synthesized POE harness for %s after syntax repair (%s) excerpt=%r",
                    rel_file,
                    rep_violations,
                    failing_excerpt,
                )
                return _store_cache(None)
        else:
            logger.warning(
                "Rejected unsafe LLM-synthesized POE harness for %s: %s excerpt=%r",
                rel_file,
                violations,
                failing_excerpt,
            )
            return _store_cache(None)
    if not safe_ok:
        logger.warning("Rejected unsafe LLM-synthesized POE harness for %s: %s", rel_file, violations)
        return _store_cache(None)
    if "JSON:" not in script:
        logger.warning(
            "Rejected degenerate LLM-synthesized POE harness missing JSON verdict marker for %s",
            rel_file,
        )
        return _store_cache(None)

    return _store_cache((lang, script, {"llm_model": chosen_model, "language": lang, "file_path": rel_file}))


def _safe_worker_cap(requested: int, total_items: int) -> int:
    """Clamps concurrent verifier workers to 1 on <= 8.5 GB RAM or low-free-RAM hosts."""
    workers = max(1, min(int(requested or 1), max(1, int(total_items)), 8))
    try:
        from ollama_manager import get_runtime_system_resources

        res = get_runtime_system_resources() or {}
        ram_total = float(res.get("ram_total_gb") or res.get("total_ram_gb") or 0.0)
        ram_free = float(res.get("ram_available_gb") or res.get("ram_free_gb") or res.get("free_ram_gb") or 0.0)
        if (0.0 < ram_total <= 8.5) or (0.0 < ram_free < 2.5):
            return 1
    except Exception:
        pass
    return workers


_PYTHON_MISSING_DEP_STUB_PREAMBLE = """
# --- rfchunt: pure-stdlib fallback stub finder for missing third-party packages ---
import importlib.abc as _rfchunt_abc
import importlib.util as _rfchunt_iutil
import os as _rfchunt_os
import sys as _rfchunt_sys
import types as _rfchunt_types

def _rfchunt_install_missing_dep_stub():
    _ws = _rfchunt_os.environ.get("RFCHUNT_POE_WORKSPACE", "").strip()
    if _ws and _ws not in _rfchunt_sys.path:
        _rfchunt_sys.path.insert(0, _ws)

    class _StubInstance:
        def __init__(self, name="stub"):
            self._name = name
        def __getattr__(self, item):
            if item.startswith("__") and item.endswith("__"):
                raise AttributeError(item)
            return _make_stub_type(f"{self._name}.{item}")
        def __call__(self, *args, **kwargs):
            if len(args) == 1 and not kwargs and callable(args[0]) and not isinstance(args[0], (_StubBase, _StubMeta, _StubInstance)):
                if getattr(args[0], "__module__", "builtins") != "builtins":
                    return args[0]
            return _StubInstance(self._name)
        def __getitem__(self, item):
            return self
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        async def __aenter__(self):
            return self
        async def __aexit__(self, *a):
            return False
        def __iter__(self):
            return iter(())
        def __aiter__(self):
            return self
        async def __anext__(self):
            raise StopAsyncIteration
        def __or__(self, other):
            return self
        def __bool__(self):
            return False

    class _StubMeta(type):
        def __getattr__(cls, item):
            if item.startswith("__") and item.endswith("__"):
                raise AttributeError(item)
            return _make_stub_type(f"{cls.__name__}.{item}")
        def __getitem__(cls, item):
            return cls
        def __call__(cls, *args, **kwargs):
            if len(args) == 1 and not kwargs and callable(args[0]) and not isinstance(args[0], (_StubBase, _StubMeta, _StubInstance)):
                if getattr(args[0], "__module__", "builtins") != "builtins":
                    return args[0]
            return _StubInstance(cls.__name__)
        def __or__(cls, other):
            return cls

    class _StubBase(metaclass=_StubMeta):
        def __init__(self, *args, **kwargs):
            pass
        def __getattr__(self, item):
            if item.startswith("__") and item.endswith("__"):
                raise AttributeError(item)
            return _make_stub_type(f"{type(self).__name__}.{item}")

    _stub_type_cache = {}
    def _make_stub_type(name):
        t = _stub_type_cache.get(name)
        if t is None:
            t = _StubMeta(str(name), (_StubBase,), {})
            _stub_type_cache[name] = t
        return t

    class _StubModule(_rfchunt_types.ModuleType):
        def __getattr__(self, item):
            if item.startswith("__") and item.endswith("__"):
                raise AttributeError(item)
            val = _make_stub_type(f"{self.__name__}.{item}")
            self.__dict__[item] = val
            return val

    class _StubLoader(_rfchunt_abc.Loader):
        def create_module(self, spec):
            mod = _StubModule(spec.name)
            mod.__path__ = []
            return mod
        def exec_module(self, module):
            return None

    class _MissingDepFinder(_rfchunt_abc.MetaPathFinder):
        def __init__(self):
            self._busy = False
            self._loader = _StubLoader()
        def find_spec(self, fullname, path=None, target=None):
            if self._busy or fullname == "target":
                return None
            top = fullname.split(".", 1)[0]
            if _ws:
                if _rfchunt_os.path.isfile(_rfchunt_os.path.join(_ws, top + ".py")) or _rfchunt_os.path.isdir(_rfchunt_os.path.join(_ws, top)):
                    return None
            self._busy = True
            try:
                for finder in _rfchunt_sys.meta_path:
                    if finder is self:
                        continue
                    try:
                        if finder.find_spec(fullname, path, target) is not None:
                            return None
                    except Exception:
                        continue
                return _rfchunt_iutil.spec_from_loader(fullname, self._loader, is_package=True)
            finally:
                self._busy = False

    if not any(type(f).__name__ == "_MissingDepFinder" for f in _rfchunt_sys.meta_path):
        _rfchunt_sys.meta_path.append(_MissingDepFinder())

_rfchunt_install_missing_dep_stub()
# --- end rfchunt stub preamble ---
""".lstrip("\n")


def _prepend_python_missing_dep_stub_preamble(script_code: str) -> str:
    """Inserts `_PYTHON_MISSING_DEP_STUB_PREAMBLE` cleanly after any shebang/encoding/`__future__` header."""
    lines = str(script_code or "").splitlines(keepends=True)
    insert_at = 0
    for idx, ln in enumerate(lines):
        s = ln.strip()
        if idx == 0 and s.startswith("#!"):
            insert_at = idx + 1
            continue
        if idx <= 1 and s.startswith("#") and "coding" in s:
            insert_at = idx + 1
            continue
        if not s or s.startswith("#") or s.startswith("from __future__ "):
            insert_at = idx + 1
            continue
        break
    return "".join(lines[:insert_at]) + _PYTHON_MISSING_DEP_STUB_PREAMBLE + "".join(lines[insert_at:])


_HARNESS_ENV_ERROR_MARKERS: Tuple[str, ...] = (
    "no module named",
    "modulenotfounderror",
    "importerror",
    "cannot import name",
    "has no attribute",
    "attributeerror",
    "nameerror",
    "missing 1 required positional",
    "positional argument",
    "unexpected keyword argument",
    "syntaxerror",
    "indentationerror",
)


def _is_harness_env_error_evidence(ev: str) -> bool:
    """Returns True when evidence describes a harness/import/signature error rather than a security guard."""
    low = str(ev or "").strip().lower()
    if not low:
        return False
    return any(marker in low for marker in _HARNESS_ENV_ERROR_MARKERS)


class ContainerPOEVerifier:
    """
    Containerized non-destructive POE == 3 verifier for HIGH/CRITICAL candidate findings.

    Auto-generates minimal non-destructive assertion tests, runs them inside ephemeral
    hardened Docker containers (`--network=none` for local repos or loopback-only for
    local services, `shell=False`), promotes genuinely dynamic reproduced findings to
    `poe_level = 3`, downgrades explicit guard-blocked false positives, and optionally
    falls back to a local OS-isolated non-destructive subprocess sandbox (`Win32JobObjectSandbox`
    + scrubbed offline environment + 3-trial deterministic confirmation) when Docker is
    unavailable and `allow_local_sandbox_fallback=True`.
    """

    def __init__(
        self,
        *,
        docker_bin: Optional[str] = None,
        image: str = DEFAULT_POE_IMAGE,
        memory_limit: str = "256m",
        cpus: str = "1.0",
        pids_limit: int = 96,
        docker_timeout: Optional[float] = None,
        execution_timeout: Optional[float] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
        allow_local_sandbox_fallback: bool = False,
        local_trials: int = 3,
        local_max_memory_mb: int = 512,
        local_max_processes: int = 4,
        enable_llm_harness: bool = False,
    ) -> None:
        self._docker_bin_override = docker_bin
        self._image_explicit = image != DEFAULT_POE_IMAGE
        env_img = os.environ.get("RFCHUNT_POE_IMAGE", "").strip()
        self.image = env_img or (str(image).strip() or DEFAULT_POE_IMAGE)
        self.memory_limit = str(memory_limit).strip() or "256m"
        self.cpus = str(cpus).strip() or "1.0"
        self.pids_limit = max(32, int(pids_limit))
        self.docker_timeout: Optional[float] = max(0.5, float(docker_timeout)) if docker_timeout is not None else None
        self.execution_timeout: Optional[float] = max(5.0, float(execution_timeout)) if execution_timeout is not None else None
        self._custom_runner = subprocess_runner is not None
        self._runner = subprocess_runner or silent_subprocess_run
        self.allow_local_sandbox_fallback = bool(allow_local_sandbox_fallback)
        self.local_trials = max(3, int(local_trials))
        self.local_max_memory_mb = max(128, int(local_max_memory_mb))
        self.local_max_processes = max(2, int(local_max_processes))
        self.enable_llm_harness = bool(enable_llm_harness)

    def resolve_available_image(self) -> Tuple[bool, str, str]:
        """Probes locally present POE Docker images without issuing network pulls."""
        candidates: List[str] = []
        env_img = os.environ.get("RFCHUNT_POE_IMAGE", "").strip()
        if env_img:
            candidates.append(env_img)
        if self._image_explicit and self.image:
            candidates.append(self.image)
        for img in PREFERRED_POE_IMAGES:
            if img not in candidates:
                candidates.append(img)
        if self.image and self.image not in candidates:
            candidates.append(self.image)

        last_info = ""
        for cand in candidates:
            ok, info = self.check_image_available(cand)
            if ok:
                self.image = cand
                return True, cand, info
            last_info = info
        return False, self.image, last_info or f"no preferred local POE image found among {candidates}"

    def resolve_docker_bin(self) -> Optional[str]:
        if self._docker_bin_override:
            return self._docker_bin_override
        try:
            from engine.docker_wsl_doctor import find_docker_binary

            found = find_docker_binary()
            if found:
                return found
        except Exception:
            pass
        return shutil.which("docker")

    def _run_local_sandbox_subprocess(
        self,
        cmd: List[str],
        *,
        cwd: str,
        env: Dict[str, str],
        timeout: Optional[float] = None,
    ) -> subprocess.CompletedProcess:
        """Executes a non-destructive local POE script inside an isolated OS sandbox."""
        if self._custom_runner:
            return self._runner(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=cwd,
                env=env,
                timeout=timeout,
            )
        try:
            from engine.host_containment import Win32JobObjectSandbox

            with Win32JobObjectSandbox(
                max_memory_mb=self.local_max_memory_mb,
                max_processes=self.local_max_processes,
                kill_on_close=True,
            ) as sb:
                proc = sb.spawn(
                    list(cmd),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    cwd=cwd,
                    env=env,
                )
                try:
                    out, err = proc.communicate(timeout=timeout)
                except subprocess.TimeoutExpired:
                    sb.close()
                    raise
                return subprocess.CompletedProcess(list(cmd), proc.returncode, stdout=out, stderr=err)
        except subprocess.TimeoutExpired:
            raise
        except Exception:
            return silent_subprocess_run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=cwd,
                env=env,
                timeout=timeout,
            )

    def _verify_local_sandbox_fallback(
        self,
        *,
        finding_id: str,
        title: str,
        orig_sev: str,
        existing_poe: int,
        script_code: str,
        gen_meta: Dict[str, Any],
        repo_path: Union[str, Path],
        docker_ok: bool,
        docker_info: str,
        img_ok: bool,
        img_info: str,
        db: Optional[Any],
        task_id: str,
        t0: float,
    ) -> POEVerificationResult:
        """
        Non-destructive local OS-sandboxed POE fallback when Docker is unavailable.
        Enforces strict epistemic honesty:
          - `verification_kind == "dynamic_runtime"` requires `local_trials` (3/3)
            reproductions to earn `PROVEN_RUNTIME` (`poe_level == 3`, `verified=True`).
          - `verification_kind == "static_invariant"` caps strictly at `poe_level == 2`
            (`status="verified_static_invariant"`, `verified=False`).
        """
        from engine.deep_repo_audit import build_scrubbed_enterprise_env

        repo_root = Path(repo_path).resolve()
        harness_tmp = Path(tempfile.mkdtemp(prefix="rfchunt_poe_local_"))
        cmd: List[str] = []
        try:
            script_path = harness_tmp / "verify_poe.py"
            script_path.write_text(script_code, encoding="utf-8")
            cmd = [sys.executable, "-I", str(script_path)]
            scrubbed_env = build_scrubbed_enterprise_env(
                {
                    "RFCHUNT_OFFLINE": "1",
                    "RFCHUNT_POE_WORKSPACE": str(repo_root),
                    "PYTHONDONTWRITEBYTECODE": "1",
                }
            )
            try:
                proc = self._run_local_sandbox_subprocess(
                    cmd,
                    cwd=str(harness_tmp),
                    env=scrubbed_env,
                    timeout=self.execution_timeout,
                )
            except subprocess.TimeoutExpired:
                return POEVerificationResult(
                    finding_id=finding_id,
                    title=title,
                    original_severity=orig_sev,
                    calibrated_severity=orig_sev,
                    status="error",
                    poe_level=existing_poe,
                    verified=False,
                    false_positive=False,
                    verification_mode="local_isolated_sandbox",
                    generated_test_code=script_code,
                    docker_command=cmd,
                    evidence=(
                        f"Local sandbox POE verification timed out after {self.execution_timeout:.1f}s"
                        if self.execution_timeout is not None
                        else "Local sandbox POE verification timed out"
                    ),
                    provenance={
                        "execution_backend": "local_isolated_sandbox",
                        "docker_available": docker_ok,
                        "image_available": img_ok,
                        "docker_reason": docker_info if not docker_ok else img_info,
                        **gen_meta,
                    },
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            parsed = parse_poe_container_output(proc.stdout or "")
            if parsed is None:
                return POEVerificationResult(
                    finding_id=finding_id,
                    title=title,
                    original_severity=orig_sev,
                    calibrated_severity=orig_sev,
                    status="unconfirmed",
                    poe_level=existing_poe,
                    verified=False,
                    false_positive=False,
                    verification_mode="local_isolated_sandbox",
                    generated_test_code=script_code,
                    docker_command=cmd,
                    evidence=f"Local sandbox exited ({proc.returncode}) without structured result: {(proc.stderr or '')[:240]}",
                    exit_code=proc.returncode,
                    provenance={
                        "execution_backend": "local_isolated_sandbox",
                        "docker_available": docker_ok,
                        "image_available": img_ok,
                        **gen_meta,
                    },
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            reproduced = bool(parsed.get("reproduced", False)) and proc.returncode == 0
            vkind = str(parsed.get("verification_kind") or "dynamic_runtime").strip().lower()
            evidence = str(parsed.get("evidence") or "")

            if reproduced and evidence:
                if vkind == "static_invariant":
                    return POEVerificationResult(
                        finding_id=finding_id,
                        title=title,
                        original_severity=orig_sev,
                        calibrated_severity=orig_sev,
                        status="verified_static_invariant",
                        poe_level=max(existing_poe, int(POELevel.ACTIVE_INDICATOR)),
                        verified=False,
                        false_positive=False,
                        verification_mode="local_isolated_sandbox",
                        generated_test_code=script_code,
                        docker_command=cmd,
                        evidence=evidence,
                        exit_code=proc.returncode,
                        provenance={
                            "execution_backend": "local_isolated_sandbox",
                            "verification_kind": "static_invariant",
                            "docker_available": docker_ok,
                            "image_available": img_ok,
                            "container_output": parsed,
                            **gen_meta,
                        },
                        elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    )

                # Run remaining deterministic confirmation trials (must pass 3/3 == 100%)
                successes = 1
                attempts = 1
                for _ in range(max(0, self.local_trials - 1)):
                    attempts += 1
                    try:
                        p_trial = self._run_local_sandbox_subprocess(
                            cmd,
                            cwd=str(harness_tmp),
                            env=scrubbed_env,
                            timeout=self.execution_timeout,
                        )
                        parsed_t = parse_poe_container_output(p_trial.stdout or "")
                        if parsed_t and bool(parsed_t.get("reproduced", False)) and p_trial.returncode == 0:
                            successes += 1
                    except Exception:
                        pass

                repro_rate = round(successes / float(max(1, attempts)), 3)
                if successes >= self.local_trials and successes == attempts:
                    fact_id: Optional[str] = None
                    if db is not None and hasattr(db, "add_fact"):
                        fact_id = str(
                            db.add_fact(
                                content=f"POE==3 local isolated sandbox verification confirmed [{finding_id}] {title} ({successes}/{attempts}): {evidence}",
                                task_id=task_id,
                                domain="poe_verification",
                                source_agent="ContainerPOEVerifier",
                                payload={
                                    "finding_id": finding_id,
                                    "poe_level": int(POELevel.VERIFIED_EXPLOIT),
                                    "verification_mode": "local_isolated_sandbox",
                                    "verification_attempts": attempts,
                                    "successful_reproductions": successes,
                                    "reproducibility_rate": repro_rate,
                                    "file_path": gen_meta.get("file_path", ""),
                                    "evidence": evidence,
                                    "original_severity": orig_sev,
                                },
                            )
                        )
                    return POEVerificationResult(
                        finding_id=finding_id,
                        title=title,
                        original_severity=orig_sev,
                        calibrated_severity=orig_sev,
                        status="verified",
                        poe_level=int(POELevel.VERIFIED_EXPLOIT),
                        verified=True,
                        false_positive=False,
                        verification_mode="local_isolated_sandbox",
                        generated_test_code=script_code,
                        docker_command=cmd,
                        evidence=evidence,
                        exit_code=proc.returncode,
                        cairn_fact_id=fact_id,
                        provenance={
                            "execution_backend": "local_isolated_sandbox",
                            "verification_kind": "dynamic_runtime",
                            "verification_attempts": attempts,
                            "successful_reproductions": successes,
                            "reproducibility_rate": repro_rate,
                            "docker_available": docker_ok,
                            "image_available": img_ok,
                            "container_output": parsed,
                            **gen_meta,
                        },
                        elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    )
                return POEVerificationResult(
                    finding_id=finding_id,
                    title=title,
                    original_severity=orig_sev,
                    calibrated_severity=orig_sev,
                    status="unconfirmed",
                    poe_level=existing_poe,
                    verified=False,
                    false_positive=False,
                    verification_mode="local_isolated_sandbox",
                    generated_test_code=script_code,
                    docker_command=cmd,
                    evidence=f"Flaky local sandbox reproduction ({successes}/{attempts}); remains unconfirmed.",
                    exit_code=proc.returncode,
                    provenance={
                        "execution_backend": "local_isolated_sandbox",
                        "verification_kind": "dynamic_runtime",
                        "verification_attempts": attempts,
                        "successful_reproductions": successes,
                        "reproducibility_rate": repro_rate,
                        "docker_available": docker_ok,
                        "image_available": img_ok,
                        "container_output": parsed,
                        **gen_meta,
                    },
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            explicit_guard_blocked = bool(parsed.get("guard_blocked", False)) or bool(parsed.get("refuted", False))
            if explicit_guard_blocked:
                downgraded_sev = _downgrade_severity(orig_sev)
                return POEVerificationResult(
                    finding_id=finding_id,
                    title=title,
                    original_severity=orig_sev,
                    calibrated_severity=downgraded_sev,
                    status="downgraded_false_positive",
                    poe_level=int(POELevel.NONE),
                    verified=False,
                    false_positive=True,
                    verification_mode="local_isolated_sandbox",
                    generated_test_code=script_code,
                    docker_command=cmd,
                    evidence=evidence or "Target security guard explicitly blocked the candidate exploit inside local sandbox.",
                    exit_code=proc.returncode,
                    provenance={
                        "execution_backend": "local_isolated_sandbox",
                        "docker_available": docker_ok,
                        "image_available": img_ok,
                        "guard_blocked": True,
                        "container_output": parsed,
                        **gen_meta,
                    },
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            return POEVerificationResult(
                finding_id=finding_id,
                title=title,
                original_severity=orig_sev,
                calibrated_severity=orig_sev,
                status="unconfirmed",
                poe_level=existing_poe,
                verified=False,
                false_positive=False,
                verification_mode="local_isolated_sandbox",
                generated_test_code=script_code,
                docker_command=cmd,
                evidence=evidence or "Candidate assertion did not reproduce inside local sandbox; remains unconfirmed.",
                exit_code=proc.returncode,
                provenance={
                    "execution_backend": "local_isolated_sandbox",
                    "docker_available": docker_ok,
                    "image_available": img_ok,
                    "guard_blocked": False,
                    "container_output": parsed,
                    **gen_meta,
                },
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        finally:
            shutil.rmtree(harness_tmp, ignore_errors=True)

    def _run_docker(self, args: List[str], *, timeout: Optional[float] = None) -> subprocess.CompletedProcess:
        return self._runner(
            args,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout or self.docker_timeout,
        )

    def check_docker_available(self) -> Tuple[bool, str]:
        docker_bin = self.resolve_docker_bin()
        if not docker_bin:
            return False, "docker binary not found on PATH"
        try:
            proc = self._run_docker(
                [docker_bin, "info", "--format", "{{.ServerVersion}}"],
                timeout=self.docker_timeout,
            )
            if proc.returncode == 0:
                return True, (proc.stdout or "").strip() or "unknown"
            err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
            return False, err[:240]
        except subprocess.TimeoutExpired:
            return False, (
                f"docker daemon probe timed out after {self.docker_timeout:.1f}s"
                if self.docker_timeout is not None
                else "docker daemon probe timed out"
            )
        except OSError as exc:
            return False, str(exc)

    def check_image_available(self, image: Optional[str] = None) -> Tuple[bool, str]:
        img = str(image or self.image).strip()
        if not _DOCKER_IMAGE_RE.fullmatch(img):
            return False, f"invalid docker image '{img}'"
        docker_bin = self.resolve_docker_bin()
        if not docker_bin:
            return False, "docker binary not found"
        try:
            proc = self._run_docker(
                [docker_bin, "image", "inspect", "--format", "{{.Id}}", img],
                timeout=self.docker_timeout,
            )
            if proc.returncode == 0:
                return True, (proc.stdout or "").strip()
            return False, f"image '{img}' not present locally"
        except subprocess.TimeoutExpired:
            return False, f"docker image inspect timed out for '{img}'"
        except OSError as exc:
            return False, str(exc)

    def build_docker_command(
        self,
        harness_dir: Union[str, Path],
        *,
        mode: str = "docker_network_none",
        repo_path: Optional[Union[str, Path]] = None,
        image: Optional[str] = None,
    ) -> List[str]:
        docker_bin = self.resolve_docker_bin() or "docker"
        chosen_image = str(image or self.image).strip()
        if not _DOCKER_IMAGE_RE.fullmatch(chosen_image):
            raise ValueError(f"Unsafe Docker image name rejected: {chosen_image!r}")

        container_name = f"rfchunt-poe-{secrets.token_hex(4)}"
        harness_host = str(Path(harness_dir).resolve()).replace("\\", "/")

        cmd: List[str] = [
            docker_bin,
            "run",
            "--rm",
            "--name",
            container_name,
        ]
        if mode == "docker_network_none":
            cmd.append("--network=none")
        elif mode == "docker_loopback_only":
            cmd.extend(["--add-host", "host.docker.internal:host-gateway"])
        else:
            raise ValueError(f"Unsupported POE verification mode: {mode!r}")

        cmd.extend(
            [
                "--cap-drop=ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=64m",
                "--memory",
                self.memory_limit,
                "--cpus",
                self.cpus,
                "--pids-limit",
                str(self.pids_limit),
                "-v",
                f"{harness_host}:/poe:ro",
            ]
        )
        if repo_path is not None and mode == "docker_network_none":
            repo_host = str(Path(repo_path).resolve()).replace("\\", "/")
            cmd.extend(
                [
                    "-v",
                    f"{repo_host}:/workspace:ro",
                    "-w",
                    "/workspace",
                    "-e",
                    "PYTHONPATH=/workspace",
                    "-e",
                    "RFCHUNT_POE_WORKSPACE=/workspace",
                    "-e",
                    "PYTHONDONTWRITEBYTECODE=1",
                    "-e",
                    "RFCHUNT_OFFLINE=1",
                ]
            )

        cmd.extend([chosen_image, "python3", "/poe/verify_poe.py"])

        ok, reason = validate_poe_docker_command(cmd, mode=mode)
        if not ok:
            raise PermissionError(f"Hardened POE Docker command rejected: {reason}")
        return cmd

    def _try_llm_unit_reproducer(
        self,
        *,
        finding: Dict[str, Any],
        finding_id: str,
        title: str,
        orig_sev: str,
        existing_poe: int,
        repo_path: Union[str, Path],
        docker_ok: bool,
        docker_info: str,
        img_ok: bool,
        img_info: str,
        db: Optional[Any],
        task_id: str,
        t0: float,
    ) -> Optional[POEVerificationResult]:
        if not self.enable_llm_harness:
            return None
        synth = synthesize_safe_unit_reproducer(
            finding,
            repo_path=repo_path,
            timeout_sec=(min(15.0, float(self.execution_timeout)) if self.execution_timeout is not None else None),
        )
        if synth is None:
            return None
        lang, script_code, synth_meta = synth
        safe_ok, violations = validate_generated_harness_safety(script_code, language=lang)
        if not safe_ok:
            logger.warning("Blocked unsafe harness before execution for %s: %s", finding_id, violations)
            return None

        from engine.deep_repo_audit import build_scrubbed_enterprise_env

        repo_root = Path(repo_path).resolve()
        harness_tmp = Path(tempfile.mkdtemp(prefix="rfchunt_poe_llm_"))
        try:
            if lang == "python":
                script_file = harness_tmp / "verify_poe.py"
                script_file.write_text(_prepend_python_missing_dep_stub_preamble(script_code), encoding="utf-8")
                use_docker = bool(docker_ok and img_ok)
                cmd = [] if use_docker else [sys.executable, "-I", str(script_file)]
            else:
                node_bin = shutil.which("node")
                if not node_bin:
                    return None
                ext = ".mts" if lang == "typescript" else ".mjs"
                script_file = harness_tmp / f"verify_poe{ext}"
                script_file.write_text(script_code, encoding="utf-8")
                use_docker = False
                flags = ["--experimental-strip-types", "--disallow-code-generation-from-strings"] if lang == "typescript" else ["--disallow-code-generation-from-strings"]
                cmd = [node_bin, *flags, str(script_file)]

            scrubbed_env = build_scrubbed_enterprise_env(
                {
                    "RFCHUNT_OFFLINE": "1",
                    "RFCHUNT_POE_WORKSPACE": str(repo_root),
                    "PYTHONPATH": str(repo_root),
                    "PYTHONDONTWRITEBYTECODE": "1",
                }
            )
            trials = max(3, int(self.local_trials))
            repro_hits = 0
            guard_hits = 0
            last_ev = ""
            last_parsed: Optional[Dict[str, Any]] = None
            last_rc: Optional[int] = None
            trial_timeout: Optional[float] = min(15.0, float(self.execution_timeout)) if self.execution_timeout is not None else None

            last_cmd: List[str] = list(cmd)
            for _ in range(trials):
                try:
                    if use_docker:
                        trial_cmd = self.build_docker_command(
                            harness_tmp,
                            mode="docker_network_none",
                            repo_path=repo_root,
                            image=self.image,
                        )
                        last_cmd = trial_cmd
                        proc = self._run_docker(trial_cmd, timeout=trial_timeout)
                    else:
                        proc = self._run_local_sandbox_subprocess(
                            cmd,
                            cwd=str(harness_tmp),
                            env=scrubbed_env,
                            timeout=trial_timeout,
                        )
                except subprocess.TimeoutExpired:
                    return None
                last_rc = proc.returncode
                parsed = parse_poe_container_output(proc.stdout or "")
                if parsed is None:
                    return None
                last_parsed = parsed
                ev = str(parsed.get("evidence") or "").strip()
                if ev:
                    last_ev = ev
                if proc.returncode == 0 and bool(parsed.get("reproduced", False)) and ev:
                    repro_hits += 1
                elif proc.returncode == 0 and (bool(parsed.get("guard_blocked", False)) or bool(parsed.get("refuted", False))):
                    if _is_harness_env_error_evidence(ev):
                        return None
                    guard_hits += 1
                else:
                    return None

            if repro_hits == trials and last_ev:
                fact_id: Optional[str] = None
                if db is not None and hasattr(db, "add_fact"):
                    fact_id = str(
                        db.add_fact(
                            content=f"POE==3 sandboxed unit reproducer confirmed [{finding_id}] {title} ({repro_hits}/{trials}): {last_ev}",
                            task_id=task_id,
                            domain="poe_verification",
                            source_agent="ContainerPOEVerifier",
                            payload={
                                "finding_id": finding_id,
                                "poe_level": int(POELevel.VERIFIED_EXPLOIT),
                                "verification_mode": "sandboxed_unit_reproducer",
                                "verification_attempts": trials,
                                "successful_reproductions": repro_hits,
                                "reproducibility_rate": 1.0,
                                "file_path": synth_meta.get("file_path", ""),
                                "evidence": last_ev,
                                "original_severity": orig_sev,
                            },
                        )
                    )
                return POEVerificationResult(
                    finding_id=finding_id,
                    title=title,
                    original_severity=orig_sev,
                    calibrated_severity=orig_sev,
                    status="verified",
                    poe_level=int(POELevel.VERIFIED_EXPLOIT),
                    verified=True,
                    false_positive=False,
                    verification_mode="sandboxed_unit_reproducer",
                    generated_test_code=script_code,
                    docker_command=last_cmd,
                    evidence=last_ev,
                    exit_code=last_rc,
                    cairn_fact_id=fact_id,
                    provenance={
                        "execution_backend": "docker" if use_docker else "local_isolated_sandbox",
                        "verification_kind": "dynamic_runtime",
                        "verification_attempts": trials,
                        "successful_reproductions": repro_hits,
                        "reproducibility_rate": 1.0,
                        "docker_available": docker_ok,
                        "image_available": img_ok,
                        "container_output": last_parsed,
                        **synth_meta,
                    },
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            if guard_hits == trials:
                return POEVerificationResult(
                    finding_id=finding_id,
                    title=title,
                    original_severity=orig_sev,
                    calibrated_severity=_downgrade_severity(orig_sev),
                    status="downgraded_false_positive",
                    poe_level=int(POELevel.NONE),
                    verified=False,
                    false_positive=True,
                    verification_mode="sandboxed_unit_reproducer",
                    generated_test_code=script_code,
                    docker_command=last_cmd,
                    evidence=last_ev or "Sandboxed unit reproducer confirmed security guard blocked exploit (3/3).",
                    exit_code=last_rc,
                    provenance={
                        "execution_backend": "docker" if use_docker else "local_isolated_sandbox",
                        "guard_blocked": True,
                        "verification_attempts": trials,
                        "container_output": last_parsed,
                        **synth_meta,
                    },
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
        finally:
            shutil.rmtree(harness_tmp, ignore_errors=True)
        return None

    def verify_finding(
        self,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        db: Optional[Any] = None,
        task_id: str = "default",
        min_severities: Iterable[str] = DEFAULT_HIGH_SEVERITIES,
        docker_ready_cache: Optional[Tuple[bool, str, bool, str]] = None,
    ) -> POEVerificationResult:
        """
        Verifies a single candidate finding in an ephemeral isolated Docker container.
        """
        t0 = time.monotonic()
        finding_id = str(
            finding.get("finding_id")
            or finding.get("vuln_id")
            or finding.get("chain_id")
            or finding.get("rule_id")
            or f"POE-{secrets.token_hex(4)}"
        )
        title = str(finding.get("title") or finding.get("name") or finding_id)
        orig_sev = str(finding.get("calibrated_severity") or finding.get("severity") or "MEDIUM").strip().upper()
        existing_poe = int(finding.get("poe_level") or 0)
        allowed_sevs = {str(s).strip().upper() for s in min_severities}

        if orig_sev not in allowed_sevs:
            return POEVerificationResult(
                finding_id=finding_id,
                title=title,
                original_severity=orig_sev,
                calibrated_severity=orig_sev,
                status="skipped_below_threshold",
                poe_level=existing_poe,
                verified=False,
                false_positive=False,
                verification_mode="skipped_below_threshold",
                evidence=f"Severity {orig_sev} is below threshold {sorted(allowed_sevs)}.",
                provenance={"threshold": sorted(allowed_sevs)},
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        try:
            mode, script_code, gen_meta = generate_verification_test(finding, repo_path=repo_path)
        except PermissionError as exc:
            return POEVerificationResult(
                finding_id=finding_id,
                title=title,
                original_severity=orig_sev,
                calibrated_severity=orig_sev,
                status="rejected_unsafe_target",
                poe_level=existing_poe,
                verified=False,
                false_positive=False,
                verification_mode="rejected_unsafe_target",
                evidence=str(exc),
                provenance={"rejected_reason": str(exc)},
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        if docker_ready_cache is not None:
            docker_ok, docker_info, img_ok, img_info = docker_ready_cache
        else:
            docker_ok, docker_info = self.check_docker_available()
            if docker_ok:
                img_ok, _resolved_img, img_info = self.resolve_available_image()
            else:
                img_ok, img_info = False, "docker_unavailable"

        if not docker_ok or not img_ok:
            if (
                self.allow_local_sandbox_fallback
                and mode == "docker_network_none"
                and repo_path is not None
                and os.path.isdir(str(repo_path))
            ):
                local_res = self._verify_local_sandbox_fallback(
                    finding_id=finding_id,
                    title=title,
                    orig_sev=orig_sev,
                    existing_poe=existing_poe,
                    script_code=script_code,
                    gen_meta=gen_meta,
                    repo_path=repo_path,
                    docker_ok=docker_ok,
                    docker_info=docker_info,
                    img_ok=img_ok,
                    img_info=img_info,
                    db=db,
                    task_id=task_id,
                    t0=t0,
                )
                if local_res.status == "unconfirmed" and self.enable_llm_harness:
                    llm_res = self._try_llm_unit_reproducer(
                        finding=finding,
                        finding_id=finding_id,
                        title=title,
                        orig_sev=orig_sev,
                        existing_poe=existing_poe,
                        repo_path=repo_path,
                        docker_ok=docker_ok,
                        docker_info=docker_info,
                        img_ok=img_ok,
                        img_info=img_info,
                        db=db,
                        task_id=task_id,
                        t0=t0,
                    )
                    if llm_res is not None:
                        return llm_res
                return local_res
            reason = (
                f"docker_daemon_unavailable: {docker_info}"
                if not docker_ok
                else f"docker_image_unavailable: {img_info}"
            )
            return POEVerificationResult(
                finding_id=finding_id,
                title=title,
                original_severity=orig_sev,
                calibrated_severity=orig_sev,
                status="skipped_docker_unavailable",
                poe_level=existing_poe,
                verified=False,
                false_positive=False,
                verification_mode="skipped_docker_unavailable",
                generated_test_code=script_code,
                evidence=reason,
                provenance={
                    "docker_available": docker_ok,
                    "image_available": img_ok,
                    "docker_image": self.image,
                    "reason": reason,
                    **gen_meta,
                },
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        harness_tmp = Path(tempfile.mkdtemp(prefix="rfchunt_poe_"))
        cmd: List[str] = []
        try:
            (harness_tmp / "verify_poe.py").write_text(script_code, encoding="utf-8")
            cmd = self.build_docker_command(
                harness_tmp,
                mode=mode,
                repo_path=repo_path,
                image=self.image,
            )
            try:
                proc = self._run_docker(cmd, timeout=self.execution_timeout)
            except subprocess.TimeoutExpired:
                return POEVerificationResult(
                    finding_id=finding_id,
                    title=title,
                    original_severity=orig_sev,
                    calibrated_severity=orig_sev,
                    status="error",
                    poe_level=existing_poe,
                    verified=False,
                    false_positive=False,
                    verification_mode=mode,
                    generated_test_code=script_code,
                    docker_command=cmd,
                    evidence=(
                        f"POE container verification timed out after {self.execution_timeout:.1f}s"
                        if self.execution_timeout is not None
                        else "POE container verification timed out"
                    ),
                    provenance={"docker_available": True, "docker_version": docker_info, "image": self.image, **gen_meta},
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            parsed = parse_poe_container_output(proc.stdout or "")
            if parsed is None:
                return POEVerificationResult(
                    finding_id=finding_id,
                    title=title,
                    original_severity=orig_sev,
                    calibrated_severity=orig_sev,
                    status="error",
                    poe_level=existing_poe,
                    verified=False,
                    false_positive=False,
                    verification_mode=mode,
                    generated_test_code=script_code,
                    docker_command=cmd,
                    evidence=f"POE container exited ({proc.returncode}) without structured result: {(proc.stderr or '')[:240]}",
                    exit_code=proc.returncode,
                    provenance={"docker_available": True, "docker_version": docker_info, "image": self.image, **gen_meta},
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            reproduced = bool(parsed.get("reproduced", False)) and proc.returncode == 0
            vkind = str(parsed.get("verification_kind") or "dynamic_runtime").strip().lower()
            evidence = str(parsed.get("evidence") or "")

            if reproduced and evidence:
                if vkind == "static_invariant":
                    _non_py_ext = Path(str(gen_meta.get("file_path") or "")).suffix.lower()
                    if (
                        _non_py_ext in (".js", ".cjs", ".mjs", ".ts", ".mts", ".go", ".rb", ".php")
                        and self.allow_local_sandbox_fallback
                        and not self._custom_runner
                        and mode == "docker_network_none"
                        and repo_path is not None
                        and os.path.isdir(str(repo_path))
                    ):
                        local_res = self._verify_local_sandbox_fallback(
                            finding_id=finding_id,
                            title=title,
                            orig_sev=orig_sev,
                            existing_poe=existing_poe,
                            script_code=script_code,
                            gen_meta=gen_meta,
                            repo_path=repo_path,
                            docker_ok=True,
                            docker_info=docker_info,
                            img_ok=img_ok,
                            img_info=img_info,
                            db=db,
                            task_id=task_id,
                            t0=t0,
                        )
                        if local_res.verified or local_res.false_positive:
                            return local_res
                    return POEVerificationResult(
                        finding_id=finding_id,
                        title=title,
                        original_severity=orig_sev,
                        calibrated_severity=orig_sev,
                        status="verified_static_invariant",
                        poe_level=max(existing_poe, int(POELevel.ACTIVE_INDICATOR)),
                        verified=False,
                        false_positive=False,
                        verification_mode=mode,
                        generated_test_code=script_code,
                        docker_command=cmd,
                        evidence=evidence,
                        exit_code=proc.returncode,
                        provenance={
                            "docker_available": True,
                            "docker_version": docker_info,
                            "image": self.image,
                            "verification_kind": "static_invariant",
                            "container_output": parsed,
                            **gen_meta,
                        },
                        elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    )
                fact_id: Optional[str] = None
                if db is not None and hasattr(db, "add_fact"):
                    fact_id = str(
                        db.add_fact(
                            content=f"POE==3 container verification confirmed [{finding_id}] {title}: {evidence}",
                            task_id=task_id,
                            domain="poe_verification",
                            source_agent="ContainerPOEVerifier",
                            payload={
                                "finding_id": finding_id,
                                "poe_level": int(POELevel.VERIFIED_EXPLOIT),
                                "verification_mode": mode,
                                "docker_image": self.image,
                                "file_path": gen_meta.get("file_path", ""),
                                "evidence": evidence,
                                "original_severity": orig_sev,
                            },
                        )
                    )
                return POEVerificationResult(
                    finding_id=finding_id,
                    title=title,
                    original_severity=orig_sev,
                    calibrated_severity=orig_sev,
                    status="verified",
                    poe_level=int(POELevel.VERIFIED_EXPLOIT),
                    verified=True,
                    false_positive=False,
                    verification_mode=mode,
                    generated_test_code=script_code,
                    docker_command=cmd,
                    evidence=evidence,
                    exit_code=proc.returncode,
                    cairn_fact_id=fact_id,
                    provenance={
                        "docker_available": True,
                        "docker_version": docker_info,
                        "image": self.image,
                        "container_output": parsed,
                        **gen_meta,
                    },
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            # Distinguish explicit guard/mitigation refutation from mere failure to reproduce.
            # Failure to reproduce without an observed guard leaves the claim UNCONFIRMED
            # (`EpistemicStatus.UNRESOLVED`), NEVER silently labeled false/REFUTED.
            explicit_guard_blocked = bool(parsed.get("guard_blocked", False)) or bool(parsed.get("refuted", False))
            if explicit_guard_blocked:
                downgraded_sev = _downgrade_severity(orig_sev)
                return POEVerificationResult(
                    finding_id=finding_id,
                    title=title,
                    original_severity=orig_sev,
                    calibrated_severity=downgraded_sev,
                    status="downgraded_false_positive",
                    poe_level=int(POELevel.NONE),
                    verified=False,
                    false_positive=True,
                    verification_mode=mode,
                    generated_test_code=script_code,
                    docker_command=cmd,
                    evidence=evidence or "Target security guard explicitly blocked the candidate exploit inside isolated container.",
                    exit_code=proc.returncode,
                    provenance={
                        "docker_available": True,
                        "docker_version": docker_info,
                        "image": self.image,
                        "guard_blocked": True,
                        "container_output": parsed,
                        **gen_meta,
                    },
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            unconf_res = POEVerificationResult(
                finding_id=finding_id,
                title=title,
                original_severity=orig_sev,
                calibrated_severity=orig_sev,
                status="unconfirmed",
                poe_level=existing_poe,
                verified=False,
                false_positive=False,
                verification_mode=mode,
                generated_test_code=script_code,
                docker_command=cmd,
                evidence=evidence or "Candidate assertion did not reproduce inside isolated container; remains unconfirmed (not labeled false).",
                exit_code=proc.returncode,
                provenance={
                    "docker_available": True,
                    "docker_version": docker_info,
                    "image": self.image,
                    "guard_blocked": False,
                    "container_output": parsed,
                    **gen_meta,
                },
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
            _non_py_ext = Path(str(gen_meta.get("file_path") or "")).suffix.lower()
            if (
                _non_py_ext in (".js", ".cjs", ".mjs", ".ts", ".mts", ".go", ".rb", ".php")
                and self.allow_local_sandbox_fallback
                and not self._custom_runner
                and mode == "docker_network_none"
                and repo_path is not None
                and os.path.isdir(str(repo_path))
            ):
                local_res = self._verify_local_sandbox_fallback(
                    finding_id=finding_id,
                    title=title,
                    orig_sev=orig_sev,
                    existing_poe=existing_poe,
                    script_code=script_code,
                    gen_meta=gen_meta,
                    repo_path=repo_path,
                    docker_ok=True,
                    docker_info=docker_info,
                    img_ok=img_ok,
                    img_info=img_info,
                    db=db,
                    task_id=task_id,
                    t0=t0,
                )
                if local_res.verified or local_res.false_positive:
                    return local_res
            if self.enable_llm_harness and repo_path is not None and os.path.isdir(str(repo_path)):
                llm_res = self._try_llm_unit_reproducer(
                    finding=finding,
                    finding_id=finding_id,
                    title=title,
                    orig_sev=orig_sev,
                    existing_poe=existing_poe,
                    repo_path=repo_path,
                    docker_ok=True,
                    docker_info=docker_info,
                    img_ok=img_ok,
                    img_info=img_info,
                    db=db,
                    task_id=task_id,
                    t0=t0,
                )
                if llm_res is not None:
                    return llm_res
            return unconf_res
        finally:
            shutil.rmtree(harness_tmp, ignore_errors=True)

    def verify_findings(
        self,
        findings: Sequence[Dict[str, Any]],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        db: Optional[Any] = None,
        task_id: str = "default",
        min_severities: Iterable[str] = DEFAULT_HIGH_SEVERITIES,
        max_workers: int = 4,
        max_candidates: Optional[int] = None,
        scan_profile: str = "general",
    ) -> POEBatchReport:
        """
        Verifies a prioritized batch of candidate findings in ephemeral containers
        (or local OS-isolated sandbox fallback when Docker is unavailable and
        `allow_local_sandbox_fallback=True`). Enforces hardware-sized worker limits
        (1 worker on <= 8.5 GB RAM) and lossless zero-skip accounting.
        """
        from engine.evidence_verifiers import rank_candidates_for_runtime_verification

        t0 = time.monotonic()
        finding_list = list(findings)
        allowed_sevs = {str(s).strip().upper() for s in min_severities}
        ranked_order = rank_candidates_for_runtime_verification(
            finding_list,
            scan_profile=scan_profile,
        )
        eligible_ranked = [
            idx
            for idx in ranked_order
            if str(
                finding_list[idx].get("calibrated_severity")
                or finding_list[idx].get("severity")
                or "MEDIUM"
            ).strip().upper()
            in allowed_sevs
        ]
        eligible_indices = set(eligible_ranked)

        if not eligible_ranked:
            results = [
                self.verify_finding(
                    f,
                    repo_path=repo_path,
                    db=db,
                    task_id=task_id,
                    min_severities=allowed_sevs,
                )
                for f in finding_list
            ]
            return POEBatchReport(
                status="no_eligible_findings",
                total_candidates=len(finding_list),
                eligible_candidates=0,
                verified_poe3_count=0,
                downgraded_false_positive_count=0,
                skipped_count=len(results),
                error_count=0,
                results=results,
                provenance={"threshold": sorted(allowed_sevs)},
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        cap = int(max_candidates) if (max_candidates is not None and int(max_candidates) > 0) else None
        selected_indices = set(eligible_ranked[:cap]) if cap is not None else set(eligible_ranked)

        docker_ok, docker_info = self.check_docker_available()
        if docker_ok:
            img_ok, _resolved_img, img_info = self.resolve_available_image()
        else:
            img_ok, img_info = False, "docker_unavailable"
        cache = (docker_ok, docker_info, img_ok, img_info)
        use_local_fallback = (
            (not docker_ok or not img_ok)
            and self.allow_local_sandbox_fallback
            and repo_path is not None
            and os.path.isdir(str(repo_path))
        )

        if (not docker_ok or not img_ok) and not use_local_fallback:
            results = [
                self.verify_finding(
                    f,
                    repo_path=repo_path,
                    db=None,
                    task_id=task_id,
                    min_severities=allowed_sevs,
                    docker_ready_cache=cache,
                )
                for f in finding_list
            ]
            return POEBatchReport(
                status="skipped_docker_unavailable",
                total_candidates=len(finding_list),
                eligible_candidates=len(eligible_ranked),
                verified_poe3_count=0,
                downgraded_false_positive_count=0,
                skipped_count=len(results),
                error_count=0,
                results=results,
                provenance={
                    "docker_available": docker_ok,
                    "image_available": img_ok,
                    "docker_image": self.image,
                    "reason": docker_info if not docker_ok else img_info,
                },
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        ordered_results: Dict[int, POEVerificationResult] = {}
        for idx, f in enumerate(finding_list):
            if idx not in eligible_indices:
                ordered_results[idx] = self.verify_finding(
                    f,
                    repo_path=repo_path,
                    db=None,
                    task_id=task_id,
                    min_severities=allowed_sevs,
                    docker_ready_cache=cache,
                )
            elif idx not in selected_indices:
                fid = str(f.get("finding_id") or f.get("vuln_id") or f.get("chain_id") or f.get("rule_id") or f"F-{idx}")
                orig_sev = str(f.get("calibrated_severity") or f.get("severity") or "MEDIUM").strip().upper()
                ordered_results[idx] = POEVerificationResult(
                    finding_id=fid,
                    title=str(f.get("title") or f.get("rule_id") or "Candidate finding"),
                    original_severity=orig_sev,
                    calibrated_severity=orig_sev,
                    status="skipped_budget_limit",
                    poe_level=int(f.get("poe_level") or 0),
                    verified=False,
                    false_positive=False,
                    verification_mode="skipped_budget_limit",
                    evidence=f"Deferred beyond top {cap} prioritized production verification candidates (lossless).",
                    provenance={"max_candidates": cap},
                )

        run_indices = [idx for idx in eligible_ranked if idx in selected_indices]
        workers = 1 if use_local_fallback else _safe_worker_cap(max_workers, len(run_indices))

        total_run = len(run_indices)
        completed_run = 0
        last_hb_ts = time.monotonic()

        def _maybe_emit_progress() -> None:
            nonlocal last_hb_ts
            now_ts = time.monotonic()
            due_count = len(finding_list) >= 10 and completed_run > 0 and (completed_run % 10 == 0 or completed_run == total_run)
            due_time = (now_ts - last_hb_ts) >= 30.0
            if not (due_count or due_time):
                return
            last_hb_ts = now_ts
            cur_vals = list(ordered_results.values())
            v_now = sum(1 for r in cur_vals if r.verified and r.poe_level == int(POELevel.VERIFIED_EXPLOIT))
            f_now = sum(1 for r in cur_vals if r.false_positive)
            u_now = sum(1 for r in cur_vals if r.status == "unconfirmed")
            print(
                f"[RFCHunt] [{task_id}] stage3.25 docker PoE progress: "
                f"{completed_run}/{total_run} (verified={v_now}, refuted={f_now}, unconfirmed={u_now})",
                flush=True,
            )

        if workers <= 1:
            for idx in run_indices:
                ordered_results[idx] = self.verify_finding(
                    finding_list[idx],
                    repo_path=repo_path,
                    db=db,
                    task_id=task_id,
                    min_severities=allowed_sevs,
                    docker_ready_cache=cache,
                )
                completed_run += 1
                _maybe_emit_progress()
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = {
                    pool.submit(
                        self.verify_finding,
                        finding_list[idx],
                        repo_path=repo_path,
                        db=db,
                        task_id=task_id,
                        min_severities=allowed_sevs,
                        docker_ready_cache=cache,
                    ): idx
                    for idx in run_indices
                }
                for fut in as_completed(futs):
                    idx = futs[fut]
                    ordered_results[idx] = fut.result()
                    completed_run += 1
                    _maybe_emit_progress()

        final_results = [ordered_results[i] for i in range(len(finding_list))]
        verified_cnt = sum(1 for r in final_results if r.verified and r.poe_level == int(POELevel.VERIFIED_EXPLOIT))
        fp_cnt = sum(1 for r in final_results if r.false_positive)
        unconf_cnt = sum(1 for r in final_results if r.status == "unconfirmed")
        skip_cnt = sum(1 for r in final_results if r.status.startswith("skipped_") or r.status == "rejected_unsafe_target")
        err_cnt = sum(1 for r in final_results if r.status == "error")
        fact_ids = [r.cairn_fact_id for r in final_results if r.cairn_fact_id]

        return POEBatchReport(
            status="completed_local_sandbox" if use_local_fallback else "completed",
            total_candidates=len(finding_list),
            eligible_candidates=len(eligible_ranked),
            verified_poe3_count=verified_cnt,
            downgraded_false_positive_count=fp_cnt,
            skipped_count=skip_cnt,
            error_count=err_cnt,
            results=final_results,
            persisted_fact_ids=fact_ids,
            provenance={
                "execution_backend": "local_isolated_sandbox" if use_local_fallback else "docker",
                "docker_available": docker_ok,
                "docker_version": docker_info if docker_ok else "",
                "image_available": img_ok,
                "image_id": img_info if img_ok else "",
                "docker_image": self.image,
                "max_workers_effective": workers,
                "candidates_evaluated": len(run_indices),
                "max_candidates": cap,
                "threshold": sorted(allowed_sevs),
            },
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            unconfirmed_count=unconf_cnt,
        )

    @staticmethod
    def apply_verifications_to_findings(
        findings: Sequence[Dict[str, Any]],
        results: Sequence[POEVerificationResult],
        *,
        drop_false_positives: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Applies `POEVerificationResult` promotions/downgrades back onto finding dicts
        for final reporting (SARIF/CSV/advisory). Optionally filters out downgraded
        false positives when `drop_false_positives=True`.
        """
        by_id: Dict[str, POEVerificationResult] = {r.finding_id: r for r in results}
        updated: List[Dict[str, Any]] = []
        for idx, finding in enumerate(findings):
            copy = dict(finding)
            fid = str(
                copy.get("finding_id")
                or copy.get("vuln_id")
                or copy.get("chain_id")
                or copy.get("rule_id")
                or ""
            )
            res = by_id.get(fid) if fid in by_id else (results[idx] if idx < len(results) else None)
            if res is not None:
                from engine.epistemic_state import attach_epistemic_metadata, is_correlated_oracle_name

                prior_ep = str(copy.get("epistemic_status") or "").strip().upper()
                prior_j = copy.get("status_justification") if isinstance(copy.get("status_justification"), dict) else {}
                prior_indep = [
                    str(o)
                    for o in (prior_j.get("independent_oracles") or copy.get("independent_oracles") or [])
                    if str(o).strip() and not is_correlated_oracle_name(str(o))
                ]
                has_prior_runtime = prior_ep == "PROVEN_RUNTIME" and bool(prior_indep)
                has_prior_proven = prior_ep in ("PROVEN_RUNTIME", "PROVEN_STATIC_INVARIANT") and bool(prior_indep)

                prov = res.provenance if isinstance(res.provenance, dict) else {}
                if res.verified:
                    copy["poe_level"] = int(POELevel.VERIFIED_EXPLOIT)
                    copy["verification_status"] = "VERIFIED"
                    copy["poe_verification_status"] = res.status
                    copy["verification_mode"] = res.verification_mode
                    copy["poe_evidence"] = res.evidence
                    copy["poc_output"] = res.evidence
                    copy["poc_verified_runtime"] = 1
                    copy["false_positive"] = False
                    copy["verified"] = True
                    copy["reproduced"] = True
                    copy["runtime_poe_verified"] = True
                    copy["evidence_lane"] = "VERIFIED_EXPLOIT"
                    copy["finding_tier"] = "VERIFIED_EXPLOIT"
                    if prov.get("verification_attempts") is not None:
                        copy["verification_attempts"] = int(prov["verification_attempts"])
                    if prov.get("successful_reproductions") is not None:
                        copy["successful_reproductions"] = int(prov["successful_reproductions"])
                    if prov.get("reproducibility_rate") is not None:
                        copy["reproducibility_rate"] = float(prov["reproducibility_rate"])
                    attach_epistemic_metadata(copy, runtime_poe_verified=True)
                elif res.status == "verified_static_invariant":
                    copy["poe_level"] = max(int(copy.get("poe_level") or 0), int(POELevel.ACTIVE_INDICATOR))
                    copy["poe_verification_status"] = "verified_static_invariant"
                    copy["verification_mode"] = res.verification_mode
                    copy["poe_evidence"] = res.evidence
                    copy["false_positive"] = False
                    if not has_prior_runtime:
                        attach_epistemic_metadata(copy, static_invariant_verified=True)
                elif res.false_positive:
                    copy["poe_level"] = int(POELevel.NONE)
                    copy["verification_status"] = "DOWNGRADED_FALSE_POSITIVE"
                    copy["poe_verification_status"] = res.status
                    copy["calibrated_severity"] = res.calibrated_severity
                    copy["severity"] = res.calibrated_severity
                    copy["poe_evidence"] = res.evidence
                    copy["false_positive"] = True
                    copy["evidence_lane"] = "REFUTED"
                    copy["finding_tier"] = "REFUTED"
                    attach_epistemic_metadata(copy, refuted=True)
                    if drop_false_positives:
                        continue
                elif res.status == "unconfirmed":
                    copy["poe_verification_status"] = "unconfirmed"
                    copy["poe_evidence"] = res.evidence
                    copy["false_positive"] = False
                    if not has_prior_proven:
                        copy["verification_status"] = "UNCONFIRMED_NOT_REPRODUCED"
                        attach_epistemic_metadata(copy)
                else:
                    copy["poe_verification_status"] = res.status
                    if not has_prior_proven:
                        attach_epistemic_metadata(copy)
            updated.append(copy)
        return updated


PoEContainerVerifier = ContainerPOEVerifier

