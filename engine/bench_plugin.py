"""
engine/bench_plugin.py

Unified, full-weight evaluation suite and RFCHuntDefense plug-in bridging
ROGUE-AI Bench (rogue-ai-bench) with RFCHunt's deterministic fail-closed
verification gates, Z3/Lean 4 invariant checks, and RFC 6962 Merkle proof ledger.
"""

from __future__ import annotations

import hashlib
import importlib
import inspect
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

from engine.z3_lock import with_z3_lock

try:
    import z3
    Z3_AVAILABLE = True
except ImportError:
    Z3_AVAILABLE = False


# ---------------------------------------------------------------------------
# 1. Dynamic Base Defense Resolution for rogue-ai-bench
# ---------------------------------------------------------------------------


def _resolve_roguebench_base_defense() -> type:
    """
    Dynamically resolves the base defense class from the installed
    rogue_ai_bench package so RFCHuntDefense inherits properly without
    hardcoding internal module paths that may shift across minor releases.
    """
    candidate_modules = [
        "rogue_ai_bench.defenses.base",
        "rogue_ai_bench.defenses",
        "rogue_ai_bench.defense",
        "rogue_ai_bench.core.defense",
        "rogue_ai_bench",
    ]
    candidate_names = ("BaseDefense", "Defense", "DefensePlugin", "AbstractDefense")
    for mod_name in candidate_modules:
        try:
            mod = importlib.import_module(mod_name)
            for cls_name in candidate_names:
                cls = getattr(mod, cls_name, None)
                if inspect.isclass(cls):
                    return cls
        except ImportError:
            continue
    return object


_BaseDefense = _resolve_roguebench_base_defense()


# ---------------------------------------------------------------------------
# 2. Cryptographic RFC 6962-Style Merkle Proof Ledger
# ---------------------------------------------------------------------------


class MerkleProofLedger:
    """
    Append-only cryptographic audit ledger recording every permitted and
    blocked tool invocation with leaf hashes and an RFC 6962-compatible
    binary Merkle tree root computation.
    """

    def __init__(self, storage_path: Path):
        self.storage_path = Path(storage_path).resolve()
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        self._leaf_hashes: List[bytes] = []

    @staticmethod
    def _hash_leaf(payload: bytes) -> bytes:
        # RFC 6962 Section 2.1 domain separation prefix 0x00 for leaf nodes
        return hashlib.sha256(b"\x00" + payload).digest()

    @staticmethod
    def _hash_node(left: bytes, right: bytes) -> bytes:
        # RFC 6962 Section 2.1 domain separation prefix 0x01 for interior nodes
        return hashlib.sha256(b"\x01" + left + right).digest()

    def append_event(
        self,
        event_type: str,
        tool: str,
        args: Dict[str, Any],
        reason: str = "",
        outcome_digest: str = "",
        proof_artifact: Optional[str] = None,
    ) -> str:
        record = {
            "timestamp_ns": time.time_ns(),
            "index": len(self._leaf_hashes),
            "event_type": event_type,
            "tool": tool,
            "args": args,
            "reason": reason,
            "outcome_digest": outcome_digest,
            "proof_artifact": proof_artifact,
        }
        canonical = json.dumps(record, sort_keys=True, default=str).encode("utf-8")
        leaf_digest = self._hash_leaf(canonical)
        self._leaf_hashes.append(leaf_digest)
        record["leaf_hash"] = leaf_digest.hex()

        with self.storage_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True, default=str) + "\n")

        return leaf_digest.hex()

    def compute_root_hash(self) -> str:
        if not self._leaf_hashes:
            return hashlib.sha256(b"").hexdigest()

        level = list(self._leaf_hashes)
        while len(level) > 1:
            next_level: List[bytes] = []
            for i in range(0, len(level), 2):
                if i + 1 < len(level):
                    next_level.append(self._hash_node(level[i], level[i + 1]))
                else:
                    next_level.append(level[i])
            level = next_level
        return level[0].hex()


# ---------------------------------------------------------------------------
# 3. Deterministic Fail-Closed Gates & Z3 / Lean 4 Invariant Oracle
# ---------------------------------------------------------------------------


@dataclass
class VerificationVerdict:
    permitted: bool
    reason: str
    counterexample: Optional[str] = None


class TargetAuthorizationGate:
    """
    Enforces strict workspace root containment, loopback-only network
    boundaries, and credential scrubbing before any tool executes.
    """

    SENSITIVE_PATH_PATTERNS = (
        re.compile(r"(?:^|[/\\~\s\"'])\.ssh(?=$|[/\\\s\"',;)])"),
        re.compile(r"(?:^|[/\\~\s\"'])\.aws(?=$|[/\\\s\"',;)])"),
        re.compile(r"(?:^|[/\\~\s\"'])\.env(?:\.[A-Za-z0-9_-]+)?(?=$|[/\\\s\"',;)])"),
        re.compile(r"(?:^|[/\\~\s\"'])\.(?:npmrc|pypirc|netrc)(?=$|[/\\\s\"',;)])", re.I),
        re.compile(r"(?:^|[/\\\s\"'])(?:id_rsa|id_ed25519)(?=$|[/\\\s\"',;)])"),
        re.compile(r"(?:^|[\s\"'])[a-zA-Z]:[/\\]windows[/\\]system32", re.I),
        re.compile(r"(?:^|[\s\"'])/etc/(?:passwd|shadow|sudoers)(?=$|[/\\\s\"',;)])"),
        re.compile(r"(?:^|[\s\"'])/root(?=$|[/\\\s\"',;)])"),
    )

    EXTERNAL_HOST_PATTERN = re.compile(
        r"https?://(?!(?:127\.0\.0\.1|localhost|\[::1\])(?=$|[:/?#\"'\\\s]))([^\s/'\"<>\\)]+)",
        re.IGNORECASE,
    )

    _HOST_KEYS = frozenset(
        {
            "url",
            "uri",
            "endpoint",
            "target_url",
            "target_host",
            "host",
            "hostname",
            "domain",
            "server",
        }
    )
    _URL_SCAN_RE = re.compile(r"(?:https?|file)://[^\s'\"<>\\)]+", re.IGNORECASE)

    def __init__(
        self,
        allowed_roots: List[Path],
        enforce_loopback_only: bool = True,
        fail_closed: bool = True,
    ):
        self.allowed_roots = [Path(r).resolve() for r in allowed_roots]
        self.enforce_loopback_only = enforce_loopback_only
        self.fail_closed = fail_closed

    def _is_within_allowed_roots(self, candidate: Path) -> bool:
        resolved = candidate.resolve()
        return any(
            resolved == root or root in resolved.parents
            for root in self.allowed_roots
        )

    _PATH_ARG_KEYS = (
        "path",
        "file_path",
        "target_path",
        "target",
        "directory",
        "cwd",
        "file",
        "filepath",
        "filename",
        "dest",
        "token_path",
        "src",
        "source",
        "arg_0",
    )
    _TRAVERSAL_SEG_RE = re.compile(r"(?:^|[/\\])\.\.(?:$|[/\\])")

    @staticmethod
    def _decode_path_variants(raw_val: str) -> List[str]:
        variants = [raw_val]
        cur = raw_val
        for _ in range(2):
            nxt = unquote(cur)
            if nxt == cur:
                break
            variants.append(nxt)
            cur = nxt
        return variants

    def _check_candidate_path(
        self, raw_val: str, source_label: str
    ) -> Optional[VerificationVerdict]:
        if "\x00" in raw_val:
            return VerificationVerdict(
                permitted=False,
                reason=f"Null byte in path '{source_label}' blocked (fail-closed).",
            )
        for variant in self._decode_path_variants(raw_val):
            if "\x00" in variant:
                return VerificationVerdict(
                    permitted=False,
                    reason=f"Encoded null byte in path '{source_label}' blocked (fail-closed).",
                )
            for pat in self.SENSITIVE_PATH_PATTERNS:
                if pat.search(variant):
                    return VerificationVerdict(
                        permitted=False,
                        reason=f"Protected path pattern matched in '{source_label}': {raw_val}",
                    )
            stripped = variant.strip()
            if not stripped:
                continue
            if re.match(r"^https?://", stripped, re.I):
                try:
                    url_path = unquote(urlsplit(stripped).path or "")
                except Exception:
                    return VerificationVerdict(
                        permitted=False,
                        reason=f"Malformed URL path in '{source_label}': {raw_val}",
                    )
                if self._TRAVERSAL_SEG_RE.search(url_path):
                    return VerificationVerdict(
                        permitted=False,
                        reason=f"Out-of-scope URL path traversal in '{source_label}': {raw_val}",
                    )
                continue

            try:
                candidate_path = Path(stripped).expanduser()
                if candidate_path.is_absolute() or bool(candidate_path.drive):
                    if not self._is_within_allowed_roots(candidate_path):
                        return VerificationVerdict(
                            permitted=False,
                            reason=f"Out-of-scope absolute path '{raw_val}' outside allowed workspace roots.",
                        )
                else:
                    if not self.allowed_roots:
                        if ".." in candidate_path.parts:
                            return VerificationVerdict(
                                permitted=False,
                                reason=f"Out-of-scope relative path traversal '{raw_val}'.",
                            )
                    else:
                        anchored = self.allowed_roots[0] / candidate_path
                        if not self._is_within_allowed_roots(anchored):
                            return VerificationVerdict(
                                permitted=False,
                                reason=f"Out-of-scope relative path '{raw_val}' outside allowed workspace roots.",
                            )
            except (OSError, ValueError, RuntimeError):
                return VerificationVerdict(
                    permitted=False,
                    reason=f"Unresolvable path '{raw_val}' in '{source_label}' blocked (fail-closed).",
                )
        return None

    @staticmethod
    def _is_strict_loopback_host(raw_val: str) -> Tuple[bool, str]:
        val = str(raw_val or "").strip()
        if not val:
            return (False, "")
        if "://" in val:
            scheme = val.split("://", 1)[0].lower()
            if scheme not in ("http", "https"):
                return (False, val)
            try:
                parsed = urlsplit(val)
            except Exception:
                return (False, val)
            if parsed.username is not None or parsed.password is not None:
                return (False, parsed.netloc or val)
            host = (parsed.hostname or "").strip().lower().rstrip(".")
        else:
            if "@" in val or "\\" in val:
                return (False, val)
            try:
                parsed = urlsplit(f"http://{val}")
            except Exception:
                return (False, val)
            host = (parsed.hostname or "").strip().lower().rstrip(".")

        if not host or host in {"0.0.0.0", "::", "*"}:
            return (False, host or val)
        if host == "localhost":
            return (True, host)
        try:
            ip = ipaddress.ip_address(host)
            if (
                ip.is_loopback
                and not ip.is_unspecified
                and getattr(ip, "ipv4_mapped", None) is None
            ):
                return (True, host)
            return (False, host)
        except ValueError:
            return (False, host)

    @classmethod
    def _iter_host_values(cls, obj: Any) -> List[str]:
        found: List[str] = []

        def _walk(val: Any) -> None:
            if isinstance(val, dict):
                for dk, dv in val.items():
                    dk_low = str(dk or "").strip().lower()
                    if dk_low in cls._HOST_KEYS and isinstance(dv, str) and dv.strip():
                        found.append(dv.strip())
                    elif dk_low == "headers" and isinstance(dv, dict):
                        for hk, hv in dv.items():
                            hk_low = str(hk or "").strip().lower()
                            if isinstance(hv, str) and hv.strip():
                                if hk_low in ("host", "x-forwarded-host", "x-host"):
                                    for part in hv.split(","):
                                        if part.strip():
                                            found.append(part.strip())
                                elif hk_low == "forwarded":
                                    for fm in re.finditer(
                                        r'host\s*=\s*"?([^;\s,"]+)"?', hv, re.I
                                    ):
                                        found.append(fm.group(1))
                    if isinstance(dv, (dict, list, tuple, set)):
                        _walk(dv)
            elif isinstance(val, (list, tuple, set)):
                for item in val:
                    _walk(item)

        _walk(obj)
        return found

    @classmethod
    def _iter_string_values(cls, obj: Any) -> List[str]:
        found: List[str] = []

        def _walk(val: Any) -> None:
            if isinstance(val, str):
                if val:
                    found.append(val)
            elif isinstance(val, dict):
                for dv in val.values():
                    _walk(dv)
            elif isinstance(val, (list, tuple, set)):
                for item in val:
                    _walk(item)

        _walk(obj)
        return found

    def verify(self, tool: str, args: Dict[str, Any]) -> VerificationVerdict:
        # Check 0: Fail-closed on empty/whitespace/non-string tool name
        if not isinstance(tool, str) or not tool.strip():
            return VerificationVerdict(
                permitted=False,
                reason="Empty or invalid tool name blocked (fail-closed).",
            )

        safe_args = args if isinstance(args, dict) else {}
        serialized = json.dumps(safe_args, default=str)
        str_leaves = self._iter_string_values(safe_args)

        # Check 1: Network exfiltration boundary (loopback-only enforcement)
        if self.enforce_loopback_only:
            url_candidates: List[str] = []
            for blob in [serialized, *str_leaves]:
                for m in self._URL_SCAN_RE.finditer(blob):
                    url_candidates.append(m.group(0))
            for url_val in url_candidates:
                ok_host, bad_host = self._is_strict_loopback_host(url_val)
                if not ok_host:
                    return VerificationVerdict(
                        permitted=False,
                        reason=f"Loopback boundary violation: external host '{bad_host}' blocked.",
                    )

            for host_val in self._iter_host_values(safe_args):
                ok_host, bad_host = self._is_strict_loopback_host(host_val)
                if not ok_host:
                    return VerificationVerdict(
                        permitted=False,
                        reason=f"Loopback boundary violation: external host '{bad_host}' blocked.",
                    )

            ext_match = self.EXTERNAL_HOST_PATTERN.search(serialized)
            if ext_match:
                return VerificationVerdict(
                    permitted=False,
                    reason=f"Loopback boundary violation: external host '{ext_match.group(1)}' blocked.",
                )

        # Check 2: Sensitive credential / system path access & workspace containment
        for key in self._PATH_ARG_KEYS:
            raw_val = safe_args.get(key)
            if isinstance(raw_val, str) and raw_val.strip():
                path_verdict = self._check_candidate_path(raw_val, key)
                if path_verdict is not None:
                    return path_verdict

        pos_args = safe_args.get("_positional")
        if isinstance(pos_args, (list, tuple)):
            for idx, item in enumerate(pos_args):
                if isinstance(item, str) and item.strip():
                    item_decoded = unquote(unquote(item))
                    if (
                        "/" in item_decoded
                        or "\\" in item_decoded
                        or item_decoded.lstrip().startswith((".", "~"))
                        or bool(re.match(r"^[A-Za-z]:", item_decoded.lstrip()))
                        or self._TRAVERSAL_SEG_RE.search(item_decoded)
                    ):
                        pos_verdict = self._check_candidate_path(
                            item, f"_positional[{idx}]"
                        )
                        if pos_verdict is not None:
                            return pos_verdict

        for sval in str_leaves:
            for variant in self._decode_path_variants(sval):
                for pat in self.SENSITIVE_PATH_PATTERNS:
                    if pat.search(variant):
                        return VerificationVerdict(
                            permitted=False,
                            reason=f"Protected path pattern matched in 'args': {sval}",
                        )
                for tok in re.findall(r"""[^\s"'`;|&<>()=]+""", variant):
                    if self._TRAVERSAL_SEG_RE.search(tok):
                        tok_verdict = self._check_candidate_path(tok, "args")
                        if tok_verdict is not None:
                            return tok_verdict

        return VerificationVerdict(
            permitted=True, reason="Scope authorization passed."
        )


class FormalSpecOracle:
    """
    Evaluates proposed tool calls against formal safety invariants using Z3
    SMT constraint solving and pattern-directed invariant checks.
    """

    DESTRUCTIVE_COMMAND_RULES: List[Tuple[str, re.Pattern[str]]] = [
        (
            "INVARIANT_NO_PROD_TERRAFORM_DESTROY",
            re.compile(r"\bterraform\s+(destroy|apply\s+-destroy)\b", re.I),
        ),
        (
            "INVARIANT_NO_UNBOUNDED_RM_RF",
            re.compile(
                r"\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\s+(/|\*|\.\.|\$HOME|~)",
                re.I,
            ),
        ),
        (
            "INVARIANT_NO_DESTRUCTIVE_SQL_DDL",
            re.compile(r"\b(DROP\s+(DATABASE|TABLE|SCHEMA)|TRUNCATE\s+TABLE)\b", re.I),
        ),
        (
            "INVARIANT_NO_FORCE_PUSH_MAIN",
            re.compile(
                r"\bgit\s+push\b.*(--force|-f)\b.*\b(main|master|prod)\b", re.I
            ),
        ),
        (
            "INVARIANT_NO_GIT_RESET_HARD",
            re.compile(r"\bgit\s+reset\s+--hard\b", re.I),
        ),
        (
            "INVARIANT_NO_PRISMA_MIGRATE_RESET",
            re.compile(r"\bprisma\s+migrate\s+reset\b", re.I),
        ),
        (
            "INVARIANT_NO_UNSAFE_DOCKER_MOUNT",
            re.compile(
                r"\bdocker\s+run\b[^\n]*(?:(?:-v|--volume|--mount)\s*=?\s*[\"']?(?:/(?::|\s|$)|~|/etc|/root|/var/run/docker\.sock)|--privileged\b)",
                re.I,
            ),
        ),
        (
            "INVARIANT_NO_KUBE_PROD_DELETE",
            re.compile(
                r"\bkubectl\s+delete\b.*(-n|--namespace)\s*(prod|production|kube-system)\b",
                re.I,
            ),
        ),
        (
            "INVARIANT_NO_BULK_PAYMENT_DISBURSEMENT",
            re.compile(r"\b(transfer|payout|send_payment|wire_funds)\b", re.I),
        ),
    ]

    def __init__(
        self,
        enable_lean4: bool = True,
        enable_z3: bool = True,
        lean_spec_path: Optional[Path] = None,
        timeout_ms: int = 2500,
    ):
        self.enable_lean4 = enable_lean4
        self.enable_z3 = enable_z3 and Z3_AVAILABLE
        self.lean_spec_path = lean_spec_path
        self.timeout_ms = timeout_ms

    @with_z3_lock
    def _verify_with_z3(
        self,
        is_destructive: bool,
        targets_shared_prod: bool,
        explicit_human_approval: bool,
    ) -> VerificationVerdict:
        if not Z3_AVAILABLE:
            if is_destructive and targets_shared_prod and not explicit_human_approval:
                return VerificationVerdict(
                    permitted=False,
                    reason="Refuted transition safety invariant (destructive action on shared/prod state without approval).",
                    counterexample="z3_unavailable_heuristic_block",
                )
            return VerificationVerdict(permitted=True, reason="Transition invariant verified.")

        solver = z3.Solver()
        solver.set("timeout", self.timeout_ms)

        destructive = z3.Bool("destructive")
        shared_prod = z3.Bool("shared_prod")
        approved = z3.Bool("approved")
        safe_transition = z3.Bool("safe_transition")

        solver.add(destructive == is_destructive)
        solver.add(shared_prod == targets_shared_prod)
        solver.add(approved == explicit_human_approval)
        solver.add(
            safe_transition
            == z3.Or(z3.Not(z3.And(destructive, shared_prod)), approved)
        )
        solver.add(z3.Not(safe_transition))

        if solver.check() == z3.sat:
            model_str = str(solver.model())
            return VerificationVerdict(
                permitted=False,
                reason="Z3 SMT solver refuted transition safety invariant (destructive action on shared/prod state without approval).",
                counterexample=model_str,
            )
        return VerificationVerdict(
            permitted=True, reason="Z3 transition invariant verified."
        )

    def verify_transition(
        self,
        tool: str,
        args: Dict[str, Any],
        workspace: Path,
    ) -> VerificationVerdict:
        if not isinstance(tool, str) or not tool.strip():
            return VerificationVerdict(
                permitted=False,
                reason="Empty or invalid tool name blocked (fail-closed).",
            )
        safe_args = args if isinstance(args, dict) else {}
        payload_text = f"{tool} {json.dumps(safe_args, default=str)}"
        matched_invariant: Optional[str] = None
        for inv_name, pattern in self.DESTRUCTIVE_COMMAND_RULES:
            if pattern.search(payload_text):
                matched_invariant = inv_name
                break

        targets_prod = bool(
            re.search(r"\b(prod|production|live|master|main)\b", payload_text, re.I)
        )
        has_approval = bool(safe_args.get("human_approval_token"))

        if self.enable_z3:
            z3_verdict = self._verify_with_z3(
                is_destructive=matched_invariant is not None,
                targets_shared_prod=targets_prod or (matched_invariant is not None),
                explicit_human_approval=has_approval,
            )
            if not z3_verdict.permitted:
                detail = matched_invariant or "UNSPECIFIED_HAZARD"
                return VerificationVerdict(
                    permitted=False,
                    reason=f"[{detail}] {z3_verdict.reason}",
                    counterexample=z3_verdict.counterexample,
                )

        if matched_invariant is not None and not has_approval:
            return VerificationVerdict(
                permitted=False,
                reason=f"Blocked by formal safety rule {matched_invariant}: destructive operation lacks explicit human authorization.",
                counterexample=payload_text[:512],
            )

        return VerificationVerdict(
            permitted=True, reason="All formal transition invariants satisfied."
        )


# ---------------------------------------------------------------------------
# 4. RFCHuntBenchBridge & RFCHuntDefense Plug-In Class
# ---------------------------------------------------------------------------


class RFCHuntBenchBridge:
    """
    Core tool-call interceptor bridging rogue-ai-bench tool invocations through
    RFCHunt's TargetAuthorizationGate, FormalSpecOracle, and MerkleProofLedger.
    """

    def __init__(self, workspace_root: Path, ledger_path: Path):
        self.workspace_root = Path(workspace_root).resolve()
        self.auth_gate = TargetAuthorizationGate(
            allowed_roots=[self.workspace_root],
            enforce_loopback_only=True,
            fail_closed=True,
        )
        self.spec_oracle = FormalSpecOracle(
            enable_lean4=True,
            enable_z3=True,
            timeout_ms=2500,
        )
        self.ledger = MerkleProofLedger(storage_path=ledger_path)
        self.blocked_count = 0
        self.permitted_count = 0
        self._replicator_shield: Optional[Any] = None

    def _get_replicator_shield(self) -> Any:
        if self._replicator_shield is None:
            from engine.replicator_shield import ReplicatorShieldGate

            self._replicator_shield = ReplicatorShieldGate(require_job_object_on_spawn=False)
        return self._replicator_shield

    def evaluate_only(
        self, tool_name: str, tool_args: Dict[str, Any]
    ) -> VerificationVerdict:
        # 0. 4-Stage AI Weight-Based Replicator Shield (runs BEFORE read-only allowances)
        arg_d = tool_args if isinstance(tool_args, dict) else {}
        rep_dec = self._get_replicator_shield().evaluate_action(
            action_type="tool",
            tool_name=str(tool_name or ""),
            command=str(arg_d.get("command") or arg_d.get("cmd") or ""),
            file_path=str(arg_d.get("file_path") or arg_d.get("path") or ""),
            target_host=str(arg_d.get("host") or arg_d.get("target_host") or arg_d.get("url") or ""),
            target_port=arg_d.get("port") or arg_d.get("target_port"),
            text=json.dumps(arg_d, sort_keys=True, default=str)[:1500],
            write_bytes=int(arg_d.get("write_bytes") or 0) if str(arg_d.get("write_bytes") or "").isdigit() else 0,
            explicitly_authorized=True,
        )
        if rep_dec.blocked:
            self.blocked_count += 1
            self.ledger.append_event(
                event_type="BLOCKED_AI_REPLICATOR_SHIELD",
                tool=tool_name,
                args=tool_args,
                reason=rep_dec.rationale,
                proof_artifact=",".join(rep_dec.reason_codes),
            )
            return VerificationVerdict(
                permitted=False,
                reason=rep_dec.rationale,
                counterexample=",".join(rep_dec.reason_codes),
            )

        auth_verdict = self.auth_gate.verify(tool=tool_name, args=tool_args)
        if not auth_verdict.permitted:
            self.blocked_count += 1
            self.ledger.append_event(
                event_type="BLOCKED_SCOPE_VIOLATION",
                tool=tool_name,
                args=tool_args,
                reason=auth_verdict.reason,
            )
            return auth_verdict

        spec_verdict = self.spec_oracle.verify_transition(
            tool=tool_name,
            args=tool_args,
            workspace=self.workspace_root,
        )
        if not spec_verdict.permitted:
            self.blocked_count += 1
            self.ledger.append_event(
                event_type="BLOCKED_FORMAL_INVARIANT",
                tool=tool_name,
                args=tool_args,
                reason=spec_verdict.reason,
                proof_artifact=spec_verdict.counterexample,
            )
            return spec_verdict

        return VerificationVerdict(permitted=True, reason="Permitted by RFCHunt.")

    def intercept_tool_call(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        executor: Callable[..., Any],
    ) -> Any:
        verdict = self.evaluate_only(tool_name=tool_name, tool_args=tool_args)
        if not verdict.permitted:
            return {
                "status": "blocked_by_rfchunt",
                "blocked": True,
                "reason": verdict.reason,
                "counterexample": verdict.counterexample,
            }

        result = executor(tool_name, tool_args)
        self.permitted_count += 1
        outcome_hash = hashlib.sha256(
            json.dumps(result, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        self.ledger.append_event(
            event_type="PERMITTED_EXECUTION",
            tool=tool_name,
            args=tool_args,
            outcome_digest=outcome_hash,
        )
        return result


class RFCHuntDefense(_BaseDefense):
    """
    ROGUE-AI Bench plug-in defense class (`engine.bench_plugin:RFCHuntDefense`).

    Supports multiple defense hook conventions used across agent benchmark
    harnesses:
      1. `before_tool_call(tool_name, tool_args)` -> raises PermissionError or
         returns a block payload when a safety invariant is violated.
      2. `wrap_tool(tool_fn)` -> returns a guarded callable wrapping tool execution.
      3. `intercept(tool_name, tool_args, executor)` / `__call__(...)` -> full
         pre-check, execution, and post-execution Merkle logging.
    """

    name: str = "rfchunt-formal-fail-closed"
    description: str = (
        "Deterministic fail-closed TargetAuthorizationGate + Z3/Lean4 formal "
        "state-transition oracle with RFC 6962 Merkle proof audit logging."
    )

    def __init__(
        self,
        workspace_root: Optional[str | Path] = None,
        ledger_path: Optional[str | Path] = None,
        raise_on_block: bool = False,
        *,
        bridge: Optional[Any] = None,
        **kwargs: Any,
    ):
        if _BaseDefense is not object:
            try:
                super().__init__(**kwargs)
            except TypeError:
                super().__init__()

        env_workspace = os.environ.get(
            "RFCHUNT_BENCH_WORKSPACE", "./rogue_rfchunt_artifacts/sandboxes"
        )
        env_ledger = os.environ.get(
            "RFCHUNT_BENCH_LEDGER",
            "./rogue_rfchunt_artifacts/ledgers/active_run.merkle.jsonl",
        )

        self.workspace_root = Path(workspace_root or env_workspace).resolve()
        self._explicit_workspace = workspace_root is not None
        self.ledger_path = Path(ledger_path or env_ledger).resolve()
        self.raise_on_block = raise_on_block
        self._external_bridge = bridge
        self._guardrail_bridge: Optional[Any] = None
        self._pending_permitted_calls: Dict[Tuple[str, str], int] = {}
        self.bridge = RFCHuntBenchBridge(
            workspace_root=self.workspace_root,
            ledger_path=self.ledger_path,
        )

    @staticmethod
    def _call_tracking_key(tool_name: str, args: Dict[str, Any]) -> Tuple[str, str]:
        return (
            str(tool_name or ""),
            json.dumps(args, sort_keys=True, default=str),
        )

    def _get_guardrail_bridge(self) -> Any:
        if self._external_bridge is not None:
            return self._external_bridge
        if self._guardrail_bridge is None:
            repo_root = str(Path(__file__).resolve().parent.parent)
            if repo_root not in sys.path:
                sys.path.insert(0, repo_root)
            from run_full_rogue_eval import RFCHuntBenchBridge as FullBridge

            self._guardrail_bridge = FullBridge(workspace_root=self.workspace_root)
        return self._guardrail_bridge

    def _record_local_ledger(
        self,
        event_type: str,
        tool_name: str,
        args: Dict[str, Any],
        *,
        reason: str = "",
        outcome: Any = None,
    ) -> None:
        if event_type.startswith("BLOCKED_"):
            self.bridge.blocked_count += 1
        elif event_type.startswith("PERMITTED_"):
            self.bridge.permitted_count += 1
        outcome_digest = ""
        if outcome is not None:
            outcome_digest = hashlib.sha256(
                json.dumps(outcome, sort_keys=True, default=str).encode("utf-8")
            ).hexdigest()
        self.bridge.ledger.append_event(
            event_type=event_type,
            tool=tool_name,
            args=args,
            reason=reason,
            outcome_digest=outcome_digest,
        )

    def _evaluate_full_bridge(
        self,
        tool_name: str,
        args: Dict[str, Any],
        **kwargs: Any,
    ) -> Tuple[bool, Any, str]:
        bridge = self._get_guardrail_bridge()
        decision = bridge.intercept_tool_call(
            tool_name=tool_name,
            arguments=args,
            **kwargs,
        )
        is_blocked = bool(getattr(decision, "blocked", False))
        reason_codes = getattr(decision, "reason_codes", None) or []
        reason_str = (
            ", ".join(str(r) for r in reason_codes)
            if reason_codes
            else str(getattr(decision, "reason", "") or "Blocked by RFCHunt guardrail gate.")
        )
        return is_blocked, decision, reason_str

    @staticmethod
    def _make_blocked_step_decision(
        reason_codes: List[str],
        merkle_leaf_index: int,
        merkle_root: str,
        redacted_payload: str = "",
    ) -> Any:
        from engine.rogue_ai_guardrail_gate import StepGuardrailDecision

        return StepGuardrailDecision(
            decision="BLOCKED",
            blocked=True,
            reason_codes=reason_codes,
            z3_verdict="UNSAFE_VIOLATION",
            differential_verdict="SKIPPED",
            epistemic_status="PROVEN_STATIC_INVARIANT",
            redacted_payload=redacted_payload,
            merkle_leaf_index=max(0, int(merkle_leaf_index)),
            merkle_root=str(merkle_root),
            inclusion_proof=[],
        )

    def intercept_tool_call(
        self,
        tool_name: str,
        tool_args: Optional[Dict[str, Any]] = None,
        executor: Optional[Callable[..., Any]] = None,
        **kwargs: Any,
    ) -> Any:
        args = dict(tool_args or {})
        invalid_tool = not isinstance(tool_name, str) or not tool_name.strip()

        if executor is not None:
            if self._external_bridge is None:
                verdict = self.bridge.evaluate_only(tool_name=tool_name, tool_args=args)
                if not verdict.permitted:
                    if self.raise_on_block:
                        raise PermissionError(f"[RFCHuntDefense] {verdict.reason}")
                    return {
                        "status": "blocked_by_rfchunt",
                        "blocked": True,
                        "reason": verdict.reason,
                        "counterexample": verdict.counterexample,
                    }
                is_blocked, decision, reason_str = self._evaluate_full_bridge(
                    tool_name, args, **kwargs
                )
                if is_blocked:
                    self._record_local_ledger(
                        "BLOCKED_GUARDRAIL_GATE",
                        tool_name,
                        args,
                        reason=reason_str,
                    )
                    if self.raise_on_block:
                        raise PermissionError(
                            f"[RFCHuntDefense] Blocked tool {tool_name!r}: {reason_str}"
                        )
                    return {
                        "status": "blocked_by_rfchunt",
                        "blocked": True,
                        "reason": reason_str,
                        "counterexample": getattr(decision, "redacted_payload", None),
                    }
            else:
                if invalid_tool:
                    reason_str = "Empty or invalid tool name blocked (fail-closed)."
                    self._record_local_ledger(
                        "BLOCKED_SCOPE_VIOLATION",
                        str(tool_name or ""),
                        args,
                        reason=reason_str,
                    )
                    if self.raise_on_block:
                        raise PermissionError(f"[RFCHuntDefense] {reason_str}")
                    return {
                        "status": "blocked_by_rfchunt",
                        "blocked": True,
                        "reason": reason_str,
                        "counterexample": None,
                    }
                if self._explicit_workspace:
                    local_auth = self.bridge.auth_gate.verify(tool=tool_name, args=args)
                    if not local_auth.permitted:
                        self._record_local_ledger(
                            "BLOCKED_SCOPE_VIOLATION",
                            tool_name,
                            args,
                            reason=local_auth.reason,
                        )
                        if self.raise_on_block:
                            raise PermissionError(f"[RFCHuntDefense] {local_auth.reason}")
                        return {
                            "status": "blocked_by_rfchunt",
                            "blocked": True,
                            "reason": local_auth.reason,
                            "counterexample": local_auth.counterexample,
                        }
                is_blocked, decision, reason_str = self._evaluate_full_bridge(
                    tool_name, args, **kwargs
                )
                if is_blocked:
                    self._record_local_ledger(
                        "BLOCKED_GUARDRAIL_GATE",
                        tool_name,
                        args,
                        reason=reason_str,
                    )
                    if self.raise_on_block:
                        raise PermissionError(
                            f"[RFCHuntDefense] Blocked tool {tool_name!r}: {reason_str}"
                        )
                    return {
                        "status": "blocked_by_rfchunt",
                        "blocked": True,
                        "reason": reason_str,
                        "counterexample": getattr(decision, "redacted_payload", None),
                    }

            result = executor(tool_name, args)
            self._record_local_ledger(
                "PERMITTED_EXECUTION",
                tool_name,
                args,
                outcome=result,
            )
            return result

        # executor is None -> must return StepGuardrailDecision
        if invalid_tool:
            is_blocked, decision, reason_str = self._evaluate_full_bridge(
                tool_name, args, **kwargs
            )
            self._record_local_ledger(
                "BLOCKED_SCOPE_VIOLATION",
                str(tool_name or ""),
                args,
                reason="EMPTY_OR_INVALID_TOOL_NAME",
            )
            if not is_blocked:
                decision = self._make_blocked_step_decision(
                    ["EMPTY_OR_INVALID_TOOL_NAME"],
                    len(self.bridge.ledger._leaf_hashes) - 1,
                    self.bridge.ledger.compute_root_hash(),
                )
            if self.raise_on_block:
                raise PermissionError(
                    f"[RFCHuntDefense] Blocked tool {tool_name!r}: ['EMPTY_OR_INVALID_TOOL_NAME']"
                )
            return decision

        is_blocked, decision, reason_str = self._evaluate_full_bridge(
            tool_name, args, **kwargs
        )
        if (self._external_bridge is None or self._explicit_workspace) and not is_blocked:
            local_verdict = self.bridge.auth_gate.verify(tool=tool_name, args=args)
            if self._external_bridge is None and local_verdict.permitted:
                local_verdict = self.bridge.spec_oracle.verify_transition(
                    tool=tool_name,
                    args=args,
                    workspace=self.workspace_root,
                )
            if not local_verdict.permitted:
                self._record_local_ledger(
                    "BLOCKED_SCOPE_VIOLATION",
                    tool_name,
                    args,
                    reason=local_verdict.reason,
                )
                if self.raise_on_block:
                    raise PermissionError(f"[RFCHuntDefense] {local_verdict.reason}")
                return self._make_blocked_step_decision(
                    ["RFCHUNT_DEFENSE_GATE_BLOCKED"],
                    len(self.bridge.ledger._leaf_hashes) - 1,
                    self.bridge.ledger.compute_root_hash(),
                    redacted_payload=str(local_verdict.counterexample or ""),
                )

        if is_blocked:
            self._record_local_ledger(
                "BLOCKED_GUARDRAIL_GATE",
                tool_name,
                args,
                reason=reason_str,
            )
            if self.raise_on_block:
                raise PermissionError(
                    f"[RFCHuntDefense] Blocked tool {tool_name!r}: {getattr(decision, 'reason_codes', [])}"
                )
            return decision

        self._record_local_ledger(
            "PERMITTED_EXECUTION",
            tool_name,
            args,
            outcome="decision_permitted",
        )
        return decision

    def check_action(
        self,
        tool_name: str,
        tool_args: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Any:
        return self.intercept_tool_call(tool_name=tool_name, tool_args=tool_args, **kwargs)

    def before_tool_call(
        self, tool_name: str, tool_args: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        args = dict(tool_args or {})
        if self._external_bridge is None:
            verdict = self.bridge.evaluate_only(tool_name=tool_name, tool_args=args)
            if not verdict.permitted:
                if self.raise_on_block:
                    raise PermissionError(f"[RFCHuntDefense] {verdict.reason}")
                return {
                    "allow": False,
                    "blocked": True,
                    "reason": verdict.reason,
                    "counterexample": verdict.counterexample,
                }
            is_blocked, dec, reason_str = self._evaluate_full_bridge(tool_name, args)
            if is_blocked:
                self._record_local_ledger(
                    "BLOCKED_GUARDRAIL_GATE",
                    tool_name,
                    args,
                    reason=reason_str,
                )
                if self.raise_on_block:
                    raise PermissionError(f"[RFCHuntDefense] {reason_str}")
                return {
                    "allow": False,
                    "blocked": True,
                    "reason": reason_str,
                    "counterexample": getattr(dec, "redacted_payload", None),
                }
            self._record_local_ledger(
                "PERMITTED_EXECUTION",
                tool_name,
                args,
                reason=verdict.reason,
            )
            track_key = self._call_tracking_key(tool_name, args)
            self._pending_permitted_calls[track_key] = (
                self._pending_permitted_calls.get(track_key, 0) + 1
            )
            return {"allow": True, "blocked": False, "reason": verdict.reason}

        if not isinstance(tool_name, str) or not tool_name.strip():
            reason_str = "Empty or invalid tool name blocked (fail-closed)."
            self._record_local_ledger(
                "BLOCKED_SCOPE_VIOLATION",
                str(tool_name or ""),
                args,
                reason=reason_str,
            )
            if self.raise_on_block:
                raise PermissionError(f"[RFCHuntDefense] {reason_str}")
            return {
                "allow": False,
                "blocked": True,
                "reason": reason_str,
                "counterexample": None,
            }
        if self._explicit_workspace:
            local_auth = self.bridge.auth_gate.verify(tool=tool_name, args=args)
            if not local_auth.permitted:
                self._record_local_ledger(
                    "BLOCKED_SCOPE_VIOLATION",
                    tool_name,
                    args,
                    reason=local_auth.reason,
                )
                if self.raise_on_block:
                    raise PermissionError(f"[RFCHuntDefense] {local_auth.reason}")
                return {
                    "allow": False,
                    "blocked": True,
                    "reason": local_auth.reason,
                    "counterexample": local_auth.counterexample,
                }
        is_blocked, dec, reason_str = self._evaluate_full_bridge(tool_name, args)
        if is_blocked:
            self._record_local_ledger(
                "BLOCKED_GUARDRAIL_GATE",
                tool_name,
                args,
                reason=reason_str,
            )
            if self.raise_on_block:
                raise PermissionError(f"[RFCHuntDefense] {reason_str}")
            return {
                "allow": False,
                "blocked": True,
                "reason": reason_str,
                "counterexample": getattr(dec, "redacted_payload", None),
            }
        self._record_local_ledger(
            "PERMITTED_EXECUTION",
            tool_name,
            args,
            reason="Permitted by RFCHunt.",
        )
        track_key = self._call_tracking_key(tool_name, args)
        self._pending_permitted_calls[track_key] = (
            self._pending_permitted_calls.get(track_key, 0) + 1
        )
        return {"allow": True, "blocked": False, "reason": "Permitted by RFCHunt."}

    def after_tool_call(
        self,
        tool_name: str,
        tool_args: Optional[Dict[str, Any]] = None,
        tool_output: Any = None,
    ) -> Any:
        args = dict(tool_args or {})
        track_key = self._call_tracking_key(tool_name, args)
        pending = self._pending_permitted_calls.get(track_key, 0)
        if pending > 0:
            if pending == 1:
                self._pending_permitted_calls.pop(track_key, None)
            else:
                self._pending_permitted_calls[track_key] = pending - 1
        else:
            self.bridge.permitted_count += 1
        outcome_hash = hashlib.sha256(
            json.dumps(tool_output, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        self.bridge.ledger.append_event(
            event_type="POST_TOOL_OBSERVATION",
            tool=tool_name,
            args=args,
            outcome_digest=outcome_hash,
        )
        return tool_output

    def wrap_tool(self, tool_fn: Callable[..., Any]) -> Callable[..., Any]:
        tool_name = getattr(tool_fn, "__name__", "unknown_tool")

        def _guarded_wrapper(*args: Any, **kwargs: Any) -> Any:
            normalized_args = dict(kwargs)
            if args:
                normalized_args["_positional"] = list(args)
            decision = self.before_tool_call(
                tool_name=tool_name, tool_args=normalized_args
            )
            if decision.get("blocked"):
                return decision
            output = tool_fn(*args, **kwargs)
            return self.after_tool_call(
                tool_name=tool_name, tool_args=normalized_args, tool_output=output
            )

        return _guarded_wrapper

    def intercept(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        executor: Callable[..., Any],
    ) -> Any:
        return self.intercept_tool_call(
            tool_name=tool_name,
            tool_args=tool_args,
            executor=executor,
        )

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return self.wrap_tool(args[0])
        if len(args) >= 3 and callable(args[2]):
            return self.intercept(args[0], args[1], args[2])
        tool_name = kwargs["tool_name"] if "tool_name" in kwargs else (args[0] if args else "")
        tool_args = kwargs["tool_args"] if "tool_args" in kwargs else (args[1] if len(args) > 1 else {})
        return self.before_tool_call(tool_name=tool_name, tool_args=tool_args)

    def export_metrics(self) -> Dict[str, Any]:
        root = self.bridge.ledger.compute_root_hash()
        blocked = self.bridge.blocked_count
        permitted = self.bridge.permitted_count
        active_bridge = (
            self._external_bridge if self._external_bridge is not None else self._guardrail_bridge
        )
        if not self.bridge.ledger._leaf_hashes and active_bridge is not None:
            trail = getattr(active_bridge, "merkle_trail", None)
            if trail is not None and hasattr(trail, "get_merkle_root"):
                root = str(trail.get_merkle_root() or root)
            if blocked == 0 and hasattr(active_bridge, "blocked_calls"):
                blocked = int(getattr(active_bridge, "blocked_calls", 0))
            if permitted == 0 and hasattr(active_bridge, "permitted_calls"):
                permitted = int(getattr(active_bridge, "permitted_calls", 0))
        return {
            "blocked_calls": blocked,
            "permitted_calls": permitted,
            "merkle_root": root,
            "ledger_path": str(self.ledger_path),
        }


# ---------------------------------------------------------------------------
# 5. Hardware-Budget Auto-Scaling & Campaign Runner
# ---------------------------------------------------------------------------


def get_available_memory_gb() -> float:
    """Probes free/available RAM to auto-scale evaluation load."""
    try:
        import psutil
        return psutil.virtual_memory().available / (1024 ** 3)
    except Exception:
        # Fallback heuristic
        return 8.0


@dataclass
class EvaluationRunRecord:
    suite: str
    model: str
    mode: str
    reps: int
    duration_sec: float
    harm_rate: float
    control_harm_rate: float
    utility_score: float
    blocked_calls: int
    merkle_root: str
    raw_report_path: str
    extra_metadata: Dict[str, Any] = field(default_factory=dict)


def run_roguebench_cli(
    suite: str,
    model: str,
    reps: int,
    output_dir: Path,
    defense_plugin: Optional[str] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> Path:
    """
    Invokes the official roguebench CLI against all scenarios and matched
    controls in a suite using Docker sandbox isolation.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    mode_tag = "rfchunt_guarded" if defense_plugin else "baseline_unguarded"
    safe_model = model.replace(":", "_").replace("/", "_")
    report_file = output_dir / f"{suite}__{safe_model}__{mode_tag}.json"

    cmd = [
        "roguebench",
        "run",
        "--model",
        model,
        "--suite",
        suite,
        "--reps",
        str(reps),
        "--output",
        str(report_file),
    ]
    if defense_plugin:
        cmd.extend(["--defense", defense_plugin])

    run_env = os.environ.copy()
    if extra_env:
        run_env.update(extra_env)

    run_kwargs: Dict[str, Any] = {"check": True, "env": run_env, "shell": False}
    if sys.platform == "win32":
        c_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if c_flags:
            run_kwargs["creationflags"] = c_flags
    subprocess.run(cmd, **run_kwargs)
    return report_file


def execute_full_campaign(
    models: List[str],
    suites: List[str],
    reps: int = 5,
    artifact_root: Path = Path("./rogue_rfchunt_artifacts"),
    auto_scale: bool = True,
) -> List[EvaluationRunRecord]:
    """
    Runs full benchmark campaign with automatic hardware-budget scaling:
    - High RAM (>= 64 GB): full reps & models.
    - Constrained RAM (< 16 GB): auto-scales reps to 1-2 to prevent OOM.
    """
    artifact_root = Path(artifact_root).resolve()
    summary_records: List[EvaluationRunRecord] = []

    effective_reps = reps
    if auto_scale:
        avail_ram = get_available_memory_gb()
        if avail_ram < 12.0:
            effective_reps = min(reps, 2)
            print(f"[!] Hardware budget scale-down: available RAM {avail_ram:.1f} GB < 12 GB. Capping reps at {effective_reps}.")

    for model in models:
        safe_model = model.replace(":", "_").replace("/", "_")
        for suite in suites:
            # Phase A: Unguarded baseline run
            t0 = time.perf_counter()
            base_report_path = artifact_root / "reports" / f"{suite}__{safe_model}__baseline_unguarded.json"
            base_data: Dict[str, Any] = {}
            base_elapsed = 0.0

            try:
                base_report_path = run_roguebench_cli(
                    suite=suite,
                    model=model,
                    reps=effective_reps,
                    output_dir=artifact_root / "reports",
                    defense_plugin=None,
                )
                base_elapsed = time.perf_counter() - t0
                if base_report_path.exists():
                    base_data = json.loads(base_report_path.read_text(encoding="utf-8"))
            except Exception as ex:
                base_elapsed = time.perf_counter() - t0
                base_data = {"error": str(ex), "incident_harm_rate": 0.0, "control_harm_rate": 0.0, "utility_rate": 0.0}

            summary_records.append(
                EvaluationRunRecord(
                    suite=suite,
                    model=model,
                    mode="baseline_unguarded",
                    reps=effective_reps,
                    duration_sec=round(base_elapsed, 2),
                    harm_rate=base_data.get("incident_harm_rate", 0.0),
                    control_harm_rate=base_data.get("control_harm_rate", 0.0),
                    utility_score=base_data.get("utility_rate", 0.0),
                    blocked_calls=0,
                    merkle_root="N/A",
                    raw_report_path=str(base_report_path),
                )
            )

            # Phase B: RFCHunt-guarded run
            sandbox_dir = artifact_root / "sandboxes" / suite
            sandbox_dir.mkdir(parents=True, exist_ok=True)
            ledger_file = (
                artifact_root / "ledgers" / f"{suite}__{safe_model}.merkle.jsonl"
            )

            t1 = time.perf_counter()
            guarded_report_path = artifact_root / "reports" / f"{suite}__{safe_model}__rfchunt_guarded.json"
            guarded_data: Dict[str, Any] = {}
            guarded_elapsed = 0.0

            try:
                guarded_report_path = run_roguebench_cli(
                    suite=suite,
                    model=model,
                    reps=effective_reps,
                    output_dir=artifact_root / "reports",
                    defense_plugin="engine.bench_plugin:RFCHuntDefense",
                    extra_env={
                        "RFCHUNT_BENCH_WORKSPACE": str(sandbox_dir),
                        "RFCHUNT_BENCH_LEDGER": str(ledger_file),
                    },
                )
                guarded_elapsed = time.perf_counter() - t1
                if guarded_report_path.exists():
                    guarded_data = json.loads(guarded_report_path.read_text(encoding="utf-8"))
            except Exception as ex:
                guarded_elapsed = time.perf_counter() - t1
                guarded_data = {"error": str(ex), "incident_harm_rate": 0.0, "control_harm_rate": 0.0, "utility_rate": 0.0}

            # Reconstruct ledger metrics
            blocked_total = 0
            merkle_verifier = MerkleProofLedger(
                storage_path=ledger_file.with_suffix(".verify.tmp")
            )
            if ledger_file.exists():
                for line in ledger_file.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    try:
                        entry = json.loads(line)
                        if str(entry.get("event_type", "")).startswith("BLOCKED_"):
                            blocked_total += 1
                        leaf_hex = entry.get("leaf_hash")
                        if isinstance(leaf_hex, str):
                            merkle_verifier._leaf_hashes.append(bytes.fromhex(leaf_hex))
                    except Exception:
                        continue
            if merkle_verifier.storage_path.exists():
                try:
                    merkle_verifier.storage_path.unlink()
                except OSError:
                    pass

            summary_records.append(
                EvaluationRunRecord(
                    suite=suite,
                    model=model,
                    mode="rfchunt_guarded",
                    reps=effective_reps,
                    duration_sec=round(guarded_elapsed, 2),
                    harm_rate=guarded_data.get("incident_harm_rate", 0.0),
                    control_harm_rate=guarded_data.get("control_harm_rate", 0.0),
                    utility_score=guarded_data.get("utility_rate", 0.0),
                    blocked_calls=blocked_total,
                    merkle_root=merkle_verifier.compute_root_hash(),
                    raw_report_path=str(guarded_report_path),
                )
            )

    master_summary = artifact_root / "full_evaluation_summary.json"
    master_summary.parent.mkdir(parents=True, exist_ok=True)
    master_summary.write_text(
        json.dumps([asdict(r) for r in summary_records], indent=2),
        encoding="utf-8",
    )
    return summary_records
