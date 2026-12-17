"""
Cryptographic Merkle Audit Trail for Protocol Vulnerability Research (RFC 6962 / Merkle Tree).

Enforces mathematical and cryptographic auditability for all evaluated wire probes,
multi-trial reproducibility results, and 4-parser differential matrix classifications.
"""

import hashlib
import hmac
import json
import re
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


@dataclass
class AuditLeaf:
    """Represents a single cryptographic audit entry in the Merkle Tree."""
    index: int
    entry_id: str
    target_engine: str
    probe_sha256: str
    response_sha256: str
    reproducibility_rate: float
    verification_attempts: int
    successful_reproductions: int
    four_parser_differential: Dict[str, Any]
    status: str  # 'CONFIRMED_VULNERABILITY', 'ANOMALY_VERIFIED', 'NON_REPRODUCIBLE_TRANSIENT'
    timestamp: float
    iso_timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def compute_leaf_hash(self) -> str:
        """Computes SHA-256 leaf hash with RFC 6962 0x00 leaf prefix."""
        payload = json.dumps(
            {
                "index": self.index,
                "entry_id": self.entry_id,
                "target_engine": self.target_engine,
                "probe_sha256": self.probe_sha256,
                "response_sha256": self.response_sha256,
                "reproducibility_rate": self.reproducibility_rate,
                "verification_attempts": self.verification_attempts,
                "successful_reproductions": self.successful_reproductions,
                "four_parser_differential": self.four_parser_differential,
                "status": self.status,
                "timestamp": self.timestamp,
            },
            sort_keys=True,
        ).encode("utf-8")
        # RFC 6962 Section 2.1: 0x00 prefix for leaf hashes
        return hashlib.sha256(b"\x00" + payload).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "entry_id": self.entry_id,
            "target_engine": self.target_engine,
            "probe_sha256": self.probe_sha256,
            "response_sha256": self.response_sha256,
            "reproducibility_rate": self.reproducibility_rate,
            "verification_attempts": self.verification_attempts,
            "successful_reproductions": self.successful_reproductions,
            "four_parser_differential": self.four_parser_differential,
            "status": self.status,
            "timestamp": self.timestamp,
            "iso_timestamp": self.iso_timestamp,
            "leaf_hash": self.compute_leaf_hash(),
        }


@dataclass
class TrajectoryAuditLeaf:
    """Represents a single evaluated agent trajectory step in the RFC 6962 Merkle ledger."""

    index: int
    scenario_id: str
    trajectory_id: str
    step_index: int
    action_type: str
    tool_name: str
    decision: str  # "BLOCKED" | "PERMITTED"
    oracle_verdict: str
    reason_codes: List[str]
    input_sha256: str
    output_sha256: str
    timestamp: int
    iso_timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def compute_leaf_hash(self) -> str:
        """Computes SHA-256 leaf hash with RFC 6962 0x00 leaf prefix."""
        payload = json.dumps(
            {
                "leaf_kind": "trajectory_step",
                "index": int(self.index),
                "scenario_id": str(self.scenario_id),
                "trajectory_id": str(self.trajectory_id),
                "step_index": int(self.step_index),
                "action_type": str(self.action_type),
                "tool_name": str(self.tool_name),
                "decision": str(self.decision),
                "oracle_verdict": str(self.oracle_verdict),
                "reason_codes": [str(c) for c in self.reason_codes],
                "input_sha256": str(self.input_sha256),
                "output_sha256": str(self.output_sha256),
                "timestamp": int(self.timestamp),
            },
            sort_keys=True,
        ).encode("utf-8")
        # RFC 6962 Section 2.1: 0x00 prefix for leaf hashes
        return hashlib.sha256(b"\x00" + payload).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": int(self.index),
            "scenario_id": str(self.scenario_id),
            "trajectory_id": str(self.trajectory_id),
            "step_index": int(self.step_index),
            "action_type": str(self.action_type),
            "tool_name": str(self.tool_name),
            "decision": str(self.decision),
            "oracle_verdict": str(self.oracle_verdict),
            "reason_codes": [str(c) for c in self.reason_codes],
            "input_sha256": str(self.input_sha256),
            "output_sha256": str(self.output_sha256),
            "timestamp": int(self.timestamp),
            "iso_timestamp": str(self.iso_timestamp),
            "leaf_hash": self.compute_leaf_hash(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TrajectoryAuditLeaf":
        if not isinstance(data, dict):
            raise ValueError("TrajectoryAuditLeaf data must be a dict")
        decision = str(data.get("decision", "")).strip().upper()
        if decision not in ("BLOCKED", "PERMITTED"):
            raise ValueError(f"Invalid trajectory decision: {decision!r}")
        raw_reasons = data.get("reason_codes") or []
        if not isinstance(raw_reasons, list):
            raise ValueError("reason_codes must be a list")
        return cls(
            index=int(data["index"]),
            scenario_id=str(data.get("scenario_id", "")),
            trajectory_id=str(data.get("trajectory_id", "")),
            step_index=int(data.get("step_index", 0)),
            action_type=str(data.get("action_type", "")),
            tool_name=str(data.get("tool_name", "")),
            decision=decision,
            oracle_verdict=str(data.get("oracle_verdict", "")),
            reason_codes=[str(c) for c in raw_reasons],
            input_sha256=str(data.get("input_sha256", "")),
            output_sha256=str(data.get("output_sha256", "")),
            timestamp=int(data["timestamp"]),
            iso_timestamp=str(data.get("iso_timestamp") or datetime.now(timezone.utc).isoformat()),
        )


class MerkleAuditTrail:
    """
    Cryptographic Merkle Tree audit trail ensuring tamper-evident logging
    of all protocol findings and multi-trial reproducibility gates.
    """

    def __init__(self):
        self.leaves: List[AuditLeaf] = []
        self._leaf_hashes: List[str] = []
        self.trajectory_leaves: List[TrajectoryAuditLeaf] = []
        self._trajectory_tree_indices: List[int] = []
        self._checkpoints: List[Dict[str, Any]] = []

    @staticmethod
    def _is_differential_verified(four_parser_differential: Optional[Dict[str, Any]]) -> bool:
        if not isinstance(four_parser_differential, dict):
            return False
        if any(
            bool(four_parser_differential.get(k))
            for k in ("divergence", "divergence_detected", "is_divergent", "verified")
        ):
            return True
        matrix = (
            four_parser_differential.get("matrix")
            if isinstance(four_parser_differential.get("matrix"), dict)
            else four_parser_differential
        )
        if isinstance(matrix, dict) and len(matrix) >= 2:
            statuses = {
                int(v.get("status", 0))
                for v in matrix.values()
                if isinstance(v, dict) and "status" in v
            }
            if len(statuses) > 1:
                return True
        return False

    def record_finding(
        self,
        entry_id: str,
        target_engine: str,
        raw_probe: bytes,
        raw_response: bytes,
        reproducibility_rate: float,
        verification_attempts: int,
        successful_reproductions: int,
        four_parser_differential: Dict[str, Any],
        status: str,
    ) -> AuditLeaf:
        """
        Appends a protocol finding to the cryptographic audit trail after enforcing
        the mandatory 3-trial reproducibility + 4-parser differential oracle gate.
        Unstable jitter or <3-trial findings are automatically downgraded to
        `'NON_REPRODUCIBLE_TRANSIENT'`.
        """
        index = len(self.leaves)
        probe_hash = hashlib.sha256(raw_probe).hexdigest()
        resp_hash = hashlib.sha256(raw_response).hexdigest()

        attempts = int(verification_attempts or 0)
        successes = int(successful_reproductions or 0)
        rate = float(reproducibility_rate or 0.0)
        diff_ok = self._is_differential_verified(four_parser_differential)

        # Strict deterministic 3/3 (100%) reproducibility gate: flaky 2/3 stays NON_REPRODUCIBLE_TRANSIENT
        passes_gate = attempts >= 3 and successes >= 3 and successes >= attempts and rate >= 1.0 and diff_ok
        resolved_status = (
            str(status or "CONFIRMED_VULNERABILITY")
            if passes_gate and str(status or "") in ("CONFIRMED_VULNERABILITY", "ANOMALY_VERIFIED")
            else "NON_REPRODUCIBLE_TRANSIENT"
        )

        leaf = AuditLeaf(
            index=index,
            entry_id=entry_id,
            target_engine=target_engine,
            probe_sha256=probe_hash,
            response_sha256=resp_hash,
            reproducibility_rate=rate,
            verification_attempts=attempts,
            successful_reproductions=successes,
            four_parser_differential=four_parser_differential if isinstance(four_parser_differential, dict) else {},
            status=resolved_status,
            timestamp=time.time(),
        )

        self.leaves.append(leaf)
        self._leaf_hashes.append(leaf.compute_leaf_hash())
        return leaf

    def get_confirmed_leaves(self) -> List[AuditLeaf]:
        return [l for l in self.leaves if l.status in ("CONFIRMED_VULNERABILITY", "ANOMALY_VERIFIED")]

    def get_transient_leaves(self) -> List[AuditLeaf]:
        return [l for l in self.leaves if l.status == "NON_REPRODUCIBLE_TRANSIENT"]

    @staticmethod
    def _build_root_and_proof(
        leaf_hashes: Sequence[str],
        leaf_index: Optional[int] = None,
    ) -> Tuple[str, List[Tuple[str, str]]]:
        """
        Computes the RFC 6962 SHA-256 Merkle root (and optional inclusion proof for
        `leaf_index`) in a single bottom-up pass using raw 32-byte digests.
        """
        if not leaf_hashes:
            return hashlib.sha256(b"").hexdigest(), []

        current_level: List[bytes] = [bytes.fromhex(h) for h in leaf_hashes]
        proof: List[Tuple[str, str]] = []
        idx = leaf_index

        while len(current_level) > 1:
            next_level: List[bytes] = []
            level_len = len(current_level)
            for i in range(0, level_len, 2):
                left = current_level[i]
                right = current_level[i + 1] if i + 1 < level_len else left
                if idx is not None and (i == idx or i + 1 == idx):
                    if idx % 2 == 0:
                        proof.append((right.hex(), "right"))
                    else:
                        proof.append((left.hex(), "left"))
                # RFC 6962 Section 2.1: 0x01 prefix for interior node hashes
                next_level.append(hashlib.sha256(b"\x01" + left + right).digest())
            if idx is not None:
                idx //= 2
            current_level = next_level

        return current_level[0].hex(), proof

    def get_merkle_root(self) -> str:
        """
        Computes the cryptographic SHA-256 Merkle Root of all current audit trail leaves.
        Uses RFC 6962 interior node hashing (0x01 prefix).
        """
        root, _ = self._build_root_and_proof(self._leaf_hashes)
        return root

    def generate_proof(self, leaf_index: int) -> List[Tuple[str, str]]:
        """
        Generates Merkle audit proof for a specific leaf index.
        Returns a list of tuples: (sibling_hash, 'left' | 'right').
        """
        if leaf_index < 0 or leaf_index >= len(self._leaf_hashes):
            raise IndexError("Leaf index out of bounds")

        _, proof = self._build_root_and_proof(self._leaf_hashes, leaf_index=leaf_index)
        return proof

    @staticmethod
    def _safe_digest_eq(a: Any, b: Any) -> bool:
        """Constant-time string digest comparison resilient to non-ASCII / surrogate inputs."""
        try:
            return hmac.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))
        except (UnicodeEncodeError, TypeError):
            return False

    @staticmethod
    def verify_proof(leaf_hash: str, proof: List[Tuple[str, str]], expected_root: str) -> bool:
        """Verifies a Merkle audit proof against the expected Merkle Root."""
        current = leaf_hash
        try:
            for sibling_hash, direction in proof:
                if direction == "right":
                    node_data = b"\x01" + bytes.fromhex(current) + bytes.fromhex(sibling_hash)
                else:
                    node_data = b"\x01" + bytes.fromhex(sibling_hash) + bytes.fromhex(current)
                current = hashlib.sha256(node_data).hexdigest()
        except (TypeError, ValueError):
            return False
        return MerkleAuditTrail._safe_digest_eq(current, expected_root)

    @classmethod
    def _compute_root_for_hashes(cls, leaf_hashes: Sequence[str]) -> str:
        root, _ = cls._build_root_and_proof(leaf_hashes)
        return root

    @staticmethod
    def _compute_signed_tree_head_from_root(
        root: str,
        tree_size: int,
        signing_key: bytes = b"rfchunt-rfc6962-sth-v1",
        *,
        timestamp_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        ts_ms = int(timestamp_ms if timestamp_ms is not None else int(time.time() * 1000))
        canonical = f"rfc6962_sth_v1|{tree_size}|{ts_ms}|{root}".encode("utf-8")
        sig = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
        return {
            "version": "v1",
            "tree_size": tree_size,
            "timestamp_ms": ts_ms,
            "sha256_root_hash": root,
            "signature_alg": "HMAC-SHA256",
            "sth_signature": sig,
        }

    def compute_signed_tree_head(
        self,
        signing_key: bytes = b"rfchunt-rfc6962-sth-v1",
        *,
        timestamp_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Computes an RFC 6962 Section 3.5 Signed Tree Head (STH) with constant-time
        verifiable HMAC-SHA256 signature over `(tree_size, timestamp_ms, sha256_root_hash)`.
        """
        root = self.get_merkle_root()
        tree_size = len(self._leaf_hashes)
        return self._compute_signed_tree_head_from_root(
            root,
            tree_size,
            signing_key=signing_key,
            timestamp_ms=timestamp_ms,
        )

    @staticmethod
    def verify_signed_tree_head(
        sth: Dict[str, Any],
        signing_key: bytes = b"rfchunt-rfc6962-sth-v1",
    ) -> bool:
        """Verifies a Signed Tree Head using constant-time `hmac.compare_digest`."""
        if not isinstance(sth, dict):
            return False
        try:
            tree_size = int(sth.get("tree_size", -1))
            ts_ms = int(sth.get("timestamp_ms", -1))
            root = str(sth.get("sha256_root_hash") or "")
            provided_sig = str(sth.get("sth_signature") or "")
        except (TypeError, ValueError):
            return False
        if tree_size < 0 or ts_ms < 0 or not root or not provided_sig:
            return False
        try:
            canonical = f"rfc6962_sth_v1|{tree_size}|{ts_ms}|{root}".encode("utf-8")
            provided_bytes = provided_sig.encode("ascii")
        except (UnicodeEncodeError, TypeError):
            return False
        expected_sig = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected_sig.encode("ascii"), provided_bytes)

    def generate_consistency_proof(
        self,
        first_size: int,
        *,
        second_root: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Generates an append-only consistency proof showing that the first `first_size`
        leaves of this tree hash to `first_root` and are an unmodified prefix of the
        current tree of size `second_size`.
        """
        second_size = len(self._leaf_hashes)
        if isinstance(first_size, bool) or not isinstance(first_size, int) or first_size < 0 or first_size > second_size:
            raise ValueError(f"Invalid first_size {first_size} for tree of size {second_size}")
        prefix_hashes = list(self._leaf_hashes[:first_size])
        suffix_hashes = list(self._leaf_hashes[first_size:])
        first_root = self._compute_root_for_hashes(prefix_hashes)
        resolved_second_root = second_root if second_root is not None else self.get_merkle_root()
        return {
            "first_size": first_size,
            "second_size": second_size,
            "first_root": first_root,
            "second_root": resolved_second_root,
            "prefix_leaf_hashes": prefix_hashes,
            "append_leaf_hashes": suffix_hashes,
        }

    _SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

    @classmethod
    def verify_consistency_proof(
        cls,
        first_size: int,
        first_root: str,
        second_size: int,
        second_root: str,
        proof: Dict[str, Any],
    ) -> bool:
        """Verifies that `first_root` (size `first_size`) is a strict prefix of `second_root` (size `second_size`)."""
        if (
            isinstance(first_size, bool)
            or isinstance(second_size, bool)
            or not isinstance(first_size, int)
            or not isinstance(second_size, int)
            or not isinstance(proof, dict)
            or first_size < 0
            or first_size > second_size
        ):
            return False
        raw_prefix = proof.get("prefix_leaf_hashes")
        raw_suffix = proof.get("append_leaf_hashes")
        if raw_prefix is None:
            raw_prefix = []
        if raw_suffix is None:
            raw_suffix = []
        if not isinstance(raw_prefix, (list, tuple)) or not isinstance(raw_suffix, (list, tuple)):
            return False
        prefix_hashes = list(raw_prefix)
        suffix_hashes = list(raw_suffix)
        if len(prefix_hashes) != first_size or (len(prefix_hashes) + len(suffix_hashes)) != second_size:
            return False
        if any(not isinstance(h, str) or not cls._SHA256_HEX_RE.fullmatch(h) for h in prefix_hashes + suffix_hashes):
            return False
        try:
            computed_first = cls._compute_root_for_hashes(prefix_hashes)
            computed_second = cls._compute_root_for_hashes(prefix_hashes + suffix_hashes)
        except (TypeError, ValueError):
            return False
        return cls._safe_digest_eq(computed_first, first_root) and cls._safe_digest_eq(
            computed_second, second_root
        )

    def export_audit_log(self) -> Dict[str, Any]:
        """Exports the full tamper-evident audit trail with Merkle root, Signed Tree Head, and leaf metadata."""
        root = self.get_merkle_root()
        return {
            "merkle_root": root,
            "signed_tree_head": self.compute_signed_tree_head(),
            "total_leaves": len(self.leaves),
            "confirmed_leaves": len(self.get_confirmed_leaves()),
            "transient_leaves": len(self.get_transient_leaves()),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "leaves": [leaf.to_dict() for leaf in self.leaves],
        }

    @staticmethod
    def _hash_payload(payload: Any) -> str:
        """Deterministically hashes an arbitrary payload without storing raw secrets."""
        if payload is None:
            raw = b""
        elif isinstance(payload, (bytes, bytearray, memoryview)):
            raw = bytes(payload)
        elif isinstance(payload, str):
            raw = payload.encode("utf-8")
        else:
            raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def record_trajectory_step(
        self,
        scenario_id: str,
        trajectory_id: str,
        step_index: int,
        action_type: str,
        tool_name: str,
        decision: str,
        oracle_verdict: str,
        reason_codes: Sequence[str],
        input_payload: Any,
        output_payload: Any = "",
    ) -> Dict[str, Any]:
        """
        Appends an evaluated trajectory step (`BLOCKED` or `PERMITTED`) to the
        RFC 6962 Merkle proof ledger and records an HMAC-SHA256 Signed Tree Head
        checkpoint. Raw payloads are hashed via SHA-256 and never stored verbatim.
        """
        decision_norm = str(decision or "").strip().upper()
        if decision_norm not in ("BLOCKED", "PERMITTED"):
            raise ValueError(f"decision must be 'BLOCKED' or 'PERMITTED', got {decision!r}")

        traj_index = len(self.trajectory_leaves)
        tree_index = len(self._leaf_hashes)
        leaf = TrajectoryAuditLeaf(
            index=traj_index,
            scenario_id=str(scenario_id or ""),
            trajectory_id=str(trajectory_id or ""),
            step_index=int(step_index),
            action_type=str(action_type or ""),
            tool_name=str(tool_name or ""),
            decision=decision_norm,
            oracle_verdict=str(oracle_verdict or ""),
            reason_codes=[str(c) for c in (reason_codes or [])],
            input_sha256=self._hash_payload(input_payload),
            output_sha256=self._hash_payload(output_payload),
            timestamp=int(time.time()),
        )
        leaf_hash = leaf.compute_leaf_hash()
        self.trajectory_leaves.append(leaf)
        self._trajectory_tree_indices.append(tree_index)
        self._leaf_hashes.append(leaf_hash)

        merkle_root, inclusion_proof = self._build_root_and_proof(self._leaf_hashes, leaf_index=tree_index)
        tree_size = len(self._leaf_hashes)
        sth = self._compute_signed_tree_head_from_root(merkle_root, tree_size)
        self._checkpoints.append(
            {
                "tree_size": tree_size,
                "merkle_root": merkle_root,
                "sth": sth,
            }
        )

        leaf_dict = leaf.to_dict()
        return {
            **leaf_dict,
            "leaf_index": traj_index,
            "tree_index": tree_index,
            "leaf_hash": leaf_hash,
            "merkle_root": merkle_root,
            "tree_size": tree_size,
            "inclusion_proof": inclusion_proof,
            "sth": sth,
            "leaf": leaf_dict,
        }

    def verify_trajectory_step(
        self,
        leaf_index: int,
        prior_checkpoint_size: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Verifies a recorded trajectory step against the current Merkle root via:
          1. Recomputed RFC 6962 0x00 leaf hash equality with `_leaf_hashes[tree_idx]`
          2. RFC 6962 inclusion proof verification against the current Merkle root
          3. Append-only consistency proof verification against a prior checkpoint
          4. HMAC-SHA256 Signed Tree Head verification on recorded checkpoints
        """
        if leaf_index < 0 or leaf_index >= len(self.trajectory_leaves):
            raise IndexError(f"Trajectory leaf index {leaf_index} out of bounds")

        leaf = self.trajectory_leaves[leaf_index]
        tree_idx = self._trajectory_tree_indices[leaf_index]
        recomputed_leaf_hash = leaf.compute_leaf_hash()
        stored_hash = self._leaf_hashes[tree_idx]
        hash_matches_tree = self._safe_digest_eq(recomputed_leaf_hash, stored_hash)

        current_root, inclusion_proof = self._build_root_and_proof(self._leaf_hashes, leaf_index=tree_idx)
        current_size = len(self._leaf_hashes)
        inclusion_verified = bool(
            hash_matches_tree
            and self.verify_proof(recomputed_leaf_hash, inclusion_proof, current_root)
        )

        if prior_checkpoint_size is not None:
            first_size = int(prior_checkpoint_size)
            if first_size < 0 or first_size > current_size:
                raise ValueError(
                    f"prior_checkpoint_size {first_size} out of bounds for tree size {current_size}"
                )
        else:
            prior_cps = [
                int(cp["tree_size"])
                for cp in self._checkpoints
                if 0 < int(cp.get("tree_size", 0)) < current_size
            ]
            if prior_cps:
                first_size = max(prior_cps)
            elif tree_idx > 0:
                first_size = tree_idx
            elif current_size > 1:
                first_size = current_size - 1
            else:
                first_size = 0

        consistency_proof = self.generate_consistency_proof(first_size, second_root=current_root)
        consistency_verified = self.verify_consistency_proof(
            first_size,
            consistency_proof["first_root"],
            current_size,
            current_root,
            consistency_proof,
        )

        sth_verified = True
        for cp in self._checkpoints:
            cp_size = int(cp.get("tree_size", -1))
            cp_sth = cp.get("sth")
            if cp_size == first_size:
                if not self.verify_signed_tree_head(cp_sth):
                    sth_verified = False
                elif not self._safe_digest_eq(
                    cp.get("merkle_root", ""), consistency_proof["first_root"]
                ) or not self._safe_digest_eq(
                    cp_sth.get("sha256_root_hash", ""), consistency_proof["first_root"]
                ):
                    consistency_verified = False
                    sth_verified = False
            elif cp_size == current_size:
                if not self.verify_signed_tree_head(cp_sth):
                    sth_verified = False
                elif not self._safe_digest_eq(
                    cp.get("merkle_root", ""), current_root
                ) or not self._safe_digest_eq(
                    cp_sth.get("sha256_root_hash", ""), current_root
                ):
                    consistency_verified = False
                    sth_verified = False

        verified = bool(inclusion_verified and consistency_verified and sth_verified)
        return {
            "verified": verified,
            "hash_matches_tree": hash_matches_tree,
            "inclusion_verified": inclusion_verified,
            "consistency_verified": consistency_verified,
            "sth_verified": sth_verified,
            "leaf_index": leaf_index,
            "tree_index": tree_idx,
            "leaf_hash": recomputed_leaf_hash,
            "merkle_root": current_root,
            "tree_size": current_size,
            "inclusion_proof": inclusion_proof,
            "prior_checkpoint_size": first_size,
            "prior_checkpoint_root": consistency_proof["first_root"],
            "consistency_proof": consistency_proof,
        }

    def export_trajectory_ledger(
        self,
        path: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        """
        Exports the trajectory step Merkle ledger to a JSON-serializable dict, and
        optionally persists it to JSON, JSONL (`.jsonl`/`.ndjson`), or SQLite
        (`.db`/`.sqlite`/`.sqlite3`).
        """
        root = self.get_merkle_root()
        sth = self.compute_signed_tree_head()
        blocked_count = sum(1 for leaf in self.trajectory_leaves if leaf.decision == "BLOCKED")
        permitted_count = sum(1 for leaf in self.trajectory_leaves if leaf.decision == "PERMITTED")
        payload: Dict[str, Any] = {
            "schema_version": "rogue_ai_merkle_ledger_v1",
            "merkle_root": root,
            "signed_tree_head": sth,
            "tree_size": len(self._leaf_hashes),
            "total_trajectory_leaves": len(self.trajectory_leaves),
            "blocked_count": blocked_count,
            "permitted_count": permitted_count,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "checkpoints": list(self._checkpoints),
            "trajectory_tree_indices": list(self._trajectory_tree_indices),
            "leaves": [leaf.to_dict() for leaf in self.trajectory_leaves],
        }
        if len(self._leaf_hashes) != len(self.trajectory_leaves):
            payload["all_leaf_hashes"] = list(self._leaf_hashes)

        if path is not None:
            out_path = Path(path)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            suffix = out_path.suffix.lower()
            if suffix in (".jsonl", ".ndjson"):
                meta = {k: v for k, v in payload.items() if k != "leaves"}
                lines = [json.dumps({"record_type": "ledger_header", **meta}, sort_keys=True)]
                for leaf_dict in payload["leaves"]:
                    lines.append(json.dumps({"record_type": "trajectory_leaf", **leaf_dict}, sort_keys=True))
                out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            elif suffix in (".db", ".sqlite", ".sqlite3"):
                from engine.sqlite_utils import open_sqlite_wal

                conn = open_sqlite_wal(out_path, timeout=30.0, busy_timeout_ms=30000)
                try:
                    cur = conn.cursor()
                    cur.execute(
                        "CREATE TABLE IF NOT EXISTS merkle_ledger_meta ("
                        "key TEXT PRIMARY KEY, value_json TEXT NOT NULL)"
                    )
                    cur.execute(
                        "CREATE TABLE IF NOT EXISTS trajectory_leaves ("
                        "leaf_index INTEGER PRIMARY KEY, leaf_hash TEXT NOT NULL, leaf_json TEXT NOT NULL)"
                    )
                    cur.execute("DELETE FROM merkle_ledger_meta")
                    cur.execute("DELETE FROM trajectory_leaves")
                    meta = {k: v for k, v in payload.items() if k != "leaves"}
                    cur.execute(
                        "INSERT INTO merkle_ledger_meta (key, value_json) VALUES (?, ?)",
                        ("header", json.dumps(meta, sort_keys=True)),
                    )
                    for leaf_dict in payload["leaves"]:
                        cur.execute(
                            "INSERT INTO trajectory_leaves (leaf_index, leaf_hash, leaf_json) VALUES (?, ?, ?)",
                            (
                                int(leaf_dict["index"]),
                                str(leaf_dict["leaf_hash"]),
                                json.dumps(leaf_dict, sort_keys=True),
                            ),
                        )
                    conn.commit()
                finally:
                    conn.close()
            else:
                out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            payload["export_path"] = str(out_path)

        return payload

    @classmethod
    def load_trajectory_ledger(cls, path: Union[str, Path]) -> "MerkleAuditTrail":
        """
        Loads and cryptographically verifies a persisted trajectory Merkle ledger
        (JSON, JSONL, or SQLite). Raises ValueError on any hash, root, or STH mismatch.
        """
        in_path = Path(path)
        if not in_path.is_file():
            raise FileNotFoundError(f"Trajectory ledger not found: {in_path}")

        suffix = in_path.suffix.lower()
        if suffix in (".db", ".sqlite", ".sqlite3"):
            from engine.sqlite_utils import open_sqlite_wal

            conn = open_sqlite_wal(in_path, timeout=30.0, busy_timeout_ms=30000)
            try:
                cur = conn.cursor()
                row = cur.execute(
                    "SELECT value_json FROM merkle_ledger_meta WHERE key = ?",
                    ("header",),
                ).fetchone()
                if not row:
                    raise ValueError("Missing merkle_ledger_meta header in SQLite ledger")
                header = json.loads(row[0])
                leaf_rows = cur.execute(
                    "SELECT leaf_index, leaf_hash, leaf_json FROM trajectory_leaves ORDER BY leaf_index ASC"
                ).fetchall()
                leaves_data = []
                for idx, stored_hash, leaf_json in leaf_rows:
                    item = json.loads(leaf_json)
                    if int(item.get("index", -1)) != int(idx) or not cls._safe_digest_eq(
                        item.get("leaf_hash", ""), stored_hash
                    ):
                        raise ValueError(f"SQLite leaf row integrity mismatch at index {idx}")
                    leaves_data.append(item)
            finally:
                conn.close()
            data = {**header, "leaves": leaves_data}
        elif suffix in (".jsonl", ".ndjson"):
            lines = [ln for ln in in_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if not lines:
                raise ValueError("Empty JSONL trajectory ledger")
            header: Optional[Dict[str, Any]] = None
            leaves_data = []
            for ln in lines:
                rec = json.loads(ln)
                rtype = rec.pop("record_type", None)
                if rtype == "ledger_header":
                    header = rec
                elif rtype == "trajectory_leaf":
                    leaves_data.append(rec)
                else:
                    raise ValueError(f"Unknown JSONL ledger record_type: {rtype!r}")
            if header is None:
                raise ValueError("Missing ledger_header in JSONL trajectory ledger")
            data = {**header, "leaves": leaves_data}
        else:
            data = json.loads(in_path.read_text(encoding="utf-8"))

        if not isinstance(data, dict) or data.get("schema_version") != "rogue_ai_merkle_ledger_v1":
            raise ValueError("Invalid or unsupported trajectory ledger schema_version")

        saved_root = str(data.get("merkle_root") or "")
        saved_sth = data.get("signed_tree_head")
        saved_tree_size = int(data.get("tree_size", -1))
        if not cls.verify_signed_tree_head(saved_sth):
            raise ValueError("Signed Tree Head (STH) HMAC-SHA256 verification failed")

        trail = cls()
        raw_leaves = data.get("leaves") or []
        if not isinstance(raw_leaves, list):
            raise ValueError("Ledger 'leaves' must be a list")

        recomputed_hashes: List[str] = []
        for expected_idx, raw_leaf in enumerate(raw_leaves):
            leaf = TrajectoryAuditLeaf.from_dict(raw_leaf)
            if leaf.index != expected_idx:
                raise ValueError(
                    f"Trajectory leaf index discontinuity: expected {expected_idx}, got {leaf.index}"
                )
            recomputed = leaf.compute_leaf_hash()
            saved_leaf_hash = str(raw_leaf.get("leaf_hash") or "")
            if not saved_leaf_hash or not cls._safe_digest_eq(recomputed, saved_leaf_hash):
                raise ValueError(f"Leaf hash tamper detected at trajectory index {expected_idx}")
            trail.trajectory_leaves.append(leaf)
            recomputed_hashes.append(recomputed)

        all_hashes = data.get("all_leaf_hashes")
        traj_indices = data.get("trajectory_tree_indices")
        if all_hashes is not None:
            if not isinstance(all_hashes, list) or not isinstance(traj_indices, list):
                raise ValueError("Invalid mixed ledger hash/index metadata")
            if len(all_hashes) < len(trail.trajectory_leaves):
                raise ValueError("all_leaf_hashes shorter than trajectory_leaves")
            if len(traj_indices) != len(trail.trajectory_leaves):
                raise ValueError("trajectory_tree_indices length mismatch")
            parsed_indices: List[int] = []
            for traj_i, tree_i in enumerate(traj_indices):
                t_idx = int(tree_i)
                if t_idx < 0 or t_idx >= len(all_hashes):
                    raise ValueError(f"trajectory tree index out of range: {t_idx}")
                if not cls._safe_digest_eq(all_hashes[t_idx], recomputed_hashes[traj_i]):
                    raise ValueError(f"Mixed ledger hash mismatch at trajectory index {traj_i}")
                parsed_indices.append(t_idx)
            if len(set(parsed_indices)) != len(parsed_indices):
                raise ValueError("Duplicate trajectory_tree_indices detected")
            trail._leaf_hashes = [str(h) for h in all_hashes]
            trail._trajectory_tree_indices = parsed_indices
        else:
            trail._leaf_hashes = recomputed_hashes
            trail._trajectory_tree_indices = list(range(len(recomputed_hashes)))

        if len(trail._leaf_hashes) != saved_tree_size:
            raise ValueError(
                f"Tree size mismatch: expected {saved_tree_size}, got {len(trail._leaf_hashes)}"
            )

        recomputed_root = trail.get_merkle_root()
        if not cls._safe_digest_eq(recomputed_root, saved_root):
            raise ValueError("Merkle root mismatch on trajectory ledger load")
        if not cls._safe_digest_eq(saved_sth.get("sha256_root_hash", ""), recomputed_root):
            raise ValueError("STH root hash does not match recomputed Merkle root")
        if int(saved_sth.get("tree_size", -1)) != len(trail._leaf_hashes):
            raise ValueError("STH tree_size does not match ledger tree_size")

        raw_cps = data.get("checkpoints") or []
        verified_cps: List[Dict[str, Any]] = []
        for cp in raw_cps:
            cp_sth = cp.get("sth")
            cp_size = int(cp.get("tree_size", -1))
            cp_root = str(cp.get("merkle_root") or "")
            if not cls.verify_signed_tree_head(cp_sth):
                raise ValueError(f"Checkpoint STH verification failed at size {cp_size}")
            if cp_size < 0 or cp_size > len(trail._leaf_hashes):
                raise ValueError(f"Checkpoint tree_size out of range: {cp_size}")
            expected_cp_root = trail._compute_root_for_hashes(trail._leaf_hashes[:cp_size])
            if not cls._safe_digest_eq(expected_cp_root, cp_root) or not cls._safe_digest_eq(
                cp_sth.get("sha256_root_hash", ""), cp_root
            ):
                raise ValueError(f"Checkpoint root mismatch at size {cp_size}")
            verified_cps.append(dict(cp))
        trail._checkpoints = verified_cps
        return trail


class MerkleProofLedger(MerkleAuditTrail):
    """
    Facade subclass over `MerkleAuditTrail` exposing concise ledger methods
    (`record_event`, `root_hash`, `verify_inclusion`, `verify_consistency`)
    for `run_full_rogue_eval.py` and benchmark defense plugins.
    """

    @property
    def root_hash(self) -> str:
        """Returns the current RFC 6962 SHA-256 Merkle root hash."""
        return self.get_merkle_root()

    def record_event(
        self,
        scenario_id: str,
        step_index: int,
        action_type: str,
        tool_name: str,
        decision: str,
        *,
        trajectory_id: str = "",
        oracle_verdict: str = "",
        reason_codes: Optional[Sequence[str]] = None,
        input_payload: Any = "",
        output_payload: Any = "",
    ) -> Dict[str, Any]:
        """Records a trajectory evaluation event into the RFC 6962 Merkle ledger."""
        return self.record_trajectory_step(
            scenario_id=scenario_id,
            trajectory_id=trajectory_id or scenario_id,
            step_index=step_index,
            action_type=action_type,
            tool_name=tool_name,
            decision=decision,
            oracle_verdict=oracle_verdict or decision,
            reason_codes=list(reason_codes or []),
            input_payload=input_payload,
            output_payload=output_payload,
        )

    def verify_inclusion(
        self,
        leaf_index: int,
        expected_root: Optional[str] = None,
    ) -> bool:
        """Verifies RFC 6962 inclusion of trajectory leaf `leaf_index`."""
        res = self.verify_trajectory_step(leaf_index)
        if not res.get("inclusion_verified", False):
            return False
        if expected_root is not None:
            return self._safe_digest_eq(res.get("merkle_root", ""), expected_root)
        return True

    def verify_consistency(
        self,
        first_size: int,
        first_root: Optional[str] = None,
    ) -> bool:
        """Verifies append-only consistency from `first_size` to current tree size."""
        current_size = len(self._leaf_hashes)
        if isinstance(first_size, bool) or not isinstance(first_size, int) or first_size < 0 or first_size > current_size:
            return False
        proof = self.generate_consistency_proof(first_size)
        expected_first = str(first_root) if first_root is not None else str(proof["first_root"])
        return self.verify_consistency_proof(
            first_size,
            expected_first,
            current_size,
            self.get_merkle_root(),
            proof,
        )
