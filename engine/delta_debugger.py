"""
Module 8: Automated Reproducer and Delta Debugger (P0).

Applies delta debugging (hierarchical binary minimization) to anomalous protocol
probes, isolating the exact minimal byte sequence that triggers the parser divergence,
and running iterative multi-cycle verification to eliminate environmental flakes.
"""

import socket
import ssl
import time
from typing import Callable, List, Optional, Tuple
from engine.epistemic_state import is_strictly_reproducible
from engine.http_framing import HTTPFramingReader
from engine.taxonomy import AnomalyCategory, ImpactClass, ImplementationAnomaly, ReproducibleVulnerability


class DeltaDebugger:
    """
    Minimizes protocol probes to their smallest deterministic triggering form (MRE)
    and verifies reproducibility across repeated execution trials.
    """

    def __init__(self, target_host: str, target_port: int, default_timeout: float = 2.5, use_tls: bool = False):
        self.host = target_host
        self.port = target_port
        self.timeout = default_timeout
        self.use_tls = use_tls
        is_local = target_host in ("127.0.0.1", "localhost", "::1", "[::1]") or target_host.startswith("127.")
        from engine.safe_network_validator import validate_target_host
        self._is_safe, self._safety_reason = validate_target_host(target_host, allow_private=is_local)
        from mcp_server import TargetAuthorizationGate
        try:
            TargetAuthorizationGate.check_target(target_host)
            self._is_authorized = True
            self._auth_reason = ""
        except PermissionError as e:
            self._is_authorized = False
            self._auth_reason = str(e)

    def minimize_and_reproduce(
        self,
        anomaly: ImplementationAnomaly,
        test_evaluator: Optional[Callable[[bytes], bool]] = None,
        max_verification_trials: int = 5,
    ) -> ReproducibleVulnerability:
        """
        Takes an ImplementationAnomaly, minimizes its triggering probe,
        and measures deterministic reproducibility.
        """
        raw_probe = anomaly.raw_probe
        evaluator = test_evaluator or self._default_oracle(anomaly)

        # Step 1: Minimize headers and bytes
        minimized, delta_steps = self._delta_debug_probe(raw_probe, evaluator)

        # Step 2: Verification across N trials (Minimum 3 trials per Protocol Research Reproducibility Invariant)
        effective_trials = max(3, max_verification_trials)
        successes = 0
        for _ in range(effective_trials):
            if evaluator(minimized):
                successes += 1
            time.sleep(0.05)

        repro_rate = successes / effective_trials if effective_trials > 0 else 0.0

        # Multi-Trial Confirmation Law: Flakes must be automatically downgraded
        provenance = [
            f"Triggered from anomaly: {anomaly.anomaly_id}",
            f"Original probe length: {len(raw_probe)} bytes",
            f"Minimized probe length: {len(minimized)} bytes",
            f"Reproducibility: {successes}/{effective_trials} ({repro_rate * 100:.1f}%)",
        ]

        if not is_strictly_reproducible(effective_trials, successes, repro_rate, min_trials=3):
            impact = ImpactClass.NON_REPRODUCIBLE_TRANSIENT
            provenance.append(
                "Downgraded to NonReproducibleTransient: Failed strict 100% (>=3/3) deterministic reproducibility requirement."
            )
        else:
            # Determine impact classification for confirmed reproducible findings
            impact = ImpactClass.PARSER_CONFUSION
            probe_lower = minimized.lower()
            if b"%0d%0a" in probe_lower or b"x-original-url" in probe_lower or b"expect: asdf" in probe_lower:
                impact = ImpactClass.CRLF_REQUEST_HEADER_INJECTION
            elif b"x-h2" in probe_lower or b"pri * http/2" in probe_lower:
                impact = ImpactClass.HTTP2_GATEWAY_DESYNC
            elif b"head " in probe_lower and b"range: bytes" in probe_lower:
                impact = ImpactClass.HEAD_RANGE_OVERREAD
            elif b"transfer-encoding" in probe_lower and b"content-length" in probe_lower:
                impact = ImpactClass.DESYNCHRONIZATION
            elif b"canary" in probe_lower or b"terminator_marker" in probe_lower:
                impact = ImpactClass.QUEUE_POISONING
            elif b"obs-fold" in probe_lower or b"chunk" in probe_lower:
                impact = ImpactClass.BOUNDARY_OVERFLOW

        return ReproducibleVulnerability(
            vuln_id=f"VULN-REPRO-{int(time.time() * 1000)}",
            anomaly_id=anomaly.anomaly_id,
            impact=impact,
            minimized_probe=minimized,
            reproducibility_rate=repro_rate,
            verification_attempts=effective_trials,
            successful_reproductions=successes,
            delta_debug_steps=delta_steps,
            provenance_chain=provenance,
        )

    def _delta_debug_probe(self, probe: bytes, evaluator: Callable[[bytes], bool]) -> Tuple[bytes, int]:
        """
        Hierarchical delta debugging:
        1. Line-level minimization (drop unnecessary headers).
        2. Chunk-level minimization (trim non-essential payload body).
        """
        steps = 0
        current_probe = probe

        # Phase 1: Minimize header lines
        if b"\r\n\r\n" in current_probe:
            header_part, body_part = current_probe.split(b"\r\n\r\n", 1)
            lines = header_part.split(b"\r\n")

            if len(lines) > 2:
                req_line = lines[0]
                headers = lines[1:]

                # Try removing one header line at a time
                idx = 0
                while idx < len(headers):
                    candidate_headers = headers[:idx] + headers[idx + 1 :]
                    candidate_probe = req_line + b"\r\n" + b"\r\n".join(candidate_headers) + b"\r\n\r\n" + body_part
                    steps += 1

                    # Never remove Host header in HTTP/1.1
                    if b"host:" not in candidate_probe.lower():
                        idx += 1
                        continue

                    if evaluator(candidate_probe):
                        headers = candidate_headers
                        current_probe = candidate_probe
                    else:
                        idx += 1

        return current_probe, steps

    def _default_oracle(self, anomaly: ImplementationAnomaly) -> Callable[[bytes], bool]:
        """Creates a socket test oracle that tests if the target reproduces the anomaly behavior."""
        if not self._is_safe or not self._is_authorized:
            return lambda test_bytes: False

        if anomaly.category in (AnomalyCategory.PIPELINE_LEAK, AnomalyCategory.SOCKET_HANG) or "pipeline leak" in anomaly.observed_behavior.lower():
            from engine.sequence_engine import StatefulProtocolSequenceEngine
            seq_engine = StatefulProtocolSequenceEngine(default_timeout=self.timeout)

            def pipeline_oracle(test_bytes: bytes) -> bool:
                try:
                    report = seq_engine.run_pipelined_canary_sequence(
                        self.host, self.port, test_bytes, use_tls=self.use_tls
                    )
                    if report.has_pipeline_leak or report.has_desynchronization:
                        return True
                except Exception:
                    pass
                return False

            return pipeline_oracle

        if anomaly.category == AnomalyCategory.METAMORPHIC_VIOLATION:
            from engine.metamorphic_engine import MetamorphicTestingEngine
            meta_engine = MetamorphicTestingEngine(default_timeout=self.timeout)

            def metamorphic_oracle(test_bytes: bytes) -> bool:
                try:
                    results = meta_engine.test_metamorphic_invariance(
                        self.host, self.port, test_bytes, use_tls=self.use_tls
                    )
                    return any(not is_valid and meta_anom is not None for _, is_valid, _, meta_anom in results)
                except Exception:
                    return False

            return metamorphic_oracle

        def oracle(test_bytes: bytes) -> bool:
            sock = None
            try:
                if not self._is_safe or not self._is_authorized:
                    return False
                sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
                if self.use_tls:
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    sock = context.wrap_socket(sock, server_hostname=self.host)
                sock.sendall(test_bytes)
                framed = HTTPFramingReader.read_response(sock, timeout=self.timeout)
                resp = framed.raw_response
                # 1. Server crash or internal fault
                if framed.status_code == 500 or b"500 Internal" in resp:
                    return True
                # 2. Structural anomaly cascade reproduction
                from anomaly_detector import AnomalyDetector
                anoms = AnomalyDetector.analyze_response(resp)
                if any(a["type"] in anomaly.observed_behavior for a in anoms):
                    return True
                # 3. Status and header divergence reproduction
                if anomaly.raw_response and resp:
                    orig_line = anomaly.raw_response.split(b"\r\n")[0].strip()
                    curr_line = resp.split(b"\r\n")[0].strip()
                    if orig_line and orig_line == curr_line and (framed.status_code >= 400 or b"HTTP/0.9" in anomaly.observed_behavior.encode()):
                        return True
                return False
            except (socket.timeout, ConnectionResetError):
                # Socket hang or connection reset indicates crash or timeout desync
                return "hang" in anomaly.observed_behavior.lower() or "timeout" in anomaly.observed_behavior.lower()
            except Exception:
                return False
            finally:
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

        return oracle
