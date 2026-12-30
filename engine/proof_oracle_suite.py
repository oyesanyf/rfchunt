"""
Multi-Technique Mathematical Proof Oracle Suite (`engine/proof_oracle_suite.py`).
=================================================================================

Implements six complementary mathematical proof techniques natively in-process
using `z3-solver` (lightweight ~20-40 MB RAM, 8 GB Windows laptop safe, zero
heavy JVM/OCaml/WSL dependencies) to act as a precision pre-submission refutation
filter and concrete witness synthesizer:

  1. SMT Satisfiability & String/Encoder Witness (`verify_string_encoder_reachability`):
       ∃x. PathCond(x) ∧ Encoder(x) ∧ BadState(x)
     Proves concrete wire-valid payload reachability across encoders/guards
     (e.g., `better-auth` host-only wildcard scheme bypass, RFC 5801 SASL
     `gs2_saslname_encode`, percent-decode/CRLF split). `UNSAT` -> `REFUTED`.

  2. Bounded Temporal Logic / State-Machine Model Checking (`verify_temporal_state_machine`):
       □ Invariant  /  ◇ BadState  (bounded k-step Z3 state unrolling)
     Checks multi-step protocol, consensus, and concurrency invariants
     (e.g., `@better-auth/oauth-provider` empty-`resource` consent bypass vs.
     fail-closed `device-code.ts`, Malachite BFT consensus/WAL safety, TOCTOU).

  3. 2-Copy Relational Non-Interference (`verify_non_interference`):
       ∀h1, h2. f(h1, l) =_L f(h2, l)   (existential falsification via 2-copy Z3)
     Formally distinguishes true untrusted-to-trusted boundary crossings
     (e.g., Vercel Workflow `userEnvMap` tenant override, `SafeBuffer` mutation)
     from same-trust-level non-bugs (SDK `baseURL`, CLI flags, trusted-client config).
     `UNSAT` -> `NON_INTERFERING` (monotonically forces `REFUTED`).

  4. Equivalence & Bisimulation / Differential Conformance (`verify_differential_equivalence`):
       ∃x. Interpret_A(x) ≠ Interpret_B(x) ∧ CrossesBoundary(x)
     Proves parser and proxy/origin desyncs (duplicate query param first-vs-last,
     WEBrick RFC 9110 `Connection` OWS split, CDN wildcard vs. origin `h3` guard).

  5. Bounded BitVec Memory Bounds & Ownership Aliasing (`verify_memory_bounds_aliasing`):
       {P} C {Q} over bounded BitVec lengths, arithmetic wraparound, & disjoint regions
     Checks C buffer concat overruns (`strncpy`+`strcat`), WASI 32-bit multiply
     wraparound bypassing `ResourceLimiter`, and uninitialized/overlapping slices.

  6. Bounded Dolev–Yao Symbolic Protocol Attacker (`verify_dolev_yao_protocol`):
       AttackerKnows(secret) ∨ AuthBypass under explicit network/layer model
     Checks whether outer layers (TLS + hostname verification, `HttpOnly`,
     origin validation) already block the attack (`DY_BLOCKED_BY_LAYER` -> `REFUTED`),
     or synthesizes a step-by-step protocol trace when a layer is bypassed.

Epistemic Invariant (Machine-Checked in `formal/lean4/ProofOracleInvariants.lean`):
  - `UNSAT_REFUTED`, `NON_INTERFERING`, and `DY_BLOCKED_BY_LAYER` monotonically
    force `EpistemicStatus.REFUTED` (eliminating Informative/N/A leads early).
  - `SAT_WITNESS` caps at `PROVEN_STATIC_INVARIANT` (`poe_level = 2`) and NEVER
    bypasses Level 3 live runtime PoE or Level 4 physical hardware gates; instead
    it exports the concrete witness `x` / trace directly into live PoE harnesses.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import time
from typing import Any, Dict, List, Optional, Sequence

from engine.z3_lock import with_z3_lock


# Canonical status constants mirrored in `formal/lean4/ProofOracleInvariants.lean`
STATUS_SAT_WITNESS = "SAT_WITNESS"
STATUS_UNSAT_REFUTED = "UNSAT_REFUTED"
STATUS_NON_INTERFERING = "NON_INTERFERING"
STATUS_DY_BLOCKED_BY_LAYER = "DY_BLOCKED_BY_LAYER"
STATUS_UNKNOWN = "UNKNOWN"

REFUTING_ORACLE_STATUSES = frozenset({
    STATUS_UNSAT_REFUTED,
    STATUS_NON_INTERFERING,
    STATUS_DY_BLOCKED_BY_LAYER,
})

ORACLE_KIND_TO_EPISTEMIC_ID: Dict[str, str] = {
    "smt_string_witness": "z3_string_witness",
    "bmc_temporal": "z3_bmc_temporal",
    "non_interference": "z3_non_interference",
    "diff_equivalence": "z3_diff_equivalence",
    "bitvec_bounds": "z3_bitvec_bounds",
    "dolev_yao": "z3_dolev_yao",
}


def _get_z3():
    try:
        import z3
        return z3, str(z3.get_version_string())
    except Exception:
        return None, "unavailable"


def _clean_z3_str(expr_val: Any) -> str:
    """Extracts a clean Python str from a Z3 StringRef model value."""
    try:
        return str(expr_val.as_string())
    except Exception:
        s = str(expr_val)
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            return s[1:-1]
        return s


@dataclass
class ProofOracleResult:
    """Unified, machine-readable mathematical proof verdict for a vulnerability claim."""

    oracle_kind: str        # smt_string_witness | bmc_temporal | non_interference | diff_equivalence | bitvec_bounds | dolev_yao
    template: str           # Specific formal model template executed
    status: str             # SAT_WITNESS | UNSAT_REFUTED | NON_INTERFERING | DY_BLOCKED_BY_LAYER | UNKNOWN
    epistemic_effect: str   # CAP_STATIC_INVARIANT | FORCE_REFUTED | NO_OP
    witness: Dict[str, Any] = field(default_factory=dict)
    trace: List[str] = field(default_factory=list)
    solver_version: str = ""
    elapsed_ms: float = 0.0
    rationale: str = ""

    @property
    def independent_oracle_id(self) -> str:
        return ORACLE_KIND_TO_EPISTEMIC_ID.get(self.oracle_kind, "z3_smt")

    @property
    def is_refuted(self) -> bool:
        return self.status in REFUTING_ORACLE_STATUSES

    @property
    def has_witness(self) -> bool:
        return self.status == STATUS_SAT_WITNESS

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["independent_oracle_id"] = self.independent_oracle_id
        d["is_refuted"] = self.is_refuted
        d["has_witness"] = self.has_witness
        return d

    def apply_to_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Attaches this mathematical proof verdict to a finding dict without
        mutating the caller's dict in-place (returns an enriched copy).
        Strictly honors the Lean 4 cap: SAT never promotes past static invariant.
        """
        out = dict(finding)
        out["proof_oracle"] = self.to_dict()
        out["proof_oracle_status"] = self.status
        oracles = list(out.get("independent_oracles") or [])
        if self.independent_oracle_id not in oracles:
            oracles.append(self.independent_oracle_id)
        out["independent_oracles"] = oracles

        if self.is_refuted:
            out["z3_status"] = "unsat"
            out["z3_witness"] = {}
            out["epistemic_status"] = "REFUTED"
        elif self.has_witness:
            out["z3_status"] = "sat"
            out["z3_witness"] = dict(self.witness)
            # Cap strictly at poe_level <= 2 if not already live-runtime proven
            cur_poe = int(out.get("poe_level") or 1)
            if not bool(out.get("poc_verified_runtime")) and cur_poe < 2:
                out["poe_level"] = 2
        return out


class ProofOracleSuite:
    """
    Runs bounded, deterministic Z3 mathematical proof oracles across all 6
    vulnerability proof families to filter Informative/N/A leads and synthesize
    concrete exploit witnesses for Level 3/4 runtime PoE verification.
    """

    DEFAULT_TIMEOUT_MS: Optional[int] = None

    # =========================================================================
    # 1. SMT Satisfiability & String/Encoder Witness
    #    ∃x. PathCond(x) ∧ Encoder(x) ∧ BadState(x)
    # =========================================================================

    @classmethod
    @with_z3_lock
    def verify_string_encoder_reachability(
        cls,
        template: str = "url_scheme_wildcard_bypass",
        *,
        params: Optional[Dict[str, Any]] = None,
        timeout_ms: Optional[int] = DEFAULT_TIMEOUT_MS,
    ) -> ProofOracleResult:
        t0 = time.monotonic()
        z3, z3_ver = _get_z3()
        p = dict(params or {})
        if z3 is None:
            return ProofOracleResult(
                oracle_kind="smt_string_witness",
                template=template,
                status=STATUS_UNKNOWN,
                epistemic_effect="NO_OP",
                solver_version=z3_ver,
                elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
                rationale="z3-solver unavailable in Python environment.",
            )

        solver = z3.Solver()
        if timeout_ms is not None and int(timeout_ms) > 0:
            solver.set("timeout", max(200, int(timeout_ms)))

        if template == "url_scheme_wildcard_bypass":
            # Models Better Auth `matchesOriginPattern` host-only wildcard (e.g. `*.my-site.com`):
            # Vulnerable branch returns wildcardMatch(pattern)(new URL(url).host) BEFORE checking scheme.
            domain_suffix = str(p.get("domain_suffix") or ".my-site.com")
            checks_http_scheme = bool(p.get("checks_http_scheme", False))
            desired_scheme = str(p.get("desired_scheme") or "")

            scheme = z3.String("scheme")
            sub = z3.String("subdomain")
            path = z3.String("path")

            # RFC 3986 scheme grammar & valid subdomain label (clean alphanumeric endpoints)
            alpha_re = z3.Range("a", "z")
            alnum_re = z3.Union(alpha_re, z3.Range("0", "9"))
            scheme_mid_re = z3.Union(alnum_re, z3.Re("-"))
            solver.add(z3.InRe(scheme, z3.Concat(alpha_re, z3.Plus(scheme_mid_re), alnum_re)))
            solver.add(z3.Length(scheme) >= 4, z3.Length(scheme) <= 14)
            solver.add(z3.InRe(sub, z3.Concat(alpha_re, z3.Star(alnum_re))))
            solver.add(z3.Length(sub) >= 1, z3.Length(sub) <= 8)
            solver.add(path == z3.StringVal("/callback"))

            if desired_scheme:
                solver.add(scheme == z3.StringVal(desired_scheme))

            # PathCond: candidate URL satisfies wildcard host match `*.my-site.com`
            host = z3.Concat(sub, z3.StringVal(domain_suffix))
            candidate_url = z3.Concat(scheme, z3.StringVal("://"), host, path)
            host_matches_wildcard = z3.SuffixOf(z3.StringVal(domain_suffix), host)
            solver.add(host_matches_wildcard)

            # Optional guard (patched version restricts protocol to http/https)
            if checks_http_scheme:
                solver.add(z3.Or(scheme == z3.StringVal("http"), scheme == z3.StringVal("https")))

            # BadState: accepted URL uses a non-HTTP(S) scheme (custom app / javascript / file)
            solver.add(scheme != z3.StringVal("http"), scheme != z3.StringVal("https"))

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w_scheme = _clean_z3_str(m.eval(scheme, model_completion=True))
                w_host = _clean_z3_str(m.eval(host, model_completion=True))
                w_url = _clean_z3_str(m.eval(candidate_url, model_completion=True))
                return ProofOracleResult(
                    oracle_kind="smt_string_witness",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={
                        "url": w_url,
                        "scheme": w_scheme,
                        "host": w_host,
                        "pattern": f"*{domain_suffix}",
                    },
                    trace=[
                        f"1. Construct candidate URL '{w_url}' with non-HTTP(S) scheme '{w_scheme}:'.",
                        f"2. WHATWG URL authority parser extracts host '{w_host}'.",
                        f"3. Host-only wildcard '*{domain_suffix}' matches BEFORE protocol validation -> ACCEPTED.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 synthesized concrete non-HTTP(S) URL witness '{w_url}' bypassing host-only wildcard.",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="smt_string_witness",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[
                        "1. Protocol guard restricts accepted schemes to {http, https}.",
                        "2. BadState (scheme ∉ {http, https}) ∧ Guard is UNSATISFIABLE.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Z3 proved no non-HTTP(S) scheme can satisfy the patched wildcard guard (UNSAT).",
                )

        elif template == "sasl_gs2_encode":
            # Models RFC 5801 `gs2_saslname_encode` character-by-character over bounded length:
            # Every '=' becomes '=3D' and every ',' becomes '=2C'.
            encoder_applied = bool(p.get("encoder_applied", True))
            rejects_crlf = bool(p.get("rejects_crlf", True))
            sink_target = str(p.get("sink_target") or ",")
            max_len = min(8, max(2, int(p.get("max_len", 4))))

            raw_chars = [z3.String(f"c_{i}") for i in range(max_len)]
            enc_chars = []
            for ch in raw_chars:
                solver.add(z3.Length(ch) == 1)
                if rejects_crlf:
                    solver.add(ch != z3.StringVal("\r"), ch != z3.StringVal("\n"))
                if encoder_applied:
                    enc_ch = z3.If(
                        ch == z3.StringVal("="),
                        z3.StringVal("=3D"),
                        z3.If(ch == z3.StringVal(","), z3.StringVal("=2C"), ch),
                    )
                else:
                    enc_ch = ch
                enc_chars.append(enc_ch)

            raw_str = z3.Concat(*raw_chars)
            encoded_str = z3.Concat(*enc_chars)
            # BadState: encoded output still contains the forbidden delimiter at the sink
            solver.add(z3.Contains(encoded_str, z3.StringVal(sink_target)))

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w_raw = _clean_z3_str(m.eval(raw_str, model_completion=True))
                w_enc = _clean_z3_str(m.eval(encoded_str, model_completion=True))
                return ProofOracleResult(
                    oracle_kind="smt_string_witness",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={"raw_input": w_raw, "encoded_output": w_enc, "sink_target": sink_target},
                    trace=[
                        f"1. Concrete input {w_raw!r} produces encoded string {w_enc!r}.",
                        f"2. Delimiter {sink_target!r} survives to sink -> SAT witness.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 found concrete input {w_raw!r} reaching sink delimiter {sink_target!r}.",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="smt_string_witness",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[
                        f"1. Character-wise RFC 5801 encoder maps '='->'=3D' and ','->'=2C' (rejects_crlf={rejects_crlf}).",
                        f"2. Presence of {sink_target!r} in encoded output is UNSATISFIABLE.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 proved {sink_target!r} cannot survive encoding (UNSAT) — unreachable claim refuted.",
                )

        elif template == "percent_decode_split":
            # Models authorization/filter guard on raw path followed by percent-decoding before sink.
            decodes_after_guard = bool(p.get("decodes_after_guard", True))
            guard_blocks_percent = bool(p.get("guard_blocks_percent", False))

            # Model 3 path segments: prefix + mid + suffix
            mid_raw = z3.String("mid_raw")
            # Allowed symbolic tokens for mid segment
            solver.add(
                z3.Or(
                    mid_raw == z3.StringVal("safe"),
                    mid_raw == z3.StringVal(".."),
                    mid_raw == z3.StringVal("%2e%2e"),
                    mid_raw == z3.StringVal("%2E%2E"),
                )
            )
            decoded_mid = z3.If(
                z3.Or(mid_raw == z3.StringVal("%2e%2e"), mid_raw == z3.StringVal("%2E%2E")),
                z3.StringVal(".."),
                mid_raw,
            )

            raw_path = z3.Concat(z3.StringVal("/public/"), mid_raw, z3.StringVal("/secret"))
            decoded_path = z3.Concat(z3.StringVal("/public/"), decoded_mid, z3.StringVal("/secret"))

            # Guard checks for ".." on raw (if decodes_after_guard) or on decoded (if patched)
            checked_path = raw_path if decodes_after_guard else decoded_path
            solver.add(z3.Not(z3.Contains(checked_path, z3.StringVal(".."))))
            if guard_blocks_percent:
                solver.add(z3.Not(z3.Contains(raw_path, z3.StringVal("%"))))

            # BadState: sink receives decoded path containing ".."
            solver.add(z3.Contains(decoded_path, z3.StringVal("..")))

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w_raw = _clean_z3_str(m.eval(raw_path, model_completion=True))
                w_dec = _clean_z3_str(m.eval(decoded_path, model_completion=True))
                return ProofOracleResult(
                    oracle_kind="smt_string_witness",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={"raw_path": w_raw, "decoded_path": w_dec},
                    trace=[
                        f"1. Raw path '{w_raw}' passes pre-decode guard (no literal '..').",
                        f"2. Post-guard percent-decoding transforms it to '{w_dec}' -> traversal reaches sink.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 synthesized decode-split witness '{w_raw}' -> '{w_dec}'.",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="smt_string_witness",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[
                        "1. Guard evaluates canonicalized/decoded path (or rejects encoded traversal).",
                        "2. Traversal reaching sink is UNSATISFIABLE.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Z3 proved decode-split path traversal is unreachable (UNSAT).",
                )

        elif template == "whatwg_url_hostname_case_fold":
            # Models WHATWG `new URL(request.url).hostname` + `normalizeHostname` ASCII lowercasing
            # upstream of a case-sensitive glob/hostname matcher (`simpleGlobMatch(pattern, hostname)`),
            # calibrated on Cloudflare #4337618 (`@cloudflare/containers` `ContainerProxy.fetch`).
            # Uses 8-bit ASCII BitVec codepoints so Z3 solves in <5 ms without seq-concat branching.
            policy_is_canonical_lowercase = bool(p.get("policy_is_canonical_lowercase", True))
            matcher_lowercases_pattern = bool(p.get("matcher_lowercases_pattern", False))
            host_len = min(16, max(3, int(p.get("host_len", 6))))

            bv_a, bv_z = z3.BitVecVal(ord("a"), 8), z3.BitVecVal(ord("z"), 8)
            bv_A, bv_Z = z3.BitVecVal(ord("A"), 8), z3.BitVecVal(ord("Z"), 8)
            bv_0, bv_9 = z3.BitVecVal(ord("0"), 8), z3.BitVecVal(ord("9"), 8)
            bv_dot, bv_dash = z3.BitVecVal(ord("."), 8), z3.BitVecVal(ord("-"), 8)
            bv_32 = z3.BitVecVal(32, 8)

            def _z3_ascii_lower_byte(b_sym: Any) -> Any:
                return z3.If(z3.And(z3.UGE(b_sym, bv_A), z3.ULE(b_sym, bv_Z)), b_sym + bv_32, b_sym)

            def _constrain_dns_byte(b_sym: Any, *, allow_upper: bool) -> None:
                is_lower_dns = z3.Or(
                    z3.And(z3.UGE(b_sym, bv_a), z3.ULE(b_sym, bv_z)),
                    z3.And(z3.UGE(b_sym, bv_0), z3.ULE(b_sym, bv_9)),
                    b_sym == bv_dot,
                    b_sym == bv_dash,
                )
                if allow_upper:
                    solver.add(z3.Or(is_lower_dns, z3.And(z3.UGE(b_sym, bv_A), z3.ULE(b_sym, bv_Z))))
                else:
                    solver.add(is_lower_dns)

            req_bytes = [z3.BitVec(f"req_h_{i}", 8) for i in range(host_len)]
            pat_bytes = [z3.BitVec(f"pat_h_{i}", 8) for i in range(host_len)]
            for rb in req_bytes:
                _constrain_dns_byte(rb, allow_upper=True)
            for pb in pat_bytes:
                _constrain_dns_byte(pb, allow_upper=not policy_is_canonical_lowercase)

            # WHATWG `new URL(url).hostname` lowercases every ASCII letter before `simpleGlobMatch` runs
            norm_req_bytes = [_z3_ascii_lower_byte(rb) for rb in req_bytes]
            eff_pat_bytes = (
                [_z3_ascii_lower_byte(pb) for pb in pat_bytes]
                if matcher_lowercases_pattern
                else pat_bytes
            )
            ci_pat_bytes = [_z3_ascii_lower_byte(pb) for pb in pat_bytes]

            # Intended policy target matches under RFC 4343 case-insensitive DNS semantics,
            # while case-sensitive `simpleGlobMatch(eff_pattern, norm_url_hostname)` fails to match!
            solver.add(z3.And(*[ci_pat_bytes[i] == norm_req_bytes[i] for i in range(host_len)]))
            solver.add(z3.Or(*[eff_pat_bytes[i] != norm_req_bytes[i] for i in range(host_len)]))

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="smt_string_witness",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[
                        "1. WHATWG `new URL(request.url).hostname` folds all ASCII [A-Z] -> [a-z] prior to `matchesHostList`.",
                        f"2. With canonical lowercase policy (or matcher_lowercases_pattern={matcher_lowercases_pattern}), `ci_pattern == norm_hostname ∧ eff_pattern != norm_hostname` is UNSAT.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=(
                        "Z3 proved no attacker-controlled URL casing can evade a canonical lowercase host pattern "
                        "downstream of WHATWG `new URL(request.url).hostname` lowercasing (UNSAT)."
                    ),
                )
            if res == z3.sat:
                m = solver.model()
                w_req = "".join(chr(m.eval(b, model_completion=True).as_long()) for b in req_bytes)
                w_norm = "".join(chr(m.eval(b, model_completion=True).as_long()) for b in norm_req_bytes)
                w_pat = "".join(chr(m.eval(b, model_completion=True).as_long()) for b in pat_bytes)
                has_upper_in_policy = any("A" <= ch <= "Z" for ch in w_pat)
                return ProofOracleResult(
                    oracle_kind="smt_string_witness",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={
                        "request_host": w_req,
                        "normalized_url_hostname": w_norm,
                        "policy_pattern": w_pat,
                        "requires_developer_policy_misconfig": bool(has_upper_in_policy),
                    },
                    trace=[
                        f"1. Developer policy pattern contains uppercase characters: {w_pat!r}.",
                        f"2. WHATWG `new URL().hostname` normalizes request host {w_req!r} -> {w_norm!r}.",
                        f"3. Case-sensitive matcher compares {w_pat!r} != {w_norm!r} -> requires developer policy misconfiguration.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=(
                        f"Z3 showed mismatch requires uppercase characters in developer-configured pattern {w_pat!r} "
                        f"against lowercased `url.hostname` {w_norm!r} (developer-config hardening)."
                    ),
                )

        return ProofOracleResult(
            oracle_kind="smt_string_witness",
            template=template,
            status=STATUS_UNKNOWN,
            epistemic_effect="NO_OP",
            solver_version=z3_ver,
            elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
            rationale=f"Unknown template '{template}' or Z3 returned unknown/timeout.",
        )

    # =========================================================================
    # 2. Temporal Logic & Bounded Model Checking (State-Machine Proofs)
    #    □ Invariant  /  ◇ BadState
    # =========================================================================

    @classmethod
    @with_z3_lock
    def verify_temporal_state_machine(
        cls,
        template: str = "oauth_rfc8707_resource_narrowing",
        *,
        params: Optional[Dict[str, Any]] = None,
        timeout_ms: Optional[int] = DEFAULT_TIMEOUT_MS,
    ) -> ProofOracleResult:
        t0 = time.monotonic()
        z3, z3_ver = _get_z3()
        p = dict(params or {})
        if z3 is None:
            return ProofOracleResult(
                oracle_kind="bmc_temporal",
                template=template,
                status=STATUS_UNKNOWN,
                epistemic_effect="NO_OP",
                solver_version=z3_ver,
                elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
                rationale="z3-solver unavailable.",
            )

        solver = z3.Solver()
        if timeout_ms is not None and int(timeout_ms) > 0:
            solver.set("timeout", max(200, int(timeout_ms)))

        if template == "oauth_rfc8707_resource_narrowing":
            # Bounded 3-step OAuth RFC 8707 model (`@better-auth/oauth-provider`):
            # Step 0: /oauth2/authorize(resource_omitted)
            # Step 1: verification record persisted via `toResourceList`
            # Step 2: /oauth2/token(resource=admin_api)
            collapse_empty_to_undefined = bool(p.get("collapse_empty_to_undefined", True))
            skip_subset_check_if_undefined = bool(p.get("skip_subset_check_if_undefined", True))

            authz_omitted_resource = z3.Bool("t0_authz_omitted_resource")
            user_consented_admin = z3.Bool("t0_user_consented_admin_resource")
            stored_is_undefined = z3.Bool("t1_stored_resources_undefined")
            stored_contains_admin = z3.Bool("t1_stored_contains_admin")
            token_req_admin = z3.Bool("t2_token_req_admin_resource")
            token_issued_admin = z3.Bool("t2_token_issued_admin_resource")

            # Step 0 invariant: when `resource` is omitted at /oauth2/authorize, user never consented to admin resource
            solver.add(z3.Implies(authz_omitted_resource, z3.Not(user_consented_admin)))

            # Step 1 transition: how verification record stores authorized resources
            if collapse_empty_to_undefined:
                solver.add(stored_is_undefined == authz_omitted_resource)
            else:
                solver.add(stored_is_undefined == z3.BoolVal(False))
            solver.add(stored_contains_admin == user_consented_admin)

            # Step 2 transition: /oauth2/token resource subset validation
            if skip_subset_check_if_undefined:
                # Fail-open bug in `token.ts`: `if (storedResources)` skipped when `undefined`!
                subset_ok = z3.Or(stored_is_undefined, stored_contains_admin)
            else:
                # Fail-closed (`device-code.ts`): `!boundResources` rejects with `invalid_target`
                subset_ok = z3.And(z3.Not(stored_is_undefined), stored_contains_admin)

            solver.add(token_issued_admin == z3.And(token_req_admin, subset_ok))

            # Negated Temporal Safety Property: ◇ (token_issued_admin ∧ ¬user_consented_admin)
            solver.add(token_issued_admin, z3.Not(user_consented_admin))

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                witness = {
                    "t0_authz_omitted_resource": z3.is_true(m.eval(authz_omitted_resource, model_completion=True)),
                    "t0_user_consented_admin_resource": z3.is_true(m.eval(user_consented_admin, model_completion=True)),
                    "t1_stored_resources_undefined": z3.is_true(m.eval(stored_is_undefined, model_completion=True)),
                    "t2_token_req_admin_resource": z3.is_true(m.eval(token_req_admin, model_completion=True)),
                    "t2_token_issued_admin_resource": z3.is_true(m.eval(token_issued_admin, model_completion=True)),
                }
                return ProofOracleResult(
                    oracle_kind="bmc_temporal",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness=witness,
                    trace=[
                        "t=0 [authorize]: Client omits `resource`; user consents with `consented_admin=False`.",
                        "t=1 [persist]:   `toResourceList([])` collapses empty array to `undefined`.",
                        "t=2 [token]:     Client sends `resource=https://admin.api`; `if (storedResources)` skips subset check -> unconsented admin token issued!",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Bounded temporal model checker found 3-step RFC 8707 consent-bypass trace (SAT).",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="bmc_temporal",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[
                        "□ (token_issued_admin_resource => user_consented_admin_resource) holds across all transitions (UNSAT violation).",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Bounded model checker proved RFC 8707 fail-closed narrowing invariant holds (UNSAT).",
                )

        elif template == "bft_consensus_round_safety":
            # Models Malachite / Tendermint BFT WAL & round-transition safety over k steps:
            # Checks whether storing an undecided WAL entry before restart can halt or double-decide.
            allow_undecided_wal_entry = bool(p.get("allow_undecided_wal_entry", True))
            enforce_lock_rule = bool(p.get("enforce_lock_rule", True))
            steps = min(6, max(3, int(p.get("steps", 4))))

            # Per-step state variables
            rnd = [z3.Int(f"round_{t}") for t in range(steps)]
            wal_undecided = [z3.Bool(f"wal_undecided_{t}") for t in range(steps)]
            restarted = [z3.Bool(f"restarted_{t}") for t in range(steps)]
            halted = [z3.Bool(f"halted_{t}") for t in range(steps)]
            v1_dec = [z3.Int(f"v1_dec_{t}") for t in range(steps)]
            v2_dec = [z3.Int(f"v2_dec_{t}") for t in range(steps)]

            # Initial state t=0
            solver.add(rnd[0] == 0, z3.Not(wal_undecided[0]), z3.Not(restarted[0]), z3.Not(halted[0]))
            solver.add(v1_dec[0] == 0, v2_dec[0] == 0)

            for t in range(steps - 1):
                solver.add(rnd[t + 1] >= rnd[t], rnd[t + 1] <= rnd[t] + 1)
                solver.add(v1_dec[t + 1] >= 0, v2_dec[t + 1] >= 0)
                if not allow_undecided_wal_entry:
                    solver.add(z3.Not(wal_undecided[t + 1]))
                # Restarting while WAL has an undecided entry triggers validator bricking / chain halt
                solver.add(
                    halted[t + 1] == z3.Or(
                        halted[t],
                        z3.And(wal_undecided[t], restarted[t + 1]),
                    )
                )
                if enforce_lock_rule:
                    # Honest lock rule prevents conflicting non-zero decisions across validators
                    solver.add(
                        z3.Implies(
                            z3.And(v1_dec[t + 1] != 0, v2_dec[t + 1] != 0),
                            v1_dec[t + 1] == v2_dec[t + 1],
                        )
                    )

            # Negated temporal property: ◇ (halted[t] ∨ conflicting_decisions[t])
            bad_states = []
            for t in range(1, steps):
                bad_states.append(halted[t])
                bad_states.append(z3.And(v1_dec[t] != 0, v2_dec[t] != 0, v1_dec[t] != v2_dec[t]))
            solver.add(z3.Or(*bad_states))

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                trace_steps = []
                w_steps = []
                for t in range(steps):
                    st = {
                        "step": t,
                        "round": m.eval(rnd[t], model_completion=True).as_long(),
                        "wal_undecided": z3.is_true(m.eval(wal_undecided[t], model_completion=True)),
                        "restarted": z3.is_true(m.eval(restarted[t], model_completion=True)),
                        "halted": z3.is_true(m.eval(halted[t], model_completion=True)),
                        "v1_dec": m.eval(v1_dec[t], model_completion=True).as_long(),
                        "v2_dec": m.eval(v2_dec[t], model_completion=True).as_long(),
                    }
                    w_steps.append(st)
                    trace_steps.append(
                        f"t={t}: round={st['round']} wal_undecided={st['wal_undecided']} "
                        f"restarted={st['restarted']} halted={st['halted']} dec=({st['v1_dec']},{st['v2_dec']})"
                    )
                return ProofOracleResult(
                    oracle_kind="bmc_temporal",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={"steps": w_steps},
                    trace=trace_steps,
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Bounded temporal check (k={steps}) found BFT consensus safety/liveness violation trace.",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="bmc_temporal",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[f"□ (¬halted ∧ agreement) proved up to depth k={steps} (UNSAT counterexample)."],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Bounded model checker proved BFT consensus invariant up to depth k={steps} (UNSAT).",
                )

        elif template == "toctou_check_use_window":
            fd_pinned = bool(p.get("fd_pinned", False))
            # t0: path verified inside jail; t1: attacker may swap symlink if not fd_pinned; t2: path opened
            t0_in_jail = z3.Bool("t0_in_jail")
            t1_attacker_swaps_symlink = z3.Bool("t1_attacker_swaps_symlink")
            t2_resolved_in_jail = z3.Bool("t2_resolved_in_jail")

            solver.add(t0_in_jail == z3.BoolVal(True))
            if fd_pinned:
                # Directory fd pinning + O_NOFOLLOW prevents symlink swap between check and use
                solver.add(t2_resolved_in_jail == t0_in_jail)
            else:
                solver.add(t2_resolved_in_jail == z3.And(t0_in_jail, z3.Not(t1_attacker_swaps_symlink)))

            # BadState: check succeeded at t0, but use escaped jail at t2
            solver.add(t0_in_jail, z3.Not(t2_resolved_in_jail))

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                return ProofOracleResult(
                    oracle_kind="bmc_temporal",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={"t0_in_jail": True, "t1_attacker_swaps_symlink": True, "t2_resolved_in_jail": False},
                    trace=[
                        "t=0 [check]: Path verified inside jail root.",
                        "t=1 [race]:  Unpinned path swapped to external symlink by concurrent actor.",
                        "t=2 [use]:   Re-resolved path escapes jail root -> TOCTOU violation.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Bounded model checker synthesized 3-step TOCTOU race counterexample.",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="bmc_temporal",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=["Pinned directory descriptor + O_NOFOLLOW eliminates TOCTOU window (UNSAT)."],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Bounded model checker proved TOCTOU window is closed by fd pinning (UNSAT).",
                )

        return ProofOracleResult(
            oracle_kind="bmc_temporal",
            template=template,
            status=STATUS_UNKNOWN,
            epistemic_effect="NO_OP",
            solver_version=z3_ver,
            elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
            rationale=f"Unknown temporal template '{template}' or Z3 unknown.",
        )

    # =========================================================================
    # 3. Non-Interference & Information-Flow Proofs (Trust-Boundary Proofs)
    #    ∀h1, h2. f(h1, l) =_L f(h2, l)   via 2-copy Z3 self-composition
    # =========================================================================

    @classmethod
    @with_z3_lock
    def verify_non_interference(
        cls,
        template: str = "integrity_trust_boundary",
        *,
        params: Optional[Dict[str, Any]] = None,
        timeout_ms: Optional[int] = DEFAULT_TIMEOUT_MS,
    ) -> ProofOracleResult:
        t0 = time.monotonic()
        z3, z3_ver = _get_z3()
        p = dict(params or {})
        if z3 is None:
            return ProofOracleResult(
                oracle_kind="non_interference",
                template=template,
                status=STATUS_UNKNOWN,
                epistemic_effect="NO_OP",
                solver_version=z3_ver,
                elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
                rationale="z3-solver unavailable.",
            )

        solver = z3.Solver()
        if timeout_ms is not None and int(timeout_ms) > 0:
            solver.set("timeout", max(200, int(timeout_ms)))

        if template in ("integrity_trust_boundary", "caller_trusted_config_only", "workflow_user_env_override"):
            # 2-Copy Integrity Non-Interference:
            # Hold `trusted_config` equal across run1 & run2; vary ONLY `untrusted_input`.
            # If `sink_1 != sink_2` is UNSAT, the attacker CANNOT influence the security sink
            # without already controlling trusted developer configuration (same-trust-level non-bug!).
            untrusted_influences_sink = bool(
                p.get(
                    "untrusted_influences_sink",
                    False if template == "caller_trusted_config_only" else True,
                )
            )
            sanitizer_strips_privileged_keys = bool(p.get("sanitizer_strips_privileged_keys", False))

            trusted_cfg_1 = z3.Int("trusted_cfg_run1")
            trusted_cfg_2 = z3.Int("trusted_cfg_run2")
            untrusted_1 = z3.Int("untrusted_in_run1")
            untrusted_2 = z3.Int("untrusted_in_run2")

            # Relational precondition: identical trusted config, distinct untrusted attacker inputs
            solver.add(trusted_cfg_1 == trusted_cfg_2, trusted_cfg_1 == 100)
            solver.add(untrusted_1 != untrusted_2, untrusted_1 >= 1, untrusted_2 >= 1)

            def _eval_sink(t_cfg, u_in):
                if untrusted_influences_sink and not sanitizer_strips_privileged_keys:
                    # e.g. Vercel workflow `Object.assign(process.env, userEnvMap)` overrides tenant scope
                    return u_in
                # Trusted-only config (SDK baseURL, CLI flag, or allowlisted env merge)
                return t_cfg

            sink_1 = _eval_sink(trusted_cfg_1, untrusted_1)
            sink_2 = _eval_sink(trusted_cfg_2, untrusted_2)

            # Existential falsification of non-interference: ∃ u1, u2. sink(t, u1) ≠ sink(t, u2)
            solver.add(sink_1 != sink_2)

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w = {
                    "trusted_config_fixed": m.eval(trusted_cfg_1, model_completion=True).as_long(),
                    "untrusted_input_run1": m.eval(untrusted_1, model_completion=True).as_long(),
                    "untrusted_input_run2": m.eval(untrusted_2, model_completion=True).as_long(),
                    "security_sink_run1": m.eval(sink_1, model_completion=True).as_long(),
                    "security_sink_run2": m.eval(sink_2, model_completion=True).as_long(),
                }
                return ProofOracleResult(
                    oracle_kind="non_interference",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness=w,
                    trace=[
                        f"1. Fix trusted developer/server config = {w['trusted_config_fixed']} across both executions.",
                        f"2. Vary only untrusted attacker input: run1={w['untrusted_input_run1']} vs run2={w['untrusted_input_run2']}.",
                        f"3. Trusted sink diverges ({w['security_sink_run1']} ≠ {w['security_sink_run2']}) -> true cross-boundary interference!",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="2-copy Z3 relational check proved untrusted input crosses into trusted sink (SAT).",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="non_interference",
                    template=template,
                    status=STATUS_NON_INTERFERING,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[
                        "1. Fix trusted developer/caller config across both executions.",
                        "2. ∀ untrusted_1, untrusted_2: security_sink(run1) == security_sink(run2) (UNSAT divergence).",
                        "3. Finding relies strictly on trusted caller configuration — NOT a cross-boundary vulnerability.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="2-copy Z3 proved Integrity Non-Interference (UNSAT): untrusted input cannot influence sink; same-trust-level non-bug.",
                )

        elif template == "safe_buffer_byte_mutation":
            # Models Rails `ActiveSupport::SafeBuffer` preserving `html_safe?` across unsafe byte mutation
            mutation_clears_html_safe = bool(p.get("mutation_clears_html_safe", False))
            u1 = z3.String("untrusted_bytes_1")
            u2 = z3.String("untrusted_bytes_2")
            solver.add(u1 != u2, z3.Length(u1) >= 1, z3.Length(u2) >= 1)
            solver.add(z3.Contains(u2, z3.StringVal("<script>")))

            # If html_safe remains True after untrusted mutation, output renders raw untrusted bytes;
            # if cleared, renderer escapes both to a safe canonical constant representation.
            out_1 = z3.StringVal("ESCAPED_SAFE") if mutation_clears_html_safe else u1
            out_2 = z3.StringVal("ESCAPED_SAFE") if mutation_clears_html_safe else u2
            solver.add(out_1 != out_2)

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w = {
                    "untrusted_bytes_1": _clean_z3_str(m.eval(u1, model_completion=True)),
                    "untrusted_bytes_2": _clean_z3_str(m.eval(u2, model_completion=True)),
                    "html_safe_preserved": True,
                }
                return ProofOracleResult(
                    oracle_kind="non_interference",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness=w,
                    trace=[
                        "1. Untrusted bytes mutate SafeBuffer while `html_safe?` remains True.",
                        f"2. Trusted HTML output diverges ({w['untrusted_bytes_1']!r} vs {w['untrusted_bytes_2']!r}) -> XSS interference.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="2-copy Z3 proved SafeBuffer mutation violates integrity non-interference (SAT).",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="non_interference",
                    template=template,
                    status=STATUS_NON_INTERFERING,
                    epistemic_effect="FORCE_REFUTED",
                    trace=["Clearing `html_safe?` on mutation restores non-interference (UNSAT)."],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Z3 proved SafeBuffer clears html_safe? on mutation (NON_INTERFERING).",
                )

        elif template == "confidentiality_secret_leak":
            # 2-Copy Confidentiality Non-Interference:
            # Equal public inputs, distinct high secrets -> does public observer output differ?
            secret_leaks_to_output = bool(p.get("secret_leaks_to_output", True))
            pub_in_1 = z3.Int("pub_in_1")
            pub_in_2 = z3.Int("pub_in_2")
            sec_1 = z3.Int("secret_1")
            sec_2 = z3.Int("secret_2")

            solver.add(pub_in_1 == pub_in_2, sec_1 != sec_2)
            obs_1 = sec_1 if secret_leaks_to_output else pub_in_1
            obs_2 = sec_2 if secret_leaks_to_output else pub_in_2
            solver.add(obs_1 != obs_2)

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w = {
                    "secret_1": m.eval(sec_1, model_completion=True).as_long(),
                    "secret_2": m.eval(sec_2, model_completion=True).as_long(),
                    "public_obs_1": m.eval(obs_1, model_completion=True).as_long(),
                    "public_obs_2": m.eval(obs_2, model_completion=True).as_long(),
                }
                return ProofOracleResult(
                    oracle_kind="non_interference",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness=w,
                    trace=[
                        f"1. Distinct secrets ({w['secret_1']} vs {w['secret_2']}) under identical public input.",
                        f"2. Public observer sees differing outputs ({w['public_obs_1']} ≠ {w['public_obs_2']}) -> confidentiality leak.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="2-copy Z3 proved confidentiality non-interference violation (SAT).",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="non_interference",
                    template=template,
                    status=STATUS_NON_INTERFERING,
                    epistemic_effect="FORCE_REFUTED",
                    trace=["Public observation is independent of high secret (UNSAT divergence)."],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="2-copy Z3 proved confidentiality non-interference holds (UNSAT).",
                )

        elif template == "developer_policy_pattern_casing":
            # 2-Copy Integrity Non-Interference for case-sensitive host matcher downstream of
            # WHATWG `new URL().hostname` lowercasing: fix canonical developer policy across both
            # runs and vary only attacker URL casing between run 1 and run 2 (8-bit ASCII BitVec).
            bv_a, bv_z = z3.BitVecVal(ord("a"), 8), z3.BitVecVal(ord("z"), 8)
            bv_A, bv_Z = z3.BitVecVal(ord("A"), 8), z3.BitVecVal(ord("Z"), 8)
            bv_0, bv_9 = z3.BitVecVal(ord("0"), 8), z3.BitVecVal(ord("9"), 8)
            bv_dot, bv_dash = z3.BitVecVal(ord("."), 8), z3.BitVecVal(ord("-"), 8)
            bv_32 = z3.BitVecVal(32, 8)

            def _fold(b_sym: Any) -> Any:
                return z3.If(z3.And(z3.UGE(b_sym, bv_A), z3.ULE(b_sym, bv_Z)), b_sym + bv_32, b_sym)

            def _valid_dns(b_sym: Any, *, allow_upper: bool) -> Any:
                lo = z3.Or(
                    z3.And(z3.UGE(b_sym, bv_a), z3.ULE(b_sym, bv_z)),
                    z3.And(z3.UGE(b_sym, bv_0), z3.ULE(b_sym, bv_9)),
                    b_sym == bv_dot,
                    b_sym == bv_dash,
                )
                return z3.Or(lo, z3.And(z3.UGE(b_sym, bv_A), z3.ULE(b_sym, bv_Z))) if allow_upper else lo

            c1 = z3.BitVec("attacker_char_run1", 8)
            c2 = z3.BitVec("attacker_char_run2", 8)
            pat_c = z3.BitVec("canonical_policy_char", 8)
            solver.add(_valid_dns(c1, allow_upper=True))
            solver.add(_valid_dns(c2, allow_upper=True))
            solver.add(_valid_dns(pat_c, allow_upper=False))
            # Both attacker inputs refer to the same DNS label differing only in ASCII case
            solver.add(_fold(c1) == _fold(c2))
            decision_run1 = (_fold(c1) == pat_c)
            decision_run2 = (_fold(c2) == pat_c)
            solver.add(decision_run1 != decision_run2)

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="non_interference",
                    template=template,
                    status=STATUS_NON_INTERFERING,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[
                        "1. Fix canonical developer host policy across both runs.",
                        "2. Vary only attacker URL casing (`fold(u1) == fold(u2)`).",
                        "3. `decision(run1) != decision(run2)` is UNSAT -> attacker URL casing has zero influence on policy decision.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=(
                        "2-copy Z3 proved attacker URL casing cannot alter policy enforcement downstream of "
                        "WHATWG `new URL().hostname`; any mismatch stems solely from developer policy config."
                    ),
                )

        return ProofOracleResult(
            oracle_kind="non_interference",
            template=template,
            status=STATUS_UNKNOWN,
            epistemic_effect="NO_OP",
            solver_version=z3_ver,
            elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
            rationale=f"Unknown non-interference template '{template}'.",
        )

    # =========================================================================
    # 4. Equivalence & Bisimulation Proofs (Differential Conformance)
    #    ∃x. Interpret_A(x) ≠ Interpret_B(x) ∧ CrossesBoundary(x)
    # =========================================================================

    @classmethod
    @with_z3_lock
    def verify_differential_equivalence(
        cls,
        template: str = "duplicate_query_param_first_vs_last",
        *,
        params: Optional[Dict[str, Any]] = None,
        timeout_ms: Optional[int] = DEFAULT_TIMEOUT_MS,
    ) -> ProofOracleResult:
        t0 = time.monotonic()
        z3, z3_ver = _get_z3()
        p = dict(params or {})
        if z3 is None:
            return ProofOracleResult(
                oracle_kind="diff_equivalence",
                template=template,
                status=STATUS_UNKNOWN,
                epistemic_effect="NO_OP",
                solver_version=z3_ver,
                elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
                rationale="z3-solver unavailable.",
            )

        solver = z3.Solver()
        if timeout_ms is not None and int(timeout_ms) > 0:
            solver.set("timeout", max(200, int(timeout_ms)))

        if template == "duplicate_query_param_first_vs_last":
            # Models Shopify OAuth callback HMAC differential:
            # Parser A (HMAC signature verifier) reads first `shop` value; Parser B (handler) reads last.
            reject_duplicate_keys = bool(p.get("reject_duplicate_keys", False))
            signed_val = str(p.get("signed_value") or "victim.myshopify.com")
            param_name = str(p.get("param_name") or "shop")

            v1 = z3.String("first_val")
            v2 = z3.String("second_val")
            has_dup = z3.Bool("has_duplicate_key")

            solver.add(v1 == z3.StringVal(signed_val))
            solver.add(z3.Length(v2) >= 6, z3.Length(v2) <= 24)
            solver.add(z3.InRe(v2, z3.Concat(z3.Plus(z3.Range("a", "z")), z3.Re(".evil"))))

            if reject_duplicate_keys:
                solver.add(z3.Not(has_dup))

            interp_a = v1
            interp_b = z3.If(has_dup, v2, v1)
            query = z3.If(
                has_dup,
                z3.Concat(z3.StringVal(f"{param_name}="), v1, z3.StringVal(f"&{param_name}="), v2),
                z3.Concat(z3.StringVal(f"{param_name}="), v1),
            )

            # Differential condition: Parser A validates signed_val, Parser B executes different value!
            solver.add(interp_a == z3.StringVal(signed_val), interp_a != interp_b)

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w_q = _clean_z3_str(m.eval(query, model_completion=True))
                w_a = _clean_z3_str(m.eval(interp_a, model_completion=True))
                w_b = _clean_z3_str(m.eval(interp_b, model_completion=True))
                return ProofOracleResult(
                    oracle_kind="diff_equivalence",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={"query_string": w_q, "interpret_a": w_a, "interpret_b": w_b},
                    trace=[
                        f"1. Wire query string: '{w_q}'",
                        f"2. Parser A (HMAC verifier) extracts '{w_a}' -> signature valid.",
                        f"3. Parser B (route handler) extracts '{w_b}' -> trust boundary bypassed!",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 synthesized duplicate-parameter differential witness '{w_q}'.",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="diff_equivalence",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=["Duplicate key rejection guarantees Interpret_A(x) == Interpret_B(x) (UNSAT divergence)."],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Z3 proved parsers are equivalent when duplicate keys are rejected (UNSAT).",
                )

        elif template == "http_connection_ows_split":
            # Models WEBrick `split_field(/,\s+/)` vs RFC 9110 §7.6.1 OWS comma tokenization
            uses_rfc9110_strip = bool(p.get("uses_rfc9110_strip", False))
            sep = z3.String("separator")
            # RFC 9110 valid comma separators with optional whitespace (OWS)
            solver.add(
                z3.Or(
                    sep == z3.StringVal(","),
                    sep == z3.StringVal(", "),
                    sep == z3.StringVal(" , "),
                    sep == z3.StringVal("\t,\t"),
                )
            )
            header_val = z3.Concat(z3.StringVal("close"), sep, z3.StringVal("x-internal-auth"))

            # Parser A (RFC 9110): always recognizes `x-internal-auth` as hop-by-hop
            a_strips_token = z3.BoolVal(True)
            # Parser B: legacy `/,\s+/` requires whitespace immediately AFTER the comma
            b_strips_token = z3.BoolVal(True) if uses_rfc9110_strip else z3.Or(
                sep == z3.StringVal(", "),
                sep == z3.StringVal(" , "),
                sep == z3.StringVal("\t,\t"),
            )
            solver.add(a_strips_token != b_strips_token)

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w_hdr = _clean_z3_str(m.eval(header_val, model_completion=True))
                return ProofOracleResult(
                    oracle_kind="diff_equivalence",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={
                        "connection_header": w_hdr,
                        "interpret_a_rfc9110": ["close", "x-internal-auth"],
                        "interpret_b_legacy": [w_hdr],
                    },
                    trace=[
                        f"1. Valid RFC 9110 header: 'Connection: {w_hdr}'",
                        "2. RFC 9110 parser splits into ['close', 'x-internal-auth'] and strips hop-by-hop header.",
                        "3. Legacy `/,\\s+/` parser fails to split without trailing space -> forwards hop-by-hop header!",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 synthesized RFC 9110 OWS differential witness 'Connection: {w_hdr}'.",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="diff_equivalence",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=["Comma-split + OWS strip matches RFC 9110 across all separators (UNSAT divergence)."],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Z3 proved RFC 9110 OWS compliance across all valid separators (UNSAT).",
                )

        elif template == "cdn_wildcard_vs_origin_guard":
            # Models Vercel Nitro CDN wildcard offload vs h3 origin open-redirect / dot-segment guard
            cdn_normalizes_before_match = bool(p.get("cdn_normalizes_before_match", False))
            raw_suffix = z3.String("raw_suffix")
            solver.add(
                z3.Or(
                    raw_suffix == z3.StringVal("docs"),
                    raw_suffix == z3.StringVal("../admin"),
                    raw_suffix == z3.StringVal("//evil.example"),
                )
            )
            req_path = z3.Concat(z3.StringVal("/public/"), raw_suffix)
            is_malicious = z3.Or(
                z3.Contains(raw_suffix, z3.StringVal("..")),
                z3.PrefixOf(z3.StringVal("//"), raw_suffix),
            )
            # Origin `h3` guard always blocks dot-segments & protocol-relative external hosts
            origin_allows = z3.Not(is_malicious)
            # CDN edge wildcard `/public/*` allows unnormalized paths unless `cdn_normalizes_before_match`
            cdn_allows = z3.Not(is_malicious) if cdn_normalizes_before_match else z3.BoolVal(True)
            solver.add(cdn_allows != origin_allows, is_malicious)

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w_path = _clean_z3_str(m.eval(req_path, model_completion=True))
                return ProofOracleResult(
                    oracle_kind="diff_equivalence",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={"request_path": w_path, "cdn_decision": "ALLOW_OFFLOAD", "origin_h3_decision": "BLOCK"},
                    trace=[
                        f"1. Request path '{w_path}' matches CDN wildcard '/public/*' before normalization.",
                        "2. Origin h3 guard would reject dot-segment / external redirect.",
                        "3. Edge/origin semantic divergence allows CDN-offloaded guard bypass.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 synthesized CDN-vs-origin differential witness '{w_path}'.",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="diff_equivalence",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=["Normalized CDN matches origin h3 guard on all inputs (UNSAT divergence)."],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Z3 proved CDN and origin route guards agree (UNSAT).",
                )

        return ProofOracleResult(
            oracle_kind="diff_equivalence",
            template=template,
            status=STATUS_UNKNOWN,
            epistemic_effect="NO_OP",
            solver_version=z3_ver,
            elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
            rationale=f"Unknown differential template '{template}'.",
        )

    # =========================================================================
    # 5. Separation Logic & Bounded BitVec Memory / Resource Safety
    #    {P} C {Q} over BitVec bounds, arithmetic wraparound, & disjoint regions
    # =========================================================================

    @classmethod
    @with_z3_lock
    def verify_memory_bounds_aliasing(
        cls,
        template: str = "c_buffer_concat_overrun",
        *,
        params: Optional[Dict[str, Any]] = None,
        timeout_ms: Optional[int] = DEFAULT_TIMEOUT_MS,
    ) -> ProofOracleResult:
        t0 = time.monotonic()
        z3, z3_ver = _get_z3()
        p = dict(params or {})
        if z3 is None:
            return ProofOracleResult(
                oracle_kind="bitvec_bounds",
                template=template,
                status=STATUS_UNKNOWN,
                epistemic_effect="NO_OP",
                solver_version=z3_ver,
                elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
                rationale="z3-solver unavailable.",
            )

        solver = z3.Solver()
        if timeout_ms is not None and int(timeout_ms) > 0:
            solver.set("timeout", max(200, int(timeout_ms)))

        if template == "c_buffer_concat_overrun":
            # Models C `strncpy(dst, a, cap_a); strcat(dst, b);` into fixed `dst_cap`
            dst_cap = int(p.get("dst_cap", 256))
            max_a = int(p.get("max_a", 255))
            max_b = int(p.get("max_b", 64))
            bounds_checked = bool(p.get("bounds_checked", False))

            len_a = z3.BitVec("len_a", 32)
            len_b = z3.BitVec("len_b", 32)
            cap = z3.BitVecVal(dst_cap, 32)

            solver.add(z3.ULE(len_a, max_a), z3.ULE(len_b, max_b))
            if bounds_checked:
                # e.g. `snprintf` / `strlcat` caps combined write + NUL within `dst_cap`
                solver.add(z3.ULE(len_a + len_b + 1, cap))

            # BadState: written bytes (len_a + len_b + 1 NUL) exceed dst_cap
            total = z3.ZeroExt(32, len_a) + z3.ZeroExt(32, len_b) + 1
            solver.add(z3.UGT(total, z3.BitVecVal(dst_cap, 64)))

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                wa = m.eval(len_a, model_completion=True).as_long()
                wb = m.eval(len_b, model_completion=True).as_long()
                overflow = (wa + wb + 1) - dst_cap
                return ProofOracleResult(
                    oracle_kind="bitvec_bounds",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={"len_a": wa, "len_b": wb, "dst_cap": dst_cap, "overflow_bytes": overflow},
                    trace=[
                        f"1. First copy writes len_a={wa} bytes into buffer of size {dst_cap}.",
                        f"2. Concatenation appends len_b={wb} + 1 NUL = {wa + wb + 1} bytes -> {overflow}-byte overrun!",
                        "3. Note: Kernel/OEM programs still require Level 4 physical hardware crash logs before submission.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 BitVec found {overflow}-byte buffer overrun witness (len_a={wa}, len_b={wb}, cap={dst_cap}).",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="bitvec_bounds",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[f"∀ len_a, len_b: len_a + len_b + 1 ≤ {dst_cap} (UNSAT overrun)."],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 BitVec proved buffer write stays strictly within {dst_cap} bytes (UNSAT).",
                )

        elif template == "wasi_alloc_mul_wraparound":
            # Models 32-bit `count * elem_size` wraparound bypassing ResourceLimiter
            elem_size = int(p.get("elem_size", 16))
            limit_bytes = int(p.get("limit_bytes", 16 * 1024 * 1024))
            checked_mul = bool(p.get("checked_mul", False))

            count = z3.BitVec("count", 32)
            elem32 = z3.BitVecVal(elem_size, 32)
            prod32 = count * elem32
            prod64 = z3.ZeroExt(32, count) * z3.BitVecVal(elem_size, 64)

            solver.add(z3.UGT(count, 0))
            if checked_mul:
                # Checked multiplication enforces exact 64-bit product <= limit and no 32-bit overflow
                solver.add(z3.ULE(prod64, z3.BitVecVal(limit_bytes, 64)))
            else:
                # Unchecked 32-bit limiter checks wrapped `prod32 <= limit`
                solver.add(z3.ULE(prod32, z3.BitVecVal(limit_bytes, 32)))

            # BadState: true allocation `prod64` exceeds ResourceLimiter cap!
            solver.add(z3.UGT(prod64, z3.BitVecVal(limit_bytes, 64)))

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                wc = m.eval(count, model_completion=True).as_long()
                w32 = (wc * elem_size) & 0xFFFFFFFF
                w64 = wc * elem_size
                return ProofOracleResult(
                    oracle_kind="bitvec_bounds",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={
                        "count": wc,
                        "elem_size": elem_size,
                        "wrapped_32bit_bytes": w32,
                        "actual_64bit_bytes": w64,
                        "limit_bytes": limit_bytes,
                    },
                    trace=[
                        f"1. Guest supplies count={wc} with elem_size={elem_size}.",
                        f"2. Unchecked 32-bit product wraps to {w32} bytes (<= limit {limit_bytes}).",
                        f"3. Host 64-bit allocation requests {w64} bytes -> ResourceLimiter bypassed!",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 BitVec synthesized 32-bit wraparound witness count={wc} ({w32}B wrapped vs {w64}B actual).",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="bitvec_bounds",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=["Checked multiplication prevents 32-bit wraparound past ResourceLimiter (UNSAT)."],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Z3 BitVec proved checked multiplication cannot bypass ResourceLimiter (UNSAT).",
                )

        elif template == "slice_uninit_or_overlap":
            # Models separating-conjunction disjointness / uninitialized padding disclosure (`poll_oneoff`)
            struct_size = int(p.get("struct_size", 32))
            initialized_bytes = int(p.get("initialized_bytes", 21))
            zero_initialized = bool(p.get("zero_initialized", False))

            byte_idx = z3.BitVec("byte_idx", 32)
            solver.add(z3.ULT(byte_idx, z3.BitVecVal(struct_size, 32)))
            if zero_initialized:
                solver.add(z3.BoolVal(False))
            else:
                solver.add(z3.UGE(byte_idx, z3.BitVecVal(initialized_bytes, 32)))

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                idx = m.eval(byte_idx, model_completion=True).as_long()
                uninit_cnt = max(0, struct_size - initialized_bytes)
                return ProofOracleResult(
                    oracle_kind="bitvec_bounds",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness={
                        "struct_size": struct_size,
                        "initialized_bytes": initialized_bytes,
                        "uninitialized_byte_offset": idx,
                        "leaked_bytes_per_event": uninit_cnt,
                    },
                    trace=[
                        f"1. Event struct ({struct_size}B) only initializes {initialized_bytes}B.",
                        f"2. Byte offset {idx} ({uninit_cnt}B/event total) is copied uninitialized to guest memory.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=f"Z3 BitVec found uninitialized memory disclosure at offset {idx} ({uninit_cnt}B/event).",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="bitvec_bounds",
                    template=template,
                    status=STATUS_UNSAT_REFUTED,
                    epistemic_effect="FORCE_REFUTED",
                    trace=["Struct is zero-initialized across all bytes (UNSAT uninit read)."],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Z3 BitVec proved zero-initialized struct leaks 0 uninitialized bytes (UNSAT).",
                )

        return ProofOracleResult(
            oracle_kind="bitvec_bounds",
            template=template,
            status=STATUS_UNKNOWN,
            epistemic_effect="NO_OP",
            solver_version=z3_ver,
            elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
            rationale=f"Unknown memory bounds template '{template}'.",
        )

    # =========================================================================
    # 6. Dolev–Yao Protocol Proofs (Cryptographic & Auth Protocols)
    #    AttackerKnows(secret) ∨ AuthBypass under explicit active attacker model
    # =========================================================================

    @classmethod
    @with_z3_lock
    def verify_dolev_yao_protocol(
        cls,
        template: str = "auth_redirect_channel_model",
        *,
        params: Optional[Dict[str, Any]] = None,
        timeout_ms: Optional[int] = DEFAULT_TIMEOUT_MS,
    ) -> ProofOracleResult:
        t0 = time.monotonic()
        z3, z3_ver = _get_z3()
        p = dict(params or {})
        if z3 is None:
            return ProofOracleResult(
                oracle_kind="dolev_yao",
                template=template,
                status=STATUS_UNKNOWN,
                epistemic_effect="NO_OP",
                solver_version=z3_ver,
                elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
                rationale="z3-solver unavailable.",
            )

        solver = z3.Solver()
        if timeout_ms is not None and int(timeout_ms) > 0:
            solver.set("timeout", max(200, int(timeout_ms)))

        if template == "android_selinux_netlink_reachability":
            # Models Android AOSP SEPolicy (`app_neverallows.te`) outer-layer enforcement on
            # Generic Netlink (`NETLINK_GENERIC` / `genl_register_family`) kernel drivers
            # (precedent: OPPO #4243961 `oplus_dns_hook.c` and #4243946 `frk_netlink.c`).
            selinux_enforcing = bool(p.get("selinux_enforcing", True))
            uses_netlink_generic = bool(p.get("uses_netlink_generic", True))
            driver_requires_cap_net_admin = bool(p.get("driver_requires_cap_net_admin", False))
            has_verified_binder_bridge = bool(p.get("has_verified_binder_bridge", False))
            attacker_is_untrusted_app = bool(p.get("attacker_is_untrusted_app", True))

            aosp_neverallow_blocks = z3.Bool("aosp_neverallow_blocks_genl_socket")
            direct_socket_reachable = z3.Bool("untrusted_app_direct_genl_reachable")
            bridge_reachable = z3.Bool("untrusted_app_binder_bridge_reachable")
            kernel_handler_reachable = z3.Bool("unprivileged_kernel_handler_reachable")

            # AOSP CTS `app_neverallows.te` forbids `all_untrusted_apps` from `netlink_generic_socket`
            solver.add(
                aosp_neverallow_blocks == z3.BoolVal(
                    selinux_enforcing and uses_netlink_generic and attacker_is_untrusted_app
                )
            )
            solver.add(
                direct_socket_reachable == z3.And(
                    z3.Not(aosp_neverallow_blocks),
                    z3.BoolVal(not driver_requires_cap_net_admin),
                )
            )
            solver.add(bridge_reachable == z3.BoolVal(has_verified_binder_bridge))
            solver.add(kernel_handler_reachable == z3.Or(direct_socket_reachable, bridge_reachable))
            solver.add(kernel_handler_reachable)

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w = {
                    "aosp_neverallow_blocks_genl_socket": z3.is_true(m.eval(aosp_neverallow_blocks, model_completion=True)),
                    "untrusted_app_direct_genl_reachable": z3.is_true(m.eval(direct_socket_reachable, model_completion=True)),
                    "untrusted_app_binder_bridge_reachable": z3.is_true(m.eval(bridge_reachable, model_completion=True)),
                }
                trace = [
                    "1. Target kernel handler is reachable from untrusted_app via "
                    + ("verified Binder bridge" if w["untrusted_app_binder_bridge_reachable"] else "direct socket (SELinux permissive or non-genl)")
                    + ".",
                    "2. Level 4 physical on-device reproduction (`dmesg`/KASAN/SELinux proof) is still required for OEM bounty submission.",
                ]
                return ProofOracleResult(
                    oracle_kind="dolev_yao",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness=w,
                    trace=trace,
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Android SELinux reachability oracle confirmed an unblocked path to the kernel Netlink handler (SAT).",
                )
            if res == z3.unsat:
                return ProofOracleResult(
                    oracle_kind="dolev_yao",
                    template=template,
                    status=STATUS_DY_BLOCKED_BY_LAYER,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[
                        "1. AOSP CTS `system/sepolicy/private/app_neverallows.te` enforces `neverallow all_untrusted_apps netlink_generic_socket`.",
                        "2. No verified unprivileged Binder bridge exists (`has_verified_binder_bridge=False`).",
                        "3. Unprivileged reachability is UNSAT -> outer SELinux layer blocks attack (`DY_BLOCKED_BY_LAYER`).",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=(
                        "Android SELinux `app_neverallows.te` blocks `untrusted_app` from creating `netlink_generic_socket` "
                        "(UNSAT / DY_BLOCKED_BY_LAYER; precedent: OPPO #4243961 & #4243946). Requires verified Binder bridge or physical hardware proof."
                    ),
                )

        if template == "parser_downstream_sink_reachability":
            # Models RFC/ABNF parser-lenience findings in standard/parsing libraries vs.
            # concrete unescaped downstream protocol sinks & API capability delta
            # (precedent: HackerOne Ruby #4246031 `URI.parse` / `URI::MailTo#to_mailtext`).
            parser_preserves_ctl = bool(p.get("parser_preserves_ctl", True))
            has_downstream_sink = bool(p.get("has_downstream_sink", False))
            downstream_sink_sanitizes_ctl = bool(p.get("downstream_sink_sanitizes_ctl", False))
            grants_capability_beyond_api_design = bool(p.get("grants_capability_beyond_api_design", True))
            sink_crosses_trust_boundary = bool(p.get("sink_crosses_trust_boundary", True))

            z_preserves = z3.Bool("parser_preserves_ctl")
            z_has_sink = z3.Bool("has_downstream_sink")
            z_sanitizes = z3.Bool("downstream_sink_sanitizes_ctl")
            z_cap_delta = z3.Bool("grants_capability_beyond_api_design")
            z_crosses = z3.Bool("sink_crosses_trust_boundary")
            z_exploitable = z3.Bool("exploitable_downstream_sink_violation")

            solver.add(z_preserves == z3.BoolVal(parser_preserves_ctl))
            solver.add(z_has_sink == z3.BoolVal(has_downstream_sink))
            solver.add(z_sanitizes == z3.BoolVal(downstream_sink_sanitizes_ctl))
            solver.add(z_cap_delta == z3.BoolVal(grants_capability_beyond_api_design))
            solver.add(z_crosses == z3.BoolVal(sink_crosses_trust_boundary))
            solver.add(
                z_exploitable == z3.And(
                    z_preserves,
                    z_has_sink,
                    z3.Not(z_sanitizes),
                    z_cap_delta,
                    z_crosses,
                )
            )
            solver.add(z_exploitable)

            res = solver.check()
            elapsed = round((time.monotonic() - t0) * 1000, 2)
            if res == z3.sat:
                m = solver.model()
                w = {
                    "parser_preserves_ctl": z3.is_true(m.eval(z_preserves, model_completion=True)),
                    "has_downstream_sink": z3.is_true(m.eval(z_has_sink, model_completion=True)),
                    "downstream_sink_sanitizes_ctl": z3.is_true(m.eval(z_sanitizes, model_completion=True)),
                    "grants_capability_beyond_api_design": z3.is_true(m.eval(z_cap_delta, model_completion=True)),
                    "sink_crosses_trust_boundary": z3.is_true(m.eval(z_crosses, model_completion=True)),
                }
                return ProofOracleResult(
                    oracle_kind="dolev_yao",
                    template=template,
                    status=STATUS_SAT_WITNESS,
                    epistemic_effect="CAP_STATIC_INVARIANT",
                    witness=w,
                    trace=[
                        "1. Parser retains raw control characters AND reaches an unescaped downstream sink across a trust boundary with strict capability delta (SAT).",
                        "2. Live 3/3 runtime sink exploitation proof (e.g., HTTP split / SMTP command execution) is still required for PROVEN_RUNTIME / bounty eligibility.",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale="Parser-to-downstream-sink reachability and capability delta are satisfiable (SAT_WITNESS).",
                )
            if res == z3.unsat:
                if not grants_capability_beyond_api_design:
                    return ProofOracleResult(
                        oracle_kind="non_interference",
                        template=template,
                        status=STATUS_NON_INTERFERING,
                        epistemic_effect="FORCE_REFUTED",
                        trace=[
                            "1. Target API already exposes the claimed capability by design (`grants_capability_beyond_api_design=False`, e.g., `URI::MailTo#to_mailtext` `&name=value`).",
                            "2. Strict capability delta over documented API design is UNSAT -> zero new attacker capability (`NON_INTERFERING`).",
                        ],
                        solver_version=z3_ver,
                        elapsed_ms=elapsed,
                        rationale=(
                            "Z3 proved zero capability delta beyond documented API design (UNSAT / NON_INTERFERING; "
                            "precedent: Ruby #4246031 `to_mailtext`). Route to public GitHub hardening issue/PR."
                        ),
                    )
                reason_bits = []
                if downstream_sink_sanitizes_ctl:
                    reason_bits.append("downstream sink rejects/strips control characters (`downstream_sink_sanitizes_ctl=True`)")
                if not has_downstream_sink:
                    reason_bits.append("no concrete unescaped downstream sink traced (`has_downstream_sink=False`)")
                if not sink_crosses_trust_boundary:
                    reason_bits.append("sink does not cross a trust boundary")
                return ProofOracleResult(
                    oracle_kind="dolev_yao",
                    template=template,
                    status=STATUS_DY_BLOCKED_BY_LAYER,
                    epistemic_effect="FORCE_REFUTED",
                    trace=[
                        f"1. Downstream exploitation blocked: {'; '.join(reason_bits) or 'parser preserves no control chars'}.",
                        "2. Exploitable downstream sink reachability is UNSAT -> outer layer blocks attack (`DY_BLOCKED_BY_LAYER`).",
                    ],
                    solver_version=z3_ver,
                    elapsed_ms=elapsed,
                    rationale=(
                        f"Z3 proved downstream sink exploitation is blocked ({'; '.join(reason_bits) or 'mitigated'}; "
                        "UNSAT / DY_BLOCKED_BY_LAYER)."
                    ),
                )

        # Protocol configuration parameters
        tls_enabled = bool(p.get("tls_enabled", True))
        tls_hostname_verified = bool(p.get("tls_hostname_verified", True))
        cookie_httponly = bool(p.get("cookie_httponly", True))
        appends_cookie_to_redirect_url = bool(p.get("appends_cookie_to_redirect_url", False))
        redirect_origin_validated = bool(p.get("redirect_origin_validated", True))
        has_nested_callback = bool(p.get("has_nested_callback", False))
        nested_callback_validated = bool(p.get("nested_callback_validated", True))
        auth_mechanism = str(p.get("auth_mechanism") or "oauth2").lower()
        secret_sent_on_wire = bool(p.get("secret_sent_on_wire", True))

        # Symbolic Dolev-Yao facts
        mitm_active = z3.Bool("dy_mitm_can_intercept_channel")
        attacker_steals_via_network = z3.Bool("dy_steals_secret_on_network")
        attacker_steals_via_redirect_cookie = z3.Bool("dy_steals_cookie_via_redirect_url")
        attacker_hijacks_nested_callback = z3.Bool("dy_hijacks_nested_callback")
        attacker_breaks_legacy_auth = z3.Bool("dy_breaks_legacy_auth")
        attacker_knows_secret_or_bypass = z3.Bool("dy_attacker_wins")

        # Deduction Rule 1: Active network MITM succeeds iff TLS is off OR peer hostname is unverified
        solver.add(mitm_active == z3.BoolVal((not tls_enabled) or (not tls_hostname_verified)))
        solver.add(attacker_steals_via_network == z3.And(mitm_active, z3.BoolVal(secret_sent_on_wire)))

        # Deduction Rule 2: Copying an HttpOnly cookie into a redirect URL bypasses HttpOnly if origin is unvalidated
        # (Directly models `@better-auth/expo` deep-link cookie append when host-only wildcard allows custom scheme)
        solver.add(
            attacker_steals_via_redirect_cookie == z3.BoolVal(
                appends_cookie_to_redirect_url and (not redirect_origin_validated)
            )
        )

        # Deduction Rule 3: Unwrapping nested callbackURL without isTrustedOrigin enables redirect/token theft
        # (Directly models `@better-auth` `oAuthProxy` /callback/:id after hook)
        solver.add(
            attacker_hijacks_nested_callback == z3.BoolVal(
                has_nested_callback and (not nested_callback_validated)
            )
        )

        # Deduction Rule 4: Deprecated weak auth (DIGEST-MD5 / Basic) without TLS
        solver.add(
            attacker_breaks_legacy_auth == z3.BoolVal(
                auth_mechanism in ("digest_md5", "digest-md5", "plaintext", "basic") and (not tls_enabled)
            )
        )

        # Goal: AttackerKnows(secret) ∨ AuthBypass
        solver.add(
            attacker_knows_secret_or_bypass == z3.Or(
                attacker_steals_via_network,
                attacker_steals_via_redirect_cookie,
                attacker_hijacks_nested_callback,
                attacker_breaks_legacy_auth,
            )
        )
        solver.add(attacker_knows_secret_or_bypass)

        res = solver.check()
        elapsed = round((time.monotonic() - t0) * 1000, 2)
        if res == z3.sat:
            m = solver.model()
            w = {
                "dy_steals_secret_on_network": z3.is_true(m.eval(attacker_steals_via_network, model_completion=True)),
                "dy_steals_cookie_via_redirect_url": z3.is_true(m.eval(attacker_steals_via_redirect_cookie, model_completion=True)),
                "dy_hijacks_nested_callback": z3.is_true(m.eval(attacker_hijacks_nested_callback, model_completion=True)),
                "dy_breaks_legacy_auth": z3.is_true(m.eval(attacker_breaks_legacy_auth, model_completion=True)),
                "tls_enabled": tls_enabled,
                "tls_hostname_verified": tls_hostname_verified,
                "cookie_httponly": cookie_httponly,
            }
            trace: List[str] = []
            if w["dy_steals_secret_on_network"]:
                trace.append(
                    f"1. Active Dolev-Yao attacker intercepts channel (tls_enabled={tls_enabled}, "
                    f"tls_hostname_verified={tls_hostname_verified}) -> obtains wire secret."
                )
            if w["dy_steals_cookie_via_redirect_url"]:
                trace.append(
                    "1. Server appends HttpOnly session cookie into redirect URL parameter."
                )
                trace.append(
                    "2. Redirect target bypasses origin/scheme validation -> attacker-controlled URI receives secret cookie!"
                )
            if w["dy_hijacks_nested_callback"]:
                trace.append(
                    "1. Proxy after-hook unwraps nested `callbackURL` without `isTrustedOrigin` check -> attacker receives OAuth callback."
                )
            if w["dy_breaks_legacy_auth"]:
                trace.append(
                    f"1. Legacy auth mechanism '{auth_mechanism}' used without TLS -> Dolev-Yao attacker recovers credentials."
                )
            return ProofOracleResult(
                oracle_kind="dolev_yao",
                template=template,
                status=STATUS_SAT_WITNESS,
                epistemic_effect="CAP_STATIC_INVARIANT",
                witness=w,
                trace=trace,
                solver_version=z3_ver,
                elapsed_ms=elapsed,
                rationale="Dolev-Yao symbolic attacker derived a concrete secret-theft or auth-bypass trace (SAT).",
            )
        if res == z3.unsat:
            return ProofOracleResult(
                oracle_kind="dolev_yao",
                template=template,
                status=STATUS_DY_BLOCKED_BY_LAYER,
                epistemic_effect="FORCE_REFUTED",
                trace=[
                    f"1. Outer protocol layers active: tls={tls_enabled}, hostname_verified={tls_hostname_verified}, "
                    f"redirect_origin_validated={redirect_origin_validated}, nested_callback_validated={nested_callback_validated}.",
                    "2. Dolev-Yao goal `AttackerKnows(secret) ∨ AuthBypass` is UNSATISFIABLE.",
                ],
                solver_version=z3_ver,
                elapsed_ms=elapsed,
                rationale="Dolev-Yao model proved outer protocol layers block active network attacker (UNSAT / DY_BLOCKED_BY_LAYER).",
            )

        return ProofOracleResult(
            oracle_kind="dolev_yao",
            template=template,
            status=STATUS_UNKNOWN,
            epistemic_effect="NO_OP",
            solver_version=z3_ver,
            elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
            rationale="Z3 Dolev-Yao check returned unknown/timeout.",
        )

    # =========================================================================
    # Unified Bug-Class Dispatcher
    # =========================================================================

    @classmethod
    def run_oracle(
        cls,
        technique: str,
        template: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        timeout_ms: Optional[int] = DEFAULT_TIMEOUT_MS,
    ) -> ProofOracleResult:
        tech = str(technique or "").strip().lower()
        if tech in ("smt_string", "smt_string_witness", "string_encoder"):
            return cls.verify_string_encoder_reachability(template, params=params, timeout_ms=timeout_ms)
        if tech in ("bmc_temporal", "temporal", "state_machine"):
            return cls.verify_temporal_state_machine(template, params=params, timeout_ms=timeout_ms)
        if tech in ("non_interference", "info_flow", "trust_boundary"):
            return cls.verify_non_interference(template, params=params, timeout_ms=timeout_ms)
        if tech in ("diff_equivalence", "differential", "equivalence"):
            return cls.verify_differential_equivalence(template, params=params, timeout_ms=timeout_ms)
        if tech in ("bitvec_bounds", "memory_bounds", "separation_logic"):
            return cls.verify_memory_bounds_aliasing(template, params=params, timeout_ms=timeout_ms)
        if tech in ("dolev_yao", "protocol", "crypto_protocol"):
            return cls.verify_dolev_yao_protocol(template, params=params, timeout_ms=timeout_ms)

        _, z3_ver = _get_z3()
        return ProofOracleResult(
            oracle_kind=tech or "unknown",
            template=template,
            status=STATUS_UNKNOWN,
            epistemic_effect="NO_OP",
            solver_version=z3_ver,
            rationale=f"Unsupported mathematical proof technique '{technique}'.",
        )


__all__ = [
    "ORACLE_KIND_TO_EPISTEMIC_ID",
    "ProofOracleResult",
    "ProofOracleSuite",
    "REFUTING_ORACLE_STATUSES",
    "STATUS_DY_BLOCKED_BY_LAYER",
    "STATUS_NON_INTERFERING",
    "STATUS_SAT_WITNESS",
    "STATUS_UNKNOWN",
    "STATUS_UNSAT_REFUTED",
]
