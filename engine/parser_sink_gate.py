"""
RFCHunt Gate 5: RFC/ABNF Parser-Lenience vs. Exploitable Downstream Sink Gate
(`engine/parser_sink_gate.py`)
=============================================================================

Separates **specification/ABNF deviations in permissive parsing libraries**
(e.g., HackerOne Ruby `#4246031`: `URI.parse` / `URI::MailTo` preserving raw
`\r`, `\n`, and ASCII control characters) from **exploitable downstream sinks**
without silently dropping any finding (`dropped_count == 0`).

Two orthogonal security conditions MUST hold for a standalone parser/spec
deviation in a standard library or parsing package to qualify for bug bounty
submission:

  1. **Strict Capability Delta Beyond Documented API Design**:
     The alleged injection/bypass must grant a capability that the API does NOT
     already intentionally expose by design (e.g., `URI::MailTo#to_mailtext`
     intentionally maps query parameters `&name=value` into RFC 822 headers,
     so injecting headers via CRLF in `to_mailtext` yields zero capability delta).
  2. **Concrete Unescaped Downstream Sink**:
     Isolated parser-output reproduction (e.g., running `URI.parse(...).opaque`
     or `to_mailtext` in a REPL and observing `\r\n` in stdout) is NOT sink
     exploitation. There must be a verified trace into an actual unescaped
     downstream sink (HTTP header writer, SMTP socket, proxy framer, or log/cmd
     sink) whose own layer does NOT already neutralize control characters.

Verdict Lattice (Lossless — Never Deletes Findings):
  - `NOT_APPLICABLE`: Not a standalone parser/RFC-compliance library finding
    (e.g., live HTTP reverse proxy, web app endpoint, auth guard, kernel, WASM).
  - `NO_CAPABILITY_DELTA_BY_DESIGN`: API already exposes the claimed capability
    by design -> `GITHUB_HARDENING_PR` / `informative_prevented`.
  - `DOWNSTREAM_SINK_MITIGATED_BY_LAYER`: Downstream consumer/transport layer
    (e.g., modern `Net::HTTP` / `Net::SMTP`) rejects control characters ->
    Z3 `DY_BLOCKED_BY_LAYER` -> `REFUTED` / `HOLD_DO_NOT_SUBMIT`.
  - `SPEC_DEVIATION_NO_DOWNSTREAM_SINK`: Real RFC/ABNF lenience quirk in a
    standalone parser library with no verified unescaped downstream sink ->
    `GITHUB_HARDENING_PR` / `hardening_pr_only`.
  - `EXPLOITABLE_DOWNSTREAM_SINK_VERIFIED`: Verified unescaped downstream sink
    with strict capability delta -> proceeds to normal Level 3/4 bounty gates.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Any, Dict, Optional


VERDICT_NOT_APPLICABLE = "NOT_APPLICABLE"
VERDICT_NO_CAPABILITY_DELTA = "NO_CAPABILITY_DELTA_BY_DESIGN"
VERDICT_DOWNSTREAM_MITIGATED = "DOWNSTREAM_SINK_MITIGATED_BY_LAYER"
VERDICT_SPEC_NO_SINK = "SPEC_DEVIATION_NO_DOWNSTREAM_SINK"
VERDICT_HELPER_STRING_NO_SINK = "HELPER_RETURNS_STRING_NO_DEPLOYED_SINK"
VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT = "OFFLINE_OUTBOUND_PATH_REWRITE_NO_LIVE_AUTHZ_IMPACT"
VERDICT_EXPLOITABLE_SINK = "EXPLOITABLE_DOWNSTREAM_SINK_VERIFIED"

# Precedent: HackerOne Shopify #4337770 (`Shopify\Utils::getEmbeddedAppUrl()` in deprecated PHP SDK)
# A pure URL/string-constructor helper tested offline only demonstrates control over a returned
# string, NOT a deployed application issuing an HTTP redirect or passing CRLF into an HTTP header.
_URL_STRING_HELPER_RX = re.compile(
    r"(?:"
    r"\b(?:getEmbeddedAppUrl|Utils::get[A-Za-z0-9_]*Url|build[A-Za-z0-9_]*Url|construct[A-Za-z0-9_]*Url|"
    r"format[A-Za-z0-9_]*Url|create[A-Za-z0-9_]*Url|sanitize[A-Za-z0-9_]*Url)\b"
    r"|\bhelper\s+(?:only\s+)?(?:constructs?|builds?|returns?)\s+(?:a\s+)?(?:url\s+)?string\b"
    r"|\bdoes\s+not\s+issue\s+(?:a|an\s+http)\s+redirect\b"
    r"|\bcontrol\s+over\s+the\s+returned\s+(?:value|string|url)\b"
    r"|\boffline\s+(?:php|python|node|js|ruby|sdk|unit)\s+tests?[^.\n]{0,80}\b(?:returned\s+(?:url|string|value)|constructs?\s+(?:a\s+)?url|helper)\b"
    r"|\burl\s+authority\s+injection\b.{0,80}\b(?:helper|utils|sdk|returns?\s+a\s+url)\b"
    r")",
    re.IGNORECASE,
)

_DEPLOYED_HTTP_REDIRECT_OR_HEADER_SINK_RX = re.compile(
    r"(?:"
    r"\bHTTP/(?:1\.[01]|2)\s+30[12378]\b[\s\S]{0,400}\bLocation\s*:"
    r"|\bHTTP/(?:1\.[01]|2)\s+\d{3}[\s\S]{0,400}(?:Set-Cookie:|X-Injected:|HTTP/(?:1\.[01]|2)\s+\d{3})"
    r"|\bdeployed\s+(?:application|service|endpoint)\s+(?:redirected|issued\s+a\s+30[12378]|injected\s+http\s+response\s+header)\b"
    r")",
    re.IGNORECASE,
)

# Precedent: HackerOne Cloudflare #4337681 (`mcp-server-cloudflare` `fetchCloudflareApi` closed N/A):
# Offline tests showing a tool argument changes/rewrites an outbound API path using the caller's
# own connected credential do NOT prove the live API accepted an unauthorized read/write or that
# an outside attacker can trigger one across another user's session.
_OFFLINE_OUTBOUND_API_PATH_REWRITE_RX = re.compile(
    r"(?:"
    r"\bfetchCloudflareApi\b"
    r"|\bmcp[-_]server[-_]cloudflare\b.{0,120}\b(?:path\s+traversal|account[- ]scope|outbound\s+(?:api\s+)?path)\b"
    r"|\b(?:changes?|rewrites?|alters?|traverses?)\s+(?:the\s+)?outbound\s+(?:api\s+)?(?:path|url|request)\b"
    r"|\boutbound\s+(?:api\s+)?(?:path|url)\s+(?:traversal|rewrite|injection)\b"
    r"|\b(?:account[- ]scope\s+bypass|arbitrary\s+authenticated\s+(?:get|post|put|delete)\s+redirection)\b.{0,120}\b(?:mcp|sdk|offline|tool\s+argument|connected\s+credential)\b"
    r"|\brequest\s+still\s+uses\s+the\s+(?:caller['’]?s\s+)?connected\s+credential\b"
    r")",
    re.IGNORECASE,
)

_LIVE_API_AUTHZ_BYPASS_PROOF_RX = re.compile(
    r"(?:"
    r"\bverified_live_api_authz_bypass\b"
    r"|\blive\s+(?:api|server)\s+accepted\s+(?:an\s+)?unauthorized\s+(?:read|write)\b"
    r"|\bcross[- ](?:account|tenant|session)\s+(?:read|write|data\s+leak|exfiltration)\s+(?:confirmed|verified|proven)\b"
    r"|\boutside\s+attacker\s+triggered\b.{0,80}\banother\s+user['’]?s\s+session\b"
    r"|\bHTTP/(?:1\.[01]|2)\s+20[014]\b[\s\S]{0,400}\b(?:cross[- ](?:account|tenant)|unauthorized\s+(?:read|write|account))\b"
    r")",
    re.IGNORECASE,
)

_PARSER_SPEC_SIGNAL_RX = re.compile(
    r"(?:"
    r"\bRFC[\s\-]?(?:2396|3986|5322|6068|822|7230|9110)\b"
    r"|\bABNF\b"
    r"|\b(?:URI\.parse|URI::MailTo|URI::RFC3986_Parser|URI::RFC2396_Parser|urllib\.parse|urlparse|urlsplit|net/url|url\.Parse|WHATWG\s+URL)\b"
    r"|\b(?:opaque\s+URI|mailto\s+URI|permissive\s+parser|lenient\s+parser|parser\s+quirk|strict\s+RFC|spec(?:ification)?\s+(?:violation|deviation|compliance))\b"
    r"|\b(?:preserves?\s+raw\s+(?:CR/?LF|CRLF|control\s+char)|raw\s+(?:CR/?LF|CRLF)\s+and\s+control\s+char|control\s+character(?:s)?\s+(?:retention|in\s+URI\.parse))\b"
    r")",
    re.IGNORECASE,
)

_STANDALONE_PARSER_LIB_RX = re.compile(
    r"(?:"
    r"(?:^|/)(?:lib/uri|ruby/uri|uri/|urllib|net/url|urlparse|parser)(?:/|$|\.)"
    r"|\b(?:rfc3986_parser\.rb|rfc2396_parser\.rb|mailto\.rb|generic\.rb|uri\.rb)\b"
    r"|\b(?:URI\.parse|URI::MailTo|URI::RFC3986_Parser|urllib\.parse|url\.Parse|standard\s+library\s+parser|stdlib\s+parser|parsing\s+library)\b"
    r")",
    re.IGNORECASE,
)

# Negative guard: live network servers, proxies, gateways, and auth/origin enforcers
# ARE themselves the trust-boundary framing or enforcement layer, NOT passive stdlib parsers.
_LIVE_SERVER_OR_BOUNDARY_ENFORCER_RX = re.compile(
    r"(?:"
    r"\b(?:HTTPProxyServer|ReverseProxy|request\s+smuggl|CL\.TE|TE\.CL|H2\.|HTTP/2\s+(?:desync|race)|"
    r"hop[- ]by[- ]hop\s+header|nginx|envoy|haproxy|caddy|traefik|webrick|"
    r"trustedOrigins|isTrustedOrigin|oAuthProxy|callbackURL|oauth2?\s+(?:token|redirect|resource)|"
    r"GraphQL\s+BOLA|IDOR|SSRF\s+to\s+metadata|kernel\s+driver|netlink|wasmtime|WASI)\b"
    r")",
    re.IGNORECASE,
)

_INTENTIONAL_CAPABILITY_API_RX = re.compile(
    r"(?:"
    r"\b(?:to_mailtext|to_rfc822text)\b"
    r"|\b(?:already\s+(?:allowed|exposed|possible|supported)\s+(?:via|through|by)\s+(?:standard\s+)?(?:query|header|api|parameter))\b"
    r"|\b(?:intentionally\s+(?:allows?|maps?|serializes?)\s+arbitrary\s+headers?)\b"
    r")",
    re.IGNORECASE,
)

_DOWNSTREAM_MITIGATED_RX = re.compile(
    r"(?:"
    r"\b(?:Net::HTTP|Net::SMTP|http\.client|net/http)\s+(?:already\s+)?(?:rejects?|strips?|blocks?|sanitizes?|validates?)\s+(?:raw\s+)?(?:CR/?LF|CRLF|control|newline|header)\b"
    r"|\bdownstream\s+(?:sink|client|layer|socket)\s+(?:already\s+)?(?:rejects?|strips?|blocks?|sanitizes?|neutralizes?)\b"
    r"|\b(?:real\s+)?(?:proxies|proxy|nginx|haproxy|envoy)\s+(?:already\s+)?(?:rejects?|strips?|blocks?|drops?)\s+(?:the\s+)?(?:malformed|invalid|bad)\s+(?:response|bytes|header|chunk|framing)\b"
    r")",
    re.IGNORECASE,
)

_CLIENT_HTTP_RESPONSE_FRAMING_RX = re.compile(
    r"(?:"
    r"\b(?:Net::HTTP|net-http|http\.client|urllib3|faraday|httparty)\b.*\b(?:response\s+framing|malformed\s+response|response\s+parser|chunked\s+response|status\s+line)\b"
    r"|\bclient[- ]side\s+HTTP\s+response\s+(?:framing|parsing|desync)\b"
    r")",
    re.IGNORECASE,
)

_CONCRETE_WIRE_SINK_TRACE_RX = re.compile(
    r"(?:"
    r"\b(?:HTTP/1\.[01]\s+\d{3}[\s\S]{0,400}HTTP/1\.[01]\s+\d{3})\b"
    r"|\b(?:response\s+splitting|second\s+HTTP\s+response|smuggled\s+request\s+executed)\b"
    r"|\b(?:250\s+2\.1\.5|354\s+(?:End\s+data|Go\s+ahead)|SMTP\s+command\s+executed|injected\s+RCPT\s+TO\s+accepted)\b"
    r"|\b(?:raw\s+socket\s+write\s+confirmed|unescaped\s+downstream\s+sink\s+exploited)\b"
    r")",
    re.IGNORECASE,
)

_SINK_TYPE_PATTERNS = (
    ("http_header_writer", re.compile(r"\b(?:http\s+header|response\s+split|net::http|http\s+client|request\s+line)\b", re.IGNORECASE)),
    ("smtp_socket", re.compile(r"\b(?:smtp|rcpt\s+to|mail\s+from|sendmail|mail\s+socket)\b", re.IGNORECASE)),
    ("proxy_wire_framer", re.compile(r"\b(?:proxy|wire\s+fram|request\s+smuggl)\b", re.IGNORECASE)),
    ("log_sink", re.compile(r"\b(?:log\s+inject|syslog|audit\s+log)\b", re.IGNORECASE)),
)


@dataclass
class ParserSinkVerdict:
    """Lossless verdict distinguishing standalone parser RFC quirks from exploitable downstream sinks."""

    verdict: str
    is_bounty_eligible: bool
    is_standalone_parser_spec_finding: bool
    grants_capability_beyond_api_design: bool
    has_verified_downstream_sink: bool
    downstream_sink_sanitizes_ctl: bool
    detected_parser_family: str = "none"
    detected_sink_type: str = "none"
    recommended_route: str = "PROCEED"
    target_ticket_state: str = "ready_to_submit"
    rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ParserSpecVsSinkGate:
    """
    Deterministic Gate 5 triage engine separating RFC/ABNF parser-lenience deviations
    in standard/parsing libraries from concrete exploitable downstream sinks.
    """

    @staticmethod
    def _detect_parser_family(blob: str) -> str:
        low = blob.lower()
        if any(tok in low for tok in ("uri::mailto", "uri.parse", "rfc3986_parser.rb", "lib/uri", "ruby/uri", "mailto.rb")):
            return "ruby_uri"
        if any(tok in low for tok in ("urllib.parse", "urlparse", "urlsplit")):
            return "python_urllib"
        if any(tok in low for tok in ("net/url", "url.parse")):
            return "go_net_url"
        if any(tok in low for tok in ("whatwg", "new url(")):
            return "js_whatwg_url"
        return "generic_rfc_parser"

    @staticmethod
    def _detect_sink_type(finding: Dict[str, Any], blob: str) -> str:
        explicit = str(finding.get("downstream_sink_type") or "").strip().lower()
        if explicit:
            return explicit
        for stype, rx in _SINK_TYPE_PATTERNS:
            if rx.search(blob):
                return stype
        return "none"

    @classmethod
    def evaluate(
        cls,
        finding: Dict[str, Any],
        program_meta: Optional[Dict[str, Any]] = None,
    ) -> ParserSinkVerdict:
        """
        Evaluates whether a finding is a standalone RFC/ABNF parser-lenience quirk vs.
        an exploitable downstream sink with a strict capability delta.
        """
        title = str(finding.get("title") or "")
        desc = str(finding.get("description") or "")
        fp = str(finding.get("file_path") or finding.get("asset_identifier") or "")
        rule_id = str(finding.get("rule_id") or "")
        cwe = str(finding.get("cwe") or finding.get("weakness_cwe") or "").upper()
        poc_out = str(finding.get("poc_output") or "")
        rt_trace = str(finding.get("runtime_trace") or "")
        prog_handle = str((program_meta or {}).get("handle") or finding.get("program_handle") or "").lower()

        header_blob = " ".join([rule_id, title, fp, prog_handle])
        full_blob = " ".join([rule_id, title, desc, fp, cwe, prog_handle])
        evidence_blob = " ".join([poc_out, rt_trace, desc])

        # 1a. Offline outbound API path/URL rewrite using caller's own connected credential
        #     without live server authorization bypass or cross-session trigger proof
        #     (precedent: Cloudflare #4337681 `mcp-server-cloudflare` N/A).
        explicit_outbound_rewrite = finding.get("is_offline_outbound_path_rewrite_only")
        is_outbound_path_rewrite = bool(
            explicit_outbound_rewrite is True
            or (explicit_outbound_rewrite is not False and _OFFLINE_OUTBOUND_API_PATH_REWRITE_RX.search(full_blob))
        )
        if is_outbound_path_rewrite:
            ep_raw_o = finding.get("epistemic_status")
            ep_status_o = str(getattr(ep_raw_o, "value", ep_raw_o or "")).strip().upper()
            try:
                poe_level_o = int(finding.get("poe_level") or 1)
            except (TypeError, ValueError):
                poe_level_o = 1
            has_live_authz_proof = bool(
                finding.get("live_api_authz_bypass_verified") is True
                or finding.get("cross_session_trigger_verified") is True
                or (
                    ep_status_o == "PROVEN_RUNTIME"
                    and poe_level_o >= 3
                    and (
                        bool(finding.get("runtime_http_traffic_bound"))
                        or bool(_LIVE_API_AUTHZ_BYPASS_PROOF_RX.search(evidence_blob))
                    )
                )
            )
            if not has_live_authz_proof:
                return ParserSinkVerdict(
                    verdict=VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT,
                    is_bounty_eligible=False,
                    is_standalone_parser_spec_finding=True,
                    grants_capability_beyond_api_design=False,
                    has_verified_downstream_sink=False,
                    downstream_sink_sanitizes_ctl=False,
                    detected_parser_family="mcp_sdk_outbound_client",
                    detected_sink_type="outbound_api_path",
                    recommended_route="HOLD_DO_NOT_SUBMIT",
                    target_ticket_state="do_not_submit",
                    rationale=(
                        "Offline test shows an argument rewrites an outbound API path/URL using the caller's "
                        "own connected credential, without proving that the live API accepted an unauthorized "
                        "read/write or that an outside attacker can trigger it across another user's session "
                        "(precedent: Cloudflare #4337681 closed Not Applicable). Hold locally or route to GitHub PR."
                    ),
                )

        # 1b. Pure URL/string-constructor helper check (precedent: Shopify #4337770
        #     `Shopify\Utils::getEmbeddedAppUrl()`): offline tests showing control over
        #     a returned URL/string without a deployed application issuing an HTTP redirect
        #     or injecting control characters into an HTTP response header are NOT bounty-eligible.
        explicit_helper_flag = finding.get("is_helper_string_constructor")
        is_url_string_helper = bool(
            explicit_helper_flag is True
            or (explicit_helper_flag is not False and _URL_STRING_HELPER_RX.search(full_blob))
        )
        if is_url_string_helper:
            ep_raw_h = finding.get("epistemic_status")
            ep_status_h = str(getattr(ep_raw_h, "value", ep_raw_h or "")).strip().upper()
            try:
                poe_level_h = int(finding.get("poe_level") or 1)
            except (TypeError, ValueError):
                poe_level_h = 1
            has_deployed_http_sink = bool(
                finding.get("deployed_app_sink_verified") is True
                or (
                    bool(finding.get("downstream_sink_verified") is True)
                    and bool(finding.get("runtime_http_traffic_bound"))
                )
                or (
                    ep_status_h == "PROVEN_RUNTIME"
                    and poe_level_h >= 3
                    and bool(_DEPLOYED_HTTP_REDIRECT_OR_HEADER_SINK_RX.search(evidence_blob))
                )
            )
            if not has_deployed_http_sink:
                return ParserSinkVerdict(
                    verdict=VERDICT_HELPER_STRING_NO_SINK,
                    is_bounty_eligible=False,
                    is_standalone_parser_spec_finding=True,
                    grants_capability_beyond_api_design=False,
                    has_verified_downstream_sink=False,
                    downstream_sink_sanitizes_ctl=False,
                    detected_parser_family="sdk_url_string_helper",
                    detected_sink_type="none",
                    recommended_route="GITHUB_HARDENING_PR",
                    target_ticket_state="informative_prevented",
                    rationale=(
                        "Pure URL/string-constructor helper only returns a constructed string and does not "
                        "issue an HTTP redirect or write control characters into a deployed application's "
                        "HTTP response header (precedent: Shopify #4337770 `Shopify\\Utils::getEmbeddedAppUrl()`). "
                        "Offline SDK/unit tests demonstrating control over a returned string without a "
                        "deployed downstream sink are Informative; route to public GitHub hardening PR."
                    ),
                )

        # 2. Negative guard: live servers, reverse proxies, auth/origin guards, kernel, WASM
        #    are NOT passive stdlib parsers and must never be suppressed by Gate 5.
        is_live_boundary = bool(_LIVE_SERVER_OR_BOUNDARY_ENFORCER_RX.search(header_blob))
        explicit_parser_flag = finding.get("is_standalone_parser_finding")

        if explicit_parser_flag is False or (is_live_boundary and explicit_parser_flag is not True):
            return ParserSinkVerdict(
                verdict=VERDICT_NOT_APPLICABLE,
                is_bounty_eligible=True,
                is_standalone_parser_spec_finding=False,
                grants_capability_beyond_api_design=True,
                has_verified_downstream_sink=False,
                downstream_sink_sanitizes_ctl=False,
                detected_parser_family="none",
                detected_sink_type="none",
                recommended_route="PROCEED",
                target_ticket_state="ready_to_submit",
                rationale="Finding targets a live enforcement/server/proxy boundary rather than a standalone parsing library.",
            )

        # 2. Identify whether this is a standalone parser / RFC / ABNF compliance finding
        #    OR a client-side HTTP response framing quirk (precedent: Ruby #4246037 net-http)
        has_parser_spec_signal = bool(_PARSER_SPEC_SIGNAL_RX.search(full_blob))
        has_parser_lib_context = bool(_STANDALONE_PARSER_LIB_RX.search(full_blob))
        is_client_http_resp_quirk = bool(
            _CLIENT_HTTP_RESPONSE_FRAMING_RX.search(full_blob)
            or finding.get("proxy_rejects_malformed_response") is True
        )
        is_standalone_parser = bool(
            explicit_parser_flag is True
            or (has_parser_spec_signal and has_parser_lib_context)
            or is_client_http_resp_quirk
        )

        if not is_standalone_parser:
            return ParserSinkVerdict(
                verdict=VERDICT_NOT_APPLICABLE,
                is_bounty_eligible=True,
                is_standalone_parser_spec_finding=False,
                grants_capability_beyond_api_design=True,
                has_verified_downstream_sink=False,
                downstream_sink_sanitizes_ctl=False,
                detected_parser_family="none",
                detected_sink_type="none",
                recommended_route="PROCEED",
                target_ticket_state="ready_to_submit",
                rationale="Finding is not a standalone RFC/ABNF parser-lenience finding.",
            )

        parser_family = cls._detect_parser_family(full_blob)
        sink_type = cls._detect_sink_type(finding, full_blob)

        # 3. Check downstream sink sanitization / upstream proxy rejection (precedent: Ruby #4246037)
        explicit_sanitizes = finding.get("downstream_sink_sanitizes_ctl")
        proxy_rejects = bool(finding.get("proxy_rejects_malformed_response") is True)
        proxy_forwards_verified = bool(finding.get("proxy_forwards_malformed_response") is True)
        downstream_sanitizes = bool(
            explicit_sanitizes is True
            or proxy_rejects
            or (explicit_sanitizes is not False and _DOWNSTREAM_MITIGATED_RX.search(full_blob))
        )
        if is_client_http_resp_quirk and not proxy_forwards_verified and not downstream_sanitizes:
            # Client-side HTTP response framing quirk without verified proxy forwarding
            # via RFCHunt's differential proxy matrix (nginx/HAProxy/Envoy) -> hardening only.
            return ParserSinkVerdict(
                verdict=VERDICT_SPEC_NO_SINK,
                is_bounty_eligible=False,
                is_standalone_parser_spec_finding=True,
                grants_capability_beyond_api_design=True,
                has_verified_downstream_sink=False,
                downstream_sink_sanitizes_ctl=False,
                detected_parser_family=parser_family,
                detected_sink_type="http_client_response_parser",
                recommended_route="GITHUB_HARDENING_PR",
                target_ticket_state="hardening_pr_only",
                rationale=(
                    "Client-side HTTP response framing quirk without verified upstream proxy forwarding "
                    "(nginx/HAProxy/Envoy via RFCHunt differential proxy matrix; precedent: Ruby #4246037). "
                    "Verify a real proxy forwards the malformed bytes or route to public GitHub PR."
                ),
            )

        # 4. Check concrete verified downstream sink (distinct from isolated parser REPL output!)
        explicit_sink_verified = bool(finding.get("downstream_sink_verified") is True)
        sink_target = str(finding.get("downstream_sink_target") or "").strip()
        ep_raw = finding.get("epistemic_status")
        ep_status = str(getattr(ep_raw, "value", ep_raw or "")).strip().upper()
        try:
            poe_level = int(finding.get("poe_level") or 1)
        except (TypeError, ValueError):
            poe_level = 1

        has_concrete_wire_exploit = bool(
            ep_status == "PROVEN_RUNTIME"
            and poe_level >= 3
            and (
                bool(finding.get("runtime_http_traffic_bound"))
                or bool(_CONCRETE_WIRE_SINK_TRACE_RX.search(evidence_blob))
            )
        )
        has_verified_sink = bool(
            (explicit_sink_verified and bool(sink_target or sink_type != "none"))
            or has_concrete_wire_exploit
        )

        # 5. Check capability delta over documented intentional API design
        #    (e.g., URI::MailTo#to_mailtext already sets arbitrary headers via `&name=value`)
        explicit_cap_delta = finding.get("grants_capability_beyond_api_design")
        api_already_exposes = bool(finding.get("api_already_exposes_capability") is True)
        if explicit_cap_delta is False or api_already_exposes:
            grants_cap_delta = False
        elif explicit_cap_delta is True:
            grants_cap_delta = True
        else:
            # If the claim centers on `to_mailtext` / intentional serializer API WITHOUT a verified
            # non-serializer downstream sink, capability delta is zero by design.
            mentions_intentional_api = bool(_INTENTIONAL_CAPABILITY_API_RX.search(full_blob))
            grants_cap_delta = not (mentions_intentional_api and not has_verified_sink)

        # ------------------------------------------------------------------
        # Decision Synthesis (Strict Precedence)
        # ------------------------------------------------------------------
        if downstream_sanitizes:
            return ParserSinkVerdict(
                verdict=VERDICT_DOWNSTREAM_MITIGATED,
                is_bounty_eligible=False,
                is_standalone_parser_spec_finding=True,
                grants_capability_beyond_api_design=grants_cap_delta,
                has_verified_downstream_sink=False,
                downstream_sink_sanitizes_ctl=True,
                detected_parser_family=parser_family,
                detected_sink_type=sink_type,
                recommended_route="HOLD_DO_NOT_SUBMIT",
                target_ticket_state="do_not_submit",
                rationale=(
                    f"Downstream consumer/transport layer for `{parser_family}` already rejects or strips "
                    "control characters (e.g., Net::HTTP / Net::SMTP CR/LF guards); exploitation is blocked "
                    "by outer protocol layer (DY_BLOCKED_BY_LAYER)."
                ),
            )

        if not grants_cap_delta:
            return ParserSinkVerdict(
                verdict=VERDICT_NO_CAPABILITY_DELTA,
                is_bounty_eligible=False,
                is_standalone_parser_spec_finding=True,
                grants_capability_beyond_api_design=False,
                has_verified_downstream_sink=has_verified_sink,
                downstream_sink_sanitizes_ctl=False,
                detected_parser_family=parser_family,
                detected_sink_type=sink_type,
                recommended_route="GITHUB_HARDENING_PR",
                target_ticket_state="informative_prevented",
                rationale=(
                    f"Parser/serializer API in `{parser_family}` already exposes the claimed capability by design "
                    "(e.g., `URI::MailTo#to_mailtext` intentionally allows arbitrary headers via `&name=value`; "
                    "precedent: HackerOne Ruby #4246031). Zero capability delta -> route to public GitHub issue/PR."
                ),
            )

        if not has_verified_sink:
            return ParserSinkVerdict(
                verdict=VERDICT_SPEC_NO_SINK,
                is_bounty_eligible=False,
                is_standalone_parser_spec_finding=True,
                grants_capability_beyond_api_design=True,
                has_verified_downstream_sink=False,
                downstream_sink_sanitizes_ctl=False,
                detected_parser_family=parser_family,
                detected_sink_type=sink_type,
                recommended_route="GITHUB_HARDENING_PR",
                target_ticket_state="hardening_pr_only",
                rationale=(
                    f"Standalone RFC/ABNF lenience deviation in permissive parser `{parser_family}` without a "
                    "verified unescaped downstream sink (HTTP header writer, SMTP socket, or real-world consumer). "
                    "Isolated parser-output reproduction is informational hardening (precedent: Ruby #4246031); "
                    "route to public GitHub issue/PR unless a concrete downstream sink exploit is proven."
                ),
            )

        return ParserSinkVerdict(
            verdict=VERDICT_EXPLOITABLE_SINK,
            is_bounty_eligible=True,
            is_standalone_parser_spec_finding=True,
            grants_capability_beyond_api_design=True,
            has_verified_downstream_sink=True,
            downstream_sink_sanitizes_ctl=False,
            detected_parser_family=parser_family,
            detected_sink_type=sink_type,
            recommended_route="PROCEED",
            target_ticket_state="ready_to_submit",
            rationale=(
                f"Parser deviation in `{parser_family}` reaches a verified unescaped downstream sink "
                f"(`{sink_target or sink_type}`) with strict capability delta beyond documented API design."
            ),
        )


__all__ = [
    "ParserSinkVerdict",
    "ParserSpecVsSinkGate",
    "VERDICT_DOWNSTREAM_MITIGATED",
    "VERDICT_EXPLOITABLE_SINK",
    "VERDICT_HELPER_STRING_NO_SINK",
    "VERDICT_NOT_APPLICABLE",
    "VERDICT_NO_CAPABILITY_DELTA",
    "VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT",
    "VERDICT_SPEC_NO_SINK",
]
