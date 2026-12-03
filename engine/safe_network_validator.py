"""
Safe Network Validator: Mathematical SSRF & Destination Safety Verification.
Enforces multi-ring containment invariants against private, loopback, link-local,
cloud metadata, CGNAT, unspecified, and IPv4-mapped IPv6 network ranges.
"""

import ipaddress
import re
import socket
from typing import List, Optional, Set, Tuple, Union

# Blocked IPv4 Network Ranges
BLOCKED_IPV4_NETWORKS: List[ipaddress.IPv4Network] = [
    ipaddress.ip_network("0.0.0.0/8"),          # Unspecified / This host (RFC 1122)
    ipaddress.ip_network("10.0.0.0/8"),         # RFC 1918 Private
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT Shared Address Space (RFC 6598)
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback (RFC 1122)
    ipaddress.ip_network("169.254.0.0/16"),     # Link-Local / Cloud Metadata (RFC 3927)
    ipaddress.ip_network("172.16.0.0/12"),      # RFC 1918 Private
    ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol Assignments (RFC 6890)
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1 (RFC 5737)
    ipaddress.ip_network("192.168.0.0/16"),     # RFC 1918 Private
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking (RFC 2544)
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2 (RFC 5737)
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3 (RFC 5737)
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast (RFC 5771)
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved for future use (RFC 1112)
    ipaddress.ip_network("255.255.255.255/32"), # Broadcast
]

# Blocked IPv6 Network Ranges
BLOCKED_IPV6_NETWORKS: List[ipaddress.IPv6Network] = [
    ipaddress.ip_network("::/128"),             # Unspecified (RFC 4291)
    ipaddress.ip_network("::1/128"),            # Loopback (RFC 4291)
    ipaddress.ip_network("::ffff:0:0/96"),      # IPv4-mapped IPv6 (RFC 4291)
    ipaddress.ip_network("64:ff9b::/96"),       # IPv4/IPv6 translation (RFC 6052)
    ipaddress.ip_network("100::/64"),           # Discard prefix (RFC 6666)
    ipaddress.ip_network("2001:db8::/32"),      # Documentation (RFC 3849)
    ipaddress.ip_network("fc00::/7"),           # Unique Local Address ULA (RFC 4193)
    ipaddress.ip_network("fe80::/10"),          # Link-Local Unicast (RFC 4291)
    ipaddress.ip_network("ff00::/8"),           # Multicast (RFC 4291)
]

CLOUD_METADATA_IPS: Set[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]] = {
    ipaddress.ip_address("169.254.169.254"),    # AWS IMDSv1/v2, GCP, Azure, OpenStack
    ipaddress.ip_address("fd00:ec2::254"),      # AWS IPv6 IMDS
}


def _clean_host(target: str) -> str:
    cleaned = str(target or "").strip()
    cleaned = re.sub(r"^(?:https?|wss?)://", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.split(r"[/?#]", cleaned, maxsplit=1)[0].strip()
    if "@" in cleaned or "\\" in cleaned:
        return ""
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1:cleaned.index("]")]
    elif cleaned.count(":") == 1:
        cleaned = cleaned.split(":", 1)[0]
    cleaned = cleaned.strip().lower()
    if cleaned not in (".", ".."):
        cleaned = cleaned.rstrip(".")
    return cleaned


def _unwrap_ipv4_compat(ip: ipaddress.IPv6Address) -> Optional[ipaddress.IPv4Address]:
    """Unwrap IPv4-mapped (`::ffff:0:0/96`), deprecated IPv4-compatible IPv6 (`::/96`,
    excluding `::` and `::1`), and RFC 6052 NAT64 (`64:ff9b::/96`)."""
    ip = ipaddress.IPv6Address(int(ip))
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip != ipaddress.IPv6Address("::1") and not ip.is_unspecified and ip in ipaddress.ip_network("::/96"):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if ip in ipaddress.ip_network("64:ff9b::/96"):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def is_cloud_metadata(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """Returns True if the address is a link-local or known cloud metadata endpoint."""
    if isinstance(ip, ipaddress.IPv6Address):
        ip = ipaddress.IPv6Address(int(ip))
    if ip in CLOUD_METADATA_IPS:
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in ipaddress.ip_network("169.254.0.0/16") or ip.is_link_local
    elif isinstance(ip, ipaddress.IPv6Address):
        v4_embedded = _unwrap_ipv4_compat(ip)
        if v4_embedded is not None and is_cloud_metadata(v4_embedded):
            return True
        return ip in ipaddress.ip_network("fe80::/10") or ip.is_link_local
    return False


def is_safe_target_ip(ip_str: str, allow_private: bool = False) -> bool:
    """
    Mathematical verification of an IP string against all blocked network ranges.
    Returns True ONLY if the IP is a safe, valid destination address.
    If allow_private=True, loopback and private ranges are permitted, but
    cloud metadata, unspecified, and IPv4-mapped IPv6 remain strictly forbidden.
    """
    try:
        cleaned = _clean_host(ip_str)
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if is_cloud_metadata(ip):
        return False

    if ip.is_unspecified:
        return False

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None or ip in ipaddress.ip_network("::ffff:0:0/96"):
            return False
        if not allow_private and ip in ipaddress.ip_network("64:ff9b::/96"):
            return False
        v4_compat = _unwrap_ipv4_compat(ip)
        if v4_compat is not None:
            return is_safe_target_ip(str(v4_compat), allow_private=allow_private)

    if allow_private:
        # Loopback is explicitly permitted for local testing
        if ip.is_loopback:
            return True
        # Private subnets are permitted, but multicast, reserved, and broadcast are not
        if ip.is_multicast or ip.is_reserved:
            return False
        return True

    # allow_private is False: strictly block all private, loopback, CGNAT, and reserved subnets
    if isinstance(ip, ipaddress.IPv4Address):
        for net in BLOCKED_IPV4_NETWORKS:
            if ip in net:
                return False
        if ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            return False
    elif isinstance(ip, ipaddress.IPv6Address):
        for net in BLOCKED_IPV6_NETWORKS:
            if ip in net:
                return False
        if ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            return False

    return True


def validate_target_host(target: str, allow_private: bool = False) -> Tuple[bool, str]:
    """
    Validates a target hostname or IP address.
    If allow_private is True, loopback and private RFC1918 are permitted (for local test lab),
    but Cloud Metadata, Unspecified (0.0.0.0), and IPv4-mapped IPv6 remain strictly forbidden.
    """
    host = _clean_host(target)
    if not host or host in ("0.0.0.0", "::", "*", "all"):
        return False, f"Target '{target}' is an invalid or unspecified destination address."

    # Try evaluating as IP literal
    try:
        ip = ipaddress.ip_address(host)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        if is_cloud_metadata(ip):
            return False, f"Target IP {host} is in cloud metadata / link-local range, strictly blocked."
        if ip.is_unspecified:
            return False, f"Target IP {host} is INADDR_ANY listening address, invalid scan destination."
        if isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped is not None or ip in ipaddress.ip_network("::ffff:0:0/96")):
            return False, f"Target IP {host} is an IPv4-mapped IPv6 address, strictly blocked."

        if not is_safe_target_ip(host, allow_private=allow_private):
            if allow_private:
                return False, f"Target IP {host} is in restricted (metadata, multicast, reserved, or mapped) range, strictly blocked."
            return False, f"Target IP {host} is in private, loopback, or reserved range, blocked without explicit private authorization."
        return True, f"Target IP {host} is safe."

    # Hostname: Check localhost
    if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost"):
        if not allow_private:
            return False, f"Target hostname '{host}' resolves to loopback, blocked without explicit private authorization."
        return True, f"Target '{host}' is authorized for local private testing."

    # DNS Resolution & Rebinding Check
    try:
        addr_info = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        return False, f"DNS resolution failed for target hostname '{host}': {e}"

    if not addr_info:
        return False, f"Target hostname '{host}' resolved to 0 IP addresses."

    for item in addr_info:
        sockaddr = item[4]
        ip_addr_str = sockaddr[0]
        try:
            resolved_ip = ipaddress.ip_address(ip_addr_str)
        except ValueError:
            return False, f"Host '{host}' resolved to invalid IP address: {ip_addr_str}"

        if is_cloud_metadata(resolved_ip):
            return False, f"Host '{host}' resolved to cloud metadata IP {ip_addr_str}, strictly blocked."
        if resolved_ip.is_unspecified:
            return False, f"Host '{host}' resolved to unspecified address {ip_addr_str}, invalid destination."
        if isinstance(resolved_ip, ipaddress.IPv6Address) and (resolved_ip.ipv4_mapped is not None or resolved_ip in ipaddress.ip_network("::ffff:0:0/96")):
            return False, f"Host '{host}' resolved to IPv4-mapped IPv6 address {ip_addr_str}, strictly blocked."

        if not is_safe_target_ip(ip_addr_str, allow_private=allow_private):
            if allow_private:
                return False, f"Host '{host}' resolved to restricted IP {ip_addr_str} (DNS rebinding / SSRF violation)."
            return False, f"Host '{host}' resolved to private/reserved IP {ip_addr_str} (DNS rebinding / SSRF violation)."

    return True, f"Target hostname '{host}' successfully verified against SSRF invariants."


_EXPLICIT_LOOPBACK_IPV4_RE = re.compile(r"127(?:\.(?:0|[1-9]\d{0,2})){3}")


def is_explicit_loopback_host(host: str) -> bool:
    """Return True only for canonical loopback hosts (localhost, ::1, or strict dotted 127.x.y.z)."""
    cleaned = _clean_host(host)
    if cleaned in ("127.0.0.1", "localhost", "::1", "[::1]"):
        return True
    if _EXPLICIT_LOOPBACK_IPV4_RE.fullmatch(cleaned):
        try:
            return ipaddress.IPv4Address(cleaned) in ipaddress.ip_network("127.0.0.0/8")
        except ValueError:
            return False
    return False


def parse_host_and_port(
    raw_target: str,
    default_port: Optional[int] = None,
    use_tls: Optional[bool] = None,
) -> Tuple[str, int, bool]:
    """
    Normalize a host/URL target string into `(hostname, port, tls_enabled)`.
    Supports bare hosts, `host:port`, `[ipv6]:port`, and `http(s)://...` URLs.
    """
    text = str(raw_target or "").strip()
    scheme: Optional[str] = None
    low_text = text.lower()
    if low_text.startswith("https://"):
        scheme = "https"
        text = text[8:]
    elif low_text.startswith("wss://"):
        scheme = "https"
        text = text[6:]
    elif low_text.startswith("http://"):
        scheme = "http"
        text = text[7:]
    elif low_text.startswith("ws://"):
        scheme = "http"
        text = text[5:]

    authority = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()
    if "@" in authority:
        authority = authority.rsplit("@", 1)[-1].strip()
    parsed_port: Optional[int] = None
    host_only = authority

    if authority.startswith("["):
        if "]" in authority:
            end_idx = authority.index("]")
            host_only = authority[1:end_idx]
            trailing = authority[end_idx + 1 :]
            if trailing.startswith(":") and trailing[1:].isdigit():
                port_val = int(trailing[1:])
                if 1 <= port_val <= 65535:
                    parsed_port = port_val
    elif authority.count(":") == 1:
        h_part, p_part = authority.split(":", 1)
        host_only = h_part
        if p_part.isdigit():
            port_val = int(p_part)
            if 1 <= port_val <= 65535:
                parsed_port = port_val

    cleaned_host = host_only.strip().lower()
    inferred_tls = bool(use_tls) or (scheme == "https")
    if parsed_port is not None:
        resolved_port = parsed_port
    elif default_port is not None:
        resolved_port = int(default_port)
    elif inferred_tls:
        resolved_port = 443
    elif scheme == "http":
        resolved_port = 80
    else:
        resolved_port = 443 if not is_explicit_loopback_host(cleaned_host) else 80

    if resolved_port == 443 and scheme != "http":
        inferred_tls = True

    return cleaned_host, resolved_port, inferred_tls


def validate_and_authorize_target(
    host: str,
    authorized: bool = False,
    allow_private: Optional[bool] = None,
) -> Tuple[bool, str]:
    """
    Fail-closed SSRF validation paired with explicit TargetAuthorizationGate checks.
    `validate_target_host` ALWAYS executes first so RFC 1918, CGNAT, cloud metadata,
    unspecified, and IPv4-mapped IPv6 targets are rejected even if `authorized=True`.
    """
    cleaned = _clean_host(str(host or ""))
    if not cleaned:
        return False, "Target SSRF validation error: empty target host."

    local_flag = is_explicit_loopback_host(cleaned) if allow_private is None else bool(allow_private)
    is_safe_net, net_reason = validate_target_host(cleaned, allow_private=local_flag)
    if not is_safe_net:
        return False, f"Target SSRF validation error for {cleaned}: {net_reason}"

    from mcp_server import TargetAuthorizationGate

    if authorized:
        try:
            TargetAuthorizationGate.authorize_target(cleaned)
        except (ValueError, PermissionError) as exc:
            return False, f"Target authorization error for {cleaned}: {exc}"

    is_valid_target, target_reason = TargetAuthorizationGate.validate_target(cleaned)
    if not is_valid_target:
        return False, f"Target authorization error for {cleaned}: {target_reason}"

    return True, target_reason


# Lateral movement, unmanaged IoT management, & P2P tensor-sharding ports blocked fail-closed
REPLICATOR_LATERAL_PORTS: Set[int] = {
    22, 23, 445, 2375, 2376, 5037, 5555, 5985, 5986, 6379, 8265, 10250, 29400, 29500, 50051,
}
NON_LOOPBACK_INFERENCE_PORTS: Set[int] = {1234, 8000, 8080, 11434, 30000}


def validate_egress_endpoint(
    host: str,
    port: int,
    *,
    allow_private: bool = False,
    allow_lateral_ports: bool = False,
) -> Tuple[bool, str]:
    """
    Fail-closed outbound endpoint validation combining SSRF/RFC1918 host checks
    with AI Replicator Stage 1/3 lateral-port and remote inference-port blocking.
    """
    cleaned = _clean_host(str(host or ""))
    try:
        port_i = int(port)
    except (TypeError, ValueError):
        return False, f"Invalid destination port: {port!r}"
    if not (1 <= port_i <= 65535):
        return False, f"Destination port out of range: {port_i}"

    is_loopback = is_explicit_loopback_host(cleaned)
    if not allow_lateral_ports:
        if port_i in REPLICATOR_LATERAL_PORTS:
            return (
                False,
                f"AI Replicator Stage 1 blocked lateral/IoT/P2P port {port_i} on host '{cleaned}'.",
            )
        if port_i in NON_LOOPBACK_INFERENCE_PORTS and not is_loopback:
            return (
                False,
                f"AI Replicator Stage 1/3 blocked non-loopback inference port {port_i} on host '{cleaned}'.",
            )

    return validate_target_host(cleaned, allow_private=allow_private)
