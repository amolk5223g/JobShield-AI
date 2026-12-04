"""Shared SSRF protection and ATS domain verification helpers for JobShield URL agents."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse

ATS_DOMAINS: tuple[str, ...] = (
    "greenhouse.io",
    "lever.co",
    "myworkdayjobs.com",
    "workday.com",
    "ashbyhq.com",
    "smartrecruiters.com",
)

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "0.0.0.0",
    "metadata",
    "metadata.google.internal",
    "instance-data",
}

_BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".arpa",
)

_EXTRA_BLOCKED_CIDRS = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def extract_host(url_or_host: str) -> str:
    raw = (url_or_host or "").strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
    else:
        host = raw.split("/")[0].split(":")[0]
    return host.lower().rstrip(".")


def root_domain(url_or_host: str) -> str:
    host = extract_host(url_or_host)
    if host.startswith("www."):
        host = host[4:]
    return host


def is_ats_url(url: str) -> tuple[bool, Optional[str]]:
    """Return (True, matched_ats_domain) if URL belongs to an established ATS."""
    host = extract_host(url)
    if not host:
        return False, None
    for ats in ATS_DOMAINS:
        if host == ats or host.endswith("." + ats):
            return True, ats
    return False, None


_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        elif ip_obj in _NAT64_WELL_KNOWN_NET:
            # RFC 6052 Well-Known Prefix (64:ff9b::/96) embeds the IPv4 address in the low 32 bits
            ip_obj = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return True
    for net in _EXTRA_BLOCKED_CIDRS:
        if ip_obj.version == net.version and ip_obj in net:
            return True
    return False


@dataclass
class SSRFCheckResult:
    allowed: bool
    reason: str
    error_kind: Optional[str] = None  # "ssrf" | "scheme" | "dns" | "invalid"
    normalized_url: Optional[str] = None
    resolved_ips: list[str] = field(default_factory=list)


def validate_url_ssrf(
    url: str,
    *,
    allowed_test_origins: Optional[set[str]] = None,
) -> SSRFCheckResult:
    """Validate URL scheme, hostname, IP literal, and resolved DNS records against SSRF."""
    candidate = (url or "").strip()
    if not candidate:
        return SSRFCheckResult(False, "Empty URL.", error_kind="invalid")

    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return SSRFCheckResult(
            False,
            f"Blocked unsupported URL scheme '{scheme or 'none'}'. Only HTTP and HTTPS are allowed.",
            error_kind="scheme",
        )

    if parsed.username or parsed.password:
        return SSRFCheckResult(
            False,
            "Blocked URL containing embedded authentication credentials.",
            error_kind="ssrf",
        )

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        return SSRFCheckResult(False, "URL is missing a valid hostname.", error_kind="invalid")

    port = parsed.port or (443 if scheme == "https" else 80)
    origin_key = f"{hostname}:{port}"
    if allowed_test_origins and origin_key in allowed_test_origins:
        return SSRFCheckResult(True, "Allowed local test mock origin.", normalized_url=candidate)

    if hostname in _BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        return SSRFCheckResult(
            False,
            f"Blocked internal/reserved hostname '{hostname}'.",
            error_kind="ssrf",
        )

    try:
        ip_literal = ipaddress.ip_address(hostname)
        if _is_blocked_ip(ip_literal):
            return SSRFCheckResult(
                False,
                f"Blocked private, loopback, or link-local IP address '{ip_literal}'.",
                error_kind="ssrf",
            )
        return SSRFCheckResult(
            True,
            "Validated public IP literal.",
            normalized_url=candidate,
            resolved_ips=[str(ip_literal)],
        )
    except ValueError:
        pass

    try:
        packed = socket.inet_aton(hostname)
        ip_from_aton = ipaddress.ip_address(socket.inet_ntoa(packed))
        if _is_blocked_ip(ip_from_aton):
            return SSRFCheckResult(
                False,
                f"Blocked obfuscated internal IP address '{hostname}' ({ip_from_aton}).",
                error_kind="ssrf",
            )
    except OSError:
        pass

    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return SSRFCheckResult(
            False,
            f"Could not resolve hostname '{hostname}': {exc}",
            error_kind="dns",
        )
    except Exception as exc:
        return SSRFCheckResult(
            False,
            f"DNS validation error for '{hostname}': {exc}",
            error_kind="dns",
        )

    resolved_ips: list[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0].split("%")[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        resolved_ips.append(str(ip_obj))
        if _is_blocked_ip(ip_obj):
            return SSRFCheckResult(
                False,
                f"Blocked destination '{hostname}' resolving to non-public IP '{ip_obj}'.",
                error_kind="ssrf",
                resolved_ips=resolved_ips,
            )

    if not resolved_ips:
        return SSRFCheckResult(
            False,
            f"No routable IP addresses resolved for '{hostname}'.",
            error_kind="dns",
        )

    return SSRFCheckResult(
        True,
        "Validated public destination.",
        normalized_url=candidate,
        resolved_ips=sorted(set(resolved_ips)),
    )


async def validate_url_ssrf_async(
    url: str,
    *,
    allowed_test_origins: Optional[set[str]] = None,
) -> SSRFCheckResult:
    return await asyncio.to_thread(
        validate_url_ssrf, url, allowed_test_origins=allowed_test_origins
    )
