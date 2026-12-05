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

from utils.url_safety import (
    BLOCKED_HOSTNAMES as _BLOCKED_HOSTNAMES,
    BLOCKED_SUFFIXES as _BLOCKED_SUFFIXES,
    EXTRA_BLOCKED_CIDRS as _EXTRA_BLOCKED_CIDRS,
    is_blocked_ip as _is_blocked_ip,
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
