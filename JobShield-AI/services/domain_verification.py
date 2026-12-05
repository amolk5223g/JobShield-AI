"""DNS domain existence verification and SSRF IP validation."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
from dataclasses import dataclass, field
from typing import Optional

from utils.url_safety import (
    BLOCKED_HOSTNAMES as _BLOCKED_HOSTNAMES,
    BLOCKED_SUFFIXES as _BLOCKED_SUFFIXES,
    is_blocked_ip as _is_blocked_ip,
)

logger = logging.getLogger("jobshield.domain_verification")

_NONEXISTENT_ERRNOS = {
    getattr(socket, "EAI_NONAME", -2),
    getattr(socket, "EAI_NODATA", -5),
    11001,  # Windows WSAHOST_NOT_FOUND
    11004,  # Windows WSANO_DATA
}
_TEMP_DNS_ERRNOS = {
    getattr(socket, "EAI_AGAIN", -3),
    11002,  # Windows WSATRY_AGAIN
}


@dataclass
class DomainVerificationResult:
    domain_exists: bool
    allowed: bool
    status: str  # "RESOLVED" | "DOMAIN_NOT_FOUND" | "WEBSITE_UNREACHABLE"
    hostname: str
    resolved_ips: list[str] = field(default_factory=list)
    ssrf_blocked: bool = False
    error_kind: Optional[str] = None  # None | "nxdomain" | "dns_timeout" | "ssrf"
    message: str = ""


def _resolve_with_dnspython(hostname: str) -> tuple[list[str], Optional[str]]:
    """Return (ips, err_kind) where err_kind is None | 'nxdomain' | 'dns_timeout' | 'noanswer'."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return [], "unavailable"

    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 2.0
    resolver.lifetime = 3.5

    ips: list[str] = []
    saw_nxdomain = False
    saw_timeout = False
    saw_no_answer = False

    for rdtype in ("A", "AAAA"):
        try:
            answers = resolver.resolve(hostname, rdtype)
            for rdata in answers:
                addr = getattr(rdata, "address", None) or str(rdata)
                if addr:
                    ips.append(addr.split("%")[0])
        except dns.resolver.NXDOMAIN:
            saw_nxdomain = True
        except (dns.resolver.NoAnswer, dns.resolver.NoRootSOA):
            saw_no_answer = True
        except (dns.resolver.Timeout, dns.exception.Timeout, dns.resolver.NoNameservers):
            saw_timeout = True
        except Exception as exc:
            logger.debug("dnspython %s lookup issue for %s: %s", rdtype, hostname, exc)
            saw_timeout = True

    if ips:
        return sorted(set(ips)), None
    if saw_nxdomain and not saw_timeout:
        return [], "nxdomain"
    if saw_no_answer and not saw_timeout:
        return [], "noanswer"
    if saw_timeout:
        return [], "dns_timeout"
    return [], "nxdomain"


def _resolve_with_socket(hostname: str, port: int) -> tuple[list[str], Optional[str]]:
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        err_no = getattr(exc, "errno", None)
        if err_no in _NONEXISTENT_ERRNOS:
            return [], "nxdomain"
        if err_no in _TEMP_DNS_ERRNOS:
            return [], "dns_timeout"
        msg = str(exc).lower()
        if "timed out" in msg or "temporary" in msg or "try again" in msg:
            return [], "dns_timeout"
        return [], "nxdomain"
    except TimeoutError:
        return [], "dns_timeout"
    except Exception:
        return [], "dns_timeout"

    ips: list[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%")[0]
        if ip_str:
            ips.append(ip_str)
    if ips:
        return sorted(set(ips)), None
    return [], "nxdomain"


def verify_domain(
    hostname: str,
    port: int = 443,
    *,
    allowed_test_origins: Optional[set[str]] = None,
) -> DomainVerificationResult:
    """Resolve domain DNS safely and verify all resolved IPs pass SSRF rules."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return DomainVerificationResult(
            domain_exists=False,
            allowed=False,
            status="DOMAIN_NOT_FOUND",
            hostname=host,
            error_kind="nxdomain",
            message="The submitted domain does not exist.",
        )

    origin_key = f"{host}:{port}"
    if allowed_test_origins and origin_key in allowed_test_origins:
        return DomainVerificationResult(
            domain_exists=True,
            allowed=True,
            status="RESOLVED",
            hostname=host,
            resolved_ips=[host],
            message="Allowed local test mock origin.",
        )

    # Block internal/reserved hostnames (SSRF)
    if host in _BLOCKED_HOSTNAMES or any(host.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        return DomainVerificationResult(
            domain_exists=False,
            allowed=False,
            status="WEBSITE_UNREACHABLE",
            hostname=host,
            ssrf_blocked=True,
            error_kind="ssrf",
            message=f"Blocked internal or reserved hostname '{host}' by SSRF policy.",
        )

    # Literal IP addresses
    try:
        ip_literal = ipaddress.ip_address(host)
        if _is_blocked_ip(ip_literal):
            return DomainVerificationResult(
                domain_exists=False,
                allowed=False,
                status="WEBSITE_UNREACHABLE",
                hostname=host,
                resolved_ips=[str(ip_literal)],
                ssrf_blocked=True,
                error_kind="ssrf",
                message=f"Blocked private, loopback, or link-local IP address '{ip_literal}'.",
            )
        return DomainVerificationResult(
            domain_exists=True,
            allowed=True,
            status="RESOLVED",
            hostname=host,
            resolved_ips=[str(ip_literal)],
            message="Public IP address verified.",
        )
    except ValueError:
        pass

    # Decimal/hex obfuscated IP literals (e.g., 2130706433)
    try:
        packed = socket.inet_aton(host)
        ip_from_aton = ipaddress.ip_address(socket.inet_ntoa(packed))
        if _is_blocked_ip(ip_from_aton):
            return DomainVerificationResult(
                domain_exists=False,
                allowed=False,
                status="WEBSITE_UNREACHABLE",
                hostname=host,
                resolved_ips=[str(ip_from_aton)],
                ssrf_blocked=True,
                error_kind="ssrf",
                message=f"Blocked obfuscated internal IP destination '{host}'.",
            )
    except OSError:
        pass

    ips, err_kind = _resolve_with_dnspython(host)
    if not ips:
        sock_ips, sock_err = _resolve_with_socket(host, port)
        if sock_ips:
            ips = sock_ips
            err_kind = None
        elif err_kind in (None, "unavailable", "noanswer"):
            err_kind = sock_err

    if not ips:
        if err_kind == "dns_timeout":
            return DomainVerificationResult(
                domain_exists=False,
                allowed=False,
                status="WEBSITE_UNREACHABLE",
                hostname=host,
                error_kind="dns_timeout",
                message="DNS verification timed out or encountered a temporary resolver error.",
            )
        return DomainVerificationResult(
            domain_exists=False,
            allowed=False,
            status="DOMAIN_NOT_FOUND",
            hostname=host,
            error_kind="nxdomain",
            message="The submitted domain does not exist.",
        )

    valid_ips: list[str] = []
    for ip_str in ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        valid_ips.append(str(ip_obj))
        if _is_blocked_ip(ip_obj):
            return DomainVerificationResult(
                domain_exists=False,
                allowed=False,
                status="WEBSITE_UNREACHABLE",
                hostname=host,
                resolved_ips=valid_ips,
                ssrf_blocked=True,
                error_kind="ssrf",
                message=f"Blocked destination '{host}' resolving to non-public IP '{ip_obj}'.",
            )

    if not valid_ips:
        return DomainVerificationResult(
            domain_exists=False,
            allowed=False,
            status="DOMAIN_NOT_FOUND",
            hostname=host,
            error_kind="nxdomain",
            message="No routable public IP address resolved for the domain.",
        )

    return DomainVerificationResult(
        domain_exists=True,
        allowed=True,
        status="RESOLVED",
        hostname=host,
        resolved_ips=sorted(set(valid_ips)),
        message="Domain DNS resolution succeeded.",
    )


async def verify_domain_async(
    hostname: str,
    port: int = 443,
    *,
    allowed_test_origins: Optional[set[str]] = None,
) -> DomainVerificationResult:
    return await asyncio.to_thread(
        verify_domain, hostname, port, allowed_test_origins=allowed_test_origins
    )
