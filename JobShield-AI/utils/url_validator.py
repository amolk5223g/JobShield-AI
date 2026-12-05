"""URL syntax validation and safe normalization for JobShield AI."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse, urlunparse

from utils.url_safety import (
    BLOCKED_HOSTNAMES as _BLOCKED_HOSTNAMES,
    BLOCKED_SUFFIXES as _BLOCKED_SUFFIXES,
)

MAX_URL_LENGTH = 2048

_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_HOST_PORT_SUFFIX_RE = re.compile(r"^\d{1,5}(?:[/?#].*)?$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$", re.IGNORECASE)


@dataclass
class URLValidationResult:
    is_valid: bool
    status: str  # "VALID_FORMAT" | "INVALID_URL"
    normalized_url: Optional[str] = None
    hostname: Optional[str] = None
    port: Optional[int] = None
    scheme: Optional[str] = None
    message: str = ""


def _invalid(msg: str) -> URLValidationResult:
    return URLValidationResult(
        is_valid=False,
        status="INVALID_URL",
        message=msg,
    )


def _is_valid_hostname_syntax(hostname: str) -> bool:
    if not hostname or len(hostname) > 253:
        return False

    # Allow IPv4 / IPv6 literals cleanly (SSRF checker evaluates reachability policy next)
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    # Allow packed decimal/hex IP literals to fall through to SSRF guard
    try:
        socket.inet_aton(hostname)
        return True
    except OSError:
        pass

    if hostname in _BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        return True

    if ".." in hostname or hostname.startswith(".") or hostname.endswith("."):
        return False

    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except Exception:
        return False

    labels = ascii_host.split(".")
    if len(labels) < 2:
        return False

    for label in labels:
        if not label or len(label) > 63 or not _DOMAIN_LABEL_RE.match(label):
            return False

    return bool(_TLD_RE.match(labels[-1]))


def validate_and_normalize_url(raw_url: str) -> URLValidationResult:
    """Validate URL syntax, protocol (HTTP/HTTPS), and domain formatting; safely normalize bare domains."""
    candidate = (raw_url or "").strip()
    if not candidate:
        return _invalid("The URL you submitted is not formatted correctly. Please check the link and try again.")

    if len(candidate) > MAX_URL_LENGTH:
        return _invalid("The URL you submitted is too long or malformed. Please check the link and try again.")

    if any(ch.isspace() or ord(ch) < 32 or ch in "<>\"`{|}" for ch in candidate):
        return _invalid("The URL you submitted is not formatted correctly. Please check the link and try again.")

    # Inspect explicit schemes vs bare domains carefully so typos like "htps://example.com" fail validation.
    if "://" in candidate:
        raw_scheme = candidate.split("://", 1)[0].lower()
        if raw_scheme not in ("http", "https"):
            return _invalid("The URL uses an unsupported protocol. Only HTTP and HTTPS job links are supported.")
        normalized_candidate = candidate
    else:
        scheme_match = _SCHEME_PREFIX_RE.match(candidate)
        if scheme_match:
            after_colon = candidate[len(scheme_match.group(1)) + 1 :]
            # Distinguish host:port (e.g. example.com:8080/apply) from pseudo-schemes (javascript:, http:bad, mailto:)
            if not _HOST_PORT_SUFFIX_RE.match(after_colon):
                return _invalid("The URL you submitted is not formatted correctly. Only HTTP and HTTPS links are supported.")
        normalized_candidate = f"https://{candidate}"

    try:
        parsed = urlparse(normalized_candidate)
    except Exception:
        return _invalid("The URL you submitted is not formatted correctly. Please check the link and try again.")

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return _invalid("Only HTTP and HTTPS links are supported.")

    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        return _invalid("URLs containing embedded user credentials are not allowed.")

    if not parsed.netloc:
        return _invalid("The URL you submitted is missing a valid website domain.")

    try:
        explicit_port = parsed.port
    except ValueError:
        return _invalid("The URL contains an invalid port number.")

    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        return _invalid("The URL contains an out-of-range port number.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not _is_valid_hostname_syntax(hostname):
        return _invalid("The URL you submitted is not formatted correctly. Please check the domain name and try again.")

    port = explicit_port or (443 if scheme == "https" else 80)

    # Preserve bracketed IPv6 if present, lowercase host cleanly
    host_netloc = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host_netloc}:{explicit_port}" if explicit_port else host_netloc
    clean_url = urlunparse((
        scheme,
        netloc,
        parsed.path or ("/" if (parsed.query or parsed.fragment) else ""),
        parsed.params,
        parsed.query,
        "",  # strip fragment for verification
    ))

    return URLValidationResult(
        is_valid=True,
        status="VALID_FORMAT",
        normalized_url=clean_url,
        hostname=hostname,
        port=port,
        scheme=scheme,
        message="Valid HTTP/HTTPS URL format.",
    )
