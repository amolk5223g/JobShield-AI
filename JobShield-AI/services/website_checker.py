"""HTTP/HTTPS accessibility, SSL, redirect, and anti-bot verification for JobShield AI."""

from __future__ import annotations

import logging
import re
import ssl
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx

from services.domain_verification import DomainVerificationResult, verify_domain_async
from services.verification_types import URLVerificationResult, URLVerificationStatus
from utils.url_validator import validate_and_normalize_url

logger = logging.getLogger("jobshield.website_checker")

MAX_REDIRECTS = 5
MAX_SNIFF_BYTES = 65_536
HTTP_TIMEOUT = httpx.Timeout(connect=6.0, read=8.0, write=6.0, pool=6.0)

_REQUEST_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

_STATUS_UI_MAP: dict[URLVerificationStatus, tuple[str, str]] = {
    "VALID_AND_ACCESSIBLE": (
        "Valid & Accessible Website",
        "Valid & Accessible",
    ),
    "INVALID_URL": (
        "Invalid URL",
        "Invalid URL",
    ),
    "DOMAIN_NOT_FOUND": (
        "Website Does Not Exist",
        "Domain Not Found",
    ),
    "PAGE_NOT_FOUND": (
        "Application Page Not Found",
        "Page Not Found",
    ),
    "WEBSITE_UNREACHABLE": (
        "Website Currently Unreachable",
        "Unreachable",
    ),
    "SSL_VERIFICATION_FAILED": (
        "Secure Connection Failed",
        "SSL Verification Failed",
    ),
    "VERIFICATION_INCONCLUSIVE": (
        "Website Verification Inconclusive",
        "Inconclusive",
    ),
}

_CAPTCHA_BODY_PATTERNS = (
    re.compile(r"<title>\s*(?:just a moment|attention required|verify you are human|security check)", re.IGNORECASE),
    re.compile(r"cf-turnstile|cf_chl_opt|/cdn-cgi/challenge-platform", re.IGNORECASE),
    re.compile(r"g-recaptcha|h-captcha|hcaptcha\.com/1/api\.js|recaptcha/api\.js", re.IGNORECASE),
    re.compile(r"please verify (?:that )?you are a human|complete the captcha|checking your browser before accessing", re.IGNORECASE),
    re.compile(r"perimeterx|px-captcha|datadome", re.IGNORECASE),
)

_CAPTCHA_HEADERS = ("cf-mitigated", "x-datadome-cid", "x-px-cookie", "x-captcha-required")


def _build_result(
    *,
    status: URLVerificationStatus,
    is_valid: bool,
    domain_exists: bool,
    website_accessible: bool,
    http_status: Optional[int] = None,
    normalized_url: Optional[str] = None,
    final_url: Optional[str] = None,
    domain: Optional[str] = None,
    resolved_ips: Optional[list[str]] = None,
    redirects_followed: int = 0,
    ssrf_blocked: bool = False,
    captcha_detected: bool = False,
    ssl_error: Optional[str] = None,
    message: str,
) -> URLVerificationResult:
    title, status_label = _STATUS_UI_MAP[status]
    return URLVerificationResult(
        status=status,
        is_valid=is_valid,
        domain_exists=domain_exists,
        website_accessible=website_accessible,
        http_status=http_status,
        normalized_url=normalized_url,
        final_url=final_url,
        domain=domain,
        resolved_ips=resolved_ips or [],
        redirects_followed=redirects_followed,
        ssrf_blocked=ssrf_blocked,
        captcha_detected=captcha_detected,
        ssl_error=ssl_error,
        title=title,
        status_label=status_label,
        message=message,
    )


def _is_ssl_exception(exc: BaseException) -> bool:
    cur: Optional[BaseException] = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ssl.SSLError):
            return True
        msg = str(cur).upper()
        if any(
            token in msg
            for token in (
                "CERTIFICATE_VERIFY_FAILED",
                "SSL:",
                "SSLV3_ALERT",
                "TLSV1_ALERT",
                "SELF-SIGNED CERTIFICATE",
                "HOSTNAME MISMATCH",
                "CERTIFICATE HAS EXPIRED",
            )
        ):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _detect_captcha(headers: httpx.Headers, body_text: str, status_code: int) -> bool:
    lower_headers = {k.lower(): str(v).lower() for k, v in headers.items()}
    for h in _CAPTCHA_HEADERS:
        if h in lower_headers:
            if h == "cf-mitigated" and "challenge" not in lower_headers[h]:
                continue
            return True

    if not body_text:
        return False

    has_marker = any(rx.search(body_text) for rx in _CAPTCHA_BODY_PATTERNS)
    if not has_marker:
        return False

    # On non-2xx challenge status or compact challenge interstitials (< 25 KB), classify as CAPTCHA gate
    if status_code in (401, 403, 429, 503) or len(body_text) < 25_000:
        return True
    return False


async def _follow_method_safely(
    client: httpx.AsyncClient,
    method: str,
    start_url: str,
    *,
    allowed_test_origins: Optional[set[str]],
    initial_domain_res: DomainVerificationResult,
) -> tuple[
    Optional[int],
    str,
    httpx.Headers,
    str,
    int,
    DomainVerificationResult,
    Optional[URLVerificationResult],
]:
    """Execute HEAD or streaming GET cleanly while re-validating syntax and DNS/SSRF at each redirect."""
    cur_url = start_url
    cur_dom = initial_domain_res
    redirects = 0

    for _ in range(MAX_REDIRECTS + 1):
        parsed = urlparse(cur_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if host != cur_dom.hostname:
            cur_dom = await verify_domain_async(
                host, port, allowed_test_origins=allowed_test_origins
            )
            if not cur_dom.allowed:
                err_status: URLVerificationStatus = (
                    "DOMAIN_NOT_FOUND"
                    if cur_dom.error_kind == "nxdomain"
                    else "WEBSITE_UNREACHABLE"
                )
                return (
                    None,
                    cur_url,
                    httpx.Headers(),
                    "",
                    redirects,
                    cur_dom,
                    _build_result(
                        status=err_status,
                        is_valid=True,
                        domain_exists=cur_dom.domain_exists,
                        website_accessible=False,
                        normalized_url=start_url,
                        final_url=cur_url,
                        domain=host,
                        resolved_ips=cur_dom.resolved_ips,
                        redirects_followed=redirects,
                        ssrf_blocked=cur_dom.ssrf_blocked,
                        message=cur_dom.message,
                    ),
                )

        if method == "HEAD":
            resp = await client.head(cur_url, headers=_REQUEST_HEADERS)
            status_code = resp.status_code
            headers = resp.headers
            body_text = ""
        else:
            chunks: list[bytes] = []
            received = 0
            async with client.stream("GET", cur_url, headers=_REQUEST_HEADERS) as resp:
                status_code = resp.status_code
                headers = resp.headers
                if not (300 <= status_code < 400):
                    async for chunk in resp.aiter_bytes(chunk_size=8192):
                        chunks.append(chunk)
                        received += len(chunk)
                        if received >= MAX_SNIFF_BYTES:
                            break
            raw_bytes = b"".join(chunks)[:MAX_SNIFF_BYTES]
            body_text = raw_bytes.decode("utf-8", errors="ignore")

        if 300 <= status_code < 400 and headers.get("location"):
            if redirects >= MAX_REDIRECTS:
                return (
                    status_code,
                    cur_url,
                    headers,
                    body_text,
                    redirects,
                    cur_dom,
                    _build_result(
                        status="WEBSITE_UNREACHABLE",
                        is_valid=True,
                        domain_exists=True,
                        website_accessible=False,
                        http_status=status_code,
                        normalized_url=start_url,
                        final_url=cur_url,
                        domain=host,
                        resolved_ips=cur_dom.resolved_ips,
                        redirects_followed=redirects,
                        message="The website redirected too many times and could not be verified.",
                    ),
                )
            next_raw = urljoin(cur_url, headers["location"])
            next_val = validate_and_normalize_url(next_raw)
            if not next_val.is_valid or not next_val.normalized_url or not next_val.hostname:
                return (
                    status_code,
                    cur_url,
                    headers,
                    body_text,
                    redirects,
                    cur_dom,
                    _build_result(
                        status="INVALID_URL",
                        is_valid=False,
                        domain_exists=True,
                        website_accessible=False,
                        http_status=status_code,
                        normalized_url=start_url,
                        final_url=next_raw,
                        domain=host,
                        redirects_followed=redirects,
                        message="The website redirected to an invalid or unsupported destination.",
                    ),
                )
            # Re-verify DNS + SSRF before following redirect to prevent DNS rebinding
            next_dom = await verify_domain_async(
                next_val.hostname,
                next_val.port or 443,
                allowed_test_origins=allowed_test_origins,
            )
            if not next_dom.allowed:
                err_status = (
                    "DOMAIN_NOT_FOUND"
                    if next_dom.error_kind == "nxdomain"
                    else "WEBSITE_UNREACHABLE"
                )
                return (
                    status_code,
                    next_val.normalized_url,
                    headers,
                    body_text,
                    redirects + 1,
                    next_dom,
                    _build_result(
                        status=err_status,
                        is_valid=True,
                        domain_exists=next_dom.domain_exists,
                        website_accessible=False,
                        http_status=status_code,
                        normalized_url=start_url,
                        final_url=next_val.normalized_url,
                        domain=next_val.hostname,
                        resolved_ips=next_dom.resolved_ips,
                        redirects_followed=redirects + 1,
                        ssrf_blocked=next_dom.ssrf_blocked,
                        message=next_dom.message,
                    ),
                )
            cur_url = next_val.normalized_url
            cur_dom = next_dom
            redirects += 1
            continue

        return status_code, cur_url, headers, body_text, redirects, cur_dom, None

    return (
        None,
        cur_url,
        httpx.Headers(),
        "",
        redirects,
        cur_dom,
        _build_result(
            status="WEBSITE_UNREACHABLE",
            is_valid=True,
            domain_exists=True,
            website_accessible=False,
            normalized_url=start_url,
            final_url=cur_url,
            domain=cur_dom.hostname,
            redirects_followed=redirects,
            message="The website exceeded maximum redirects.",
        ),
    )


async def verify_url_end_to_end(
    raw_url: str,
    *,
    allowed_test_origins: Optional[set[str]] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> URLVerificationResult:
    """Strict 3-layer gate: Syntax Validation -> DNS Verification -> HTTP/HTTPS Accessibility."""
    # Layer 1: URL Syntax & Normalization
    syntax = validate_and_normalize_url(raw_url)
    if not syntax.is_valid or not syntax.normalized_url or not syntax.hostname:
        return _build_result(
            status="INVALID_URL",
            is_valid=False,
            domain_exists=False,
            website_accessible=False,
            normalized_url=None,
            message="The URL you submitted is not formatted correctly. Please check the link and try again.",
        )

    normalized_url = syntax.normalized_url
    hostname = syntax.hostname
    port = syntax.port or 443

    # Layer 2: DNS & SSRF Verification
    dom = await verify_domain_async(
        hostname, port, allowed_test_origins=allowed_test_origins
    )
    if not dom.allowed:
        if dom.error_kind == "nxdomain":
            return _build_result(
                status="DOMAIN_NOT_FOUND",
                is_valid=True,
                domain_exists=False,
                website_accessible=False,
                normalized_url=normalized_url,
                domain=hostname,
                resolved_ips=dom.resolved_ips,
                message="We could not find this domain. The website may not exist or the domain name may be incorrect. This job application link cannot be verified.",
            )
        return _build_result(
            status="WEBSITE_UNREACHABLE",
            is_valid=True,
            domain_exists=dom.domain_exists,
            website_accessible=False,
            normalized_url=normalized_url,
            domain=hostname,
            resolved_ips=dom.resolved_ips,
            ssrf_blocked=dom.ssrf_blocked,
            message=dom.message if dom.ssrf_blocked else "We could not connect to this website. It may be temporarily unavailable or blocking automated requests. We cannot verify this application link right now.",
        )

    # Layer 3: HTTP/HTTPS Accessibility Verification (SSL verification strictly enforced: verify=True)
    client_kwargs: dict[str, object] = {
        "verify": True,
        "follow_redirects": False,
        "timeout": HTTP_TIMEOUT,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:  # type: ignore[arg-type]
            # 3A: Try HTTP HEAD first (with graceful GET fallback if HEAD protocol rejected)
            head_failed_protocol = False
            try:
                status_code, final_url, headers, body_text, redirects, final_dom, early_err = (
                    await _follow_method_safely(
                        client,
                        "HEAD",
                        normalized_url,
                        allowed_test_origins=allowed_test_origins,
                        initial_domain_res=dom,
                    )
                )
            except httpx.RemoteProtocolError:
                head_failed_protocol = True
                status_code = None
                final_url = normalized_url
                headers = httpx.Headers()
                body_text = ""
                redirects = 0
                final_dom = dom
                early_err = None

            if early_err is not None:
                return early_err

            # 3B: Fall back to bounded streaming GET if HEAD is unsupported, blocked,
            # or returned 200 HTML (to sniff CAPTCHA / anti-bot gates cleanly without executing JS)
            ctype = (headers.get("content-type") or "").lower()
            should_get = (
                head_failed_protocol
                or status_code is None
                or status_code in (400, 403, 405, 429, 501, 999)
                or (200 <= status_code < 300 and ("html" in ctype or not ctype))
            )
            if should_get and not _detect_captcha(headers, "", status_code or 0):
                g_status, g_url, g_headers, g_body, g_redir, g_dom, g_err = (
                    await _follow_method_safely(
                        client,
                        "GET",
                        final_url,
                        allowed_test_origins=allowed_test_origins,
                        initial_domain_res=final_dom,
                    )
                )
                if g_err is not None:
                    return g_err
                status_code = g_status
                final_url = g_url
                headers = g_headers
                body_text = g_body
                redirects = redirects + g_redir
                final_dom = g_dom

    except httpx.TimeoutException:
        logger.info("HTTP verification timed out for %s", normalized_url)
        return _build_result(
            status="WEBSITE_UNREACHABLE",
            is_valid=True,
            domain_exists=True,
            website_accessible=False,
            normalized_url=normalized_url,
            domain=hostname,
            resolved_ips=dom.resolved_ips,
            message="We could not connect to this website. It may be temporarily unavailable or blocking automated requests. We cannot verify this application link right now.",
        )
    except Exception as exc:
        if _is_ssl_exception(exc):
            logger.info("SSL verification failed for %s: %s", normalized_url, type(exc).__name__)
            return _build_result(
                status="SSL_VERIFICATION_FAILED",
                is_valid=True,
                domain_exists=True,
                website_accessible=False,
                normalized_url=normalized_url,
                domain=hostname,
                resolved_ips=dom.resolved_ips,
                ssl_error=type(exc).__name__,
                message="The website's HTTPS certificate could not be verified. Avoid submitting personal information until the issue is resolved.",
            )
        logger.info("HTTP connection error for %s: %s", normalized_url, type(exc).__name__)
        return _build_result(
            status="WEBSITE_UNREACHABLE",
            is_valid=True,
            domain_exists=True,
            website_accessible=False,
            normalized_url=normalized_url,
            domain=hostname,
            resolved_ips=dom.resolved_ips,
            message="We could not connect to this website. It may be temporarily unavailable or blocking automated requests. We cannot verify this application link right now.",
        )

    final_host = (urlparse(final_url).hostname or hostname).lower()
    if status_code is None:
        return _build_result(
            status="WEBSITE_UNREACHABLE",
            is_valid=True,
            domain_exists=True,
            website_accessible=False,
            normalized_url=normalized_url,
            final_url=final_url,
            domain=final_host,
            resolved_ips=final_dom.resolved_ips,
            redirects_followed=redirects,
            message="We could not connect to this website. It may be temporarily unavailable or blocking automated requests. We cannot verify this application link right now.",
        )

    # CAPTCHA / anti-bot check before status bucket
    if _detect_captcha(headers, body_text, status_code):
        return _build_result(
            status="VERIFICATION_INCONCLUSIVE",
            is_valid=True,
            domain_exists=True,
            website_accessible=False,
            http_status=status_code,
            normalized_url=normalized_url,
            final_url=final_url,
            domain=final_host,
            resolved_ips=final_dom.resolved_ips,
            redirects_followed=redirects,
            captcha_detected=True,
            message="The website prevented automated verification or did not provide a conclusive response. Its legitimacy remains unverified.",
        )

    if status_code in (404, 410):
        return _build_result(
            status="PAGE_NOT_FOUND",
            is_valid=True,
            domain_exists=True,
            website_accessible=False,
            http_status=status_code,
            normalized_url=normalized_url,
            final_url=final_url,
            domain=final_host,
            resolved_ips=final_dom.resolved_ips,
            redirects_followed=redirects,
            message="The website exists, but the requested job application page could not be found. Verify the application link before proceeding.",
        )

    if status_code in (401, 403, 429, 999):
        return _build_result(
            status="VERIFICATION_INCONCLUSIVE",
            is_valid=True,
            domain_exists=True,
            website_accessible=False,
            http_status=status_code,
            normalized_url=normalized_url,
            final_url=final_url,
            domain=final_host,
            resolved_ips=final_dom.resolved_ips,
            redirects_followed=redirects,
            message="The website prevented automated verification or did not provide a conclusive response. Its legitimacy remains unverified.",
        )

    if 500 <= status_code <= 599:
        return _build_result(
            status="WEBSITE_UNREACHABLE",
            is_valid=True,
            domain_exists=True,
            website_accessible=False,
            http_status=status_code,
            normalized_url=normalized_url,
            final_url=final_url,
            domain=final_host,
            resolved_ips=final_dom.resolved_ips,
            redirects_followed=redirects,
            message=f"The website returned server error HTTP {status_code} and is currently unavailable. We cannot verify this application link right now.",
        )

    if 200 <= status_code < 300:
        return _build_result(
            status="VALID_AND_ACCESSIBLE",
            is_valid=True,
            domain_exists=True,
            website_accessible=True,
            http_status=status_code,
            normalized_url=normalized_url,
            final_url=final_url,
            domain=final_host,
            resolved_ips=final_dom.resolved_ips,
            redirects_followed=redirects,
            message=f"Website resolved cleanly and responded with HTTP {status_code}.",
        )

    # Other 4xx status (e.g. 400 Bad Request, 406 Not Acceptable, 422) -> Inconclusive
    return _build_result(
        status="VERIFICATION_INCONCLUSIVE",
        is_valid=True,
        domain_exists=True,
        website_accessible=False,
        http_status=status_code,
        normalized_url=normalized_url,
        final_url=final_url,
        domain=final_host,
        resolved_ips=final_dom.resolved_ips,
        redirects_followed=redirects,
        message="The website prevented automated verification or did not provide a conclusive response. Its legitimacy remains unverified.",
    )
