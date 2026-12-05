"""Comprehensive tests for strict URL validation & website existence verification."""

from __future__ import annotations

import asyncio
import json
import ssl
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from api.main import app, orchestrator
from services.domain_verification import DomainVerificationResult, verify_domain
from services.website_checker import verify_url_end_to_end
from utils.url_validator import validate_and_normalize_url


def _mock_domain_ok(hostname: str, port: int = 443, *, allowed_test_origins=None):
    return DomainVerificationResult(
        domain_exists=True,
        allowed=True,
        status="RESOLVED",
        hostname=hostname,
        resolved_ips=["93.184.216.34"],
        message="Mock resolved public IP.",
    )


def _mock_transport(handler):
    return httpx.MockTransport(handler)


# ---------------------------------------------------------------------------
# Unit & 12-Scenario Verification Tests
# ---------------------------------------------------------------------------


def test_case_1_and_2_valid_google_careers_and_linkedin_live():
    """Live check (Section 9 cases 1 & 2): valid Google Careers & LinkedIn URLs."""
    g_res = asyncio.run(verify_url_end_to_end("https://careers.google.com/"))
    assert g_res.is_valid is True
    assert g_res.domain_exists is True
    assert g_res.status == "VALID_AND_ACCESSIBLE"
    assert g_res.http_status == 200
    assert g_res.redirects_followed >= 1

    l_res = asyncio.run(verify_url_end_to_end("https://www.linkedin.com/jobs/"))
    assert l_res.is_valid is True
    assert l_res.domain_exists is True
    # LinkedIn either returns 200 (VALID_AND_ACCESSIBLE) or 403/999 anti-bot (VERIFICATION_INCONCLUSIVE)
    assert l_res.status in ("VALID_AND_ACCESSIBLE", "VERIFICATION_INCONCLUSIVE")


def test_case_3_nonexistent_domain():
    """Section 9 case 3: random non-existent domain returns DOMAIN_NOT_FOUND."""
    res = asyncio.run(verify_url_end_to_end("https://thisdomain123456doesnotexist.xyz"))
    assert res.status == "DOMAIN_NOT_FOUND"
    assert res.is_valid is True
    assert res.domain_exists is False
    assert res.website_accessible is False
    assert res.http_status is None


def test_case_4_incorrect_url_syntax_and_normalization():
    """Section 9 case 4: invalid URL formats rejected, bare domain normalized to HTTPS."""
    for bad in [
        "",
        "   ",
        "htps://example.com",
        "ftp://example.com/jobs",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://",
        "https://bad domain.com",
        "https://example.com:99999/apply",
        "https://no_tld_only",
        "https://foo..bar.com",
        "https://example.123",
    ]:
        val = validate_and_normalize_url(bad)
        assert val.is_valid is False, f"Expected INVALID_URL for {bad!r}"
        res = asyncio.run(verify_url_end_to_end(bad))
        assert res.status == "INVALID_URL"
        assert res.is_valid is False
        assert res.domain_exists is False
        assert res.website_accessible is False

    norm = validate_and_normalize_url("example.com/careers")
    assert norm.is_valid is True
    assert norm.normalized_url == "https://example.com/careers"
    assert norm.hostname == "example.com"


def test_case_5_and_7_valid_domain_404_and_410_page_not_found(monkeypatch):
    """Section 9 cases 5 & 7: valid domain with 404 / 410 missing page."""
    monkeypatch.setattr("services.website_checker.verify_domain_async", _async_wrap(_mock_domain_ok))

    def handler_404(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="<html>Not Found</html>")

    res_404 = asyncio.run(
        verify_url_end_to_end(
            "https://example.com/invalid-page",
            transport=_mock_transport(handler_404),
        )
    )
    assert res_404.status == "PAGE_NOT_FOUND"
    assert res_404.is_valid is True
    assert res_404.domain_exists is True
    assert res_404.website_accessible is False
    assert res_404.http_status == 404

    def handler_410(request: httpx.Request) -> httpx.Response:
        return httpx.Response(410, text="<html>Gone</html>")

    res_410 = asyncio.run(
        verify_url_end_to_end(
            "https://example.com/expired-role",
            transport=_mock_transport(handler_410),
        )
    )
    assert res_410.status == "PAGE_NOT_FOUND"
    assert res_410.http_status == 410


def test_case_6_http_403_and_429_verification_inconclusive(monkeypatch):
    """Section 9 case 6: HTTP 403 & 429 must mark VERIFICATION_INCONCLUSIVE, not fraud."""
    monkeypatch.setattr("services.website_checker.verify_domain_async", _async_wrap(_mock_domain_ok))

    def handler_403(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="<html>Access Denied</html>")

    res_403 = asyncio.run(
        verify_url_end_to_end(
            "https://protected-portal.example/jobs",
            transport=_mock_transport(handler_403),
        )
    )
    assert res_403.status == "VERIFICATION_INCONCLUSIVE"
    assert res_403.domain_exists is True
    assert res_403.website_accessible is False
    assert res_403.http_status == 403

    def handler_429(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, text="<html>Too Many Requests</html>")

    res_429 = asyncio.run(
        verify_url_end_to_end(
            "https://rate-limited.example/jobs",
            transport=_mock_transport(handler_429),
        )
    )
    assert res_429.status == "VERIFICATION_INCONCLUSIVE"
    assert res_429.http_status == 429


def test_case_8_http_500_server_error(monkeypatch):
    """Section 9 case 8: HTTP 500 server error maps to WEBSITE_UNREACHABLE (not fake)."""
    monkeypatch.setattr("services.website_checker.verify_domain_async", _async_wrap(_mock_domain_ok))

    def handler_500(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="<html>Internal Server Error</html>")

    res = asyncio.run(
        verify_url_end_to_end(
            "https://down-backend.example/jobs",
            transport=_mock_transport(handler_500),
        )
    )
    assert res.status == "WEBSITE_UNREACHABLE"
    assert res.is_valid is True
    assert res.domain_exists is True
    assert res.website_accessible is False
    assert res.http_status == 500


def test_case_9_ssl_verification_failed(monkeypatch):
    """Section 9 case 9: expired/invalid SSL certificate fails securely."""
    monkeypatch.setattr("services.website_checker.verify_domain_async", _async_wrap(_mock_domain_ok))

    def handler_ssl(request: httpx.Request) -> httpx.Response:
        ssl_exc = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate has expired")
        raise httpx.ConnectError("TLS certificate error", request=request) from ssl_exc

    res = asyncio.run(
        verify_url_end_to_end(
            "https://expired-cert.example/apply",
            transport=_mock_transport(handler_ssl),
        )
    )
    assert res.status == "SSL_VERIFICATION_FAILED"
    assert res.is_valid is True
    assert res.domain_exists is True
    assert res.website_accessible is False
    assert res.http_status is None


def test_case_10_redirects_head_fallback_and_ssrf_revalidation(monkeypatch):
    """Section 9 case 10: safe redirect, HEAD->GET fallback (405), and DNS/SSRF rebinding block on redirect."""
    async def mock_dom(host: str, port: int = 443, *, allowed_test_origins=None):
        if host == "internal-rebind.example":
            return DomainVerificationResult(
                domain_exists=False,
                allowed=False,
                status="WEBSITE_UNREACHABLE",
                hostname=host,
                resolved_ips=["127.0.0.1"],
                ssrf_blocked=True,
                error_kind="ssrf",
                message="Blocked destination resolving to private IP.",
            )
        return _mock_domain_ok(host, port)

    monkeypatch.setattr("services.website_checker.verify_domain_async", mock_dom)

    def handler_redir(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/old-careers":
            return httpx.Response(301, headers={"Location": "https://jobs.goodcompany.example/role/1"})
        if request.method == "HEAD":
            return httpx.Response(405)  # HEAD unsupported -> must retry with streaming GET!
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text="<html><body><h1>Software Engineering Intern</h1><p>No fees required.</p></body></html>",
        )

    res_ok = asyncio.run(
        verify_url_end_to_end(
            "https://goodcompany.example/old-careers",
            transport=_mock_transport(handler_redir),
        )
    )
    assert res_ok.status == "VALID_AND_ACCESSIBLE"
    assert res_ok.http_status == 200
    assert res_ok.redirects_followed >= 1
    assert res_ok.final_url == "https://jobs.goodcompany.example/role/1"

    def handler_ssrf_redir(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://internal-rebind.example/secret"})

    res_blocked = asyncio.run(
        verify_url_end_to_end(
            "https://attacker.example/redir",
            transport=_mock_transport(handler_ssrf_redir),
        )
    )
    assert res_blocked.status == "WEBSITE_UNREACHABLE"
    assert res_blocked.ssrf_blocked is True
    assert res_blocked.website_accessible is False


def test_case_11_captcha_protection_detected(monkeypatch):
    """Section 9 case 11: CAPTCHA / anti-bot gates return VERIFICATION_INCONCLUSIVE."""
    monkeypatch.setattr("services.website_checker.verify_domain_async", _async_wrap(_mock_domain_ok))

    def handler_captcha(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html", "cf-mitigated": "challenge"},
            text="<html><title>Just a moment...</title><div class='cf-turnstile'>Verify you are human</div></html>",
        )

    res = asyncio.run(
        verify_url_end_to_end(
            "https://cloudflare-gated.example/jobs",
            transport=_mock_transport(handler_captcha),
        )
    )
    assert res.status == "VERIFICATION_INCONCLUSIVE"
    assert res.captcha_detected is True
    assert res.website_accessible is False


def test_case_12_timeout_returns_website_unreachable(monkeypatch):
    """Section 9 case 12: persistent timeouts return WEBSITE_UNREACHABLE."""
    monkeypatch.setattr("services.website_checker.verify_domain_async", _async_wrap(_mock_domain_ok))

    def handler_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Timed out reading response", request=request)

    res = asyncio.run(
        verify_url_end_to_end(
            "https://slow-host.example/apply",
            transport=_mock_transport(handler_timeout),
        )
    )
    assert res.status == "WEBSITE_UNREACHABLE"
    assert res.is_valid is True
    assert res.domain_exists is True
    assert res.website_accessible is False
    assert res.http_status is None


# ---------------------------------------------------------------------------
# End-to-End Orchestrator & FastAPI Integration Gate Tests
# ---------------------------------------------------------------------------


def test_api_blocks_invalid_nonexistent_and_404_before_ml(monkeypatch, tmp_path):
    """Critical rule: invalid/nonexistent/404 URLs must NEVER return prediction='Legitimate'."""
    called = {"predict": 0}

    def fail_if_predict_called(*args: Any, **kwargs: Any):
        called["predict"] += 1
        raise AssertionError("predict_job() must NOT run when URL verification fails!")

    monkeypatch.setattr("agents.orchestrator.predict_job", fail_if_predict_called)

    # Isolate DB and restore cleanly after test
    orig_path = app.state.db.sqlite_path
    orig_backend = app.state.db.backend
    app.state.db.sqlite_path = tmp_path / "url_gate_test.db"
    app.state.db.backend = "sqlite"
    app.state.db.init_db()
    try:
        with TestClient(app) as client:
            # 1. Invalid URL -> 200 structured response with NOT_PERFORMED, UNVERIFIED, no ML score
            r_bad = client.post(
                "/api/analyze",
                json={"mode": "url", "url": "htps://example.com", "save_baseline": True},
            )
            assert r_bad.status_code == 200, r_bad.text
            d_bad = r_bad.json()
            assert d_bad["url_verification"]["status"] == "INVALID_URL"
            assert d_bad["url_verification"]["is_valid"] is False
            assert d_bad["job_analysis"] == {
                "status": "NOT_PERFORMED",
                "legitimacy": "UNVERIFIED",
                "risk_score": None,
                "reason": d_bad["url_verification"]["message"],
            }
            assert d_bad["ml_result"]["prediction"] == "Unverified"
            assert d_bad["ml_result"]["fraud_probability"] is None
            assert d_bad["listing_id"] is None  # Failed verification must not save a fake baseline!

            # 2. Non-existent domain -> DOMAIN_NOT_FOUND
            r_nx = client.post(
                "/api/analyze",
                json={
                    "mode": "url",
                    "url": "https://thisdomain123456doesnotexist.xyz",
                    "save_baseline": True,
                },
            )
            assert r_nx.status_code == 200, r_nx.text
            d_nx = r_nx.json()
            assert d_nx["url_verification"]["status"] == "DOMAIN_NOT_FOUND"
            assert d_nx["url_verification"]["domain_exists"] is False
            assert d_nx["job_analysis"]["status"] == "NOT_PERFORMED"
            assert d_nx["job_analysis"]["legitimacy"] == "UNVERIFIED"
            assert d_nx["job_analysis"]["risk_score"] is None
            assert d_nx["ml_result"]["prediction"] == "Unverified"

            # 3. Missing page (404) via orchestrator stream -> PAGE_NOT_FOUND
            async def fake_404(raw_url: str, *, allowed_test_origins=None, transport=None):
                from services.website_checker import _build_result

                return _build_result(
                    status="PAGE_NOT_FOUND",
                    is_valid=True,
                    domain_exists=True,
                    website_accessible=False,
                    http_status=404,
                    normalized_url=raw_url,
                    final_url=raw_url,
                    domain="example.com",
                    message="The website exists, but the requested job application page could not be found.",
                )

            monkeypatch.setattr("agents.orchestrator.verify_url_end_to_end", fake_404)
            r_404_stream = client.post(
                "/api/analyze/stream",
                json={"mode": "url", "url": "https://example.com/missing-internship", "save_baseline": True},
            )
            assert r_404_stream.status_code == 200
            events = [json.loads(ln) for ln in r_404_stream.text.strip().splitlines() if ln.strip()]
            res_ev = [e["data"] for e in events if e["type"] == "result"][0]
            assert res_ev["url_verification"]["status"] == "PAGE_NOT_FOUND"
            assert res_ev["url_verification"]["http_status"] == 404
            assert res_ev["job_analysis"]["status"] == "NOT_PERFORMED"
            assert res_ev["job_analysis"]["legitimacy"] == "UNVERIFIED"
            assert res_ev["ml_result"]["prediction"] != "Legitimate"

            # Confirm zero unverified listings polluted saved history
            hist = client.get("/api/listings").json()
            assert hist["items"] == []
    finally:
        app.state.db.sqlite_path = orig_path
        app.state.db.backend = orig_backend

    assert called["predict"] == 0


def test_ssrf_private_ips_blocked_in_domain_verification():
    for host in ("localhost", "127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.5", "::1"):
        res = verify_domain(host)
        assert res.allowed is False
        assert res.ssrf_blocked is True
        assert res.status == "WEBSITE_UNREACHABLE"


def _async_wrap(fn):
    async def _wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return _wrapper
