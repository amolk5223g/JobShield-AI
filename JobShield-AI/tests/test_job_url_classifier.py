"""Comprehensive tests for Job URL Detection, Classification, and Non-Job URL Rejection."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
from fastapi.testclient import TestClient

from api.main import app
from services.domain_verification import DomainVerificationResult
from services.job_url_classifier import classify_job_url


def _mock_domain_ok(hostname: str, port: int = 443, *, allowed_test_origins=None):
    return DomainVerificationResult(
        domain_exists=True,
        allowed=True,
        status="RESOLVED",
        hostname=hostname,
        resolved_ips=["93.184.216.34"],
        message="Mock public IP resolved.",
    )


def _async_wrap(fn):
    async def _w(*args, **kwargs):
        return fn(*args, **kwargs)

    return _w


def test_section_9_known_non_job_platforms_rejected():
    """YouTube, Instagram, Facebook, Amazon product, Wikipedia, Reddit, Netflix -> NOT_A_JOB_URL."""
    cases = [
        ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", "VIDEO_SHARING"),
        ("https://youtu.be/dQw4w9WgXcQ", "VIDEO_SHARING"),
        ("https://www.instagram.com/natgeo/", "SOCIAL_MEDIA"),
        ("https://www.facebook.com/user/posts/12345", "SOCIAL_MEDIA"),
        ("https://x.com/elonmusk/status/12345", "SOCIAL_MEDIA"),
        ("https://www.amazon.in/dp/B09G9FPHY6", "ECOMMERCE"),
        ("https://www.flipkart.com/laptop-deals/p/itm123", "ECOMMERCE"),
        ("https://en.wikipedia.org/wiki/Computer_science", "ENCYCLOPEDIA"),
        ("https://www.reddit.com/r/technology/comments/abc123/", "FORUM_COMMUNITY"),
        ("https://www.netflix.com/title/80057281", "ENTERTAINMENT"),
    ]
    for url, expected_cat in cases:
        cls_res, probe = asyncio.run(classify_job_url(url, allow_llm=False))
        assert cls_res.status == "NOT_A_JOB_URL", f"Failed on {url}: {cls_res}"
        assert cls_res.is_job_related is False
        assert cls_res.website_category == expected_cat
        assert cls_res.confidence >= 0.9
        assert probe is None  # Stopped cleanly without running HTTP/HTML probes


def test_section_9_known_job_portals_and_career_paths_accepted():
    """LinkedIn Jobs, Naukri, Internshala, Company Careers, amazon.jobs, jobs.netflix.com -> JOB_RELATED."""
    cases = [
        "https://www.linkedin.com/jobs/view/3900000000/",
        "https://www.naukri.com/job-listings-python-intern-123",
        "https://internshala.com/internship/detail/backend-developer-intern",
        "https://www.indeed.com/viewjob?jk=abc123",
        "https://stripe.com/careers",
        "https://careers.microsoft.com/us/en",
        "https://www.google.com/about/careers/applications/",
        "https://www.amazon.jobs/en/jobs/2800000",
        "https://jobs.netflix.com/jobs/123456",
    ]
    for url in cases:
        cls_res, probe = asyncio.run(classify_job_url(url, allow_llm=False))
        assert cls_res.status == "JOB_RELATED", f"Expected JOB_RELATED for {url}, got {cls_res}"
        assert cls_res.is_job_related is True
        assert probe is None


def test_domain_containing_substring_job_not_automatically_job_site(monkeypatch):
    """Domain containing word 'job' (e.g. stevejobsblog.example) must NOT trigger job classification."""
    monkeypatch.setattr("services.website_checker.verify_domain_async", _async_wrap(_mock_domain_ok))
    monkeypatch.setattr("services.job_url_classifier.verify_domain_async", _async_wrap(_mock_domain_ok))

    def handler_blog(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text="<html><title>Steve Jobs Design Essays</title><body><p>Personal blog essays on typography and hardware history. Subscribe to newsletter.</p></body></html>",
        )

    cls_res, _ = asyncio.run(
        classify_job_url(
            "https://stevejobsblog.example/essays",
            transport=httpx.MockTransport(handler_blog),
            allow_llm=False,
        )
    )
    assert cls_res.status in ("NOT_A_JOB_URL", "JOB_RELEVANCE_UNCONFIRMED")
    assert cls_res.is_job_related is not True


def test_google_forms_job_vs_survey_vs_uninspectable(monkeypatch):
    """Google Forms / Microsoft Forms / Typeform accepted iff recruitment context confirmed."""
    monkeypatch.setattr("services.website_checker.verify_domain_async", _async_wrap(_mock_domain_ok))
    monkeypatch.setattr("services.job_url_classifier.verify_domain_async", _async_wrap(_mock_domain_ok))

    # 1. Job application Google Form -> JOB_RELATED
    def handler_job_form(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text="""<html><title>Software Engineering Internship Application 2026</title><body>
            <h1>Hiring Software Intern — Upload Resume &amp; Portfolio</h1>
            <label>Full Name</label><label>Stipend Expectations</label><p>Eligibility: Final year CS students. Responsibilities include backend APIs.</p>
            </body></html>""",
        )

    cls_job, _ = asyncio.run(
        classify_job_url(
            "https://docs.google.com/forms/d/e/1FAIpQLSc-job/viewform",
            transport=httpx.MockTransport(handler_job_form),
            allow_llm=False,
        )
    )
    assert cls_job.status == "JOB_RELATED"
    assert cls_job.is_job_related is True
    assert cls_job.website_category == "APPLICATION_FORM"

    # 2. General survey Google Form -> NOT_A_JOB_URL
    def handler_survey(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text="""<html><title>Annual Workshop Feedback Survey</title><body>
            <h1>Customer Satisfaction &amp; Event Feedback Form</h1>
            <p>Please rate our coffee break and speaker session.</p></body></html>""",
        )

    cls_survey, _ = asyncio.run(
        classify_job_url(
            "https://docs.google.com/forms/d/e/1FAIpQLSc-survey/viewform",
            transport=httpx.MockTransport(handler_survey),
            allow_llm=False,
        )
    )
    assert cls_survey.status == "NOT_A_JOB_URL"
    assert cls_survey.website_category == "SURVEY_FORM"

    # 3. Blocked / unreadable form (forms.gle 403) -> JOB_RELEVANCE_UNCONFIRMED
    def handler_blocked(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="Forbidden")

    cls_unconf, probe = asyncio.run(
        classify_job_url(
            "https://forms.gle/opaqueShortId",
            transport=httpx.MockTransport(handler_blocked),
            allow_llm=False,
        )
    )
    assert cls_unconf.status == "JOB_RELEVANCE_UNCONFIRMED"
    assert probe is not None and probe.status == "VERIFICATION_INCONCLUSIVE"


def test_random_unknown_website_without_job_evidence(monkeypatch):
    """Unknown generic site without recruitment indicators returns JOB_RELEVANCE_UNCONFIRMED."""
    monkeypatch.setattr("services.website_checker.verify_domain_async", _async_wrap(_mock_domain_ok))
    monkeypatch.setattr("services.job_url_classifier.verify_domain_async", _async_wrap(_mock_domain_ok))

    def handler_unknown(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text="<html><title>Acme Studio Showcase</title><body><h1>Welcome to Acme Studio</h1><p>Minimalist design portfolio and contact details.</p></body></html>",
        )

    cls_res, _ = asyncio.run(
        classify_job_url(
            "https://acmestudio-random.example/",
            transport=httpx.MockTransport(handler_unknown),
            allow_llm=False,
        )
    )
    assert cls_res.status == "JOB_RELEVANCE_UNCONFIRMED"
    assert cls_res.is_job_related is not True


def test_api_non_job_rejection_and_nonexistent_job_domain_contract(monkeypatch, tmp_path):
    """Full /api/analyze & /api/analyze/stream contract: YouTube rejected, non-existent job domain -> DOMAIN_NOT_FOUND."""
    called = {"predict": 0, "link_reader": 0}

    def fail_predict(*args: Any, **kwargs: Any):
        called["predict"] += 1
        raise AssertionError("predict_job() must NOT execute for non-job or non-existent job URLs!")

    monkeypatch.setattr("agents.orchestrator.predict_job", fail_predict)

    orig_path = app.state.db.sqlite_path
    orig_backend = app.state.db.backend
    app.state.db.sqlite_path = tmp_path / "cls_gate.db"
    app.state.db.backend = "sqlite"
    app.state.db.init_db()
    try:
        with TestClient(app) as client:
            # 1. YouTube URL -> NOT_A_JOB_URL, url_verification=NOT_PERFORMED, job_analysis=NOT_PERFORMED
            r_yt = client.post(
                "/api/analyze",
                json={"mode": "url", "url": "https://www.youtube.com/watch?v=dQw4w9WgXcQ", "save_baseline": True},
            )
            assert r_yt.status_code == 200, r_yt.text
            d_yt = r_yt.json()
            assert d_yt["url_classification"]["status"] == "NOT_A_JOB_URL"
            assert d_yt["url_classification"]["is_job_related"] is False
            assert d_yt["url_classification"]["website_category"] == "VIDEO_SHARING"
            assert d_yt["url_verification"]["status"] == "NOT_PERFORMED"
            assert d_yt["job_analysis"] == {
                "status": "NOT_PERFORMED",
                "legitimacy": "UNVERIFIED",
                "risk_score": None,
                "reason": d_yt["url_classification"]["message"],
            }
            assert d_yt["ml_result"]["prediction"] == "Unverified"
            assert d_yt["listing_id"] is None

            # 2. Stream endpoint on Amazon product URL -> NOT_A_JOB_URL
            r_amz = client.post(
                "/api/analyze/stream",
                json={"mode": "url", "url": "https://www.amazon.com/dp/B09G9FPHY6", "save_baseline": True},
            )
            assert r_amz.status_code == 200
            evs = [json.loads(ln) for ln in r_amz.text.strip().splitlines() if ln.strip()]
            res_ev = [e["data"] for e in evs if e["type"] == "result"][0]
            assert res_ev["url_classification"]["status"] == "NOT_A_JOB_URL"
            assert res_ev["url_classification"]["website_category"] == "ECOMMERCE"
            assert res_ev["url_verification"]["status"] == "NOT_PERFORMED"

            # 3. Non-existent job domain -> classified JOB_RELATED via /jobs/ path, then DNS catches DOMAIN_NOT_FOUND
            r_nx_job = client.post(
                "/api/analyze",
                json={"mode": "url", "url": "https://thisjobdomain987654doesnotexist.xyz/jobs/intern", "save_baseline": True},
            )
            assert r_nx_job.status_code == 200, r_nx_job.text
            d_nx = r_nx_job.json()
            assert d_nx["url_classification"]["status"] == "JOB_RELATED"
            assert d_nx["url_verification"]["status"] == "DOMAIN_NOT_FOUND"
            assert d_nx["job_analysis"]["status"] == "NOT_PERFORMED"
            assert d_nx["job_analysis"]["legitimacy"] == "UNVERIFIED"
            assert d_nx["job_analysis"]["risk_score"] is None

            # Confirm zero spurious history saved
            assert client.get("/api/listings").json()["items"] == []
    finally:
        app.state.db.sqlite_path = orig_path
        app.state.db.backend = orig_backend

    assert called["predict"] == 0
