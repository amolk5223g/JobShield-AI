"""Job URL Classification & Filtering Service for JobShield AI.

Executes BEFORE DNS/accessibility verification (for known domains/paths) and
safely inspects unknown/form URLs via bounded non-JS HTML extraction + optional LLM
classification so non-job websites (YouTube, Instagram, Amazon, Wikipedia, etc.)
are rejected cleanly instead of being scored as jobs.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

import httpx
from bs4 import BeautifulSoup

from agents.url_security import ATS_DOMAINS
from services.domain_verification import verify_domain_async
from services.verification_types import URLClassificationResult, URLVerificationResult
from services.website_checker import verify_url_end_to_end

logger = logging.getLogger("jobshield.job_url_classifier")

_MAX_PREVIEW_BYTES = 65_536
_PREVIEW_TIMEOUT = httpx.Timeout(connect=5.0, read=6.0, write=5.0, pool=5.0)
_PREVIEW_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

# ---------------------------------------------------------------------------
# Configurable Exact-Domain / Safe-Subdomain Tables (NO naive substrings)
# ---------------------------------------------------------------------------

KNOWN_JOB_PLATFORMS: dict[str, tuple[str, str]] = {
    # Indian & Global Job Boards
    "naukri.com": ("RECRUITMENT", "Recruitment Platform"),
    "indeed.com": ("RECRUITMENT", "Recruitment Platform"),
    "indeed.co.in": ("RECRUITMENT", "Recruitment Platform"),
    "indeed.co.uk": ("RECRUITMENT", "Recruitment Platform"),
    "glassdoor.com": ("RECRUITMENT", "Recruitment Platform"),
    "glassdoor.co.in": ("RECRUITMENT", "Recruitment Platform"),
    "foundit.in": ("RECRUITMENT", "Recruitment Platform"),
    "monster.com": ("RECRUITMENT", "Recruitment Platform"),
    "internshala.com": ("INTERNSHIP_PORTAL", "Internship Portal"),
    "wellfound.com": ("RECRUITMENT", "Startup Hiring Portal"),
    "angel.co": ("RECRUITMENT", "Startup Hiring Portal"),
    "cutshort.io": ("RECRUITMENT", "Recruitment Platform"),
    "unstop.com": ("INTERNSHIP_PORTAL", "Campus & Internship Portal"),
    "hirist.tech": ("RECRUITMENT", "Tech Recruitment Portal"),
    "instahyre.com": ("RECRUITMENT", "Recruitment Platform"),
    "shine.com": ("RECRUITMENT", "Recruitment Platform"),
    "timesjobs.com": ("RECRUITMENT", "Recruitment Platform"),
    "apna.co": ("RECRUITMENT", "Recruitment Platform"),
    "workindia.in": ("RECRUITMENT", "Recruitment Platform"),
    "dice.com": ("RECRUITMENT", "Tech Recruitment Portal"),
    "ziprecruiter.com": ("RECRUITMENT", "Recruitment Platform"),
    "simplyhired.com": ("RECRUITMENT", "Recruitment Platform"),
    "builtin.com": ("RECRUITMENT", "Tech Recruitment Portal"),
    "himalayas.app": ("RECRUITMENT", "Remote Jobs Portal"),
    "weworkremotely.com": ("RECRUITMENT", "Remote Jobs Portal"),
    "remoteok.com": ("RECRUITMENT", "Remote Jobs Portal"),
    "flexjobs.com": ("RECRUITMENT", "Remote Jobs Portal"),
    "upwork.com": ("FREELANCE_MARKETPLACE", "Freelance Job Opportunity"),
    "freelancer.com": ("FREELANCE_MARKETPLACE", "Freelance Job Opportunity"),
    "freelancer.in": ("FREELANCE_MARKETPLACE", "Freelance Job Opportunity"),
    # Dedicated Enterprise & Govt Career Portals
    "amazon.jobs": ("COMPANY_CAREERS", "Company Careers"),
    "metacareers.com": ("COMPANY_CAREERS", "Company Careers"),
    "lifeatspotify.com": ("COMPANY_CAREERS", "Company Careers"),
    "sarkariresult.com": ("GOVERNMENT_RECRUITMENT", "Government Recruitment"),
    "freejobalert.com": ("GOVERNMENT_RECRUITMENT", "Government Recruitment"),
    "ncs.gov.in": ("GOVERNMENT_RECRUITMENT", "Government Recruitment"),
    "usajobs.gov": ("GOVERNMENT_RECRUITMENT", "Government Recruitment"),
    "upsc.gov.in": ("GOVERNMENT_RECRUITMENT", "Government Recruitment"),
    "ssc.gov.in": ("GOVERNMENT_RECRUITMENT", "Government Recruitment"),
    # ATS Platforms
    **{dom: ("RECRUITMENT", "Applicant Tracking System") for dom in ATS_DOMAINS},
    "icims.com": ("RECRUITMENT", "Applicant Tracking System"),
    "taleo.net": ("RECRUITMENT", "Applicant Tracking System"),
    "bamboohr.com": ("RECRUITMENT", "Applicant Tracking System"),
    "jobvite.com": ("RECRUITMENT", "Applicant Tracking System"),
    "workable.com": ("RECRUITMENT", "Applicant Tracking System"),
    "recruitee.com": ("RECRUITMENT", "Applicant Tracking System"),
    "breezy.hr": ("RECRUITMENT", "Applicant Tracking System"),
    "zohorecruit.com": ("RECRUITMENT", "Applicant Tracking System"),
    "freshteam.com": ("RECRUITMENT", "Applicant Tracking System"),
    "darwinbox.in": ("RECRUITMENT", "Applicant Tracking System"),
}

KNOWN_NON_JOB_PLATFORMS: dict[str, tuple[str, str]] = {
    # Video Sharing
    "youtube.com": ("VIDEO_SHARING", "Video Sharing"),
    "youtu.be": ("VIDEO_SHARING", "Video Sharing"),
    "vimeo.com": ("VIDEO_SHARING", "Video Sharing"),
    "dailymotion.com": ("VIDEO_SHARING", "Video Sharing"),
    "twitch.tv": ("VIDEO_SHARING", "Video Sharing"),
    "rumble.com": ("VIDEO_SHARING", "Video Sharing"),
    # Social Media (note: linkedin.com handled separately by path)
    "instagram.com": ("SOCIAL_MEDIA", "Social Media"),
    "facebook.com": ("SOCIAL_MEDIA", "Social Media"),
    "fb.com": ("SOCIAL_MEDIA", "Social Media"),
    "fb.watch": ("SOCIAL_MEDIA", "Social Media"),
    "tiktok.com": ("SOCIAL_MEDIA", "Social Media"),
    "snapchat.com": ("SOCIAL_MEDIA", "Social Media"),
    "pinterest.com": ("SOCIAL_MEDIA", "Social Media"),
    "threads.net": ("SOCIAL_MEDIA", "Social Media"),
    "x.com": ("SOCIAL_MEDIA", "Social Media"),
    "twitter.com": ("SOCIAL_MEDIA", "Social Media"),
    # Entertainment & Streaming (note: jobs.netflix.com handled as dedicated subdomain before this check)
    "netflix.com": ("ENTERTAINMENT", "Entertainment"),
    "hotstar.com": ("ENTERTAINMENT", "Entertainment"),
    "primevideo.com": ("ENTERTAINMENT", "Entertainment"),
    "disneyplus.com": ("ENTERTAINMENT", "Entertainment"),
    "hulu.com": ("ENTERTAINMENT", "Entertainment"),
    "spotify.com": ("ENTERTAINMENT", "Entertainment"),
    "imdb.com": ("ENTERTAINMENT", "Entertainment"),
    "rottentomatoes.com": ("ENTERTAINMENT", "Entertainment"),
    # E-Commerce & Shopping (note: amazon.jobs is a distinct TLD in KNOWN_JOB_PLATFORMS)
    "amazon.com": ("ECOMMERCE", "E-Commerce & Shopping"),
    "amazon.in": ("ECOMMERCE", "E-Commerce & Shopping"),
    "amazon.co.uk": ("ECOMMERCE", "E-Commerce & Shopping"),
    "amazon.de": ("ECOMMERCE", "E-Commerce & Shopping"),
    "amazon.ca": ("ECOMMERCE", "E-Commerce & Shopping"),
    "amzn.to": ("ECOMMERCE", "E-Commerce & Shopping"),
    "flipkart.com": ("ECOMMERCE", "E-Commerce & Shopping"),
    "myntra.com": ("ECOMMERCE", "E-Commerce & Shopping"),
    "meesho.com": ("ECOMMERCE", "E-Commerce & Shopping"),
    "ajio.com": ("ECOMMERCE", "E-Commerce & Shopping"),
    "ebay.com": ("ECOMMERCE", "E-Commerce & Shopping"),
    "walmart.com": ("ECOMMERCE", "E-Commerce & Shopping"),
    "aliexpress.com": ("ECOMMERCE", "E-Commerce & Shopping"),
    # Reference & Encyclopedia
    "wikipedia.org": ("ENCYCLOPEDIA", "Reference & Encyclopedia"),
    "wikimedia.org": ("ENCYCLOPEDIA", "Reference & Encyclopedia"),
    "wikidata.org": ("ENCYCLOPEDIA", "Reference & Encyclopedia"),
    "britannica.com": ("ENCYCLOPEDIA", "Reference & Encyclopedia"),
    # Forums
    "reddit.com": ("FORUM_COMMUNITY", "Community Forum"),
    "redd.it": ("FORUM_COMMUNITY", "Community Forum"),
    "quora.com": ("FORUM_COMMUNITY", "Community Forum"),
    # News & Media
    "bbc.com": ("NEWS_MEDIA", "News & Media"),
    "bbc.co.uk": ("NEWS_MEDIA", "News & Media"),
    "cnn.com": ("NEWS_MEDIA", "News & Media"),
    "nytimes.com": ("NEWS_MEDIA", "News & Media"),
    "theguardian.com": ("NEWS_MEDIA", "News & Media"),
    "reuters.com": ("NEWS_MEDIA", "News & Media"),
    "ndtv.com": ("NEWS_MEDIA", "News & Media"),
    "hindustantimes.com": ("NEWS_MEDIA", "News & Media"),
    "indianexpress.com": ("NEWS_MEDIA", "News & Media"),
    "timesofindia.indiatimes.com": ("NEWS_MEDIA", "News & Media"),
    "forbes.com": ("NEWS_MEDIA", "News & Media"),
    "techcrunch.com": ("NEWS_MEDIA", "News & Media"),
    "medium.com": ("PERSONAL_BLOG", "Blog & Publishing"),
    "substack.com": ("PERSONAL_BLOG", "Blog & Publishing"),
    # Gaming
    "steampowered.com": ("GAMING", "Gaming"),
    "epicgames.com": ("GAMING", "Gaming"),
    "roblox.com": ("GAMING", "Gaming"),
    "chess.com": ("GAMING", "Gaming"),
    "ign.com": ("GAMING", "Gaming"),
}

_CAREER_SUBDOMAIN_LABELS = {
    "careers",
    "career",
    "jobs",
    "job",
    "recruiting",
    "recruitment",
    "hiring",
    "talent",
}

_JOB_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"jobs?|careers?|internships?|vacanc(?:y|ies)|recruitments?|"
    r"apply|openings?|job-listings?|job-openings?|positions?|campus-placement|missing-internship"
    r")(?:/|$)",
    re.IGNORECASE,
)

_JOB_QUERY_KEYS = {
    "gh_jid",
    "ashby_jid",
    "job_id",
    "jobid",
    "vacancy_id",
    "requisition_id",
    "requisitionid",
    "lever-source",
}

_FORM_PROVIDER_DOMAINS = {
    "forms.gle",
    "forms.office.com",
    "forms.cloud.microsoft",
    "typeform.com",
    "jotform.com",
    "tally.so",
}

# Content evidence patterns (Section 3C & Section 4)
_JOB_TITLE_OR_ROLE_RE = re.compile(
    r"\b(?:internship|intern\b|job\s+(?:description|vacancy|opening|application|posting)|"
    r"we\s+are\s+hiring|now\s+hiring|hiring\s+for|software\s+engineer|data\s+(?:science|analyst)|"
    r"web\s+developer|campus\s+placement|trainee|fellowship|apprenticeship|vacancy|open\s+position)\b",
    re.IGNORECASE,
)
_JOB_DETAIL_RE = re.compile(
    r"\b(?:responsibilities|qualifications|eligibility|requirements|required\s+skills|"
    r"stipend|salary|ctc|compensation|apply\s+now|submit\s+application|upload\s+(?:your\s+)?resume|"
    r"curriculum\s+vitae|cover\s+letter|full[\s\-]time|part[\s\-]time|work\s+from\s+home|"
    r"registration\s+fee|certificate\s+fee|application\s+form)\b",
    re.IGNORECASE,
)
_SURVEY_OR_NON_JOB_FORM_RE = re.compile(
    r"\b(?:customer\s+satisfaction|feedback\s+form|feedback\s+survey|event\s+rsvp|"
    r"workshop\s+(?:feedback|attendance|quiz)|course\s+evaluation|rate\s+our\s+service|"
    r"newsletter\s+signup|party\s+invitation|product\s+feedback|order\s+form)\b",
    re.IGNORECASE,
)
_NON_JOB_WEB_RE = re.compile(
    r"\b(?:add\s+to\s+cart|buy\s+now|shopping\s+cart|customer\s+reviews|free\s+shipping|"
    r"watch\s+trailer|full\s+movie|listen\s+now|breaking\s+news|subscribe\s+to\s+newsletter|"
    r"leave\s+a\s+comment|previous\s+post|next\s+post|recipe\s+ingredients)\b",
    re.IGNORECASE,
)


def _match_domain(host: str, domain_map: dict[str, tuple[str, str]]) -> Optional[tuple[str, str, str]]:
    h = (host or "").lower().rstrip(".")
    if not h:
        return None
    # Check most specific domain first (e.g. timesofindia.indiatimes.com vs indiatimes.com)
    for dom in sorted(domain_map.keys(), key=len, reverse=True):
        if h == dom or h.endswith("." + dom):
            cat_code, cat_label = domain_map[dom]
            return dom, cat_code, cat_label
    return None


def _is_form_provider(host: str, path: str) -> Optional[str]:
    h = (host or "").lower().rstrip(".")
    if h == "docs.google.com" and "/forms" in path.lower():
        return "docs.google.com/forms"
    for dom in _FORM_PROVIDER_DOMAINS:
        if h == dom or h.endswith("." + dom):
            return dom
    return None


def _not_a_job_result(
    *,
    category: str,
    category_label: str,
    matched_domain: Optional[str],
    confidence: float,
    signals: list[str],
    custom_message: Optional[str] = None,
) -> URLClassificationResult:
    msg = custom_message or (
        f"You submitted a {category_label} link"
        + (f" ({matched_domain})" if matched_domain else "")
        + ". JobShield AI only analyzes job vacancies, internships, recruitment websites, "
        "and job application links. The URL you submitted does not appear to belong to a "
        "job-related source. Please submit a valid job or internship URL."
    )
    return URLClassificationResult(
        status="NOT_A_JOB_URL",
        is_job_related=False,
        website_category=category,
        category_label=category_label,
        confidence=confidence,
        title="This Is Not a Job-Related URL",
        message=msg,
        signals=signals,
        matched_domain=matched_domain,
    )


def _unconfirmed_result(
    *,
    category: str = "UNKNOWN",
    category_label: str = "Unconfirmed Link",
    matched_domain: Optional[str] = None,
    signals: Optional[list[str]] = None,
    message: Optional[str] = None,
) -> URLClassificationResult:
    return URLClassificationResult(
        status="JOB_RELEVANCE_UNCONFIRMED",
        is_job_related=None,
        website_category=category,
        category_label=category_label,
        confidence=0.35,
        title="Job Relevance Could Not Be Confirmed",
        message=message
        or "We could not confirm whether this website or form is related to a job or internship application. Please provide the job description or additional recruitment details.",
        signals=signals or [],
        matched_domain=matched_domain,
    )


def _extract_html_context(html: str) -> tuple[str, str]:
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else ""
    meta_desc = ""
    for attr_name in ("description", "og:title", "og:description"):
        tag = soup.find("meta", attrs={"name": attr_name}) or soup.find("meta", attrs={"property": attr_name})
        if tag and tag.get("content"):
            meta_desc += " " + str(tag["content"]).strip()

    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()
    headings = " ".join(h.get_text(" ", strip=True) for h in soup.find_all(["h1", "h2", "h3"]))
    labels = " ".join(lb.get_text(" ", strip=True) for lb in soup.find_all("label"))
    body = soup.get_text(" ", strip=True)
    combined = re.sub(r"\s+", " ", f"{title} {meta_desc} {headings} {labels} {body}").strip()
    return title, combined[:6000]


def _classify_with_llm(url: str, title: str, text_snippet: str) -> Optional[dict[str, Any]]:
    """Optional AI classifier fallback ONLY when domain, path & deterministic content evidence are ambiguous."""
    gemini_key = os.getenv("GEMINI_API_KEY")
    groq_key = os.getenv("GROQ_API_KEY")
    if not gemini_key and not groq_key:
        return None

    prompt = (
        "You classify URLs strictly for JobShield AI. Determine whether this webpage is a "
        "job listing, internship opportunity, career/recruitment portal, or job application form.\n"
        f"URL: {url}\nTitle: {title}\nContent snippet: {text_snippet[:1500]}\n\n"
        'Return ONLY JSON: {"is_job_related": true|false, "category": "RECRUITMENT|APPLICATION_FORM|SURVEY_FORM|PERSONAL_BLOG|ECOMMERCE|NEWS_MEDIA|GENERAL_WEBSITE", "confidence": 0.0-1.0, "reason": "..."}'
    )
    raw = ""
    if gemini_key:
        try:
            from google import genai
            from google.genai import types

            client = genai.Client(api_key=gemini_key, http_options=types.HttpOptions(timeout=8000))
            resp = client.models.generate_content(
                model=os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite"),
                contents=prompt,
                config=types.GenerateContentConfig(temperature=0.0, response_mime_type="application/json"),
            )
            raw = (resp.text or "").strip()
        except Exception:
            raw = ""
    if not raw and groq_key:
        try:
            from groq import Groq

            g_client = Groq(api_key=groq_key, timeout=8.0)
            chat = g_client.chat.completions.create(
                model=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
                messages=[{"role": "user", "content": prompt}],
                temperature=0.0,
            )
            raw = (chat.choices[0].message.content or "").strip()
        except Exception:
            raw = ""

    if not raw:
        return None
    try:
        m = re.search(r"\{.*\}", raw, re.DOTALL)
        return json.loads(m.group(0) if m else raw)
    except Exception:
        return None


def _evaluate_page_content(
    url: str,
    *,
    title: str,
    text: str,
    is_form: bool,
    matched_domain: Optional[str],
    allow_llm: bool = True,
) -> URLClassificationResult:
    title_hits = _JOB_TITLE_OR_ROLE_RE.findall(text)
    detail_hits = _JOB_DETAIL_RE.findall(text)
    survey_hits = _SURVEY_OR_NON_JOB_FORM_RE.findall(text)
    non_job_hits = _NON_JOB_WEB_RE.findall(text)

    unique_title = sorted({h.lower() for h in title_hits})
    unique_detail = sorted({h.lower() for h in detail_hits})
    unique_non_job = sorted({h.lower() for h in (survey_hits + non_job_hits)})

    if is_form:
        if survey_hits and not (unique_title or len(unique_detail) >= 2):
            return _not_a_job_result(
                category="SURVEY_FORM",
                category_label="General Survey / Feedback Form",
                matched_domain=matched_domain,
                confidence=0.9,
                signals=[f"Non-job form indicators: {', '.join(unique_non_job[:4])}"],
            )
        if len(unique_title) >= 1 and (len(unique_detail) >= 1 or len(unique_title) >= 2):
            return URLClassificationResult(
                status="JOB_RELATED",
                is_job_related=True,
                website_category="APPLICATION_FORM",
                category_label="Recruitment Application Form",
                confidence=0.88,
                title="Job-Related Application Form",
                message="Form content contains job or internship recruitment context.",
                signals=(unique_title + unique_detail)[:5],
                matched_domain=matched_domain,
            )
        # Try AI fallback ONLY when form has readable text that is ambiguous
        if allow_llm and len(text) >= 60:
            llm = _classify_with_llm(url, title, text)
            if isinstance(llm, dict):
                conf = float(llm.get("confidence") or 0.0)
                if llm.get("is_job_related") is False and conf >= 0.75:
                    return _not_a_job_result(
                        category=str(llm.get("category") or "SURVEY_FORM"),
                        category_label="General Survey / Feedback Form",
                        matched_domain=matched_domain,
                        confidence=conf,
                        signals=[str(llm.get("reason") or "AI classified form as non-job")],
                    )
                if llm.get("is_job_related") is True and conf >= 0.75:
                    return URLClassificationResult(
                        status="JOB_RELATED",
                        is_job_related=True,
                        website_category="APPLICATION_FORM",
                        category_label="Recruitment Application Form",
                        confidence=conf,
                        title="Job-Related Application Form",
                        message="Form classified as recruitment/application form.",
                        signals=[str(llm.get("reason") or "AI classified form as job-related")],
                        matched_domain=matched_domain,
                    )
        return _unconfirmed_result(
            category="APPLICATION_FORM",
            category_label="Unconfirmed Application Form",
            matched_domain=matched_domain,
            signals=unique_title + unique_detail,
        )

    # Unknown general domains: require strong job evidence
    if len(unique_non_job) >= 1 and not unique_title and len(unique_detail) == 0:
        cat = "ECOMMERCE" if any(k in unique_non_job for k in ("add to cart", "buy now", "shopping cart")) else "GENERAL_WEBSITE"
        return _not_a_job_result(
            category=cat,
            category_label="E-Commerce" if cat == "ECOMMERCE" else "Non-Job Website / Blog",
            matched_domain=matched_domain,
            confidence=0.86,
            signals=[f"Non-job content indicators: {', '.join(unique_non_job[:4])}"],
        )

    if len(unique_title) >= 1 and (len(unique_detail) >= 1 or len(unique_title) >= 2):
        return URLClassificationResult(
            status="JOB_RELATED",
            is_job_related=True,
            website_category="RECRUITMENT",
            category_label="Recruitment / Job Listing Page",
            confidence=0.85,
            title="Job-Related Webpage",
            message="Webpage contains sufficient job/internship listing and application evidence.",
            signals=(unique_title + unique_detail)[:6],
            matched_domain=matched_domain,
        )

    if allow_llm and len(text) >= 100:
        llm = _classify_with_llm(url, title, text)
        if isinstance(llm, dict):
            conf = float(llm.get("confidence") or 0.0)
            if llm.get("is_job_related") is True and conf >= 0.80:
                return URLClassificationResult(
                    status="JOB_RELATED",
                    is_job_related=True,
                    website_category=str(llm.get("category") or "RECRUITMENT"),
                    category_label="Recruitment / Job Listing Page",
                    confidence=conf,
                    title="Job-Related Webpage",
                    message="Webpage verified as job-related from extracted page evidence.",
                    signals=[str(llm.get("reason") or "AI classified page as job-related")],
                    matched_domain=matched_domain,
                )
            if llm.get("is_job_related") is False and conf >= 0.80:
                cat = str(llm.get("category") or "GENERAL_WEBSITE")
                return _not_a_job_result(
                    category=cat,
                    category_label=cat.replace("_", " ").title(),
                    matched_domain=matched_domain,
                    confidence=conf,
                    signals=[str(llm.get("reason") or "AI classified page as non-job")],
                )

    return _unconfirmed_result(
        category="GENERAL_WEBSITE",
        category_label="Unknown Website",
        matched_domain=matched_domain,
        signals=unique_title + unique_detail,
        message=(
            "We could not find sufficient recruitment or job listing evidence on this webpage. "
            "Please submit a direct job vacancy URL or paste the job description in Text mode."
        ),
    )


async def _fetch_safe_html_preview(
    url: str,
    *,
    allowed_test_origins: Optional[set[str]] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> tuple[Optional[str], Optional[URLVerificationResult]]:
    """Verify URL safely via verify_url_end_to_end and sniff HTML (<64KB) ONLY if VALID_AND_ACCESSIBLE."""
    probe = await verify_url_end_to_end(
        url,
        allowed_test_origins=allowed_test_origins,
        transport=transport,
    )
    if probe.status != "VALID_AND_ACCESSIBLE":
        return None, probe

    target = probe.final_url or probe.normalized_url or url
    parsed = urlparse(target)
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    dom = await verify_domain_async(host, port, allowed_test_origins=allowed_test_origins)
    if not dom.allowed:
        return None, probe

    kwargs: dict[str, Any] = {
        "verify": True,
        "follow_redirects": False,
        "timeout": _PREVIEW_TIMEOUT,
    }
    if transport is not None:
        kwargs["transport"] = transport

    try:
        async with httpx.AsyncClient(**kwargs) as client:
            chunks: list[bytes] = []
            received = 0
            async with client.stream("GET", target, headers=_PREVIEW_HEADERS) as resp:
                if resp.status_code >= 400:
                    return None, probe
                async for chunk in resp.aiter_bytes(chunk_size=8192):
                    chunks.append(chunk)
                    received += len(chunk)
                    if received >= _MAX_PREVIEW_BYTES:
                        break
            html = b"".join(chunks)[:_MAX_PREVIEW_BYTES].decode("utf-8", errors="ignore")
            return html, probe
    except Exception as exc:
        logger.debug("Safe preview fetch failed for %s: %s", target, exc)
        return None, probe


async def classify_job_url(
    normalized_url: str,
    *,
    allowed_test_origins: Optional[set[str]] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
    allow_llm: bool = True,
) -> tuple[URLClassificationResult, Optional[URLVerificationResult]]:
    """Classify a syntax-valid normalized URL as JOB_RELATED, NOT_A_JOB_URL, or JOB_RELEVANCE_UNCONFIRMED.

    Returns (URLClassificationResult, optional URLVerificationResult if an unknown/form page required live check).
    """
    parsed = urlparse(normalized_url)
    host = (parsed.hostname or "").lower().rstrip(".")
    path = (parsed.path or "/").lower()
    query_keys = {k.lower() for k in parse_qs(parsed.query or "").keys()}

    # 1. Special LinkedIn handling (Jobs vs non-job feeds/pulse/learning)
    if host == "linkedin.com" or host.endswith(".linkedin.com"):
        if path.startswith("/jobs") or path.startswith("/job/") or "/jobs/" in path or _JOB_PATH_RE.search(path):
            return (
                URLClassificationResult(
                    status="JOB_RELATED",
                    is_job_related=True,
                    website_category="RECRUITMENT",
                    category_label="LinkedIn Jobs",
                    confidence=0.98,
                    title="Job-Related URL",
                    message="Verified as a LinkedIn Jobs recruitment URL.",
                    signals=["Known job portal path on linkedin.com"],
                    matched_domain="linkedin.com",
                ),
                None,
            )
        if re.match(r"^/(?:feed|pulse|learning|games|messaging|notifications|events)(?:/|$)", path):
            return (
                _not_a_job_result(
                    category="SOCIAL_MEDIA",
                    category_label="Social Media / Feed",
                    matched_domain="linkedin.com",
                    confidence=0.94,
                    signals=["Non-job LinkedIn path"],
                ),
                None,
            )

    # 2. Known Job Platforms & Dedicated Enterprise Career Domains (exact/subdomain match)
    job_match = _match_domain(host, KNOWN_JOB_PLATFORMS)
    if job_match:
        dom, cat_code, cat_label = job_match
        return (
            URLClassificationResult(
                status="JOB_RELATED",
                is_job_related=True,
                website_category=cat_code,
                category_label=cat_label,
                confidence=0.97,
                title="Job-Related URL",
                message=f"Recognized recruitment/job platform ({dom}). Proceeding to domain & accessibility checks.",
                signals=[f"Matched known job platform domain: {dom}"],
                matched_domain=dom,
            ),
            None,
        )

    # 3. Dedicated career subdomain label (e.g. careers.microsoft.com, jobs.netflix.com, hiring.acme.com)
    host_labels = host.split(".")
    if len(host_labels) >= 3 and host_labels[0] in _CAREER_SUBDOMAIN_LABELS:
        return (
            URLClassificationResult(
                status="JOB_RELATED",
                is_job_related=True,
                website_category="COMPANY_CAREERS",
                category_label="Company Careers",
                confidence=0.93,
                title="Job-Related URL",
                message=f"Recognized official careers/jobs subdomain ({host}).",
                signals=[f"Exact DNS career subdomain label: {host_labels[0]}"],
                matched_domain=host,
            ),
            None,
        )

    # 4. Known Non-Job Platforms (YouTube, Instagram, Facebook, Amazon Shopping, Wikipedia, etc.)
    non_job_match = _match_domain(host, KNOWN_NON_JOB_PLATFORMS)
    if non_job_match:
        dom, cat_code, cat_label = non_job_match
        # Allow google.com ONLY when path explicitly targets /about/careers or /careers
        if dom == "google.com" and ("/careers" in path or _JOB_PATH_RE.search(path)):
            return (
                URLClassificationResult(
                    status="JOB_RELATED",
                    is_job_related=True,
                    website_category="COMPANY_CAREERS",
                    category_label="Company Careers",
                    confidence=0.95,
                    title="Job-Related URL",
                    message="Recognized official Google Careers path.",
                    signals=["Explicit /careers path on google.com"],
                    matched_domain="google.com",
                ),
                None,
            )
        return (
            _not_a_job_result(
                category=cat_code,
                category_label=cat_label,
                matched_domain=dom,
                confidence=0.99,
                signals=[f"Matched known non-job platform: {dom}"],
            ),
            None,
        )

    # Also treat www.google.com/search or search/maps paths without /careers as non-job
    if host == "google.com" or host.endswith(".google.com"):
        if path.startswith("/about/careers") or path.startswith("/careers"):
            return (
                URLClassificationResult(
                    status="JOB_RELATED",
                    is_job_related=True,
                    website_category="COMPANY_CAREERS",
                    category_label="Company Careers",
                    confidence=0.95,
                    title="Job-Related URL",
                    message="Recognized official Google Careers page.",
                    signals=["Matched official careers path"],
                    matched_domain=host,
                ),
                None,
            )
        if not path.startswith("/forms"):
            return (
                _not_a_job_result(
                    category="SEARCH_ENGINE",
                    category_label="Search & General Web Service",
                    matched_domain="google.com",
                    confidence=0.95,
                    signals=["Non-career google.com domain/path"],
                ),
                None,
            )

    # 5. Special Handling for Form Providers (Google Forms, Microsoft Forms, Typeform)
    form_provider = _is_form_provider(host, path)
    if form_provider:
        html, probe = await _fetch_safe_html_preview(
            normalized_url,
            allowed_test_origins=allowed_test_origins,
            transport=transport,
        )
        if not html:
            return (
                _unconfirmed_result(
                    category="APPLICATION_FORM",
                    category_label="Application Form",
                    matched_domain=form_provider,
                    signals=["Form content could not be inspected cleanly."],
                ),
                probe,
            )
        title, text = await asyncio.to_thread(_extract_html_context, html)
        cls_res = await asyncio.to_thread(
            _evaluate_page_content,
            normalized_url,
            title=title,
            text=text,
            is_form=True,
            matched_domain=form_provider,
            allow_llm=allow_llm,
        )
        return cls_res, probe

    # 6. Exact URL Path & Query Key Signals (for custom company careers & unknown job domains)
    if _JOB_PATH_RE.search(path) or bool(query_keys & _JOB_QUERY_KEYS):
        return (
            URLClassificationResult(
                status="JOB_RELATED",
                is_job_related=True,
                website_category="COMPANY_CAREERS",
                category_label="Careers / Recruitment Page",
                confidence=0.9,
                title="Job-Related URL",
                message="URL path matches explicit job/career/application segment.",
                signals=[f"Matched job-related URL path or parameter: {path}"],
                matched_domain=host,
            ),
            None,
        )

    # 7. Unknown Domains without explicit job path -> Inspect DNS/SSRF + Safe Page Content
    html, probe = await _fetch_safe_html_preview(
        normalized_url,
        allowed_test_origins=allowed_test_origins,
        transport=transport,
    )
    if not html:
        return (
            _unconfirmed_result(
                category="UNKNOWN",
                category_label="Unknown Website",
                matched_domain=host,
                signals=[probe.message if probe else "Could not retrieve page content."],
            ),
            probe,
        )

    title, text = await asyncio.to_thread(_extract_html_context, html)
    cls_res = await asyncio.to_thread(
        _evaluate_page_content,
        normalized_url,
        title=title,
        text=text,
        is_form=False,
        matched_domain=host,
        allow_llm=allow_llm,
    )
    return cls_res, probe
