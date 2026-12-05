"""Link Reader Agent: async Playwright headless browser + httpx + Tavily fallback + WHOIS/email parser."""

from __future__ import annotations

import asyncio
import os
import re
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from agents.schemas import LinkExtractionResult, URLClassificationResult, URLVerificationResult
from agents.url_security import validate_url_ssrf_async
from services.job_url_classifier import classify_job_url
from services.website_checker import verify_url_end_to_end
from utils.url_validator import validate_and_normalize_url

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com",
    "live.com", "proton.me", "protonmail.com", "icloud.com", "aol.com",
    "rediffmail.com", "zoho.com", "yandex.com", "mail.com", "gmx.com",
}
_SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".buzz", ".work", ".loan", ".info"}
_JOB_BOARD_DOMAINS = {"linkedin.com", "internshala.com", "indeed.com", "naukri.com", "glassdoor.com", "unstop.com", "wellfound.com"}


def _root_domain(host: str) -> str:
    host = (host or "").lower().split(":")[0]
    if host.startswith("www."):
        host = host[4:]
    return host


def _classify_emails(emails: list[str], site_domain: str) -> tuple[Optional[str], Optional[int]]:
    if not emails:
        return None, None
    free_count = 0
    corp_count = 0
    suspicious = 0
    site_base = _root_domain(site_domain)
    for em in emails:
        dom = em.split("@")[-1].lower()
        if dom in _FREE_EMAIL_DOMAINS:
            free_count += 1
        else:
            corp_count += 1
        if any(dom.endswith(tld) for tld in _SUSPICIOUS_TLDS):
            suspicious = 1
        if site_base and site_base not in _JOB_BOARD_DOMAINS and dom not in _FREE_EMAIL_DOMAINS:
            if not (dom == site_base or dom.endswith("." + site_base)):
                suspicious = 1
    if free_count > 0 and corp_count == 0:
        return "Free", max(suspicious, 1 if site_base not in _JOB_BOARD_DOMAINS else 0)
    if corp_count > 0:
        return "Corporate", suspicious
    return "Free", suspicious


def _lookup_domain_age_months(domain: str) -> Optional[float]:
    if not domain:
        return None
    try:
        import whois

        w = whois.whois(domain)
        created = getattr(w, "creation_date", None)
        if isinstance(created, list) and created:
            created = created[0]
        if isinstance(created, datetime):
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            delta_days = (datetime.now(timezone.utc) - created).days
            if delta_days >= 0:
                return round(delta_days / 30.44, 1)
    except Exception:
        return None
    return None


class LinkReaderAgent:
    """Fetches job posting URLs and extracts text, emails, social presence, and domain age."""

    def __init__(
        self,
        tavily_api_key: Optional[str] = None,
        allowed_test_origins: Optional[set[str]] = None,
    ):
        self.tavily_api_key = tavily_api_key or os.getenv("TAVILY_API_KEY")
        self.allowed_test_origins = allowed_test_origins

    def _parse_html(self, html: str, url: str) -> tuple[str, Optional[str], list[str], int, int]:
        soup = BeautifulSoup(html, "html.parser")
        title = soup.title.string.strip() if soup.title and soup.title.string else None

        links = [a.get("href", "") for a in soup.find_all("a", href=True)]
        joined_links = " ".join(links).lower()
        linkedin_presence = 1 if "linkedin.com" in joined_links else 0
        social_presence = 1 if any(s in joined_links for s in ("linkedin.com", "twitter.com", "x.com", "instagram.com", "github.com", "facebook.com")) else 0

        for tag in soup(["script", "style", "noscript", "svg"]):
            tag.decompose()
        text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).strip()
        emails = sorted(set(_EMAIL_RE.findall(html + " " + text)))
        return text, title, emails, linkedin_presence, social_presence

    async def _fetch_playwright(self, url: str) -> Optional[str]:
        try:
            from playwright.async_api import async_playwright

            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                context = await browser.new_context(accept_downloads=False)
                try:
                    page = await context.new_page(
                        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
                    )

                    async def _guard_route(route):
                        req = route.request
                        if req.url == "about:blank":
                            await route.continue_()
                            return
                        if req.resource_type in ("image", "media", "font"):
                            await route.abort("blockedbyclient")
                            return
                        chk = await validate_url_ssrf_async(
                            req.url, allowed_test_origins=self.allowed_test_origins
                        )
                        if not chk.allowed:
                            await route.abort("blockedbyclient")
                            return
                        if req.is_navigation_request():
                            try:
                                cur = req.url
                                resp = await route.fetch(max_redirects=0)
                                for _ in range(5):
                                    if 300 <= resp.status < 400 and resp.headers.get("location"):
                                        nxt = urljoin(cur, resp.headers["location"])
                                        nxt_chk = await validate_url_ssrf_async(
                                            nxt, allowed_test_origins=self.allowed_test_origins
                                        )
                                        if not nxt_chk.allowed:
                                            await route.abort("blockedbyclient")
                                            return
                                        cur = nxt
                                        resp = await page.request.fetch(cur, max_redirects=0)
                                    else:
                                        break
                                if cur != req.url:
                                    await route.fulfill(status=302, headers={"Location": cur})
                                else:
                                    await route.fulfill(response=resp)
                                return
                            except Exception:
                                await route.abort("failed")
                                return
                        await route.continue_()

                    await page.route("**/*", _guard_route)
                    await page.goto(url, wait_until="domcontentloaded", timeout=15000)
                    await page.wait_for_timeout(800)
                    return await page.content()
                finally:
                    await context.close()
                    await browser.close()
        except Exception:
            return None

    async def _fetch_httpx(self, url: str) -> Optional[str]:
        try:
            cur_url = url
            async with httpx.AsyncClient(follow_redirects=False, timeout=12.0) as client:
                for _ in range(6):
                    chk = await validate_url_ssrf_async(
                        cur_url, allowed_test_origins=self.allowed_test_origins
                    )
                    if not chk.allowed:
                        return None
                    resp = await client.get(
                        cur_url,
                        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
                    )
                    if 300 <= resp.status_code < 400 and resp.headers.get("location"):
                        cur_url = urljoin(cur_url, resp.headers["location"])
                        continue
                    if resp.status_code < 400 and resp.text:
                        return resp.text
                    return None
        except Exception:
            return None
        return None

    def _fetch_tavily(self, url: str) -> tuple[str, Optional[str]]:
        if not self.tavily_api_key:
            return "", None
        try:
            from tavily import TavilyClient

            client = TavilyClient(api_key=self.tavily_api_key)
            if hasattr(client, "extract"):
                res = client.extract(urls=[url])
                results = res.get("results") or []
                if results:
                    raw = (results[0].get("raw_content") or results[0].get("content") or "").strip()
                    if raw:
                        return raw, results[0].get("title")
            search_res = client.search(query=url, max_results=3, include_raw_content=True)
            items = search_res.get("results") or []
            if items:
                combined = "\n\n".join((it.get("raw_content") or it.get("content") or "") for it in items).strip()
                return combined, items[0].get("title")
        except Exception:
            return "", None
        return "", None

    async def read(
        self,
        url: str,
        *,
        preverified: Optional[URLVerificationResult] = None,
        preclassified: Optional[URLClassificationResult] = None,
    ) -> LinkExtractionResult:
        if preclassified is None:
            syntax = validate_and_normalize_url(url)
            if not syntax.is_valid or not syntax.normalized_url:
                return LinkExtractionResult(
                    url=url,
                    domain=None,
                    website_available=0,
                    source_method="unverified",
                    warnings=[syntax.message],
                )
            cls_res, probe_ver = await classify_job_url(
                syntax.normalized_url,
                allowed_test_origins=self.allowed_test_origins,
            )
            if cls_res.status != "JOB_RELATED":
                return LinkExtractionResult(
                    url=syntax.normalized_url,
                    domain=syntax.hostname,
                    website_available=0,
                    source_method="non_job_rejected",
                    warnings=[cls_res.message],
                )
            if preverified is None and probe_ver is not None:
                preverified = probe_ver

        verification = preverified or await verify_url_end_to_end(
            url, allowed_test_origins=self.allowed_test_origins
        )
        effective_url = verification.final_url or verification.normalized_url or url
        parsed = urlparse(effective_url)
        domain = _root_domain(parsed.netloc) or verification.domain or ""
        warnings: list[str] = []

        if verification.status != "VALID_AND_ACCESSIBLE":
            return LinkExtractionResult(
                url=effective_url,
                domain=domain or None,
                website_available=0,
                source_method="blocked" if verification.ssrf_blocked else "unverified",
                warnings=[verification.message],
            )

        ssrf = await validate_url_ssrf_async(
            effective_url, allowed_test_origins=self.allowed_test_origins
        )
        if not ssrf.allowed:
            return LinkExtractionResult(
                url=effective_url,
                domain=domain or None,
                website_available=0,
                source_method="blocked",
                warnings=[ssrf.reason],
            )

        url = effective_url

        is_local_test = bool(
            self.allowed_test_origins
            and f"{(parsed.hostname or '').lower()}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}"
            in self.allowed_test_origins
        )

        raw_text = ""
        title: Optional[str] = None
        emails: list[str] = []
        linkedin_presence: Optional[int] = None
        social_presence: Optional[int] = None
        method = "playwright"

        html = await self._fetch_playwright(url)
        if not html:
            method = "httpx"
            html = await self._fetch_httpx(url)

        if html:
            raw_text, title, emails, linkedin_presence, social_presence = self._parse_html(html, url)

        if len(raw_text) < 120 and not is_local_test:
            tavily_text, tavily_title = await asyncio.to_thread(self._fetch_tavily, url)
            if len(tavily_text) > len(raw_text):
                raw_text = tavily_text
                title = title or tavily_title
                method = "tavily"
                emails = sorted(set(emails + _EMAIL_RE.findall(raw_text)))
                if linkedin_presence is None:
                    linkedin_presence = 1 if "linkedin.com" in raw_text.lower() else 0
                if social_presence is None:
                    social_presence = 1 if any(s in raw_text.lower() for s in ("linkedin.com", "twitter.com", "instagram.com")) else 0

        if not raw_text:
            if not html:
                method = "metadata_only"
            warnings.append("Could not retrieve full page content from URL; relying on domain & URL metadata.")

        domain_age_months: Optional[float] = None
        if domain and domain not in _JOB_BOARD_DOMAINS and not is_local_test:
            try:
                domain_age_months = await asyncio.wait_for(
                    asyncio.to_thread(_lookup_domain_age_months, domain),
                    timeout=5.0,
                )
            except Exception:
                domain_age_months = None

        recruiter_email_type, suspicious_email = _classify_emails(emails, domain)
        website_available = 1 if (raw_text or html) else 0

        return LinkExtractionResult(
            url=url,
            domain=domain or None,
            domain_age_months=domain_age_months,
            title=title,
            raw_text=raw_text[:15000],
            emails=emails[:10],
            recruiter_email_type=recruiter_email_type,
            suspicious_email_domain=suspicious_email,
            website_available=website_available,
            linkedin_presence=linkedin_presence,
            social_media_presence=social_presence,
            source_method=method,
            warnings=warnings,
        )
