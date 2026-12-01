"""Router Agent: classifies incoming requests into url | pdf | text | follow_up."""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlparse

from agents.schemas import RouterDecision

_URL_RE = re.compile(r"^https?://[^\s]+$", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(r"^(?:www\.)?[a-z0-9-]+(?:\.[a-z]{2,})+(?:/.*)?$", re.IGNORECASE)


class RouterAgent:
    """Determines the appropriate extraction/analysis branch for a user submission."""

    @staticmethod
    def normalize_url(candidate: str) -> Optional[str]:
        s = (candidate or "").strip()
        if not s or "\n" in s or " " in s:
            return None
        if _URL_RE.match(s):
            parsed = urlparse(s)
            return s if parsed.netloc else None
        if _BARE_DOMAIN_RE.match(s):
            return f"https://{s}"
        return None

    def route(
        self,
        *,
        url: Optional[str] = None,
        text: Optional[str] = None,
        has_pdf: bool = False,
        listing_id: Optional[str] = None,
        channel: str = "message",
        mode: Optional[str] = "auto",
    ) -> RouterDecision:
        if listing_id:
            return RouterDecision(
                input_type="follow_up",
                listing_id=listing_id,
                channel=channel,
                text_length=len((text or "").strip()),
                reason="Existing listing_id provided; routing to Free-to-Paid Drift Agent.",
            )

        if has_pdf:
            return RouterDecision(
                input_type="pdf",
                reason="PDF file uploaded; routing to PDF Reader Agent.",
            )

        if mode == "text" and (text or "").strip():
            return RouterDecision(
                input_type="text",
                normalized_url=self.normalize_url(url) if url else None,
                text_length=len((text or "").strip()),
                reason="Explicit text mode with optional URL metadata; routing to Analyst Agent.",
            )

        if mode == "url" or (url and url.strip()):
            norm = self.normalize_url(url or text or "")
            if not norm:
                raise ValueError("Invalid URL supplied. Please enter a valid http(s) URL.")
            return RouterDecision(
                input_type="url",
                normalized_url=norm,
                reason="Valid URL detected; routing to Link Reader Agent.",
            )

        cleaned_text = (text or "").strip()
        if mode == "auto" and cleaned_text:
            maybe_url = self.normalize_url(cleaned_text)
            if maybe_url:
                return RouterDecision(
                    input_type="url",
                    normalized_url=maybe_url,
                    reason="Single URL detected in input; routing to Link Reader Agent.",
                )

        if not cleaned_text:
            raise ValueError("Please provide a job URL, upload a PDF, or paste posting text.")

        return RouterDecision(
            input_type="text",
            text_length=len(cleaned_text),
            reason="Raw job/internship posting text detected; routing to Analyst Agent.",
        )
