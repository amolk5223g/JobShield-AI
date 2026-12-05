"""Router Agent: classifies incoming requests into url | pdf | text | follow_up."""

from __future__ import annotations

import re
from typing import Optional

from agents.schemas import RouterDecision
from utils.url_validator import validate_and_normalize_url

_URL_HINT_RE = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://|(?:javascript|data|mailto|file|ftp|http|https|htps):)",
    re.IGNORECASE,
)


class RouterAgent:
    """Determines the appropriate extraction/analysis branch for a user submission."""

    @staticmethod
    def normalize_url(candidate: str) -> Optional[str]:
        res = validate_and_normalize_url(candidate)
        return res.normalized_url if res.is_valid else None

    @staticmethod
    def _looks_like_single_line_url_attempt(cleaned: str) -> bool:
        if not cleaned or "\n" in cleaned or " " in cleaned:
            return False
        if _URL_HINT_RE.match(cleaned):
            return True
        val = validate_and_normalize_url(cleaned)
        return val.is_valid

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
            raw_candidate = (url or text or "").strip()
            if not raw_candidate:
                raise ValueError("Please provide a job URL, upload a PDF, or paste posting text.")
            val = validate_and_normalize_url(raw_candidate)
            return RouterDecision(
                input_type="url",
                normalized_url=val.normalized_url or raw_candidate,
                reason=(
                    "Valid URL syntax detected; routing to Domain & Website Verification Gate."
                    if val.is_valid
                    else "URL syntax failed pre-check; routing to URL Verification Gate to halt AI scoring."
                ),
            )

        cleaned_text = (text or "").strip()
        if mode == "auto" and cleaned_text and self._looks_like_single_line_url_attempt(cleaned_text):
            val = validate_and_normalize_url(cleaned_text)
            return RouterDecision(
                input_type="url",
                normalized_url=val.normalized_url or cleaned_text,
                reason="URL-like single-line input detected; routing to URL Verification Gate.",
            )

        if not cleaned_text:
            raise ValueError("Please provide a job URL, upload a PDF, or paste posting text.")

        return RouterDecision(
            input_type="text",
            text_length=len(cleaned_text),
            reason="Raw job/internship posting text detected; routing to Analyst Agent.",
        )
