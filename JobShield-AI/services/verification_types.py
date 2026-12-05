"""Shared Pydantic models for URL classification, syntax validation, and website verification."""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

URLClassificationStatus = Literal[
    "JOB_RELATED",
    "NOT_A_JOB_URL",
    "JOB_RELEVANCE_UNCONFIRMED",
    "NOT_PERFORMED",
]

URLVerificationStatus = Literal[
    "VALID_AND_ACCESSIBLE",
    "INVALID_URL",
    "DOMAIN_NOT_FOUND",
    "PAGE_NOT_FOUND",
    "WEBSITE_UNREACHABLE",
    "SSL_VERIFICATION_FAILED",
    "VERIFICATION_INCONCLUSIVE",
    "NOT_PERFORMED",
    "PENDING",
]


class URLClassificationResult(BaseModel):
    status: URLClassificationStatus
    is_job_related: Optional[bool] = None
    website_category: str = "UNKNOWN"
    category_label: str = "Unknown"
    confidence: float = 0.0
    title: str = ""
    message: str
    signals: list[str] = Field(default_factory=list)
    matched_domain: Optional[str] = None


class URLVerificationResult(BaseModel):
    status: URLVerificationStatus
    is_valid: bool
    domain_exists: bool
    website_accessible: bool
    http_status: Optional[int] = None
    normalized_url: Optional[str] = None
    final_url: Optional[str] = None
    domain: Optional[str] = None
    resolved_ips: list[str] = Field(default_factory=list)
    redirects_followed: int = 0
    ssrf_blocked: bool = False
    captcha_detected: bool = False
    ssl_error: Optional[str] = None
    title: str = ""
    status_label: str = ""
    message: str
