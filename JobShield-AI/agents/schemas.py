"""Pydantic v2 schemas matching JobShield AI's 28-field ML contract and multi-agent outputs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, field_validator

from services.verification_types import (
    URLClassificationResult,
    URLClassificationStatus,
    URLVerificationResult,
    URLVerificationStatus,
)


class ExtractedPostingFeatures(BaseModel):
    """Exact 28 raw fields accepted by ml.predict.predict_job(posting)."""

    # 14 Numeric fields
    company_age: Optional[float] = Field(default=None, ge=0, description="Company age in years")
    domain_age_months: Optional[float] = Field(default=None, ge=0, description="Domain age in months")
    stipend: Optional[float] = Field(default=None, ge=0, description="Monthly stipend / compensation amount")
    registration_fee: Optional[float] = Field(default=None, ge=0, description="Upfront registration/training fee")
    job_description_length: Optional[float] = Field(default=None, ge=0, description="Character length of description")
    grammatical_errors: Optional[float] = Field(default=None, ge=0, description="Estimated grammar/spelling errors")
    vague_description_score: Optional[float] = Field(default=None, ge=0, le=100)
    urgency_score: Optional[float] = Field(default=None, ge=0, le=100)
    keyword_spam_score: Optional[float] = Field(default=None, ge=0, le=100)
    recruiter_experience_years: Optional[float] = Field(default=None, ge=0)
    recruiter_response_time_hours: Optional[float] = Field(default=None, ge=0)
    emotional_manipulation_score: Optional[float] = Field(default=None, ge=0, le=100)
    phishing_language_score: Optional[float] = Field(default=None, ge=0, le=100)
    trust_signal_score: Optional[float] = Field(default=None, ge=0, le=100)

    # 7 Binary fields (0 or 1)
    linkedin_presence: Optional[int] = Field(default=None)
    website_available: Optional[int] = Field(default=None)
    verification_status: Optional[int] = Field(default=None)
    payment_required: Optional[int] = Field(default=None)
    fake_certificate_offer: Optional[int] = Field(default=None)
    suspicious_email_domain: Optional[int] = Field(default=None)
    social_media_presence: Optional[int] = Field(default=None)

    # 7 Categorical fields
    internship_title: Optional[str] = Field(default=None)
    employment_type: Optional[str] = Field(default=None)
    work_mode: Optional[str] = Field(default=None)
    industry: Optional[str] = Field(default=None)
    location: Optional[str] = Field(default=None)
    company_size: Optional[str] = Field(default=None)
    recruiter_email_type: Optional[str] = Field(default=None)

    @field_validator(
        "linkedin_presence",
        "website_available",
        "verification_status",
        "payment_required",
        "fake_certificate_offer",
        "suspicious_email_domain",
        "social_media_presence",
        mode="before",
    )
    @classmethod
    def coerce_binary(cls, v: Any) -> Optional[int]:
        if v is None or v == "":
            return None
        if isinstance(v, bool):
            return int(v)
        try:
            iv = int(round(float(v)))
            return 1 if iv >= 1 else 0
        except (TypeError, ValueError):
            return None

    def to_ml_dict(self) -> dict[str, Any]:
        """Return only non-None fields for predict_job()."""
        return {k: v for k, v in self.model_dump().items() if v is not None}


class ModelIndicator(BaseModel):
    feature: str
    label: str
    value: str
    log_odds_contribution: float
    direction: str


class MLPredictionResult(BaseModel):
    prediction: Literal["Legitimate", "Fraudulent", "Unverified"]
    fraud_probability: Optional[float] = None
    legitimate_probability: Optional[float] = None
    risk_category: Literal["Low Risk", "Medium Risk", "High Risk", "Unverified"]
    threshold: float = 0.6993706822395325
    model_version: str = "1.0"
    input_completeness: float = 0.0
    warnings: list[str] = Field(default_factory=list)
    model_indicators: list[ModelIndicator] = Field(default_factory=list)
    input_signals: list[str] = Field(default_factory=list)
    explanation_method: Optional[str] = None
    disclaimer: str


class RouterDecision(BaseModel):
    input_type: Literal["url", "pdf", "text", "follow_up"]
    normalized_url: Optional[str] = None
    text_length: int = 0
    listing_id: Optional[str] = None
    channel: str = "message"
    reason: str


class LinkExtractionResult(BaseModel):
    url: str
    domain: Optional[str] = None
    domain_age_months: Optional[float] = None
    title: Optional[str] = None
    company_name: Optional[str] = None
    raw_text: str = ""
    emails: list[str] = Field(default_factory=list)
    recruiter_email_type: Optional[str] = None
    suspicious_email_domain: Optional[int] = None
    website_available: int = 1
    linkedin_presence: Optional[int] = None
    social_media_presence: Optional[int] = None
    source_method: str = "httpx"
    warnings: list[str] = Field(default_factory=list)


class PDFExtractionResult(BaseModel):
    filename: str
    page_count: int = 0
    raw_text: str = ""
    extraction_method: str = "pdfplumber"
    ocr_used: bool = False
    warnings: list[str] = Field(default_factory=list)


class AgentStepTrace(BaseModel):
    agent: str
    status: Literal["completed", "fallback", "skipped", "error"]
    summary: str
    duration_ms: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)


class FieldChange(BaseModel):
    field: str
    label: str
    baseline_value: Any
    new_value: Any
    severity: Literal["info", "warning", "critical"] = "warning"
    note: str = ""


class DriftReport(BaseModel):
    listing_id: str
    baseline_fraud_prob: float
    new_fraud_prob: float
    prob_delta: float
    baseline_risk_category: str
    new_risk_category: str
    bait_and_switch_detected: bool
    drift_severity: Literal["None", "Low", "Moderate", "Critical"]
    changed_fields: list[FieldChange] = Field(default_factory=list)
    drift_reasons: list[str] = Field(default_factory=list)
    summary: str
    recommended_actions: list[str] = Field(default_factory=list)


class AnalyzeRequest(BaseModel):
    mode: Optional[Literal["auto", "url", "text"]] = "auto"
    input_type: Optional[Literal["auto", "url", "text"]] = None
    url: Optional[str] = None
    text: Optional[str] = None
    title: Optional[str] = None
    company_name: Optional[str] = None
    overrides: Optional[dict[str, Any]] = None
    save_baseline: bool = True
    deep_form_walk: bool = True


class FormFieldInfo(BaseModel):
    label: str
    field_type: str = "text"
    required: bool = False
    placeholder: Optional[str] = None
    options: list[str] = Field(default_factory=list)


class PaymentIndicatorFinding(BaseModel):
    indicator_type: str
    label: str
    amount_text: Optional[str] = None
    amount_value: Optional[float] = None
    currency: Optional[str] = None
    evidence: str
    step_number: int


class SensitiveDataFinding(BaseModel):
    category: str
    label: str
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    reason: str
    evidence: str
    step_number: int


class FormWalkStep(BaseModel):
    step_number: int
    page_url: Optional[str] = None
    page_title: Optional[str] = None
    page_summary: str
    fields_detected: list[str] = Field(default_factory=list)
    field_details: list[FormFieldInfo] = Field(default_factory=list)
    payment_indicators: list[str] = Field(default_factory=list)
    sensitive_requests: list[str] = Field(default_factory=list)
    trap_detected: bool = False
    status_state: Literal["green", "yellow", "red", "gray"] = "green"
    risk_severity: Literal["none", "low", "medium", "high", "critical"] = "none"
    risk_type: Optional[str] = None
    risk_details: Optional[str] = None
    evidence_text: Optional[str] = None
    amount_text: Optional[str] = None
    action_taken: Optional[str] = None
    inspected: bool = True


class FormWalkResult(BaseModel):
    enabled: bool = True
    completed: bool = False
    status: Literal[
        "completed",
        "ats_read_only",
        "blocked",
        "unsupported",
        "incomplete",
        "disabled",
        "error",
    ] = "completed"
    status_reason: Optional[str] = None
    ats_protected: bool = False
    ats_domain: Optional[str] = None
    steps_visited: int = 0
    hidden_fee_found: bool = False
    payment_required: bool = False
    registration_fee: Optional[str] = None
    registration_fee_amount: Optional[float] = None
    fake_certificate_offer: bool = False
    sensitive_data_requested: bool = False
    sensitive_data_findings: list[SensitiveDataFinding] = Field(default_factory=list)
    payment_indicators: list[PaymentIndicatorFinding] = Field(default_factory=list)
    screenshot_base64: Optional[str] = None
    screenshot_mime_type: Optional[str] = None
    screenshot_step: Optional[int] = None
    reached_final_submit: bool = False
    external_redirects: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    form_walk_trace: list[FormWalkStep] = Field(default_factory=list)

    @property
    def form_walk_enabled(self) -> bool:
        return self.enabled

    @property
    def form_walk_completed(self) -> bool:
        return self.completed


class FollowUpRequest(BaseModel):
    listing_id: str
    follow_up_text: str = Field(min_length=3)
    channel: str = "whatsapp"


class ReportRequest(BaseModel):
    listing_id: str
    report_type: str = "user_flag"
    reporter_note: str = Field(min_length=3)
    evidence: dict[str, Any] = Field(default_factory=dict)


class JobAnalysisStatus(BaseModel):
    status: Literal["COMPLETED", "NOT_PERFORMED"]
    legitimacy: Literal["LEGITIMATE", "FRAUDULENT", "UNVERIFIED"]
    risk_score: Optional[float] = None
    reason: Optional[str] = None


class AnalysisResponse(BaseModel):
    listing_id: Optional[str] = None
    snapshot_id: Optional[str] = None
    title: str
    company_name: Optional[str] = None
    source_type: str
    source_url: Optional[str] = None
    raw_text_preview: str = ""
    extracted_features: dict[str, Any]
    ml_result: MLPredictionResult
    url_classification: Optional[URLClassificationResult] = None
    url_verification: Optional[URLVerificationResult] = None
    job_analysis: Optional[JobAnalysisStatus] = None
    form_walk: Optional[FormWalkResult] = None
    agent_trace: list[AgentStepTrace] = Field(default_factory=list)
    extraction_provider: str = "deterministic"
    created_at: Optional[datetime] = None


class FollowUpResponse(BaseModel):
    follow_up_id: Optional[str] = None
    listing_id: str
    channel: str
    drift_report: DriftReport
    followup_features: dict[str, Any]
    followup_ml_result: MLPredictionResult
    agent_trace: list[AgentStepTrace] = Field(default_factory=list)
    created_at: Optional[datetime] = None


class ListingRecord(BaseModel):
    id: str
    title: str
    company_name: Optional[str] = None
    source_type: str
    source_url: Optional[str] = None
    raw_text: Optional[str] = None
    extracted_features: dict[str, Any] = Field(default_factory=dict)
    ml_result: dict[str, Any] = Field(default_factory=dict)
    fraud_probability: float
    risk_category: str
    prediction: str
    agent_trace: list[dict[str, Any]] = Field(default_factory=list)
    follow_ups: list[dict[str, Any]] = Field(default_factory=list)
    reports: list[dict[str, Any]] = Field(default_factory=list)
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class ForensicReport(BaseModel):
    document_type: str = "unknown"
    visual_anomalies: list[str] = Field(default_factory=list)
    pii_harvesting_flags: list[str] = Field(default_factory=list)
    payment_trap_flags: list[str] = Field(default_factory=list)
    extracted_text: str = ""
    forensic_verdict: Literal["Clean", "Suspicious", "High-Risk Fraud"] = "Clean"
    confidence_notes: str = ""


class ForensicAnalysisResponse(BaseModel):
    listing_id: Optional[str] = None
    snapshot_id: Optional[str] = None
    filename: str
    mime_type: str
    title: str
    company_name: Optional[str] = None
    forensic_report: ForensicReport
    extracted_features: dict[str, Any]
    ml_result: MLPredictionResult
    drift_report: Optional[DriftReport] = None
    agent_trace: list[AgentStepTrace] = Field(default_factory=list)
    extraction_provider: str = "deterministic"


class BatchRowResult(BaseModel):
    row_index: int
    title: str
    company: str
    prediction: Literal["Legitimate", "Fraudulent"]
    risk_category: Literal["Low Risk", "Medium Risk", "High Risk"]
    fraud_probability: float
    top_red_flags: list[str] = Field(default_factory=list)


class BatchAnalysisResponse(BaseModel):
    mode: Literal["structured", "raw_posting"]
    total_rows: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    avg_fraud_probability: float
    processing_time_ms: int
    ml_inference_ms: float
    rows: list[BatchRowResult] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Auth, User Profile, Resume & AI Job Recommendations
# ---------------------------------------------------------------------------


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=200)
    password: str = Field(min_length=6, max_length=200)


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=200)
    password: str = Field(min_length=1, max_length=200)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=6, max_length=200)


class ProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    headline: Optional[str] = Field(default=None, max_length=180)
    location: Optional[str] = Field(default=None, max_length=120)
    target_roles: Optional[list[str]] = None
    skills: Optional[list[str]] = None


class UserProfile(BaseModel):
    id: str
    email: str
    full_name: str
    headline: str = ""
    location: str = ""
    target_roles: list[str] = Field(default_factory=list)
    skills: list[str] = Field(default_factory=list)
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class UserStats(BaseModel):
    total_scans: int = 0
    high_risk_count: int = 0
    follow_up_count: int = 0
    has_resume: bool = False


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserProfile


class ProfileMeResponse(BaseModel):
    user: UserProfile
    stats: UserStats


class ParsedResumeProfile(BaseModel):
    summary: str = ""
    skills: list[str] = Field(default_factory=list)
    preferred_roles: list[str] = Field(default_factory=list)
    experience_level: str = "Entry-Level / Intern"
    education: str = ""
    preferred_locations: list[str] = Field(default_factory=list)
    search_queries: list[str] = Field(default_factory=list)


class ResumeTextRequest(BaseModel):
    raw_text: str = Field(min_length=30)
    filename: str = "pasted_resume.txt"


class ResumeRecord(BaseModel):
    id: str
    user_id: str
    filename: str
    raw_text_preview: str
    raw_text: str
    parsed_profile: ParsedResumeProfile
    extraction_provider: str = "deterministic"
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class JobRecommendRequest(BaseModel):
    role_override: Optional[str] = None
    location_override: Optional[str] = None
    work_mode: Optional[Literal["any", "remote", "onsite", "hybrid"]] = "any"
    max_results: int = Field(default=8, ge=1, le=15)


class RecommendedJob(BaseModel):
    title: str
    company: str = "Career Portal"
    location: str = "Unspecified"
    work_mode: str = "Unspecified"
    url: str
    source_domain: str = ""
    match_score: int = Field(ge=0, le=100)
    matching_skills: list[str] = Field(default_factory=list)
    missing_skills: list[str] = Field(default_factory=list)
    match_reason: str = ""
    snippet: str = ""


class JobRecommendationsResponse(BaseModel):
    recommendation_id: Optional[str] = None
    search_queries: list[str] = Field(default_factory=list)
    provider: str = "tavily"
    jobs: list[RecommendedJob] = Field(default_factory=list)
    created_at: Optional[str] = None
