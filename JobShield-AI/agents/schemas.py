"""Pydantic v2 schemas matching JobShield AI's 28-field ML contract and multi-agent outputs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, field_validator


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
    prediction: Literal["Legitimate", "Fraudulent"]
    fraud_probability: float
    legitimate_probability: float
    risk_category: Literal["Low Risk", "Medium Risk", "High Risk"]
    threshold: float
    model_version: str
    input_completeness: float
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


class FollowUpRequest(BaseModel):
    listing_id: str
    follow_up_text: str = Field(min_length=3)
    channel: str = "whatsapp"


class ReportRequest(BaseModel):
    listing_id: str
    report_type: str = "user_flag"
    reporter_note: str = Field(min_length=3)
    evidence: dict[str, Any] = Field(default_factory=dict)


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
