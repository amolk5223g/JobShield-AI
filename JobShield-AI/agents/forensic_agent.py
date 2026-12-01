"""Forensic Agent: multimodal inspection of offer letters (PDF) & screenshots (PNG/JPG/WEBP)."""

from __future__ import annotations

import asyncio
import json
import os
import re
from typing import Any, Optional

from agents.analyst_agent import AnalystAgent, _extract_json_block, _sanitize_feature_dict
from agents.pdf_reader_agent import PDFReaderAgent
from agents.schemas import ExtractedPostingFeatures, ForensicReport

_FORENSIC_PROMPT = """You are JobShield Forensic Document Inspector.
Examine this uploaded internship/job offer letter or screenshot (WhatsApp, Telegram, QR prompt, flyer, or email).
Perform a strict forensic audit and return ONLY a single valid JSON object with these keys:
- document_type: one of "offer_letter_pdf", "screenshot", "job_flyer", "payment_prompt", "unknown"
- title: extracted job/internship role title (string)
- company_name: extracted company name or null
- visual_anomalies: list of strings describing visual/corporate red flags (mismatched/low-res logo, generic Canva/Word template, missing official address/CIN/signatory, fake ISO/Govt/MSME badge claims)
- pii_harvesting_flags: list of strings for premature sensitive PII requests before interview (Aadhaar card, PAN card, bank account/IFSC, OTP, passport, selfie with ID)
- payment_trap_flags: list of strings for upfront payment traps (registration fee, training/course fee, refundable security deposit, kit/laptop fee, certificate fee, UPI/QR payment demand)
- extracted_text: faithful transcription of all text visible in the document/image
- forensic_verdict: one of "Clean", "Suspicious", "High-Risk Fraud"
- confidence_notes: concise explanation of visual and textual evidence quality
- features: JSON object containing any applicable fields from the 28 JobShield ML features (company_age, domain_age_months, stipend, registration_fee, job_description_length, grammatical_errors, vague_description_score, urgency_score, keyword_spam_score, emotional_manipulation_score, phishing_language_score, trust_signal_score, linkedin_presence, website_available, verification_status, payment_required, fake_certificate_offer, suspicious_email_domain, social_media_presence, internship_title, employment_type, work_mode, industry, location, company_size, recruiter_email_type).
"""

_PII_PATTERNS = [
    (r"aadhaar|aadhar", "Requests Aadhaar card copy or number."),
    (r"\bpan\s*(?:card|number)\b", "Requests PAN card details prematurely."),
    (r"bank\s*(?:account|details|passbook)|ifsc", "Requests bank account / IFSC details."),
    (r"\botp\b|kyc\s*verification", "Requests OTP or unverified KYC details."),
    (r"passport\s*copy|driving\s*licen[cs]e", "Requests sensitive government ID document."),
]

_PAYMENT_TRAP_PATTERNS = [
    (r"registration\s+fee|training\s+fee|onboarding\s+fee|certificate\s+fee|processing\s+fee|kit\s+fee", "Demands an upfront registration, training, kit, or certificate fee."),
    (r"security\s+deposit|refundable\s+deposit|laptop\s+deposit", "Demands an upfront 'refundable' security or equipment deposit."),
    (r"upi|gpay|google\s*pay|phonepe|paytm|qr\s*code|scan\s*(?:and|&)?\s*pay", "Solicits direct payment via UPI ID, wallet, or QR code."),
    (r"pay\s+(?:rs\.?|inr|₹|\$)\s*\d+", "Explicitly instructs candidate to pay money."),
]

_VISUAL_CLAIM_PATTERNS = [
    (r"iso\s*(?:9001|certified)|msme\s*(?:registered|certified)|govt\.?\s*approved|aicte", "Claims generic ISO/MSME/Government certification badges (common in fake offer templates)."),
    (r"no\s+interview|direct\s+joining|spot\s+offer|guaranteed\s+placement", "Promises direct joining or placement without standard technical evaluation."),
    (r"whatsapp|telegram", "Directs candidate to informal messaging apps rather than corporate HR portals."),
]


def _deterministic_forensic_scan(text: str, mime_type: str, filename: str) -> ForensicReport:
    tl = (text or "").lower()
    pii_flags = [msg for rx, msg in _PII_PATTERNS if re.search(rx, tl)]
    pay_flags = [msg for rx, msg in _PAYMENT_TRAP_PATTERNS if re.search(rx, tl)]
    vis_flags = [msg for rx, msg in _VISUAL_CLAIM_PATTERNS if re.search(rx, tl)]

    if not text.strip() and mime_type.startswith("image/"):
        vis_flags.append("Image text could not be OCR'd automatically; manual visual review recommended.")

    doc_type = "offer_letter_pdf" if mime_type == "application/pdf" else (
        "payment_prompt" if pay_flags else "screenshot"
    )
    if pay_flags or (len(pii_flags) >= 1 and len(vis_flags) >= 1) or len(pii_flags) >= 2:
        verdict = "High-Risk Fraud"
    elif pii_flags or vis_flags:
        verdict = "Suspicious"
    else:
        verdict = "Clean"

    notes = (
        f"Deterministic forensic scan completed on {filename} ({mime_type})."
        if text.strip()
        else f"Minimal text recovered from {filename}; verdict relies on available metadata."
    )
    return ForensicReport(
        document_type=doc_type,
        visual_anomalies=vis_flags,
        pii_harvesting_flags=pii_flags,
        payment_trap_flags=pay_flags,
        extracted_text=text[:8000],
        forensic_verdict=verdict,  # type: ignore[arg-type]
        confidence_notes=notes,
    )


class ForensicAgent:
    """Inspects uploaded offer PDFs and screenshots using Gemini multimodal + deterministic checks."""

    def __init__(self, gemini_api_key: Optional[str] = None, gemini_model: Optional[str] = None):
        self.gemini_api_key = gemini_api_key or os.getenv("GEMINI_API_KEY")
        self.gemini_model = gemini_model or os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite")
        self.pdf_reader = PDFReaderAgent(gemini_api_key=self.gemini_api_key, gemini_model=self.gemini_model)
        self.analyst = AnalystAgent(gemini_api_key=self.gemini_api_key, gemini_model=self.gemini_model)

    def _call_gemini_multimodal(self, file_bytes: bytes, mime_type: str) -> Optional[dict[str, Any]]:
        if not self.gemini_api_key:
            return None
        from google import genai
        from google.genai import types

        client = genai.Client(
            api_key=self.gemini_api_key,
            http_options=types.HttpOptions(timeout=15000),
        )
        models = []
        for m in (self.gemini_model, "gemini-3.1-flash-lite"):
            if m and m not in models:
                models.append(m)

        for model_name in models:
            try:
                resp = client.models.generate_content(
                    model=model_name,
                    contents=[
                        types.Part.from_bytes(data=file_bytes, mime_type=mime_type),
                        _FORENSIC_PROMPT,
                    ],
                    config=types.GenerateContentConfig(
                        temperature=0.1,
                        response_mime_type="application/json",
                    ),
                )
                parsed = _extract_json_block(resp.text or "")
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                continue
        return None

    async def inspect(
        self,
        *,
        file_bytes: bytes,
        filename: str,
        mime_type: str,
    ) -> tuple[ForensicReport, ExtractedPostingFeatures, str, Optional[str], str]:
        """Returns (ForensicReport, ExtractedPostingFeatures, title, company_name, provider)."""
        if not file_bytes:
            raise ValueError("Uploaded file is empty.")

        gemini_data = await asyncio.to_thread(self._call_gemini_multimodal, file_bytes, mime_type)
        provider = "gemini_multimodal" if gemini_data else "deterministic"

        extracted_text = ""
        if gemini_data and isinstance(gemini_data.get("extracted_text"), str):
            extracted_text = gemini_data["extracted_text"].strip()

        if len(extracted_text) < 40 and mime_type == "application/pdf":
            try:
                pdf_res = await self.pdf_reader.read(file_bytes, filename=filename)
                if len(pdf_res.raw_text) > len(extracted_text):
                    extracted_text = pdf_res.raw_text
            except Exception:
                pass

        det_report = _deterministic_forensic_scan(extracted_text, mime_type, filename)

        if gemini_data:
            vis = list(dict.fromkeys([*(gemini_data.get("visual_anomalies") or []), *det_report.visual_anomalies]))
            pii = list(dict.fromkeys([*(gemini_data.get("pii_harvesting_flags") or []), *det_report.pii_harvesting_flags]))
            pay = list(dict.fromkeys([*(gemini_data.get("payment_trap_flags") or []), *det_report.payment_trap_flags]))

            verdict_raw = str(gemini_data.get("forensic_verdict") or det_report.forensic_verdict)
            if pay or len(pii) >= 2:
                verdict = "High-Risk Fraud"
            elif verdict_raw in ("Clean", "Suspicious", "High-Risk Fraud"):
                verdict = verdict_raw
            else:
                verdict = det_report.forensic_verdict

            report = ForensicReport(
                document_type=str(gemini_data.get("document_type") or det_report.document_type),
                visual_anomalies=[str(x) for x in vis],
                pii_harvesting_flags=[str(x) for x in pii],
                payment_trap_flags=[str(x) for x in pay],
                extracted_text=extracted_text[:8000],
                forensic_verdict=verdict,  # type: ignore[arg-type]
                confidence_notes=str(gemini_data.get("confidence_notes") or det_report.confidence_notes),
            )
        else:
            report = det_report

        # Map into the 28-field ML contract
        title_hint = (gemini_data.get("title") if gemini_data else None) or filename.rsplit(".", 1)[0]
        company_hint = gemini_data.get("company_name") if gemini_data else None

        analyst_text = extracted_text or f"Uploaded forensic document {filename}. " + " ".join(
            report.visual_anomalies + report.pii_harvesting_flags + report.payment_trap_flags
        )
        feats_model, title, company, analyst_provider = await self.analyst.analyze(
            analyst_text,
            title_hint=str(title_hint)[:120] if title_hint else None,
            company_hint=str(company_hint)[:120] if company_hint else None,
        )
        merged = feats_model.to_ml_dict()

        if gemini_data and isinstance(gemini_data.get("features"), dict):
            llm_feats = _sanitize_feature_dict(gemini_data["features"])
            for k, v in llm_feats.items():
                if k not in merged or merged.get(k) is None:
                    merged[k] = v

        # Enforce forensic trap flags into ML vector
        if report.payment_trap_flags:
            merged["payment_required"] = 1
            if float(merged.get("registration_fee") or 0) == 0:
                merged["registration_fee"] = 1500.0
            merged["trust_signal_score"] = min(float(merged.get("trust_signal_score") or 40), 18.0)

        if report.pii_harvesting_flags:
            merged["phishing_language_score"] = max(float(merged.get("phishing_language_score") or 0), 75.0)
            merged["trust_signal_score"] = min(float(merged.get("trust_signal_score") or 45), 25.0)

        if len(report.visual_anomalies) >= 2:
            merged["verification_status"] = 0
            merged["trust_signal_score"] = min(float(merged.get("trust_signal_score") or 50), 30.0)

        final_features = ExtractedPostingFeatures(**_sanitize_feature_dict(merged))
        used_provider = provider if provider != "deterministic" else analyst_provider
        return final_features, report, title, company, used_provider
