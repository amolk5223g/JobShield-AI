"""Analyst Agent: deterministic rules + Gemini/Groq structured JSON extractor -> 28 ML fields."""

from __future__ import annotations

import json
import os
import re
from typing import Any, Optional

from agents.schemas import ExtractedPostingFeatures, FormWalkResult, LinkExtractionResult

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_FREE_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com",
    "proton.me", "protonmail.com", "rediffmail.com", "icloud.com", "mail.com", "zoho.com",
}
_SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".click", ".buzz", ".work", ".loan"}

_PAYMENT_PATTERNS = [
    r"registration\s+fee", r"training\s+fee", r"security\s+deposit", r"refundable\s+deposit",
    r"onboarding\s+fee", r"certificate\s+fee", r"processing\s+fee", r"kit\s+fee",
    r"laptop\s+deposit", r"verification\s+fee", r"pay\s+(?:a\s+)?fee", r"pay\s+(?:rs\.?|inr|\$|₹)\s*\d+",
    r"upi\s*(?:id|payment)?", r"qr\s*code", r"mandatory\s+payment", r"application\s+fee",
]
_URGENCY_WORDS = [
    "urgent", "immediately", "apply today", "limited seats", "last chance", "expires today",
    "within 2 hours", "within 24 hours", "hurry", "act fast", "instant offer", "spot offer",
    "hiring now", "only 2 slots", "offer valid till", "immediate payment",
]
_PHISHING_WORDS = [
    "bank account", "aadhar", "aadhaar", "pan card", "otp", "cvv", "credit card", "debit card",
    "ssn", "whatsapp", "telegram", "send money", "gpay", "phonepe", "paytm", "wire transfer",
    "crypto", "gift card", "click link below", "verify your kyc",
]
_VAGUE_WORDS = [
    "easy money", "work from home earn", "no experience needed", "guaranteed job",
    "100% placement", "anyone can apply", "simple typing", "copy paste", "daily payout",
    "earn lakhs", "passive income", "flexible timing high pay",
]
_EMOTIONAL_WORDS = [
    "dream job", "life changing", "don't miss out", "exclusive opportunity", "congratulations",
    "you are shortlisted", "lucky winner", "golden chance", "once in a lifetime",
]
_SPAM_WORDS = [
    "100% free", "guaranteed", "bonus", "instant", "cash", "unlimited", "work 1 hour",
    "no interview", "direct joining", "no resume",
]

_FEE_AMOUNT_RE = re.compile(
    r"(?:registration|training|security|onboarding|certificate|processing|verification|kit|refundable|mandatory|application)?\s*"
    r"(?:fee|deposit|charge|charges|amount|payment)[^\d\n]{0,25}(?:rs\.?|inr|₹|\$|usd)?\s*([\d,]{2,8})",
    re.IGNORECASE,
)
_CURRENCY_FEE_RE = re.compile(
    r"(?:pay|transfer|deposit|send)\s+(?:rs\.?|inr|₹|\$)\s*([\d,]{2,8})",
    re.IGNORECASE,
)
_STIPEND_RE = re.compile(
    r"(?:stipend|salary|compensation|pay|ctc|remuneration)[^\d\n]{0,25}(?:rs\.?|inr|₹|\$|usd)?\s*([\d,]{3,9})(?:\s*(?:k|K))?",
    re.IGNORECASE,
)


_DET_NEGATION_PREFIX = re.compile(
    r"(?:\bno\b|\bzero\b|\bwithout\b|\bnever\b|\bfree\s+of\b|\bnot\s+(?:require|charge)\b|₹\s*0\b|\$\s*0\b|rs\.?\s*0\b)\s*[:\-]?\s*$",
    re.IGNORECASE,
)


def _count_hits(text_lower: str, patterns: list[str], is_regex: bool = False) -> int:
    if is_regex:
        return sum(1 for p in patterns if re.search(p, text_lower))
    return sum(1 for w in patterns if w in text_lower)


def _count_payment_hits(text: str) -> int:
    hits = 0
    for pat in _PAYMENT_PATTERNS:
        for m in re.finditer(pat, text, re.IGNORECASE):
            prefix = text[max(0, m.start() - 35) : m.start()]
            if not _DET_NEGATION_PREFIX.search(prefix):
                hits += 1
                break
    return hits


def _deterministic_extract(
    raw_text: str,
    link_meta: Optional[LinkExtractionResult] = None,
    title_hint: Optional[str] = None,
    company_hint: Optional[str] = None,
) -> tuple[dict[str, Any], Optional[str], Optional[str]]:
    text = (raw_text or "").strip()
    tl = text.lower()

    payment_hits = _count_payment_hits(text)
    fee_val = 0.0
    for rx in (_FEE_AMOUNT_RE, _CURRENCY_FEE_RE):
        m = rx.search(text)
        if m:
            prefix = text[max(0, m.start() - 35) : m.start()]
            if _DET_NEGATION_PREFIX.search(prefix):
                continue
            try:
                fee_val = max(fee_val, float(m.group(1).replace(",", "")))
            except ValueError:
                pass
    payment_required = 1 if (payment_hits > 0 or fee_val > 0) else 0

    stipend_val: Optional[float] = None
    sm = _STIPEND_RE.search(text)
    if sm:
        try:
            num = float(sm.group(1).replace(",", ""))
            if sm.group(0).strip().lower().endswith("k") and num < 1000:
                num *= 1000
            stipend_val = num
        except ValueError:
            pass
    elif "unpaid" in tl:
        stipend_val = 0.0

    urgency_hits = _count_hits(tl, _URGENCY_WORDS)
    phishing_hits = _count_hits(tl, _PHISHING_WORDS)
    vague_hits = _count_hits(tl, _VAGUE_WORDS)
    emotional_hits = _count_hits(tl, _EMOTIONAL_WORDS)
    spam_hits = _count_hits(tl, _SPAM_WORDS)

    exclamations = text.count("!")
    caps_words = sum(1 for w in text.split() if len(w) >= 4 and w.isupper())

    urgency_score = min(100.0, urgency_hits * 22.0 + min(exclamations, 5) * 4.0)
    phishing_score = min(100.0, phishing_hits * 25.0 + (20.0 if payment_required else 0.0))
    vague_score = min(100.0, vague_hits * 24.0 + (25.0 if len(text) < 250 else 0.0))
    emotional_score = min(100.0, emotional_hits * 25.0 + min(caps_words, 6) * 4.0)
    keyword_spam_score = min(100.0, spam_hits * 22.0 + min(exclamations, 6) * 3.0)

    # Simple grammar/formatting anomaly heuristics
    double_spaces = len(re.findall(r" {2,}", text))
    missing_space_punct = len(re.findall(r"[a-z][.!?,][A-Za-z]", text))
    repeated_punct = len(re.findall(r"[!?]{2,}", text))
    grammatical_errors = float(min(30, missing_space_punct + repeated_punct + (double_spaces // 3)))

    emails = sorted(set(_EMAIL_RE.findall(text)))
    if link_meta and link_meta.emails:
        emails = sorted(set(emails + link_meta.emails))

    recruiter_email_type = link_meta.recruiter_email_type if link_meta else None
    suspicious_email_domain = link_meta.suspicious_email_domain if link_meta else None
    if emails and recruiter_email_type is None:
        doms = [e.split("@")[-1].lower() for e in emails]
        if any(d in _FREE_DOMAINS for d in doms):
            recruiter_email_type = "Free"
            suspicious_email_domain = 1
        else:
            recruiter_email_type = "Corporate"
            suspicious_email_domain = 1 if any(any(d.endswith(t) for t in _SUSPICIOUS_TLDS) for d in doms) else 0

    linkedin_presence = (
        link_meta.linkedin_presence
        if (link_meta and link_meta.linkedin_presence is not None)
        else (1 if "linkedin.com" in tl else 0)
    )
    social_media_presence = (
        link_meta.social_media_presence
        if (link_meta and link_meta.social_media_presence is not None)
        else (1 if any(s in tl for s in ("linkedin.com", "twitter.com", "instagram.com", "github.com")) else 0)
    )
    website_available = (
        link_meta.website_available
        if link_meta
        else (1 if re.search(r"https?://[^\s]+", text) else 0)
    )

    fake_certificate_offer = 1 if re.search(r"(?:free|paid|guaranteed|instant|internship)\s+certificate|certificate\s+(?:of\s+completion|will\s+be\s+provided|guaranteed|fee|charge|charges|payment)", tl) else 0

    work_mode = "Remote" if any(k in tl for k in ("remote", "work from home", "wfh", "virtual")) else (
        "Hybrid" if "hybrid" in tl else ("Onsite" if any(k in tl for k in ("onsite", "on-site", "in-office", "in office")) else None)
    )
    employment_type = "Internship" if "intern" in tl else (
        "Full-Time" if any(k in tl for k in ("full-time", "full time")) else (
            "Part-Time" if any(k in tl for k in ("part-time", "part time")) else "Internship"
        )
    )

    # Heuristic baseline trust signal score (0-100)
    trust = 65.0
    if payment_required:
        trust -= 35.0
    if recruiter_email_type == "Free":
        trust -= 15.0
    if suspicious_email_domain:
        trust -= 12.0
    if phishing_score >= 40:
        trust -= 20.0
    if website_available:
        trust += 10.0
    if linkedin_presence:
        trust += 10.0
    if link_meta and link_meta.domain_age_months is not None:
        if link_meta.domain_age_months >= 24:
            trust += 10.0
        elif link_meta.domain_age_months < 6:
            trust -= 15.0
    trust = max(5.0, min(98.0, round(trust, 1)))

    verification_status = 1 if (recruiter_email_type == "Corporate" and website_available == 1 and not payment_required) else 0

    extracted_title = title_hint or (link_meta.title if link_meta and link_meta.title else None)
    if not extracted_title and text:
        first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
        extracted_title = first_line[:90] if first_line else "Untitled Posting"

    features: dict[str, Any] = {
        "domain_age_months": link_meta.domain_age_months if link_meta else None,
        "stipend": stipend_val,
        "registration_fee": fee_val,
        "job_description_length": float(len(text)),
        "grammatical_errors": grammatical_errors,
        "vague_description_score": round(vague_score, 1),
        "urgency_score": round(urgency_score, 1),
        "keyword_spam_score": round(keyword_spam_score, 1),
        "emotional_manipulation_score": round(emotional_score, 1),
        "phishing_language_score": round(phishing_score, 1),
        "trust_signal_score": trust,
        "linkedin_presence": linkedin_presence,
        "website_available": website_available,
        "verification_status": verification_status,
        "payment_required": payment_required,
        "fake_certificate_offer": fake_certificate_offer,
        "suspicious_email_domain": suspicious_email_domain if suspicious_email_domain is not None else 0,
        "social_media_presence": social_media_presence,
        "internship_title": extracted_title,
        "employment_type": employment_type,
        "work_mode": work_mode,
        "recruiter_email_type": recruiter_email_type,
    }
    return features, extracted_title, company_hint


_SYSTEM_PROMPT = """You are JobShield Analyst Agent. Extract structured metadata from a job/internship posting into a single JSON object.
Return ONLY valid JSON with these keys (use null if genuinely unknown):
- title (string)
- company_name (string or null)
- company_age (number in years or null)
- domain_age_months (number or null)
- stipend (monthly numeric amount in local currency/INR/USD, 0 if unpaid, or null)
- registration_fee (numeric fee requested from applicant, 0 if none)
- job_description_length (integer character count)
- grammatical_errors (integer estimate)
- vague_description_score (0-100)
- urgency_score (0-100)
- keyword_spam_score (0-100)
- recruiter_experience_years (number or null)
- recruiter_response_time_hours (number or null)
- emotional_manipulation_score (0-100)
- phishing_language_score (0-100)
- trust_signal_score (0-100, higher = more trustworthy corporate transparency)
- linkedin_presence (0 or 1)
- website_available (0 or 1)
- verification_status (0 or 1)
- payment_required (0 or 1)
- fake_certificate_offer (0 or 1, 1 if certificate is used as an incentive/for a fee)
- suspicious_email_domain (0 or 1)
- social_media_presence (0 or 1)
- internship_title (string, normalized role title)
- employment_type ("Internship" | "Full-Time" | "Part-Time" | "Contract")
- work_mode ("Remote" | "Onsite" | "Hybrid")
- industry (string, e.g. "Software", "Marketing", "Finance", "Education", "Data Science")
- location (string, e.g. "Remote", "Bengaluru", "Mumbai", "New York")
- company_size ("Startup" | "Mid-Size" | "Enterprise" | null)
- recruiter_email_type ("Corporate" | "Free" | null)
"""


def _extract_json_block(raw: str) -> Optional[dict[str, Any]]:
    raw = (raw or "").strip()
    if not raw:
        return None
    raw = re.sub(r"<think>.*?</think>", "", raw, flags=re.DOTALL | re.IGNORECASE).strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw, flags=re.DOTALL).strip()
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
    decoder = json.JSONDecoder()
    for i, ch in enumerate(raw):
        if ch == "{":
            try:
                obj, _ = decoder.raw_decode(raw[i:])
                if isinstance(obj, dict):
                    return obj
            except Exception:
                continue
    return None


_SCORE_FIELDS = {
    "vague_description_score",
    "urgency_score",
    "keyword_spam_score",
    "emotional_manipulation_score",
    "phishing_language_score",
    "trust_signal_score",
}
_NUMERIC_FIELDS = {
    "company_age",
    "domain_age_months",
    "stipend",
    "registration_fee",
    "job_description_length",
    "grammatical_errors",
    "recruiter_experience_years",
    "recruiter_response_time_hours",
} | _SCORE_FIELDS
_BINARY_FIELDS = {
    "linkedin_presence",
    "website_available",
    "verification_status",
    "payment_required",
    "fake_certificate_offer",
    "suspicious_email_domain",
    "social_media_presence",
}


def _sanitize_feature_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Coerces LLM/heuristic values safely into types accepted by ExtractedPostingFeatures."""
    clean: dict[str, Any] = {}
    for k, v in data.items():
        if k not in ExtractedPostingFeatures.model_fields or v is None:
            continue
        if k in _NUMERIC_FIELDS:
            if isinstance(v, str):
                m = re.search(r"-?\d+(?:\.\d+)?", v.replace(",", ""))
                if not m:
                    continue
                v = m.group(0)
            try:
                num = float(v)
                if num < 0:
                    num = 0.0
                if k in _SCORE_FIELDS:
                    num = min(100.0, num)
                clean[k] = round(num, 2)
            except (TypeError, ValueError):
                continue
        elif k in _BINARY_FIELDS:
            if isinstance(v, bool):
                clean[k] = int(v)
            elif isinstance(v, str):
                s = v.strip().lower()
                if s in ("1", "true", "yes"):
                    clean[k] = 1
                elif s in ("0", "false", "no"):
                    clean[k] = 0
            else:
                try:
                    clean[k] = 1 if float(v) >= 1 else 0
                except (TypeError, ValueError):
                    continue
        else:
            s = str(v).strip()
            if s and s.lower() not in ("null", "none", "n/a", "unknown"):
                clean[k] = s[:120]
    return clean


class AnalystAgent:
    """Extracts the 28 ML features using deterministic rules + Gemini/Groq LLM enrichment."""

    def __init__(
        self,
        gemini_api_key: Optional[str] = None,
        groq_api_key: Optional[str] = None,
        gemini_model: Optional[str] = None,
        groq_model: Optional[str] = None,
    ):
        self.gemini_api_key = gemini_api_key or os.getenv("GEMINI_API_KEY")
        self.groq_api_key = groq_api_key or os.getenv("GROQ_API_KEY")
        self.gemini_model = gemini_model or os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite")
        self.groq_model = groq_model or os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

    def _call_gemini(self, prompt: str) -> Optional[dict[str, Any]]:
        if not self.gemini_api_key:
            return None
        from google import genai
        from google.genai import types

        client = genai.Client(
            api_key=self.gemini_api_key,
            http_options=types.HttpOptions(timeout=10000),
        )
        models = []
        for m in (self.gemini_model, "gemini-3.1-flash-lite"):
            if m and m not in models:
                models.append(m)

        for model_name in models:
            try:
                resp = client.models.generate_content(
                    model=model_name,
                    contents=f"{_SYSTEM_PROMPT}\n\nPOSTING DATA:\n{prompt}",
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

    def _call_groq(self, prompt: str) -> Optional[dict[str, Any]]:
        if not self.groq_api_key:
            return None
        from groq import Groq

        client = Groq(api_key=self.groq_api_key)
        models = []
        for m in (self.groq_model, "openai/gpt-oss-120b", "qwen/qwen3.8-27b"):
            if m and m not in models:
                models.append(m)

        for model_name in models:
            try:
                resp = client.chat.completions.create(
                    model=model_name,
                    messages=[
                        {"role": "system", "content": _SYSTEM_PROMPT},
                        {"role": "user", "content": prompt},
                    ],
                    temperature=0.1,
                    max_tokens=1024,
                )
                content = resp.choices[0].message.content or ""
                parsed = _extract_json_block(content)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                continue
        return None

    async def analyze(
        self,
        raw_text: str,
        *,
        link_meta: Optional[LinkExtractionResult] = None,
        form_walk_result: Optional[FormWalkResult] = None,
        title_hint: Optional[str] = None,
        company_hint: Optional[str] = None,
        overrides: Optional[dict[str, Any]] = None,
    ) -> tuple[ExtractedPostingFeatures, str, Optional[str], str]:
        """Returns (ExtractedPostingFeatures, title, company_name, provider_used)."""
        det_features, det_title, det_company = _deterministic_extract(
            raw_text, link_meta=link_meta, title_hint=title_hint, company_hint=company_hint
        )

        context_lines = [f"Raw text length: {len(raw_text)}"]
        if link_meta:
            context_lines.append(
                f"URL: {link_meta.url} | Domain: {link_meta.domain} | "
                f"Domain age (months): {link_meta.domain_age_months} | "
                f"Emails found: {link_meta.emails}"
            )
        if form_walk_result is not None:
            fw_summary = {
                "enabled": form_walk_result.enabled,
                "status": form_walk_result.status,
                "ats_protected": form_walk_result.ats_protected,
                "steps_visited": form_walk_result.steps_visited,
                "hidden_fee_found": form_walk_result.hidden_fee_found,
                "payment_required": form_walk_result.payment_required,
                "registration_fee": form_walk_result.registration_fee,
                "fake_certificate_offer": form_walk_result.fake_certificate_offer,
                "sensitive_data_requested": form_walk_result.sensitive_data_requested,
                "payment_indicators": [
                    f"Step {p.step_number}: {p.label} ({p.amount_text or 'no amount'}) — {p.evidence}"
                    for p in form_walk_result.payment_indicators
                ],
                "sensitive_data_findings": [
                    f"Step {s.step_number}: {s.label} [{s.severity}] — {s.evidence}"
                    for s in form_walk_result.sensitive_data_findings
                ],
            }
            context_lines.append(
                "VERIFIED FORM-WALKER EVIDENCE (report strictly from actual extracted evidence; do not invent findings):\n"
                + json.dumps(fw_summary, ensure_ascii=False)
            )
        context_lines.append("Text:\n" + raw_text[:8000])
        prompt = "\n".join(context_lines)

        llm_data: Optional[dict[str, Any]] = None
        provider = "deterministic"

        import asyncio

        llm_data = await asyncio.to_thread(self._call_gemini, prompt)
        if llm_data is not None:
            provider = "gemini"
        else:
            llm_data = await asyncio.to_thread(self._call_groq, prompt)
            if llm_data is not None:
                provider = "groq"

        merged: dict[str, Any] = dict(det_features)
        extracted_title = det_title or "Untitled Posting"
        extracted_company = det_company

        if llm_data:
            if llm_data.get("title") and not title_hint:
                extracted_title = str(llm_data["title"])[:120]
            if llm_data.get("company_name") and not company_hint:
                extracted_company = str(llm_data["company_name"])[:120]

            # When FormWalker inspected the form completely and verified zero payment indicators,
            # do not let the LLM invent payment flags unsupported by deterministic/FormWalker evidence.
            fw_verified_clean_payment = bool(
                form_walk_result is not None
                and form_walk_result.enabled
                and form_walk_result.completed
                and not form_walk_result.hidden_fee_found
                and not form_walk_result.payment_required
                and det_features.get("payment_required") == 0
            )

            for field in ExtractedPostingFeatures.model_fields:
                val = llm_data.get(field)
                if val is None or val == "":
                    continue
                if fw_verified_clean_payment and field in ("payment_required", "registration_fee"):
                    continue
                # Preserve hard-verified link/deterministic flags over optimistic LLM nulls/0s
                if field == "payment_required" and det_features.get("payment_required") == 1:
                    merged[field] = 1
                elif field == "registration_fee":
                    try:
                        merged[field] = max(float(det_features.get("registration_fee") or 0), float(val))
                    except (TypeError, ValueError):
                        pass
                elif field == "domain_age_months" and link_meta and link_meta.domain_age_months is not None:
                    merged[field] = link_meta.domain_age_months
                elif field == "job_description_length":
                    merged[field] = float(len(raw_text)) if raw_text else val
                elif field in (
                    "urgency_score",
                    "phishing_language_score",
                    "vague_description_score",
                    "keyword_spam_score",
                    "emotional_manipulation_score",
                ):
                    try:
                        merged[field] = round(max(float(det_features.get(field) or 0), float(val)), 1)
                    except (TypeError, ValueError):
                        pass
                elif field == "trust_signal_score":
                    try:
                        det_t = float(det_features.get("trust_signal_score") or 50)
                        llm_t = float(val)
                        merged[field] = round(min(det_t, llm_t) if det_features.get("payment_required") == 1 else (0.4 * det_t + 0.6 * llm_t), 1)
                    except (TypeError, ValueError):
                        pass
                else:
                    merged[field] = val

        # Deterministic integration of verified multi-step Form-Walker findings (no double counting)
        if form_walk_result is not None:
            if form_walk_result.steps_visited > 0 and form_walk_result.status != "blocked":
                merged["website_available"] = 1

            if form_walk_result.status == "blocked" and len((raw_text or "").strip()) < 80:
                merged["website_available"] = 0
                merged["verification_status"] = 0
                merged["trust_signal_score"] = min(float(merged.get("trust_signal_score") or 30.0), 25.0)

            if form_walk_result.payment_required or form_walk_result.hidden_fee_found:
                merged["payment_required"] = 1
                if form_walk_result.registration_fee_amount and form_walk_result.registration_fee_amount > 0:
                    merged["registration_fee"] = max(
                        float(merged.get("registration_fee") or 0.0),
                        float(form_walk_result.registration_fee_amount),
                    )
                merged["phishing_language_score"] = max(float(merged.get("phishing_language_score") or 0.0), 75.0)
                merged["trust_signal_score"] = min(float(merged.get("trust_signal_score") or 30.0), 15.0)
                merged["verification_status"] = 0

            if form_walk_result.fake_certificate_offer:
                merged["fake_certificate_offer"] = 1

            if form_walk_result.sensitive_data_requested or form_walk_result.sensitive_data_findings:
                unique_critical = {
                    f.category for f in form_walk_result.sensitive_data_findings if f.severity == "critical"
                }
                unique_high = {
                    f.category for f in form_walk_result.sensitive_data_findings if f.severity == "high"
                }
                if unique_critical:
                    merged["phishing_language_score"] = max(float(merged.get("phishing_language_score") or 0.0), 85.0)
                    merged["trust_signal_score"] = min(float(merged.get("trust_signal_score") or 25.0), 15.0)
                    merged["verification_status"] = 0
                elif len(unique_high) >= 2:
                    merged["phishing_language_score"] = max(float(merged.get("phishing_language_score") or 0.0), 58.0)
                    merged["trust_signal_score"] = min(float(merged.get("trust_signal_score") or 40.0), 34.0)
                    merged["verification_status"] = 0
                elif len(unique_high) == 1:
                    merged["phishing_language_score"] = max(float(merged.get("phishing_language_score") or 0.0), 40.0)
                    merged["trust_signal_score"] = min(float(merged.get("trust_signal_score") or 55.0), 48.0)

        if overrides:
            for k, v in overrides.items():
                if k in ExtractedPostingFeatures.model_fields and v is not None:
                    merged[k] = v

        # Ensure internal consistency if registration_fee > 0
        sanitized = _sanitize_feature_dict(merged)
        if (sanitized.get("registration_fee") or 0) > 0:
            sanitized["payment_required"] = 1

        validated = ExtractedPostingFeatures(**sanitized)
        return validated, extracted_title, extracted_company, provider
