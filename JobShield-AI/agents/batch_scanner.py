"""Batch CSV / Excel placement scanner wrapping ml.predict.predict_job(list[dict])."""

from __future__ import annotations

import asyncio
import io
import time
from typing import Any, Literal

import pandas as pd

from agents.analyst_agent import AnalystAgent, _deterministic_extract, _sanitize_feature_dict
from agents.schemas import BatchAnalysisResponse, BatchRowResult, ExtractedPostingFeatures
from ml.feature_engineering import ALL_RAW
from ml.predict import predict_job

_STRUCTURED_ALIASES = {
    "fee": "registration_fee",
    "reg_fee": "registration_fee",
    "salary": "stipend",
    "role": "internship_title",
    "job_title": "internship_title",
    "title": "internship_title",
    "email_type": "recruiter_email_type",
}

SAMPLE_BATCH_CSV = """title,company,description,stipend,registration_fee,contact_email,apply_link,work_mode,employment_type
Software Engineering Intern,Northstar Cloud Systems,"6-month backend Python & SQL internship with engineering mentorship. No fees charged at any stage.",45000,0,campus-hiring@northstarcloud.example,https://linkedin.com/company/northstarcloud,Onsite,Internship
Data Science Intern,Apex Analytics Pvt Ltd,"Work on ETL pipelines and Tableau dashboards. Official corporate selection process with technical round.",25000,0,careers@apexanalytics.in,https://apexanalytics.in/careers,Hybrid,Internship
Urgent Remote Data Entry Intern,GlobalTech FastHire,"CONGRATULATIONS! Urgent hiring limited seats! Guaranteed certificate & 60000 stipend. Pay refundable registration fee of INR 2500 via UPI within 2 hours. Send Aadhaar and PAN.",60000,2500,fast.hire.global@gmail.com,,Remote,Internship
AI Research Fellow,BrightMinds Labs,"Work directly with ML researchers on NLP benchmarks. Standard 2-round technical interview.",30000,0,talent@brightmindslabs.io,https://linkedin.com/company/brightmindslabs,Remote,Internship
Campus Ambassador & Training Intern,QuickEarn Solutions,"Direct joining no interview! Guaranteed ISO certificate. Mandatory training kit fee INR 1499 via GPay to confirm slot on WhatsApp.",15000,1499,quickearn.hr@yahoo.com,,Remote,Internship
"""


def _read_dataframe(file_bytes: bytes, filename: str) -> pd.DataFrame:
    lower = filename.lower()
    if lower.endswith(".csv"):
        df = pd.read_csv(io.BytesIO(file_bytes))
    elif lower.endswith((".xlsx", ".xls")):
        df = pd.read_excel(io.BytesIO(file_bytes), engine="openpyxl")
    else:
        raise ValueError("Unsupported file format. Please upload a .csv or .xlsx file.")
    if df.empty:
        raise ValueError("Uploaded spreadsheet has 0 rows.")
    if len(df) > 1000:
        df = df.iloc[:1000].copy()
    return df


def _clean_val(v: Any) -> Any:
    if pd.isna(v):
        return None
    if hasattr(v, "item"):
        return v.item()
    return v


def _detect_mode(columns: list[str]) -> Literal["structured", "raw_posting"]:
    norm_cols = {c.strip().lower() for c in columns}
    raw_matches = sum(1 for c in ALL_RAW if c.lower() in norm_cols)
    has_text_desc = any(k in norm_cols for k in ("description", "job_description", "posting_text", "text"))
    if raw_matches >= 5 and not has_text_desc:
        return "structured"
    if raw_matches >= 8:
        return "structured"
    return "raw_posting"


def _row_to_structured_record(row_dict: dict[str, Any]) -> tuple[dict[str, Any], str, str]:
    mapped: dict[str, Any] = {}
    lower_map = {str(k).strip().lower(): _clean_val(v) for k, v in row_dict.items()}

    for raw_col in ALL_RAW:
        val = lower_map.get(raw_col.lower())
        if val is not None:
            mapped[raw_col] = val

    for alias, target in _STRUCTURED_ALIASES.items():
        if target not in mapped and lower_map.get(alias) is not None:
            mapped[target] = lower_map[alias]

    # Helpful alias inference for contact_email / url if included in structured CSV
    email_val = lower_map.get("contact_email") or lower_map.get("email")
    if isinstance(email_val, str) and "@" in email_val and "recruiter_email_type" not in mapped:
        dom = email_val.split("@")[-1].lower().strip()
        free_set = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "rediffmail.com"}
        mapped["recruiter_email_type"] = "Free" if dom in free_set else "Corporate"
        if dom in free_set and "suspicious_email_domain" not in mapped:
            mapped["suspicious_email_domain"] = 1

    if float(mapped.get("registration_fee") or 0) > 0:
        mapped["payment_required"] = 1

    sanitized = _sanitize_feature_dict(mapped)
    validated = ExtractedPostingFeatures(**sanitized).to_ml_dict()
    if not validated:
        validated = {"work_mode": "Remote"}

    title = str(lower_map.get("title") or lower_map.get("internship_title") or "Untitled Posting")
    company = str(lower_map.get("company") or lower_map.get("company_name") or "Unknown")
    return validated, title, company


def _row_to_raw_record(row_dict: dict[str, Any]) -> tuple[dict[str, Any], str, str, str]:
    lower_map = {str(k).strip().lower(): _clean_val(v) for k, v in row_dict.items()}
    title = str(lower_map.get("title") or lower_map.get("internship_title") or "Untitled Posting")
    company = str(lower_map.get("company") or lower_map.get("company_name") or "Unknown")
    desc = str(
        lower_map.get("description")
        or lower_map.get("job_description")
        or lower_map.get("posting_text")
        or lower_map.get("text")
        or ""
    )
    email = str(lower_map.get("contact_email") or lower_map.get("email") or "")
    link = str(lower_map.get("apply_link") or lower_map.get("url") or "")
    stipend = lower_map.get("stipend") or lower_map.get("salary")
    fee = lower_map.get("registration_fee") or lower_map.get("fee")
    work_mode = lower_map.get("work_mode")
    emp_type = lower_map.get("employment_type")

    parts = [title, company, desc]
    if stipend is not None:
        parts.append(f"Stipend: {stipend}")
    if fee is not None and str(fee) not in ("0", "0.0"):
        parts.append(f"Registration fee: {fee}")
    if email:
        parts.append(f"Contact: {email}")
    if link:
        parts.append(f"Apply: {link}")
    if work_mode:
        parts.append(f"Work mode: {work_mode}")
    if emp_type:
        parts.append(f"Employment type: {emp_type}")
    combined_text = "\n".join(p for p in parts if p).strip()

    det, _, _ = _deterministic_extract(combined_text, title_hint=title, company_hint=company)
    if stipend is not None:
        det["stipend"] = stipend
    if fee is not None:
        try:
            fnum = float(str(fee).replace(",", ""))
            det["registration_fee"] = max(float(det.get("registration_fee") or 0), fnum)
            if det["registration_fee"] > 0:
                det["payment_required"] = 1
        except ValueError:
            pass
    if work_mode:
        det["work_mode"] = str(work_mode)
    if emp_type:
        det["employment_type"] = str(emp_type)
    if "linkedin.com" in link.lower():
        det["linkedin_presence"] = 1
    if link.startswith(("http://", "https://")):
        det["website_available"] = 1

    sanitized = _sanitize_feature_dict(det)
    validated = ExtractedPostingFeatures(**sanitized).to_ml_dict()
    return validated, title, company, combined_text


async def run_batch_scan(
    *,
    file_bytes: bytes,
    filename: str,
    use_llm: bool = False,
) -> BatchAnalysisResponse:
    t_total = time.perf_counter()
    df = _read_dataframe(file_bytes, filename)
    mode = _detect_mode(list(df.columns))

    records_list: list[dict[str, Any]] = []
    meta_rows: list[tuple[int, str, str, str]] = []

    for idx, row in enumerate(df.to_dict(orient="records"), start=1):
        if mode == "structured":
            rec, title, company = _row_to_structured_record(row)
            records_list.append(rec)
            meta_rows.append((idx, title, company, ""))
        else:
            rec, title, company, combined_text = _row_to_raw_record(row)
            records_list.append(rec)
            meta_rows.append((idx, title, company, combined_text))

    if use_llm and mode == "raw_posting":
        analyst = AnalystAgent()
        sem = asyncio.Semaphore(4)

        async def _enrich(i: int, text_val: str, base_rec: dict[str, Any]) -> dict[str, Any]:
            async with sem:
                try:
                    feats, _, _, _ = await analyst.analyze(text_val, overrides=base_rec)
                    return feats.to_ml_dict()
                except Exception:
                    return base_rec

        records_list = list(
            await asyncio.gather(
                *(_enrich(i, meta_rows[i][3], records_list[i]) for i in range(len(records_list)))
            )
        )

    # Single vectorized batch inference call to untouched ml.predict.predict_job()
    t_ml = time.perf_counter()
    ml_outputs = predict_job(records_list)
    ml_ms = round((time.perf_counter() - t_ml) * 1000, 2)

    if isinstance(ml_outputs, dict):
        ml_outputs = [ml_outputs]

    rows_out: list[BatchRowResult] = []
    high_cnt = med_cnt = low_cnt = 0
    prob_sum = 0.0

    for (idx, title, company, _), ml_res in zip(meta_rows, ml_outputs):
        risk = str(ml_res["risk_category"])
        prob = float(ml_res["fraud_probability"])
        prob_sum += prob
        if risk == "High Risk":
            high_cnt += 1
        elif risk == "Medium Risk":
            med_cnt += 1
        else:
            low_cnt += 1

        flags = list(ml_res.get("input_signals") or [])
        if not flags:
            for ind in (ml_res.get("model_indicators") or [])[:3]:
                if ind.get("log_odds_contribution", 0) > 0:
                    flags.append(f"{ind['label']} = {ind['value']}")

        rows_out.append(
            BatchRowResult(
                row_index=idx,
                title=title,
                company=company,
                prediction=ml_res["prediction"],
                risk_category=risk,  # type: ignore[arg-type]
                fraud_probability=prob,
                top_red_flags=flags[:4],
            )
        )

    total = len(rows_out)
    return BatchAnalysisResponse(
        mode=mode,
        total_rows=total,
        high_risk_count=high_cnt,
        medium_risk_count=med_cnt,
        low_risk_count=low_cnt,
        avg_fraud_probability=round(prob_sum / total, 4) if total else 0.0,
        processing_time_ms=int((time.perf_counter() - t_total) * 1000),
        ml_inference_ms=ml_ms,
        rows=rows_out,
    )
