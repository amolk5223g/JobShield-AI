"""Orchestrator: coordinates Router -> Reader -> Analyst -> ML Engine (predict_job) & Drift Agent."""

from __future__ import annotations

import re
import time
from typing import Any, Optional
from urllib.parse import urlparse

from agents.analyst_agent import AnalystAgent
from agents.drift_agent import DriftAgent
from agents.forensic_agent import ForensicAgent
from agents.form_walker_agent import FormWalkerAgent
from agents.link_reader_agent import LinkReaderAgent, _classify_emails, _root_domain
from agents.pdf_reader_agent import PDFReaderAgent
from agents.router_agent import RouterAgent
from agents.schemas import (
    AgentStepTrace,
    AnalysisResponse,
    FollowUpResponse,
    ForensicAnalysisResponse,
    FormWalkResult,
    LinkExtractionResult,
    MLPredictionResult,
)
from agents.url_security import is_ats_url
from ml.predict import predict_job

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")


class JobShieldOrchestrator:
    """End-to-end multi-agent pipeline wrapping the untouched ml.predict.predict_job() engine."""

    def __init__(self):
        self.router = RouterAgent()
        self.link_reader = LinkReaderAgent()
        self.form_walker = FormWalkerAgent()
        self.pdf_reader = PDFReaderAgent()
        self.analyst = AnalystAgent()
        self.drift = DriftAgent(analyst=self.analyst)
        self.forensic = ForensicAgent()

    async def analyze_submission(
        self,
        *,
        url: Optional[str] = None,
        text: Optional[str] = None,
        pdf_bytes: Optional[bytes] = None,
        pdf_filename: Optional[str] = None,
        mode: Optional[str] = "auto",
        title_hint: Optional[str] = None,
        company_hint: Optional[str] = None,
        overrides: Optional[dict[str, Any]] = None,
        deep_form_walk: bool = True,
        on_progress: Optional[Any] = None,
    ) -> tuple[AnalysisResponse, str]:
        """Runs the full ingestion -> feature extraction -> XGBoost prediction flow.
        Returns (AnalysisResponse, full_raw_text).
        """
        traces: list[AgentStepTrace] = []

        # 1. Router Agent
        t0 = time.perf_counter()
        decision = self.router.route(
            url=url,
            text=text,
            has_pdf=bool(pdf_bytes),
            mode=mode,
        )
        traces.append(
            AgentStepTrace(
                agent="RouterAgent",
                status="completed",
                summary=decision.reason,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                metadata={"input_type": decision.input_type},
            )
        )

        raw_text = (text or "").strip()
        link_meta: Optional[LinkExtractionResult] = None
        form_walk_res: Optional[FormWalkResult] = None
        source_url = decision.normalized_url

        # 2. Reader Agent (URL or PDF or DOM text with URL metadata)
        if decision.input_type == "url" and decision.normalized_url:
            if on_progress is not None:
                try:
                    res_prog = on_progress("Connecting to application website", 0)
                    import asyncio as _asyncio

                    if _asyncio.iscoroutine(res_prog):
                        await res_prog
                except Exception:
                    pass
            t1 = time.perf_counter()
            link_meta = await self.link_reader.read(decision.normalized_url)
            raw_text = link_meta.raw_text or raw_text or f"Job listing URL: {decision.normalized_url}"
            lr_status = (
                "error"
                if link_meta.source_method == "blocked"
                else ("fallback" if link_meta.source_method != "playwright" else "completed")
            )
            traces.append(
                AgentStepTrace(
                    agent="LinkReaderAgent",
                    status=lr_status,
                    summary=f"Extracted via {link_meta.source_method} ({len(raw_text)} chars, domain={link_meta.domain})",
                    duration_ms=int((time.perf_counter() - t1) * 1000),
                    metadata={
                        "method": link_meta.source_method,
                        "emails_found": len(link_meta.emails),
                        "domain_age_months": link_meta.domain_age_months,
                    },
                )
            )

            # 2b. Domain verification (ATS vs non-ATS) & Form-Walker Investigation
            t_fw = time.perf_counter()
            is_ats, _ = is_ats_url(decision.normalized_url)
            if is_ats or deep_form_walk or link_meta.source_method == "blocked":
                form_walk_res, form_walk_text = await self.form_walker.investigate(
                    decision.normalized_url,
                    on_progress=on_progress,
                )
                if form_walk_text:
                    # Aggregate extracted evidence across all inspected steps without duplicating identical landing text
                    if link_meta.raw_text and len(link_meta.raw_text) >= 40:
                        if form_walk_text not in link_meta.raw_text:
                            raw_text = f"{link_meta.raw_text[:7000]}\n\n{form_walk_text}".strip()[:15000]
                    else:
                        raw_text = form_walk_text[:15000]

                    new_emails = sorted(set(link_meta.emails + _EMAIL_RE.findall(form_walk_text)))
                    if new_emails != link_meta.emails:
                        link_meta.emails = new_emails[:10]
                        rec_type, susp = _classify_emails(link_meta.emails, link_meta.domain or "")
                        link_meta.recruiter_email_type = rec_type
                        link_meta.suspicious_email_domain = susp
                    if form_walk_res.steps_visited > 0 and form_walk_res.status != "blocked":
                        link_meta.website_available = 1
                        if not link_meta.title and form_walk_res.form_walk_trace:
                            link_meta.title = form_walk_res.form_walk_trace[0].page_title

                if form_walk_res.ats_protected:
                    fw_status = "skipped"
                    fw_summary = f"ATS read-only protection active ({form_walk_res.ats_domain}); form automation disabled."
                elif form_walk_res.status == "blocked":
                    fw_status = "error"
                    fw_summary = f"Blocked: {form_walk_res.status_reason}"
                elif form_walk_res.status in ("unsupported", "incomplete"):
                    fw_status = "fallback"
                    fw_summary = f"Status={form_walk_res.status} after {form_walk_res.steps_visited} step(s): {form_walk_res.status_reason or ''}".strip()
                elif form_walk_res.status == "error":
                    fw_status = "error"
                    fw_summary = form_walk_res.status_reason or "Form-Walker error"
                else:
                    fw_status = "completed"
                    fw_summary = (
                        f"Inspected {form_walk_res.steps_visited} step(s); "
                        f"hidden_fee={form_walk_res.hidden_fee_found}, "
                        f"sensitive_data={form_walk_res.sensitive_data_requested}"
                    )
                traces.append(
                    AgentStepTrace(
                        agent="FormWalkerAgent",
                        status=fw_status,  # type: ignore[arg-type]
                        summary=fw_summary[:240],
                        duration_ms=int((time.perf_counter() - t_fw) * 1000),
                        metadata={
                            "status": form_walk_res.status,
                            "steps_visited": form_walk_res.steps_visited,
                            "ats_protected": form_walk_res.ats_protected,
                            "hidden_fee_found": form_walk_res.hidden_fee_found,
                            "sensitive_data_requested": form_walk_res.sensitive_data_requested,
                            "form_walk_snapshot": form_walk_res.model_dump(
                                exclude={"screenshot_base64", "screenshot_mime_type"}
                            ),
                        },
                    )
                )
            else:
                form_walk_res = FormWalkResult(
                    enabled=False,
                    completed=True,
                    status="disabled",
                    status_reason="Deep Form-Walk Check disabled; standard URL inspection applied.",
                )
                traces.append(
                    AgentStepTrace(
                        agent="FormWalkerAgent",
                        status="skipped",
                        summary="Deep Form-Walk Check disabled by user.",
                        duration_ms=0,
                    )
                )
        elif decision.input_type == "text" and decision.normalized_url:
            dom = _root_domain(urlparse(decision.normalized_url).netloc)
            dom_emails = sorted(set(_EMAIL_RE.findall(raw_text)))
            rec_type, susp = _classify_emails(dom_emails, dom)
            tl = raw_text.lower()
            link_meta = LinkExtractionResult(
                url=decision.normalized_url,
                domain=dom or None,
                title=title_hint,
                raw_text=raw_text,
                emails=dom_emails[:10],
                recruiter_email_type=rec_type,
                suspicious_email_domain=susp,
                website_available=1,
                linkedin_presence=1 if ("linkedin.com" in dom or "linkedin.com" in tl) else 0,
                social_media_presence=1 if ("linkedin.com" in dom or "linkedin.com" in tl) else 0,
                source_method="chrome_dom",
            )
        elif decision.input_type == "pdf" and pdf_bytes is not None:
            t1 = time.perf_counter()
            pdf_res = await self.pdf_reader.read(pdf_bytes, filename=pdf_filename or "posting.pdf")
            raw_text = pdf_res.raw_text or raw_text
            traces.append(
                AgentStepTrace(
                    agent="PDFReaderAgent",
                    status="fallback" if pdf_res.ocr_used else "completed",
                    summary=f"Read {pdf_res.page_count} page(s) via {pdf_res.extraction_method} ({len(raw_text)} chars)",
                    duration_ms=int((time.perf_counter() - t1) * 1000),
                    metadata={"ocr_used": pdf_res.ocr_used, "pages": pdf_res.page_count},
                )
            )

        # 3. Analyst Agent -> 28 raw fields
        if on_progress is not None:
            try:
                res_prog = on_progress(
                    "Generating final risk assessment",
                    form_walk_res.steps_visited if form_walk_res else 0,
                )
                import asyncio as _asyncio

                if _asyncio.iscoroutine(res_prog):
                    await res_prog
            except Exception:
                pass
        t2 = time.perf_counter()
        features_model, extracted_title, extracted_company, provider = await self.analyst.analyze(
            raw_text,
            link_meta=link_meta,
            form_walk_result=form_walk_res,
            title_hint=title_hint,
            company_hint=company_hint,
            overrides=overrides,
        )
        ml_payload = features_model.to_ml_dict()
        traces.append(
            AgentStepTrace(
                agent="AnalystAgent",
                status="completed" if provider != "deterministic" else "fallback",
                summary=f"Mapped {len(ml_payload)}/28 structured ML features (extractor={provider})",
                duration_ms=int((time.perf_counter() - t2) * 1000),
                metadata={"provider": provider, "feature_count": len(ml_payload)},
            )
        )

        # 4. Pre-trained XGBoost ML Engine (untouched ml/predict.py)
        t3 = time.perf_counter()
        raw_ml = predict_job(ml_payload)
        ml_result = MLPredictionResult(**raw_ml)
        if form_walk_res and form_walk_res.status in ("blocked", "unsupported", "incomplete", "error"):
            ml_result.warnings.append(
                f"Form investigation status is '{form_walk_res.status}': "
                f"{form_walk_res.status_reason or 'Application steps could not be fully verified.'} "
                "Do not assume this website is safe."
            )
        traces.append(
            AgentStepTrace(
                agent="JobShieldMLEngine",
                status="completed",
                summary=f"XGBoost v{ml_result.model_version}: {ml_result.prediction} ({ml_result.fraud_probability:.1%}, {ml_result.risk_category})",
                duration_ms=int((time.perf_counter() - t3) * 1000),
                metadata={"fraud_probability": ml_result.fraud_probability, "threshold": ml_result.threshold},
            )
        )

        resp = AnalysisResponse(
            title=extracted_title,
            company_name=extracted_company,
            source_type=decision.input_type,
            source_url=source_url,
            raw_text_preview=raw_text[:600],
            extracted_features=ml_payload,
            ml_result=ml_result,
            form_walk=form_walk_res,
            agent_trace=traces,
            extraction_provider=provider,
        )
        return resp, raw_text

    async def analyze_follow_up(
        self,
        *,
        listing_id: str,
        baseline_text: str,
        baseline_features: dict[str, Any],
        baseline_ml: dict[str, Any],
        follow_up_text: str,
        channel: str = "whatsapp",
    ) -> FollowUpResponse:
        traces: list[AgentStepTrace] = []

        t0 = time.perf_counter()
        followup_feats, _ = await self.drift.evaluate_drift(
            listing_id=listing_id,
            baseline_text=baseline_text,
            baseline_features=baseline_features,
            baseline_ml=baseline_ml,
            follow_up_text=follow_up_text,
            channel=channel,
        )
        followup_payload = followup_feats.to_ml_dict()
        traces.append(
            AgentStepTrace(
                agent="DriftAgent",
                status="completed",
                summary=f"Analyzed {channel} follow-up against baseline snapshot.",
                duration_ms=int((time.perf_counter() - t0) * 1000),
            )
        )

        t1 = time.perf_counter()
        raw_ml = predict_job(followup_payload)
        followup_ml = MLPredictionResult(**raw_ml)
        traces.append(
            AgentStepTrace(
                agent="JobShieldMLEngine",
                status="completed",
                summary=f"Re-scored posting: {followup_ml.prediction} ({followup_ml.fraud_probability:.1%})",
                duration_ms=int((time.perf_counter() - t1) * 1000),
            )
        )

        drift_report = self.drift.finalize_report(
            listing_id=listing_id,
            baseline_features=baseline_features,
            baseline_ml=baseline_ml,
            followup_features=followup_payload,
            followup_ml=raw_ml,
            follow_up_text=follow_up_text,
            channel=channel,
        )

        return FollowUpResponse(
            listing_id=listing_id,
            channel=channel,
            drift_report=drift_report,
            followup_features=followup_payload,
            followup_ml_result=followup_ml,
            agent_trace=traces,
        )

    async def analyze_forensic(
        self,
        *,
        file_bytes: bytes,
        filename: str,
        mime_type: str,
        listing_id: Optional[str] = None,
        baseline_features: Optional[dict[str, Any]] = None,
        baseline_ml: Optional[dict[str, Any]] = None,
    ) -> ForensicAnalysisResponse:
        traces: list[AgentStepTrace] = []

        t0 = time.perf_counter()
        features_model, report, title, company, provider = await self.forensic.inspect(
            file_bytes=file_bytes,
            filename=filename,
            mime_type=mime_type,
        )
        ml_payload = features_model.to_ml_dict()
        traces.append(
            AgentStepTrace(
                agent="ForensicAgent",
                status="completed" if provider != "deterministic" else "fallback",
                summary=f"Verdict={report.forensic_verdict} ({len(report.payment_trap_flags)} payment, {len(report.pii_harvesting_flags)} PII, {len(report.visual_anomalies)} visual flags)",
                duration_ms=int((time.perf_counter() - t0) * 1000),
                metadata={"provider": provider, "document_type": report.document_type},
            )
        )

        t1 = time.perf_counter()
        raw_ml = predict_job(ml_payload)
        ml_result = MLPredictionResult(**raw_ml)
        traces.append(
            AgentStepTrace(
                agent="JobShieldMLEngine",
                status="completed",
                summary=f"XGBoost v{ml_result.model_version}: {ml_result.prediction} ({ml_result.fraud_probability:.1%})",
                duration_ms=int((time.perf_counter() - t1) * 1000),
            )
        )

        drift_report = None
        if listing_id and baseline_features is not None and baseline_ml is not None:
            t2 = time.perf_counter()
            drift_report = self.drift.finalize_report(
                listing_id=listing_id,
                baseline_features=baseline_features,
                baseline_ml=baseline_ml,
                followup_features=ml_payload,
                followup_ml=raw_ml,
                follow_up_text=report.extracted_text or filename,
                channel="forensic_document",
            )
            traces.append(
                AgentStepTrace(
                    agent="DriftAgent",
                    status="completed",
                    summary=f"Compared document against baseline #{listing_id[:8]} -> {drift_report.drift_severity}",
                    duration_ms=int((time.perf_counter() - t2) * 1000),
                )
            )

        return ForensicAnalysisResponse(
            listing_id=listing_id,
            filename=filename,
            mime_type=mime_type,
            title=title,
            company_name=company,
            forensic_report=report,
            extracted_features=ml_payload,
            ml_result=ml_result,
            drift_report=drift_report,
            agent_trace=traces,
            extraction_provider=provider,
        )
