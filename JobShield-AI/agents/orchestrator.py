"""Orchestrator: coordinates Router -> Reader -> Analyst -> ML Engine (predict_job) & Drift Agent."""

from __future__ import annotations

import time
from typing import Any, Optional

from agents.analyst_agent import AnalystAgent
from agents.drift_agent import DriftAgent
from agents.forensic_agent import ForensicAgent
from agents.link_reader_agent import LinkReaderAgent, _classify_emails, _root_domain
from agents.pdf_reader_agent import PDFReaderAgent
from agents.router_agent import RouterAgent
from agents.schemas import (
    AgentStepTrace,
    AnalysisResponse,
    FollowUpResponse,
    ForensicAnalysisResponse,
    LinkExtractionResult,
    MLPredictionResult,
)
from ml.predict import predict_job


class JobShieldOrchestrator:
    """End-to-end multi-agent pipeline wrapping the untouched ml.predict.predict_job() engine."""

    def __init__(self):
        self.router = RouterAgent()
        self.link_reader = LinkReaderAgent()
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
        source_url = decision.normalized_url

        # 2. Reader Agent (URL or PDF or DOM text with URL metadata)
        if decision.input_type == "url" and decision.normalized_url:
            t1 = time.perf_counter()
            link_meta = await self.link_reader.read(decision.normalized_url)
            raw_text = link_meta.raw_text or raw_text or f"Job listing URL: {decision.normalized_url}"
            traces.append(
                AgentStepTrace(
                    agent="LinkReaderAgent",
                    status="fallback" if link_meta.source_method != "playwright" else "completed",
                    summary=f"Extracted via {link_meta.source_method} ({len(raw_text)} chars, domain={link_meta.domain})",
                    duration_ms=int((time.perf_counter() - t1) * 1000),
                    metadata={
                        "method": link_meta.source_method,
                        "emails_found": len(link_meta.emails),
                        "domain_age_months": link_meta.domain_age_months,
                    },
                )
            )
        elif decision.input_type == "text" and decision.normalized_url:
            from urllib.parse import urlparse
            import re

            dom = _root_domain(urlparse(decision.normalized_url).netloc)
            dom_emails = sorted(set(re.findall(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", raw_text)))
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
        t2 = time.perf_counter()
        features_model, extracted_title, extracted_company, provider = await self.analyst.analyze(
            raw_text,
            link_meta=link_meta,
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
