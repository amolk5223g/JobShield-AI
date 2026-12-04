"""FastAPI backend for JobShield AI — Multi-Agent Fraud & Free-to-Paid Detection Platform."""

from __future__ import annotations

import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, StreamingResponse

# Load .env before importing agents/database so env vars are populated
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

from agents.batch_scanner import SAMPLE_BATCH_CSV, run_batch_scan
from agents.orchestrator import JobShieldOrchestrator
from agents.schemas import (
    AgentStepTrace,
    AnalysisResponse,
    AnalyzeRequest,
    BatchAnalysisResponse,
    ExtractedPostingFeatures,
    FollowUpRequest,
    FollowUpResponse,
    ForensicAnalysisResponse,
    MLPredictionResult,
    ReportRequest,
)
from api.database import DatabaseManager
from ml.predict import JobShieldPredictor, predict_job

db = DatabaseManager()
orchestrator = JobShieldOrchestrator()
_MODEL_META: dict[str, Any] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    # Warm up the untouched XGBoost ML engine once at startup
    predictor = JobShieldPredictor()
    _MODEL_META["version"] = predictor.version
    _MODEL_META["threshold"] = predictor.threshold
    _MODEL_META["model_name"] = predictor.meta.get("model_name", "XGBoost")
    # Also prime predict_job singleton
    predict_job({"work_mode": "Remote"}, with_explanations=False)
    yield


app = FastAPI(
    title="JobShield AI API",
    version="1.0.0",
    description="Multi-agent internship fraud & Free-to-Paid bait-and-switch detection API wrapping XGBoost ML.",
    lifespan=lifespan,
)

cors_origins = [
    o.strip()
    for o in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins or ["*"],
    allow_origin_regex=os.getenv(
        "CORS_ORIGIN_REGEX",
        r"^(chrome-extension://.*|https://.*\.vercel\.app|https://.*\.netlify\.app|https://.*\.onrender\.com|https?://(localhost|127\.0\.0\.1)(:\d+)?)$",
    ),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "ml_engine": _MODEL_META,
        "database": db.backend_info(),
        "providers": {
            "gemini_configured": bool(os.getenv("GEMINI_API_KEY")),
            "groq_configured": bool(os.getenv("GROQ_API_KEY")),
            "tavily_configured": bool(os.getenv("TAVILY_API_KEY")),
        },
    }


def _persist_baseline(resp: AnalysisResponse, raw_text: str) -> None:
    listing_id, snapshot_id = db.save_listing(
        title=resp.title,
        company_name=resp.company_name,
        source_type=resp.source_type,
        source_url=resp.source_url,
        raw_text=raw_text,
        extracted_features=resp.extracted_features,
        ml_result=resp.ml_result.model_dump(),
        agent_trace=[t.model_dump() for t in resp.agent_trace],
    )
    resp.listing_id = listing_id
    resp.snapshot_id = snapshot_id


@app.post("/api/analyze", response_model=AnalysisResponse)
async def analyze_posting(req: AnalyzeRequest):
    effective_mode = req.input_type if (req.input_type and req.mode == "auto") else req.mode
    try:
        resp, raw_text = await orchestrator.analyze_submission(
            url=req.url,
            text=req.text,
            mode=effective_mode,
            title_hint=req.title,
            company_hint=req.company_name,
            overrides=req.overrides,
            deep_form_walk=req.deep_form_walk,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}") from exc

    if req.save_baseline:
        _persist_baseline(resp, raw_text)

    return resp


@app.post("/api/analyze/stream")
async def analyze_posting_stream(req: AnalyzeRequest):
    """Stream real Form-Walker progress events followed by the final AnalysisResponse as NDJSON."""
    effective_mode = req.input_type if (req.input_type and req.mode == "auto") else req.mode
    queue: asyncio.Queue[Optional[str]] = asyncio.Queue()

    async def _on_progress(stage: str, step: int) -> None:
        await queue.put(json.dumps({"type": "progress", "stage": stage, "step": step}) + "\n")

    async def _worker() -> None:
        try:
            resp, raw_text = await orchestrator.analyze_submission(
                url=req.url,
                text=req.text,
                mode=effective_mode,
                title_hint=req.title,
                company_hint=req.company_name,
                overrides=req.overrides,
                deep_form_walk=req.deep_form_walk,
                on_progress=_on_progress,
            )
            if req.save_baseline:
                _persist_baseline(resp, raw_text)
            await queue.put(
                json.dumps({"type": "result", "data": resp.model_dump(mode="json")}) + "\n"
            )
        except ValueError as exc:
            await queue.put(json.dumps({"type": "error", "detail": str(exc)}) + "\n")
        except Exception as exc:
            await queue.put(json.dumps({"type": "error", "detail": f"Analysis failed: {exc}"}) + "\n")
        finally:
            await queue.put(None)

    async def _gen():
        task = asyncio.create_task(_worker())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield item
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(_gen(), media_type="application/x-ndjson")


@app.post("/api/analyze/pdf", response_model=AnalysisResponse)
async def analyze_pdf(
    file: UploadFile = File(...),
    title: Optional[str] = Form(default=None),
    company_name: Optional[str] = Form(default=None),
    save_baseline: bool = Form(default=True),
):
    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=422, detail="Please upload a valid .pdf file.")
    pdf_bytes = await file.read()
    if len(pdf_bytes) > 15 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="PDF exceeds 15 MB limit.")

    try:
        resp, raw_text = await orchestrator.analyze_submission(
            pdf_bytes=pdf_bytes,
            pdf_filename=file.filename,
            title_hint=title or Path(file.filename).stem,
            company_hint=company_name,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"PDF analysis failed: {exc}") from exc

    if save_baseline:
        listing_id, snapshot_id = db.save_listing(
            title=resp.title,
            company_name=resp.company_name,
            source_type="pdf",
            source_url=None,
            raw_text=raw_text,
            extracted_features=resp.extracted_features,
            ml_result=resp.ml_result.model_dump(),
            agent_trace=[t.model_dump() for t in resp.agent_trace],
        )
        resp.listing_id = listing_id
        resp.snapshot_id = snapshot_id

    return resp


@app.post("/api/analyze/structured", response_model=AnalysisResponse)
def analyze_structured(
    posting: dict[str, Any],
    title: Optional[str] = None,
    company_name: Optional[str] = None,
    save_baseline: bool = True,
):
    try:
        validated = ExtractedPostingFeatures(**posting)
        payload = validated.to_ml_dict()
        raw_ml = predict_job(payload)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    ml_res = MLPredictionResult(**raw_ml)
    resolved_title = title or str(payload.get("internship_title") or "Structured Posting")
    trace = [
        AgentStepTrace(
            agent="JobShieldMLEngine",
            status="completed",
            summary=f"Direct structured ML prediction: {ml_res.prediction} ({ml_res.fraud_probability:.1%})",
        )
    ]
    resp = AnalysisResponse(
        title=resolved_title,
        company_name=company_name,
        source_type="structured",
        extracted_features=payload,
        ml_result=ml_res,
        agent_trace=trace,
        extraction_provider="structured_direct",
    )
    if save_baseline:
        listing_id, snapshot_id = db.save_listing(
            title=resolved_title,
            company_name=company_name,
            source_type="structured",
            source_url=None,
            raw_text="",
            extracted_features=payload,
            ml_result=ml_res.model_dump(),
            agent_trace=[t.model_dump() for t in trace],
        )
        resp.listing_id = listing_id
        resp.snapshot_id = snapshot_id
    return resp


@app.post("/api/follow-up", response_model=FollowUpResponse)
@app.post("/api/followup", response_model=FollowUpResponse)
async def track_follow_up(req: FollowUpRequest):
    listing = db.get_listing(req.listing_id)
    if not listing:
        raise HTTPException(status_code=404, detail=f"Listing {req.listing_id} not found.")

    snapshots = listing.get("snapshots") or []
    baseline_snap = next((s for s in snapshots if s.get("snapshot_type") == "baseline"), None)
    baseline_features = (baseline_snap or listing).get("extracted_features") or {}
    baseline_ml = (baseline_snap or listing).get("ml_result") or {}
    baseline_text = (baseline_snap or listing).get("raw_text") or ""
    baseline_snap_id = baseline_snap.get("id") if baseline_snap else None

    resp = await orchestrator.analyze_follow_up(
        listing_id=req.listing_id,
        baseline_text=baseline_text,
        baseline_features=baseline_features,
        baseline_ml=baseline_ml,
        follow_up_text=req.follow_up_text,
        channel=req.channel,
    )

    follow_up_id = db.save_follow_up(
        listing_id=req.listing_id,
        baseline_snapshot_id=baseline_snap_id,
        channel=req.channel,
        follow_up_text=req.follow_up_text,
        followup_features=resp.followup_features,
        followup_ml=resp.followup_ml_result.model_dump(),
        drift_report=resp.drift_report.model_dump(),
    )
    resp.follow_up_id = follow_up_id
    return resp


@app.get("/api/listings")
def get_listings(limit: int = 30):
    return {"items": db.list_listings(limit=min(max(limit, 1), 100))}


@app.get("/api/listings/{listing_id}")
def get_listing_detail(listing_id: str):
    item = db.get_listing(listing_id)
    if not item:
        raise HTTPException(status_code=404, detail="Listing not found.")
    return item


@app.delete("/api/listings/{listing_id}")
def delete_listing(listing_id: str):
    if not db.delete_listing(listing_id):
        raise HTTPException(status_code=404, detail="Listing not found.")
    return {"deleted": True, "id": listing_id}


@app.post("/api/reports")
def create_report(req: ReportRequest):
    listing = db.get_listing(req.listing_id)
    if not listing:
        raise HTTPException(status_code=404, detail="Listing not found.")
    report_id = db.save_report(
        listing_id=req.listing_id,
        report_type=req.report_type,
        reporter_note=req.reporter_note,
        evidence=req.evidence,
    )
    return {"id": report_id, "listing_id": req.listing_id, "status": "recorded"}


_FORENSIC_MIME_MAP = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".pdf": "application/pdf",
}


@app.post("/api/analyze-forensic", response_model=ForensicAnalysisResponse)
async def analyze_forensic(
    file: UploadFile = File(...),
    listing_id: Optional[str] = Form(default=None),
    save_baseline: bool = Form(default=True),
):
    if not file.filename:
        raise HTTPException(status_code=422, detail="Missing uploaded filename.")
    ext = Path(file.filename).suffix.lower()
    if ext not in _FORENSIC_MIME_MAP:
        raise HTTPException(
            status_code=422,
            detail="Unsupported file format. Accepted: .png, .jpg, .jpeg, .webp, .pdf",
        )
    file_bytes = await file.read()
    if not file_bytes:
        raise HTTPException(status_code=422, detail="Uploaded file is empty.")
    if len(file_bytes) > 15 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds 15 MB limit.")

    mime_type = _FORENSIC_MIME_MAP[ext]
    baseline_features = None
    baseline_ml = None
    baseline_snap_id = None

    if listing_id:
        listing = db.get_listing(listing_id)
        if not listing:
            raise HTTPException(status_code=404, detail=f"Listing {listing_id} not found.")
        snapshots = listing.get("snapshots") or []
        baseline_snap = next((s for s in snapshots if s.get("snapshot_type") == "baseline"), None)
        baseline_features = (baseline_snap or listing).get("extracted_features") or {}
        baseline_ml = (baseline_snap or listing).get("ml_result") or {}
        baseline_snap_id = baseline_snap.get("id") if baseline_snap else None

    try:
        resp = await orchestrator.analyze_forensic(
            file_bytes=file_bytes,
            filename=file.filename,
            mime_type=mime_type,
            listing_id=listing_id,
            baseline_features=baseline_features,
            baseline_ml=baseline_ml,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Forensic analysis failed: {exc}") from exc

    if listing_id and resp.drift_report is not None:
        db.save_follow_up(
            listing_id=listing_id,
            baseline_snapshot_id=baseline_snap_id,
            channel="forensic_document",
            follow_up_text=resp.forensic_report.extracted_text or file.filename,
            followup_features=resp.extracted_features,
            followup_ml=resp.ml_result.model_dump(),
            drift_report=resp.drift_report.model_dump(),
        )
    elif save_baseline and not listing_id:
        new_lid, new_sid = db.save_listing(
            title=resp.title,
            company_name=resp.company_name,
            source_type="pdf" if mime_type == "application/pdf" else "text",
            source_url=None,
            raw_text=resp.forensic_report.extracted_text,
            extracted_features=resp.extracted_features,
            ml_result=resp.ml_result.model_dump(),
            agent_trace=[t.model_dump() for t in resp.agent_trace],
        )
        resp.listing_id = new_lid
        resp.snapshot_id = new_sid

    return resp


@app.post("/api/analyze-batch", response_model=BatchAnalysisResponse)
async def analyze_batch(
    file: UploadFile = File(...),
    use_llm: bool = Form(default=False),
):
    if not file.filename:
        raise HTTPException(status_code=422, detail="Missing uploaded filename.")
    ext = Path(file.filename).suffix.lower()
    if ext not in (".csv", ".xlsx", ".xls"):
        raise HTTPException(status_code=422, detail="Please upload a .csv or .xlsx file.")
    file_bytes = await file.read()
    if not file_bytes:
        raise HTTPException(status_code=422, detail="Uploaded spreadsheet is empty.")
    if len(file_bytes) > 15 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Spreadsheet exceeds 15 MB limit.")

    try:
        return await run_batch_scan(
            file_bytes=file_bytes,
            filename=file.filename,
            use_llm=use_llm,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Batch analysis failed: {exc}") from exc


@app.get("/api/templates/batch-sample.csv")
def download_batch_sample():
    return Response(
        content=SAMPLE_BATCH_CSV,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="jobshield_batch_sample.csv"'},
    )
