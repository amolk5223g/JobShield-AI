"""PDF Reader Agent: extracts text with pdfplumber/pypdf and falls back to Gemini OCR."""

from __future__ import annotations

import io
import os
from typing import Optional

from agents.schemas import PDFExtractionResult


class PDFReaderAgent:
    """Extracts readable text from uploaded job/offer PDFs."""

    def __init__(self, gemini_api_key: Optional[str] = None, gemini_model: Optional[str] = None):
        self.gemini_api_key = gemini_api_key or os.getenv("GEMINI_API_KEY")
        self.gemini_model = gemini_model or os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite")

    def _extract_with_pdfplumber(self, pdf_bytes: bytes) -> tuple[str, int]:
        import pdfplumber

        chunks: list[str] = []
        with pdfplumber.open(io.BytesIO(pdf_bytes)) as pdf:
            pages = len(pdf.pages)
            for idx, page in enumerate(pdf.pages, start=1):
                txt = (page.extract_text() or "").strip()
                if txt:
                    chunks.append(f"[Page {idx}]\n{txt}")
        return "\n\n".join(chunks).strip(), pages

    def _extract_with_pypdf(self, pdf_bytes: bytes) -> tuple[str, int]:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(pdf_bytes))
        chunks: list[str] = []
        for idx, page in enumerate(reader.pages, start=1):
            txt = (page.extract_text() or "").strip()
            if txt:
                chunks.append(f"[Page {idx}]\n{txt}")
        return "\n\n".join(chunks).strip(), len(reader.pages)

    def _extract_with_gemini_ocr(self, pdf_bytes: bytes) -> str:
        if not self.gemini_api_key:
            return ""
        from google import genai
        from google.genai import types

        client = genai.Client(
            api_key=self.gemini_api_key,
            http_options=types.HttpOptions(timeout=12000),
        )
        candidates = [
            self.gemini_model,
            "gemini-3.1-flash-lite",
        ]
        seen = []
        for m in candidates:
            if m and m not in seen:
                seen.append(m)

        prompt = (
            "Transcribe all visible text from this internship/job posting or offer letter PDF accurately. "
            "Preserve recruiter contact emails, URLs, stipend/salary figures, and any fee or payment instructions."
        )
        for model_name in seen:
            try:
                resp = client.models.generate_content(
                    model=model_name,
                    contents=[
                        types.Part.from_bytes(data=pdf_bytes, mime_type="application/pdf"),
                        prompt,
                    ],
                )
                txt = (resp.text or "").strip()
                if txt:
                    return txt
            except Exception:
                continue
        return ""

    async def read(self, pdf_bytes: bytes, filename: str = "document.pdf") -> PDFExtractionResult:
        if not pdf_bytes:
            raise ValueError("Uploaded PDF is empty.")

        warnings: list[str] = []
        text = ""
        page_count = 0
        method = "pdfplumber"

        try:
            text, page_count = self._extract_with_pdfplumber(pdf_bytes)
        except Exception as exc:
            warnings.append(f"pdfplumber fallback triggered: {type(exc).__name__}")

        if len(text) < 80:
            try:
                pypdf_text, pypdf_pages = self._extract_with_pypdf(pdf_bytes)
                page_count = page_count or pypdf_pages
                if len(pypdf_text) > len(text):
                    text = pypdf_text
                    method = "pypdf"
            except Exception as exc:
                warnings.append(f"pypdf fallback triggered: {type(exc).__name__}")

        ocr_used = False
        if len(text) < 80:
            ocr_text = self._extract_with_gemini_ocr(pdf_bytes)
            if ocr_text:
                text = ocr_text
                method = "gemini_multimodal_ocr"
                ocr_used = True
            else:
                warnings.append("PDF appears image-based and OCR returned sparse text.")

        if not text:
            raise ValueError(
                "Could not extract readable text from the uploaded PDF (even after OCR fallback)."
            )

        return PDFExtractionResult(
            filename=filename,
            page_count=page_count,
            raw_text=text,
            extraction_method=method,
            ocr_used=ocr_used,
            warnings=warnings,
        )
