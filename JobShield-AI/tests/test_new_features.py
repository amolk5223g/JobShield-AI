"""Automated tests for Chrome Extension, Forensic Analyzer, and Batch CSV Scanner."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

from api.main import app

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _make_sample_png() -> bytes:
    img = Image.new("RGB", (700, 260), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((20, 20), "URGENT INTERNSHIP OFFER - GLOBALTECH FASTHIRE", fill=(0, 0, 0))
    draw.text((20, 60), "Pay refundable registration fee INR 2500 via UPI QR today.", fill=(0, 0, 0))
    draw.text((20, 100), "Send Aadhaar card, PAN card & bank details on WhatsApp.", fill=(0, 0, 0))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_sample_pdf() -> bytes:
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n"
        b"4 0 obj << /Length 184 >> stream\n"
        b"BT /F1 12 Tf 72 720 Td (Offer Letter: Pay INR 1999 registration fee via UPI and send Aadhaar PAN copy before onboarding.) Tj ET\n"
        b"endstream endobj\n"
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n"
        b"xref\n0 6\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n0000000241 00000 n \n0000000475 00000 n \n"
        b"trailer << /Size 6 /Root 1 0 R >>\nstartxref\n543\n%%EOF\n"
    )


def test_forensic_analyzer_image_and_pdf():
    png_bytes = _make_sample_png()
    pdf_bytes = _make_sample_pdf()

    with TestClient(app) as client:
        r_img = client.post(
            "/api/analyze-forensic",
            files={"file": ("whatsapp_qr.png", io.BytesIO(png_bytes), "image/png")},
            data={"save_baseline": "false"},
        )
        assert r_img.status_code == 200, r_img.text
        img_data = r_img.json()
        assert img_data["mime_type"] == "image/png"
        assert "forensic_report" in img_data
        assert 0.0 <= img_data["ml_result"]["fraud_probability"] <= 1.0

        r_pdf = client.post(
            "/api/analyze-forensic",
            files={"file": ("offer_letter.pdf", io.BytesIO(pdf_bytes), "application/pdf")},
            data={"save_baseline": "false"},
        )
        assert r_pdf.status_code == 200, r_pdf.text
        pdf_data = r_pdf.json()
        assert pdf_data["mime_type"] == "application/pdf"
        assert pdf_data["forensic_report"]["forensic_verdict"] == "High-Risk Fraud"
        assert pdf_data["forensic_report"]["payment_trap_flags"]
        assert pdf_data["forensic_report"]["pii_harvesting_flags"]
        assert pdf_data["ml_result"]["prediction"] == "Fraudulent"


def test_batch_csv_scanner_raw_and_structured():
    raw_csv = (
        "title,company,description,stipend,registration_fee,contact_email,apply_link,work_mode,employment_type\n"
        'Software Engineering Intern,Northstar Cloud,"6-month Python backend internship with code reviews. No fees.",45000,0,campus@northstarcloud.example,https://linkedin.com/company/northstar,Onsite,Internship\n'
        'Urgent Data Entry Intern,FastHire,"CONGRATULATIONS! Urgent limited seats! Pay INR 2500 registration fee via UPI within 2 hours. Send Aadhaar PAN.",60000,2500,fasthire.hr@gmail.com,,Remote,Internship\n'
    ).encode("utf-8")

    structured_csv = (
        "title,company,work_mode,employment_type,payment_required,registration_fee,stipend,trust_signal_score,recruiter_email_type\n"
        "Backend Intern,TrustedCorp,Onsite,Internship,0,0,40000,92,Corporate\n"
        "Scam Intern,ShadyCo,Remote,Internship,1,3000,50000,10,Free\n"
    ).encode("utf-8")

    with TestClient(app) as client:
        tpl = client.get("/api/templates/batch-sample.csv")
        assert tpl.status_code == 200
        assert "title,company,description" in tpl.text

        r_raw = client.post(
            "/api/analyze-batch",
            files={"file": ("drive.csv", io.BytesIO(raw_csv), "text/csv")},
            data={"use_llm": "false"},
        )
        assert r_raw.status_code == 200, r_raw.text
        raw_out = r_raw.json()
        assert raw_out["mode"] == "raw_posting"
        assert raw_out["total_rows"] == 2
        assert raw_out["rows"][1]["fraud_probability"] > raw_out["rows"][0]["fraud_probability"]

        r_struct = client.post(
            "/api/analyze-batch",
            files={"file": ("structured.csv", io.BytesIO(structured_csv), "text/csv")},
            data={"use_llm": "false"},
        )
        assert r_struct.status_code == 200, r_struct.text
        st_out = r_struct.json()
        assert st_out["mode"] == "structured"
        assert st_out["total_rows"] == 2
        assert st_out["high_risk_count"] >= 1
        assert st_out["low_risk_count"] >= 1


def test_chrome_extension_cors_and_manifest():
    ext_dir = PROJECT_ROOT / "chrome-extension"
    manifest_path = ext_dir / "manifest.json"
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert manifest["manifest_version"] == 3
    for perm in ("activeTab", "scripting", "sidePanel", "storage"):
        assert perm in manifest["permissions"]
    assert manifest["background"]["service_worker"] == "background.js"
    assert manifest["side_panel"]["default_path"] == "sidepanel.html"

    for js_file in ("background.js", "content.js", "sidepanel.js"):
        target = ext_dir / js_file
        assert target.exists()
        proc = subprocess.run(["node", "--check", str(target)], capture_output=True, text=True)
        assert proc.returncode == 0, f"JS syntax error in {js_file}: {proc.stderr}"

    with TestClient(app) as client:
        preflight = client.options(
            "/api/analyze",
            headers={
                "Origin": "chrome-extension://abcdefghijklmnop",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == "chrome-extension://abcdefghijklmnop"

        ext_scan = client.post(
            "/api/analyze",
            json={
                "input_type": "text",
                "url": "https://www.linkedin.com/jobs/view/123456/",
                "title": "Software Intern",
                "text": "Software Engineering Intern at Verified Corp. Monthly stipend INR 35,000. No fees.",
                "save_baseline": False,
            },
        )
        assert ext_scan.status_code == 200, ext_scan.text
        assert ext_scan.json()["source_type"] == "text"
        assert ext_scan.json()["source_url"] == "https://www.linkedin.com/jobs/view/123456/"
