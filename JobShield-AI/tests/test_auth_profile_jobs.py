"""Tests for User Authentication (Email/Password), Per-User History Isolation,
User Profile, Stored Resume DB Persistence, and Tavily+LLM Job Recommendations."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import api.main as main_mod
from api.database import DatabaseManager
from api.main import app


def _make_resume_pdf() -> bytes:
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n"
        b"4 0 obj << /Length 214 >> stream\n"
        b"BT /F1 12 Tf 72 720 Td (Amol Test Resume - B.Tech Computer Science Student. Skills: Python, FastAPI, React, TypeScript, SQL, XGBoost, Docker. Seeking Backend Developer Intern or Machine Learning Intern roles in Bengaluru.) Tj ET\n"
        b"endstream endobj\n"
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n"
        b"xref\n0 6\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n0000000241 00000 n \n0000000505 00000 n \n"
        b"trailer << /Size 6 /Root 1 0 R >>\nstartxref\n573\n%%EOF\n"
    )


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch):
    """Use an isolated local SQLite DB so tests never pollute production Supabase."""
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setenv("LOCAL_SQLITE_PATH", str(tmp_path / "test_jobshield.db"))
    test_db = DatabaseManager()
    test_db.init_db()
    monkeypatch.setattr(main_mod, "db", test_db)
    app.state.db = test_db
    yield test_db


def test_auth_register_login_profile_and_password_change(isolated_db):
    with TestClient(app) as client:
        # Unauthenticated protected calls return 401
        assert client.get("/api/auth/me").status_code == 401
        assert client.get("/api/resume").status_code == 401

        # Register user
        reg = client.post(
            "/api/auth/register",
            json={
                "full_name": "Alice Developer",
                "email": "alice@example.com",
                "password": "Password123!",
            },
        )
        assert reg.status_code == 200, reg.text
        reg_data = reg.json()
        assert reg_data["access_token"]
        assert reg_data["user"]["email"] == "alice@example.com"
        assert "password_hash" not in reg_data["user"]

        # Duplicate registration fails with 409
        dup = client.post(
            "/api/auth/register",
            json={
                "full_name": "Alice Two",
                "email": "ALICE@example.com",
                "password": "Password123!",
            },
        )
        assert dup.status_code == 409

        # Wrong password fails with 401
        bad_login = client.post(
            "/api/auth/login",
            json={"email": "alice@example.com", "password": "WrongPassword"},
        )
        assert bad_login.status_code == 401

        # Valid login returns token
        login = client.post(
            "/api/auth/login",
            json={"email": "alice@example.com", "password": "Password123!"},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # /api/auth/me & profile update
        me = client.get("/api/auth/me", headers=headers)
        assert me.status_code == 200
        assert me.json()["user"]["full_name"] == "Alice Developer"
        assert me.json()["stats"]["total_scans"] == 0

        upd = client.put(
            "/api/profile",
            headers=headers,
            json={
                "headline": "Backend & AI Engineer",
                "location": "Bengaluru",
                "target_roles": ["Backend Developer", "ML Engineer"],
                "skills": ["Python", "FastAPI", "XGBoost"],
            },
        )
        assert upd.status_code == 200
        assert upd.json()["user"]["headline"] == "Backend & AI Engineer"
        assert upd.json()["user"]["location"] == "Bengaluru"
        assert "Python" in upd.json()["user"]["skills"]

        # Change password and login with new password
        cp = client.post(
            "/api/auth/change-password",
            headers=headers,
            json={"current_password": "Password123!", "new_password": "NewPassword456!"},
        )
        assert cp.status_code == 200
        login2 = client.post(
            "/api/auth/login",
            json={"email": "alice@example.com", "password": "NewPassword456!"},
        )
        assert login2.status_code == 200


def test_per_user_separate_history_isolation(isolated_db, monkeypatch):
    # Make Analyst deterministic for speed
    monkeypatch.setattr(main_mod.orchestrator.analyst, "gemini_api_key", "")
    monkeypatch.setattr(main_mod.orchestrator.analyst, "groq_api_key", "")

    with TestClient(app) as client:
        tok_a = client.post(
            "/api/auth/register",
            json={"full_name": "User A", "email": "usera@example.com", "password": "secret123"},
        ).json()["access_token"]
        tok_b = client.post(
            "/api/auth/register",
            json={"full_name": "User B", "email": "userb@example.com", "password": "secret123"},
        ).json()["access_token"]

        hdr_a = {"Authorization": f"Bearer {tok_a}"}
        hdr_b = {"Authorization": f"Bearer {tok_b}"}

        # User A saves a posting
        scan_a = client.post(
            "/api/analyze",
            headers=hdr_a,
            json={
                "mode": "text",
                "title": "User A Legit Intern",
                "text": "Software Engineering Intern at Verified Corp. Stipend INR 30,000. No fees.",
                "save_baseline": True,
            },
        )
        assert scan_a.status_code == 200
        lid_a = scan_a.json()["listing_id"]
        assert lid_a

        # User B saves a separate posting
        scan_b = client.post(
            "/api/analyze",
            headers=hdr_b,
            json={
                "mode": "text",
                "title": "User B Scam Intern",
                "text": "URGENT! Pay INR 1999 registration fee via UPI today. Send Aadhaar.",
                "save_baseline": True,
            },
        )
        assert scan_b.status_code == 200
        lid_b = scan_b.json()["listing_id"]
        assert lid_b

        # User A only sees lid_a
        list_a = client.get("/api/listings", headers=hdr_a).json()["items"]
        assert [x["id"] for x in list_a] == [lid_a]

        # User B only sees lid_b
        list_b = client.get("/api/listings", headers=hdr_b).json()["items"]
        assert [x["id"] for x in list_b] == [lid_b]

        # Guest sees neither
        list_guest = client.get("/api/listings").json()["items"]
        assert list_guest == []

        # Cross-user access / mutation is denied cleanly
        assert client.get(f"/api/listings/{lid_a}", headers=hdr_b).status_code == 404
        assert client.delete(f"/api/listings/{lid_a}", headers=hdr_b).status_code == 404
        assert (
            client.post(
                "/api/follow-up",
                headers=hdr_b,
                json={"listing_id": lid_a, "follow_up_text": "Pay INR 500 now", "channel": "whatsapp"},
            ).status_code
            == 404
        )
        assert (
            client.post(
                "/api/reports",
                headers=hdr_b,
                json={"listing_id": lid_a, "reporter_note": "Testing unauthorized report"},
            ).status_code
            == 404
        )

        # User A still has lid_a and can delete only their own
        assert client.get(f"/api/listings/{lid_a}", headers=hdr_a).status_code == 200
        assert client.delete(f"/api/listings/{lid_a}", headers=hdr_a).status_code == 200
        assert client.get("/api/listings", headers=hdr_a).json()["items"] == []
        assert len(client.get("/api/listings", headers=hdr_b).json()["items"]) == 1


def test_resume_storage_and_tavily_llm_job_recommendations(isolated_db, monkeypatch):
    # Deterministic parsing + mocked Tavily search + mocked LLM ranking
    monkeypatch.setattr(main_mod.job_matcher, "tavily_api_key", "test-tavily-key")
    monkeypatch.setattr(main_mod.job_matcher, "gemini_api_key", "")
    monkeypatch.setattr(main_mod.job_matcher, "groq_api_key", "")

    def fake_tavily_search(query: str, max_results: int = 8):
        return [
            {
                "title": "Backend Python Intern — CloudScale Labs",
                "url": "https://boards.greenhouse.io/cloudscale/jobs/101",
                "content": "Looking for Python, FastAPI, SQL, and Docker interns in Bengaluru. Remote-friendly.",
            },
            {
                "title": "Machine Learning Intern — DataPulse AI",
                "url": "https://jobs.lever.co/datapulse/ml-intern-2026",
                "content": "Work on XGBoost fraud models, Python, and React dashboards.",
            },
        ]

    monkeypatch.setattr(main_mod.job_matcher, "_tavily_search", fake_tavily_search)

    with TestClient(app) as client:
        tok = client.post(
            "/api/auth/register",
            json={"full_name": "Resume Tester", "email": "resume@example.com", "password": "secret123"},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # Before uploading resume, job recommendation requests prompt user cleanly
        no_res = client.post("/api/jobs/recommend", headers=hdr, json={})
        assert no_res.status_code == 422

        # Upload PDF resume
        pdf_bytes = _make_resume_pdf()
        up = client.post(
            "/api/resume",
            headers=hdr,
            files={"file": ("amol_resume.pdf", io.BytesIO(pdf_bytes), "application/pdf")},
        )
        assert up.status_code == 200, up.text
        res_data = up.json()
        assert res_data["filename"] == "amol_resume.pdf"
        assert "Python" in res_data["parsed_profile"]["skills"]
        assert "FastAPI" in res_data["parsed_profile"]["skills"]

        # Stored resume persists in GET /api/resume and updates /api/auth/me stats
        got_res = client.get("/api/resume", headers=hdr)
        assert got_res.status_code == 200
        assert got_res.json()["id"] == res_data["id"]

        me = client.get("/api/auth/me", headers=hdr).json()
        assert me["stats"]["has_resume"] is True
        assert "Python" in me["user"]["skills"]

        # Recommend jobs using stored resume + Tavily + ranking
        rec = client.post(
            "/api/jobs/recommend",
            headers=hdr,
            json={"location_override": "Bengaluru", "work_mode": "any", "max_results": 5},
        )
        assert rec.status_code == 200, rec.text
        rec_data = rec.json()
        assert len(rec_data["jobs"]) == 2
        assert rec_data["jobs"][0]["match_score"] >= rec_data["jobs"][1]["match_score"]
        assert rec_data["jobs"][0]["url"].startswith("https://")
        assert any(s in rec_data["jobs"][0]["matching_skills"] for s in ("Python", "FastAPI", "XGBoost"))

        # Saved recommendations persist in GET /api/jobs/recommendations
        saved_recs = client.get("/api/jobs/recommendations", headers=hdr)
        assert saved_recs.status_code == 200
        assert len(saved_recs.json()["jobs"]) == 2

        # Test LLM-ranked path with mocked _call_llm_json
        def fake_llm_json(sys_prompt, user_prompt):
            return {
                "jobs": [
                    {
                        "index": 1,
                        "title": "ML Intern",
                        "company": "DataPulse AI",
                        "location": "Bengaluru",
                        "work_mode": "Hybrid",
                        "match_score": 94,
                        "matching_skills": ["Python", "XGBoost", "React"],
                        "missing_skills": ["PyTorch"],
                        "match_reason": "Strong alignment with your XGBoost and Python experience.",
                    }
                ]
            }, "gemini"

        monkeypatch.setattr(main_mod.job_matcher, "_call_llm_json", fake_llm_json)
        rec_llm = client.post("/api/jobs/recommend", headers=hdr, json={})
        assert rec_llm.status_code == 200
        assert rec_llm.json()["provider"] == "tavily+gemini"
        assert rec_llm.json()["jobs"][0]["match_score"] == 94
        assert rec_llm.json()["jobs"][0]["company"] == "DataPulse AI"

        # Delete resume works cleanly
        assert client.delete("/api/resume", headers=hdr).json()["deleted"] is True
        assert client.get("/api/resume", headers=hdr).json() is None
