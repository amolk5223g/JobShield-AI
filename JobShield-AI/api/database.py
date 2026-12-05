"""Database layer for JobShield AI: PostgreSQL (Supabase) with automatic SQLite fallback."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _loads(val: Any, default: Any) -> Any:
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    try:
        return json.loads(val)
    except Exception:
        return default


class DatabaseManager:
    """Unified persistence layer supporting PostgreSQL/Supabase and local SQLite."""

    def __init__(self):
        self.database_url = (os.getenv("DATABASE_URL") or "").strip()
        self.sqlite_path = Path(
            os.getenv("LOCAL_SQLITE_PATH")
            or Path(__file__).resolve().parents[1] / "jobshield_local.db"
        )
        self.backend: str = "sqlite"
        self._pg_available: bool = False

    def _pg_connect(self):
        import psycopg2

        return psycopg2.connect(self.database_url, connect_timeout=5)

    def _sqlite_connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.sqlite_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def init_db(self) -> str:
        """Initialize schema in PostgreSQL if reachable, otherwise SQLite."""
        if self.database_url.startswith("postgresql"):
            try:
                schema_file = Path(__file__).resolve().parents[1] / "supabase_schema.sql"
                conn = self._pg_connect()
                conn.autocommit = True
                try:
                    with conn.cursor() as cur:
                        if schema_file.exists():
                            cur.execute(schema_file.read_text(encoding="utf-8"))
                    self._pg_available = True
                    self.backend = "postgresql"
                    return self.backend
                finally:
                    conn.close()
            except Exception:
                self._pg_available = False

        # SQLite local fallback
        self.backend = "sqlite"
        conn = self._sqlite_connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    full_name TEXT NOT NULL,
                    headline TEXT NOT NULL DEFAULT '',
                    location TEXT NOT NULL DEFAULT '',
                    target_roles TEXT NOT NULL DEFAULT '[]',
                    skills TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
                CREATE TABLE IF NOT EXISTS listings (
                    id TEXT PRIMARY KEY,
                    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
                    title TEXT NOT NULL,
                    company_name TEXT,
                    source_type TEXT NOT NULL,
                    source_url TEXT,
                    raw_text TEXT,
                    extracted_features TEXT NOT NULL DEFAULT '{}',
                    ml_result TEXT NOT NULL DEFAULT '{}',
                    fraud_probability REAL NOT NULL DEFAULT 0.0,
                    risk_category TEXT NOT NULL DEFAULT 'Low Risk',
                    prediction TEXT NOT NULL DEFAULT 'Legitimate',
                    agent_trace TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS snapshots (
                    id TEXT PRIMARY KEY,
                    listing_id TEXT NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
                    snapshot_type TEXT NOT NULL,
                    raw_text TEXT,
                    extracted_features TEXT NOT NULL DEFAULT '{}',
                    ml_result TEXT NOT NULL DEFAULT '{}',
                    fraud_probability REAL NOT NULL DEFAULT 0.0,
                    risk_category TEXT NOT NULL DEFAULT 'Low Risk',
                    prediction TEXT NOT NULL DEFAULT 'Legitimate',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS follow_ups (
                    id TEXT PRIMARY KEY,
                    listing_id TEXT NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
                    baseline_snapshot_id TEXT,
                    followup_snapshot_id TEXT,
                    channel TEXT NOT NULL DEFAULT 'message',
                    follow_up_text TEXT NOT NULL,
                    baseline_fraud_prob REAL NOT NULL,
                    new_fraud_prob REAL NOT NULL,
                    prob_delta REAL NOT NULL,
                    bait_and_switch_detected INTEGER NOT NULL DEFAULT 0,
                    drift_severity TEXT NOT NULL DEFAULT 'None',
                    changed_fields TEXT NOT NULL DEFAULT '[]',
                    drift_reasons TEXT NOT NULL DEFAULT '[]',
                    summary TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    listing_id TEXT NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
                    report_type TEXT NOT NULL DEFAULT 'user_flag',
                    reporter_note TEXT NOT NULL,
                    evidence TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS resumes (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
                    filename TEXT NOT NULL DEFAULT 'resume.txt',
                    raw_text TEXT NOT NULL,
                    parsed_profile TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS job_recommendations (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    resume_id TEXT REFERENCES resumes(id) ON DELETE SET NULL,
                    search_query TEXT NOT NULL DEFAULT '',
                    jobs TEXT NOT NULL DEFAULT '[]',
                    provider TEXT NOT NULL DEFAULT 'tavily',
                    created_at TEXT NOT NULL
                );
                """
            )
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(listings)").fetchall()
            }
            if "user_id" not in cols:
                conn.execute(
                    "ALTER TABLE listings ADD COLUMN user_id TEXT REFERENCES users(id) ON DELETE CASCADE"
                )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_listings_user_id ON listings (user_id, created_at DESC)"
            )
            conn.commit()
        finally:
            conn.close()
        return self.backend

    def backend_info(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "supabase_configured": bool(os.getenv("SUPABASE_URL")),
            "sqlite_path": str(self.sqlite_path) if self.backend == "sqlite" else None,
        }

    def save_listing(
        self,
        *,
        user_id: Optional[str] = None,
        title: str,
        company_name: Optional[str],
        source_type: str,
        source_url: Optional[str],
        raw_text: str,
        extracted_features: dict[str, Any],
        ml_result: dict[str, Any],
        agent_trace: list[dict[str, Any]],
    ) -> tuple[str, str]:
        listing_id = str(uuid.uuid4())
        snapshot_id = str(uuid.uuid4())
        now = _now_iso()
        raw_prob = ml_result.get("fraud_probability")
        fraud_prob = float(raw_prob) if raw_prob is not None else 0.0
        risk_cat = str(ml_result.get("risk_category", "Low Risk"))
        pred = str(ml_result.get("prediction", "Legitimate"))

        if self.backend == "postgresql":
            from psycopg2.extras import Json

            pg_uid = user_id if (user_id and self._is_valid_uuid(user_id)) else None
            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO listings (
                                id, user_id, title, company_name, source_type, source_url, raw_text,
                                extracted_features, ml_result, fraud_probability, risk_category,
                                prediction, agent_trace
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                listing_id, pg_uid, title, company_name, source_type, source_url, raw_text,
                                Json(extracted_features), Json(ml_result), fraud_prob, risk_cat,
                                pred, Json(agent_trace),
                            ),
                        )
                        cur.execute(
                            """
                            INSERT INTO snapshots (
                                id, listing_id, snapshot_type, raw_text,
                                extracted_features, ml_result, fraud_probability,
                                risk_category, prediction
                            ) VALUES (%s, %s, 'baseline', %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                snapshot_id, listing_id, raw_text,
                                Json(extracted_features), Json(ml_result), fraud_prob,
                                risk_cat, pred,
                            ),
                        )
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO listings (
                            id, user_id, title, company_name, source_type, source_url, raw_text,
                            extracted_features, ml_result, fraud_probability, risk_category,
                            prediction, agent_trace, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            listing_id, user_id, title, company_name, source_type, source_url, raw_text,
                            json.dumps(extracted_features), json.dumps(ml_result), fraud_prob,
                            risk_cat, pred, json.dumps(agent_trace), now, now,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO snapshots (
                            id, listing_id, snapshot_type, raw_text,
                            extracted_features, ml_result, fraud_probability,
                            risk_category, prediction, created_at
                        ) VALUES (?, ?, 'baseline', ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            snapshot_id, listing_id, raw_text,
                            json.dumps(extracted_features), json.dumps(ml_result), fraud_prob,
                            risk_cat, pred, now,
                        ),
                    )
            finally:
                conn.close()

        return listing_id, snapshot_id

    @staticmethod
    def _is_valid_uuid(val: str) -> bool:
        try:
            uuid.UUID(str(val))
            return True
        except Exception:
            return False

    def get_listing(self, listing_id: str, user_id: Optional[str] = None) -> Optional[dict[str, Any]]:
        if self.backend == "postgresql":
            if not self._is_valid_uuid(listing_id):
                return None
            from psycopg2.extras import RealDictCursor

            conn = self._pg_connect()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    if user_id and self._is_valid_uuid(user_id):
                        cur.execute(
                            "SELECT * FROM listings WHERE id = %s AND user_id = %s",
                            (listing_id, user_id),
                        )
                    elif user_id is None:
                        cur.execute(
                            "SELECT * FROM listings WHERE id = %s AND user_id IS NULL",
                            (listing_id,),
                        )
                    else:
                        return None
                    row = cur.fetchone()
                    if not row:
                        return None
                    item = dict(row)
                    item["id"] = str(item["id"])
                    if item.get("user_id") is not None:
                        item["user_id"] = str(item["user_id"])
                    item["created_at"] = item["created_at"].isoformat() if item.get("created_at") else None
                    item["updated_at"] = item["updated_at"].isoformat() if item.get("updated_at") else None

                    cur.execute(
                        "SELECT * FROM snapshots WHERE listing_id = %s ORDER BY created_at ASC",
                        (listing_id,),
                    )
                    snaps = []
                    for s in cur.fetchall():
                        sd = dict(s)
                        sd["id"] = str(sd["id"])
                        sd["listing_id"] = str(sd["listing_id"])
                        sd["created_at"] = sd["created_at"].isoformat() if sd.get("created_at") else None
                        snaps.append(sd)
                    item["snapshots"] = snaps

                    cur.execute(
                        "SELECT * FROM follow_ups WHERE listing_id = %s ORDER BY created_at DESC",
                        (listing_id,),
                    )
                    fups = []
                    for f in cur.fetchall():
                        fd = dict(f)
                        fd["id"] = str(fd["id"])
                        fd["listing_id"] = str(fd["listing_id"])
                        if fd.get("baseline_snapshot_id"):
                            fd["baseline_snapshot_id"] = str(fd["baseline_snapshot_id"])
                        if fd.get("followup_snapshot_id"):
                            fd["followup_snapshot_id"] = str(fd["followup_snapshot_id"])
                        fd["created_at"] = fd["created_at"].isoformat() if fd.get("created_at") else None
                        fups.append(fd)
                    item["follow_ups"] = fups

                    cur.execute(
                        "SELECT * FROM reports WHERE listing_id = %s ORDER BY created_at DESC",
                        (listing_id,),
                    )
                    reps = []
                    for r in cur.fetchall():
                        rd = dict(r)
                        rd["id"] = str(rd["id"])
                        rd["listing_id"] = str(rd["listing_id"])
                        rd["created_at"] = rd["created_at"].isoformat() if rd.get("created_at") else None
                        reps.append(rd)
                    item["reports"] = reps
                    return item
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                if user_id is not None:
                    row = conn.execute(
                        "SELECT * FROM listings WHERE id = ? AND user_id = ?",
                        (listing_id, user_id),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT * FROM listings WHERE id = ? AND user_id IS NULL",
                        (listing_id,),
                    ).fetchone()
                if not row:
                    return None
                item = dict(row)
                item["extracted_features"] = _loads(item.get("extracted_features"), {})
                item["ml_result"] = _loads(item.get("ml_result"), {})
                item["agent_trace"] = _loads(item.get("agent_trace"), [])

                snaps = []
                for s in conn.execute(
                    "SELECT * FROM snapshots WHERE listing_id = ? ORDER BY created_at ASC",
                    (listing_id,),
                ).fetchall():
                    sd = dict(s)
                    sd["extracted_features"] = _loads(sd.get("extracted_features"), {})
                    sd["ml_result"] = _loads(sd.get("ml_result"), {})
                    snaps.append(sd)
                item["snapshots"] = snaps

                fups = []
                for f in conn.execute(
                    "SELECT * FROM follow_ups WHERE listing_id = ? ORDER BY created_at DESC",
                    (listing_id,),
                ).fetchall():
                    fd = dict(f)
                    fd["bait_and_switch_detected"] = bool(fd.get("bait_and_switch_detected"))
                    fd["changed_fields"] = _loads(fd.get("changed_fields"), [])
                    fd["drift_reasons"] = _loads(fd.get("drift_reasons"), [])
                    fups.append(fd)
                item["follow_ups"] = fups

                reps = []
                for r in conn.execute(
                    "SELECT * FROM reports WHERE listing_id = ? ORDER BY created_at DESC",
                    (listing_id,),
                ).fetchall():
                    rd = dict(r)
                    rd["evidence"] = _loads(rd.get("evidence"), {})
                    reps.append(rd)
                item["reports"] = reps
                return item
            finally:
                conn.close()

    def list_listings(self, limit: int = 30, user_id: Optional[str] = None) -> list[dict[str, Any]]:
        if self.backend == "postgresql":
            from psycopg2.extras import RealDictCursor

            conn = self._pg_connect()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    if user_id and self._is_valid_uuid(user_id):
                        cur.execute(
                            """
                            SELECT l.id, l.title, l.company_name, l.source_type, l.source_url,
                                   l.fraud_probability, l.risk_category, l.prediction,
                                   l.created_at, l.updated_at,
                                   COUNT(f.id) AS follow_up_count,
                                   COALESCE(BOOL_OR(f.bait_and_switch_detected), FALSE) AS bait_and_switch_flagged
                            FROM listings l
                            LEFT JOIN follow_ups f ON f.listing_id = l.id
                            WHERE l.user_id = %s
                            GROUP BY l.id
                            ORDER BY l.created_at DESC
                            LIMIT %s
                            """,
                            (user_id, limit),
                        )
                    elif user_id is None:
                        cur.execute(
                            """
                            SELECT l.id, l.title, l.company_name, l.source_type, l.source_url,
                                   l.fraud_probability, l.risk_category, l.prediction,
                                   l.created_at, l.updated_at,
                                   COUNT(f.id) AS follow_up_count,
                                   COALESCE(BOOL_OR(f.bait_and_switch_detected), FALSE) AS bait_and_switch_flagged
                            FROM listings l
                            LEFT JOIN follow_ups f ON f.listing_id = l.id
                            WHERE l.user_id IS NULL
                            GROUP BY l.id
                            ORDER BY l.created_at DESC
                            LIMIT %s
                            """,
                            (limit,),
                        )
                    else:
                        return []
                    out = []
                    for r in cur.fetchall():
                        d = dict(r)
                        d["id"] = str(d["id"])
                        d["created_at"] = d["created_at"].isoformat() if d.get("created_at") else None
                        d["updated_at"] = d["updated_at"].isoformat() if d.get("updated_at") else None
                        out.append(d)
                    return out
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                if user_id is not None:
                    rows = conn.execute(
                        """
                        SELECT l.id, l.title, l.company_name, l.source_type, l.source_url,
                               l.fraud_probability, l.risk_category, l.prediction,
                               l.created_at, l.updated_at,
                               COUNT(f.id) AS follow_up_count,
                               COALESCE(MAX(f.bait_and_switch_detected), 0) AS bait_and_switch_flagged
                        FROM listings l
                        LEFT JOIN follow_ups f ON f.listing_id = l.id
                        WHERE l.user_id = ?
                        GROUP BY l.id
                        ORDER BY l.created_at DESC
                        LIMIT ?
                        """,
                        (user_id, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT l.id, l.title, l.company_name, l.source_type, l.source_url,
                               l.fraud_probability, l.risk_category, l.prediction,
                               l.created_at, l.updated_at,
                               COUNT(f.id) AS follow_up_count,
                               COALESCE(MAX(f.bait_and_switch_detected), 0) AS bait_and_switch_flagged
                        FROM listings l
                        LEFT JOIN follow_ups f ON f.listing_id = l.id
                        WHERE l.user_id IS NULL
                        GROUP BY l.id
                        ORDER BY l.created_at DESC
                        LIMIT ?
                        """,
                        (limit,),
                    ).fetchall()
                out = []
                for r in rows:
                    d = dict(r)
                    d["bait_and_switch_flagged"] = bool(d.get("bait_and_switch_flagged"))
                    out.append(d)
                return out
            finally:
                conn.close()

    def save_follow_up(
        self,
        *,
        listing_id: str,
        baseline_snapshot_id: Optional[str],
        channel: str,
        follow_up_text: str,
        followup_features: dict[str, Any],
        followup_ml: dict[str, Any],
        drift_report: dict[str, Any],
    ) -> str:
        follow_up_id = str(uuid.uuid4())
        followup_snap_id = str(uuid.uuid4())
        now = _now_iso()
        new_prob = float(followup_ml.get("fraud_probability", 0.0))
        new_risk = str(followup_ml.get("risk_category", "Low Risk"))
        new_pred = str(followup_ml.get("prediction", "Legitimate"))

        if self.backend == "postgresql":
            from psycopg2.extras import Json

            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO snapshots (
                                id, listing_id, snapshot_type, raw_text,
                                extracted_features, ml_result, fraud_probability,
                                risk_category, prediction
                            ) VALUES (%s, %s, 'follow_up', %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                followup_snap_id, listing_id, follow_up_text,
                                Json(followup_features), Json(followup_ml),
                                new_prob, new_risk, new_pred,
                            ),
                        )
                        cur.execute(
                            """
                            INSERT INTO follow_ups (
                                id, listing_id, baseline_snapshot_id, followup_snapshot_id,
                                channel, follow_up_text, baseline_fraud_prob, new_fraud_prob,
                                prob_delta, bait_and_switch_detected, drift_severity,
                                changed_fields, drift_reasons, summary
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                follow_up_id,
                                listing_id,
                                baseline_snapshot_id,
                                followup_snap_id,
                                channel,
                                follow_up_text,
                                float(drift_report["baseline_fraud_prob"]),
                                float(drift_report["new_fraud_prob"]),
                                float(drift_report["prob_delta"]),
                                bool(drift_report["bait_and_switch_detected"]),
                                str(drift_report["drift_severity"]),
                                Json(drift_report.get("changed_fields", [])),
                                Json(drift_report.get("drift_reasons", [])),
                                str(drift_report.get("summary", "")),
                            ),
                        )
                        cur.execute(
                            "UPDATE listings SET updated_at = NOW() WHERE id = %s",
                            (listing_id,),
                        )
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO snapshots (
                            id, listing_id, snapshot_type, raw_text,
                            extracted_features, ml_result, fraud_probability,
                            risk_category, prediction, created_at
                        ) VALUES (?, ?, 'follow_up', ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            followup_snap_id, listing_id, follow_up_text,
                            json.dumps(followup_features), json.dumps(followup_ml),
                            new_prob, new_risk, new_pred, now,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO follow_ups (
                            id, listing_id, baseline_snapshot_id, followup_snapshot_id,
                            channel, follow_up_text, baseline_fraud_prob, new_fraud_prob,
                            prob_delta, bait_and_switch_detected, drift_severity,
                            changed_fields, drift_reasons, summary, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            follow_up_id,
                            listing_id,
                            baseline_snapshot_id,
                            followup_snap_id,
                            channel,
                            follow_up_text,
                            float(drift_report["baseline_fraud_prob"]),
                            float(drift_report["new_fraud_prob"]),
                            float(drift_report["prob_delta"]),
                            1 if drift_report["bait_and_switch_detected"] else 0,
                            str(drift_report["drift_severity"]),
                            json.dumps(drift_report.get("changed_fields", [])),
                            json.dumps(drift_report.get("drift_reasons", [])),
                            str(drift_report.get("summary", "")),
                            now,
                        ),
                    )
                    conn.execute(
                        "UPDATE listings SET updated_at = ? WHERE id = ?",
                        (now, listing_id),
                    )
            finally:
                conn.close()
        return follow_up_id

    def save_report(
        self,
        *,
        listing_id: str,
        report_type: str,
        reporter_note: str,
        evidence: dict[str, Any],
    ) -> str:
        report_id = str(uuid.uuid4())
        now = _now_iso()
        if self.backend == "postgresql":
            from psycopg2.extras import Json

            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO reports (id, listing_id, report_type, reporter_note, evidence)
                            VALUES (%s, %s, %s, %s, %s)
                            """,
                            (report_id, listing_id, report_type, reporter_note, Json(evidence)),
                        )
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO reports (id, listing_id, report_type, reporter_note, evidence, created_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (report_id, listing_id, report_type, reporter_note, json.dumps(evidence), now),
                    )
            finally:
                conn.close()
        return report_id

    def delete_listing(self, listing_id: str, user_id: Optional[str] = None) -> bool:
        if self.backend == "postgresql":
            if not self._is_valid_uuid(listing_id):
                return False
            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor() as cur:
                        if user_id and self._is_valid_uuid(user_id):
                            cur.execute(
                                "DELETE FROM listings WHERE id = %s AND user_id = %s",
                                (listing_id, user_id),
                            )
                        elif user_id is None:
                            cur.execute(
                                "DELETE FROM listings WHERE id = %s AND user_id IS NULL",
                                (listing_id,),
                            )
                        else:
                            return False
                        return cur.rowcount > 0
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    if user_id is not None:
                        cur = conn.execute(
                            "DELETE FROM listings WHERE id = ? AND user_id = ?",
                            (listing_id, user_id),
                        )
                    else:
                        cur = conn.execute(
                            "DELETE FROM listings WHERE id = ? AND user_id IS NULL",
                            (listing_id,),
                        )
                    return cur.rowcount > 0
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Users, Profiles, Resumes & Job Recommendations
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_user_row(raw: dict[str, Any]) -> dict[str, Any]:
        d = dict(raw)
        d["id"] = str(d["id"])
        d["target_roles"] = _loads(d.get("target_roles"), [])
        d["skills"] = _loads(d.get("skills"), [])
        for k in ("created_at", "updated_at"):
            val = d.get(k)
            if hasattr(val, "isoformat"):
                d[k] = val.isoformat()
        return d

    def create_user(self, *, email: str, password_hash: str, full_name: str) -> dict[str, Any]:
        user_id = str(uuid.uuid4())
        norm_email = email.strip().lower()
        clean_name = full_name.strip() or norm_email.split("@")[0]
        now = _now_iso()

        if self.backend == "postgresql":
            from psycopg2.extras import Json, RealDictCursor

            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute(
                            """
                            INSERT INTO users (id, email, password_hash, full_name, target_roles, skills)
                            VALUES (%s, %s, %s, %s, %s, %s)
                            RETURNING *
                            """,
                            (user_id, norm_email, password_hash, clean_name, Json([]), Json([])),
                        )
                        return self._normalize_user_row(cur.fetchone())
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO users (
                            id, email, password_hash, full_name, headline, location,
                            target_roles, skills, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, '', '', '[]', '[]', ?, ?)
                        """,
                        (user_id, norm_email, password_hash, clean_name, now, now),
                    )
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                return self._normalize_user_row(dict(row))
            finally:
                conn.close()

    def get_user_by_email(self, email: str) -> Optional[dict[str, Any]]:
        norm_email = (email or "").strip().lower()
        if not norm_email:
            return None
        if self.backend == "postgresql":
            from psycopg2.extras import RealDictCursor

            conn = self._pg_connect()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("SELECT * FROM users WHERE LOWER(email) = %s", (norm_email,))
                    row = cur.fetchone()
                    return self._normalize_user_row(row) if row else None
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                row = conn.execute(
                    "SELECT * FROM users WHERE LOWER(email) = ?", (norm_email,)
                ).fetchone()
                return self._normalize_user_row(dict(row)) if row else None
            finally:
                conn.close()

    def get_user_by_id(self, user_id: str) -> Optional[dict[str, Any]]:
        if not user_id:
            return None
        if self.backend == "postgresql":
            if not self._is_valid_uuid(user_id):
                return None
            from psycopg2.extras import RealDictCursor

            conn = self._pg_connect()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
                    row = cur.fetchone()
                    return self._normalize_user_row(row) if row else None
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                return self._normalize_user_row(dict(row)) if row else None
            finally:
                conn.close()

    def update_user_profile(
        self,
        user_id: str,
        *,
        full_name: Optional[str] = None,
        headline: Optional[str] = None,
        location: Optional[str] = None,
        target_roles: Optional[list[str]] = None,
        skills: Optional[list[str]] = None,
    ) -> Optional[dict[str, Any]]:
        current = self.get_user_by_id(user_id)
        if not current:
            return None
        new_name = (full_name if full_name is not None else current.get("full_name") or "").strip()
        new_headline = (headline if headline is not None else current.get("headline") or "").strip()
        new_location = (location if location is not None else current.get("location") or "").strip()
        new_roles = [str(r).strip() for r in (target_roles if target_roles is not None else current.get("target_roles") or []) if str(r).strip()]
        new_skills = [str(s).strip() for s in (skills if skills is not None else current.get("skills") or []) if str(s).strip()]
        now = _now_iso()

        if self.backend == "postgresql":
            from psycopg2.extras import Json, RealDictCursor

            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute(
                            """
                            UPDATE users
                            SET full_name = %s, headline = %s, location = %s,
                                target_roles = %s, skills = %s, updated_at = NOW()
                            WHERE id = %s
                            RETURNING *
                            """,
                            (new_name, new_headline, new_location, Json(new_roles), Json(new_skills), user_id),
                        )
                        row = cur.fetchone()
                        return self._normalize_user_row(row) if row else None
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    conn.execute(
                        """
                        UPDATE users
                        SET full_name = ?, headline = ?, location = ?,
                            target_roles = ?, skills = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (new_name, new_headline, new_location, json.dumps(new_roles), json.dumps(new_skills), now, user_id),
                    )
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                return self._normalize_user_row(dict(row)) if row else None
            finally:
                conn.close()

    def update_user_password(self, user_id: str, new_password_hash: str) -> bool:
        now = _now_iso()
        if self.backend == "postgresql":
            if not self._is_valid_uuid(user_id):
                return False
            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            "UPDATE users SET password_hash = %s, updated_at = NOW() WHERE id = %s",
                            (new_password_hash, user_id),
                        )
                        return cur.rowcount > 0
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    cur = conn.execute(
                        "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                        (new_password_hash, now, user_id),
                    )
                    return cur.rowcount > 0
            finally:
                conn.close()

    def get_user_stats(self, user_id: str) -> dict[str, Any]:
        if self.backend == "postgresql":
            if not self._is_valid_uuid(user_id):
                return {"total_scans": 0, "high_risk_count": 0, "follow_up_count": 0, "has_resume": False}
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT COUNT(*),
                               COALESCE(SUM(CASE WHEN risk_category = 'High Risk' THEN 1 ELSE 0 END), 0)
                        FROM listings WHERE user_id = %s
                        """,
                        (user_id,),
                    )
                    total_scans, high_risk = cur.fetchone()
                    cur.execute(
                        """
                        SELECT COUNT(*) FROM follow_ups f
                        JOIN listings l ON l.id = f.listing_id
                        WHERE l.user_id = %s
                        """,
                        (user_id,),
                    )
                    fups = cur.fetchone()[0]
                    cur.execute("SELECT COUNT(*) FROM resumes WHERE user_id = %s", (user_id,))
                    has_res = cur.fetchone()[0] > 0
                    return {
                        "total_scans": int(total_scans or 0),
                        "high_risk_count": int(high_risk or 0),
                        "follow_up_count": int(fups or 0),
                        "has_resume": bool(has_res),
                    }
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS total_scans,
                           COALESCE(SUM(CASE WHEN risk_category = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_risk
                    FROM listings WHERE user_id = ?
                    """,
                    (user_id,),
                ).fetchone()
                fups = conn.execute(
                    """
                    SELECT COUNT(*) FROM follow_ups f
                    JOIN listings l ON l.id = f.listing_id
                    WHERE l.user_id = ?
                    """,
                    (user_id,),
                ).fetchone()[0]
                has_res = conn.execute(
                    "SELECT COUNT(*) FROM resumes WHERE user_id = ?", (user_id,)
                ).fetchone()[0] > 0
                return {
                    "total_scans": int(row["total_scans"] or 0),
                    "high_risk_count": int(row["high_risk"] or 0),
                    "follow_up_count": int(fups or 0),
                    "has_resume": bool(has_res),
                }
            finally:
                conn.close()

    @staticmethod
    def _normalize_resume_row(raw: dict[str, Any]) -> dict[str, Any]:
        d = dict(raw)
        d["id"] = str(d["id"])
        d["user_id"] = str(d["user_id"])
        d["parsed_profile"] = _loads(d.get("parsed_profile"), {})
        for k in ("created_at", "updated_at"):
            val = d.get(k)
            if hasattr(val, "isoformat"):
                d[k] = val.isoformat()
        return d

    def upsert_resume(
        self,
        user_id: str,
        *,
        filename: str,
        raw_text: str,
        parsed_profile: dict[str, Any],
    ) -> dict[str, Any]:
        resume_id = str(uuid.uuid4())
        now = _now_iso()
        if self.backend == "postgresql":
            from psycopg2.extras import Json, RealDictCursor

            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute(
                            """
                            INSERT INTO resumes (id, user_id, filename, raw_text, parsed_profile)
                            VALUES (%s, %s, %s, %s, %s)
                            ON CONFLICT (user_id) DO UPDATE SET
                                filename = EXCLUDED.filename,
                                raw_text = EXCLUDED.raw_text,
                                parsed_profile = EXCLUDED.parsed_profile,
                                updated_at = NOW()
                            RETURNING *
                            """,
                            (resume_id, user_id, filename, raw_text, Json(parsed_profile)),
                        )
                        return self._normalize_resume_row(cur.fetchone())
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO resumes (id, user_id, filename, raw_text, parsed_profile, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (user_id) DO UPDATE SET
                            filename = excluded.filename,
                            raw_text = excluded.raw_text,
                            parsed_profile = excluded.parsed_profile,
                            updated_at = excluded.updated_at
                        """,
                        (resume_id, user_id, filename, raw_text, json.dumps(parsed_profile), now, now),
                    )
                row = conn.execute("SELECT * FROM resumes WHERE user_id = ?", (user_id,)).fetchone()
                return self._normalize_resume_row(dict(row))
            finally:
                conn.close()

    def get_resume(self, user_id: str) -> Optional[dict[str, Any]]:
        if not user_id:
            return None
        if self.backend == "postgresql":
            if not self._is_valid_uuid(user_id):
                return None
            from psycopg2.extras import RealDictCursor

            conn = self._pg_connect()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("SELECT * FROM resumes WHERE user_id = %s", (user_id,))
                    row = cur.fetchone()
                    return self._normalize_resume_row(row) if row else None
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                row = conn.execute("SELECT * FROM resumes WHERE user_id = ?", (user_id,)).fetchone()
                return self._normalize_resume_row(dict(row)) if row else None
            finally:
                conn.close()

    def delete_resume(self, user_id: str) -> bool:
        if self.backend == "postgresql":
            if not self._is_valid_uuid(user_id):
                return False
            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor() as cur:
                        cur.execute("DELETE FROM resumes WHERE user_id = %s", (user_id,))
                        return cur.rowcount > 0
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    cur = conn.execute("DELETE FROM resumes WHERE user_id = ?", (user_id,))
                    return cur.rowcount > 0
            finally:
                conn.close()

    @staticmethod
    def _normalize_job_rec_row(raw: dict[str, Any]) -> dict[str, Any]:
        d = dict(raw)
        d["id"] = str(d["id"])
        d["user_id"] = str(d["user_id"])
        if d.get("resume_id") is not None:
            d["resume_id"] = str(d["resume_id"])
        d["jobs"] = _loads(d.get("jobs"), [])
        val = d.get("created_at")
        if hasattr(val, "isoformat"):
            d["created_at"] = val.isoformat()
        return d

    def save_job_recommendations(
        self,
        user_id: str,
        *,
        resume_id: Optional[str],
        search_query: str,
        jobs: list[dict[str, Any]],
        provider: str,
    ) -> dict[str, Any]:
        rec_id = str(uuid.uuid4())
        now = _now_iso()
        if self.backend == "postgresql":
            from psycopg2.extras import Json, RealDictCursor

            pg_rid = resume_id if (resume_id and self._is_valid_uuid(resume_id)) else None
            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute(
                            """
                            INSERT INTO job_recommendations (id, user_id, resume_id, search_query, jobs, provider)
                            VALUES (%s, %s, %s, %s, %s, %s)
                            RETURNING *
                            """,
                            (rec_id, user_id, pg_rid, search_query, Json(jobs), provider),
                        )
                        return self._normalize_job_rec_row(cur.fetchone())
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO job_recommendations (id, user_id, resume_id, search_query, jobs, provider, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (rec_id, user_id, resume_id, search_query, json.dumps(jobs), provider, now),
                    )
                row = conn.execute(
                    "SELECT * FROM job_recommendations WHERE id = ?", (rec_id,)
                ).fetchone()
                return self._normalize_job_rec_row(dict(row))
            finally:
                conn.close()

    def get_latest_job_recommendations(self, user_id: str) -> Optional[dict[str, Any]]:
        if not user_id:
            return None
        if self.backend == "postgresql":
            if not self._is_valid_uuid(user_id):
                return None
            from psycopg2.extras import RealDictCursor

            conn = self._pg_connect()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(
                        "SELECT * FROM job_recommendations WHERE user_id = %s ORDER BY created_at DESC LIMIT 1",
                        (user_id,),
                    )
                    row = cur.fetchone()
                    return self._normalize_job_rec_row(row) if row else None
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                row = conn.execute(
                    "SELECT * FROM job_recommendations WHERE user_id = ? ORDER BY created_at DESC LIMIT 1",
                    (user_id,),
                ).fetchone()
                return self._normalize_job_rec_row(dict(row)) if row else None
            finally:
                conn.close()
