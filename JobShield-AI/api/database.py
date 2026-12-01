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
                CREATE TABLE IF NOT EXISTS listings (
                    id TEXT PRIMARY KEY,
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
                """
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
        fraud_prob = float(ml_result.get("fraud_probability", 0.0))
        risk_cat = str(ml_result.get("risk_category", "Low Risk"))
        pred = str(ml_result.get("prediction", "Legitimate"))

        if self.backend == "postgresql":
            from psycopg2.extras import Json

            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO listings (
                                id, title, company_name, source_type, source_url, raw_text,
                                extracted_features, ml_result, fraud_probability, risk_category,
                                prediction, agent_trace
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                listing_id, title, company_name, source_type, source_url, raw_text,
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
                            id, title, company_name, source_type, source_url, raw_text,
                            extracted_features, ml_result, fraud_probability, risk_category,
                            prediction, agent_trace, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            listing_id, title, company_name, source_type, source_url, raw_text,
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

    def get_listing(self, listing_id: str) -> Optional[dict[str, Any]]:
        if self.backend == "postgresql":
            if not self._is_valid_uuid(listing_id):
                return None
            from psycopg2.extras import RealDictCursor

            conn = self._pg_connect()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("SELECT * FROM listings WHERE id = %s", (listing_id,))
                    row = cur.fetchone()
                    if not row:
                        return None
                    item = dict(row)
                    item["id"] = str(item["id"])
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
                row = conn.execute("SELECT * FROM listings WHERE id = ?", (listing_id,)).fetchone()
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

    def list_listings(self, limit: int = 30) -> list[dict[str, Any]]:
        if self.backend == "postgresql":
            from psycopg2.extras import RealDictCursor

            conn = self._pg_connect()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(
                        """
                        SELECT l.id, l.title, l.company_name, l.source_type, l.source_url,
                               l.fraud_probability, l.risk_category, l.prediction,
                               l.created_at, l.updated_at,
                               COUNT(f.id) AS follow_up_count,
                               COALESCE(BOOL_OR(f.bait_and_switch_detected), FALSE) AS bait_and_switch_flagged
                        FROM listings l
                        LEFT JOIN follow_ups f ON f.listing_id = l.id
                        GROUP BY l.id
                        ORDER BY l.created_at DESC
                        LIMIT %s
                        """,
                        (limit,),
                    )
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
                rows = conn.execute(
                    """
                    SELECT l.id, l.title, l.company_name, l.source_type, l.source_url,
                           l.fraud_probability, l.risk_category, l.prediction,
                           l.created_at, l.updated_at,
                           COUNT(f.id) AS follow_up_count,
                           COALESCE(MAX(f.bait_and_switch_detected), 0) AS bait_and_switch_flagged
                    FROM listings l
                    LEFT JOIN follow_ups f ON f.listing_id = l.id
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

    def delete_listing(self, listing_id: str) -> bool:
        if self.backend == "postgresql":
            if not self._is_valid_uuid(listing_id):
                return False
            conn = self._pg_connect()
            try:
                with conn:
                    with conn.cursor() as cur:
                        cur.execute("DELETE FROM listings WHERE id = %s", (listing_id,))
                        return cur.rowcount > 0
            finally:
                conn.close()
        else:
            conn = self._sqlite_connect()
            try:
                with conn:
                    cur = conn.execute("DELETE FROM listings WHERE id = ?", (listing_id,))
                    return cur.rowcount > 0
            finally:
                conn.close()
