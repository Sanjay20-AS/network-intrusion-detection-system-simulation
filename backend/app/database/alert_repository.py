"""Repository layer for persisting and querying alerts, runs, and notes."""

from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sqlite3
from typing import Any
import uuid

from app.database.db import get_connection

VALID_STATUSES = ("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row_to_alert_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "alert_id": row["alert_id"],
        "title": row["title"],
        "description": row["description"],
        "rule_id": row["rule_id"],
        "category": row["category"],
        "severity": row["severity"],
        "risk_score": row["risk_score"],
        "score_explanation": row["score_explanation"],
        "detection_method": row["detection_method"],
        "source_ip": row["source_ip"],
        "destination_ip": row["destination_ip"],
        "timestamp": row["timestamp"],
        "evidence": json.loads(row["evidence"]),
        "recommended_action": row["recommended_action"],
        "status": row["status"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "occurrence_count": row["occurrence_count"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def save_analysis_run_and_alerts(
    total_flows_analyzed: int,
    alerts: list[dict[str, Any]],
    severity_counts: dict[str, int],
    ml_enabled: bool,
    ml_status: str,
    db_path: str | Path | None = None,
) -> str:
    """Persist an analysis run and upsert generated alerts in one transaction."""
    run_id = f"RUN-{uuid.uuid4().hex[:12]}"
    now = _utc_now_iso()

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO analysis_runs (
                run_id, created_at, total_flows_analyzed, total_alerts_generated,
                severity_counts, ml_enabled, ml_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                now,
                total_flows_analyzed,
                len(alerts),
                json.dumps(severity_counts),
                1 if ml_enabled else 0,
                ml_status,
            ),
        )

        for alert in alerts:
            observed_ts = alert.get("timestamp") or now
            evidence_json = json.dumps(alert.get("evidence", {}))
            conn.execute(
                """
                INSERT INTO alerts (
                    alert_id, title, description, rule_id, category, severity,
                    risk_score, score_explanation, detection_method, source_ip,
                    destination_ip, timestamp, evidence, recommended_action,
                    status, first_seen, last_seen, occurrence_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, 1, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    occurrence_count = alerts.occurrence_count + 1,
                    updated_at = excluded.updated_at,
                    evidence = excluded.evidence,
                    description = excluded.description,
                    risk_score = excluded.risk_score,
                    severity = excluded.severity,
                    score_explanation = excluded.score_explanation
                """,
                (
                    alert["alert_id"],
                    alert["title"],
                    alert["description"],
                    alert["rule_id"],
                    alert["category"],
                    alert["severity"],
                    int(alert["risk_score"]),
                    alert["score_explanation"],
                    alert["detection_method"],
                    alert.get("source_ip"),
                    alert.get("destination_ip"),
                    alert.get("timestamp"),
                    evidence_json,
                    alert["recommended_action"],
                    observed_ts,
                    now,
                    now,
                    now,
                ),
            )

    return run_id


def list_alerts(
    severity: str | None = None,
    status: str | None = None,
    category: str | None = None,
    source_ip: str | None = None,
    rule_id: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    page: int = 1,
    page_size: int = 20,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Query persisted alerts with optional filters and pagination."""
    clauses: list[str] = []
    params: list[Any] = []

    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if status:
        clauses.append("status = ?")
        params.append(status.upper())
    if category:
        clauses.append("category = ?")
        params.append(category)
    if source_ip:
        clauses.append("source_ip = ?")
        params.append(source_ip)
    if rule_id:
        clauses.append("rule_id = ?")
        params.append(rule_id)
    if start_time:
        clauses.append("last_seen >= ?")
        params.append(start_time)
    if end_time:
        clauses.append("last_seen <= ?")
        params.append(end_time)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    offset = (page - 1) * page_size

    with get_connection(db_path) as conn:
        total = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM alerts {where_sql}",
            params,
        ).fetchone()["cnt"]

        rows = conn.execute(
            f"""
            SELECT * FROM alerts {where_sql}
            ORDER BY updated_at DESC, risk_score DESC
            LIMIT ? OFFSET ?
            """,
            [*params, page_size, offset],
        ).fetchall()

    total_pages = math.ceil(total / page_size) if total > 0 else 0
    return {
        "alerts": [_row_to_alert_dict(r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


def get_alert_by_id(
    alert_id: str, db_path: str | Path | None = None
) -> dict[str, Any] | None:
    """Return a single alert with its investigation notes, or None if not found."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        if row is None:
            return None

        note_rows = conn.execute(
            """
            SELECT note_id, alert_id, note_text, created_at
            FROM investigation_notes
            WHERE alert_id = ?
            ORDER BY created_at ASC
            """,
            (alert_id,),
        ).fetchall()

    alert = _row_to_alert_dict(row)
    alert["notes"] = [dict(n) for n in note_rows]
    return alert


def update_alert_status(
    alert_id: str, new_status: str, db_path: str | Path | None = None
) -> dict[str, Any] | None:
    """Update an alert's investigation status and updated_at timestamp."""
    now = _utc_now_iso()
    with get_connection(db_path) as conn:
        cur = conn.execute(
            "UPDATE alerts SET status = ?, updated_at = ? WHERE alert_id = ?",
            (new_status, now, alert_id),
        )
        if cur.rowcount == 0:
            return None
    return get_alert_by_id(alert_id, db_path=db_path)


def add_investigation_note(
    alert_id: str, note_text: str, db_path: str | Path | None = None
) -> dict[str, Any] | None:
    """Attach a new investigation note to an existing alert."""
    note_id = f"NOTE-{uuid.uuid4().hex[:12]}"
    now = _utc_now_iso()

    with get_connection(db_path) as conn:
        exists = conn.execute(
            "SELECT 1 FROM alerts WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        if exists is None:
            return None

        conn.execute(
            """
            INSERT INTO investigation_notes (note_id, alert_id, note_text, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (note_id, alert_id, note_text, now),
        )
        conn.execute(
            "UPDATE alerts SET updated_at = ? WHERE alert_id = ?",
            (now, alert_id),
        )

    return {
        "note_id": note_id,
        "alert_id": alert_id,
        "note_text": note_text,
        "created_at": now,
    }


def get_alerts_summary(db_path: str | Path | None = None) -> dict[str, Any]:
    """Return aggregate statistics from persisted alerts and analysis runs."""
    with get_connection(db_path) as conn:
        total_alerts = conn.execute("SELECT COUNT(*) AS cnt FROM alerts").fetchone()["cnt"]
        total_runs = conn.execute("SELECT COUNT(*) AS cnt FROM analysis_runs").fetchone()["cnt"]

        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
        ).fetchall()
        status_rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM alerts GROUP BY status"
        ).fetchall()

    return {
        "total_alerts": total_alerts,
        "total_analysis_runs": total_runs,
        "severity_counts": {r["severity"]: r["cnt"] for r in sev_rows},
        "status_counts": {r["status"]: r["cnt"] for r in status_rows},
    }
