"""SQLite database connection and schema initialization."""

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
from typing import Iterator

from app.core.config import DATABASE_PATH

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    total_flows_analyzed INTEGER NOT NULL,
    total_alerts_generated INTEGER NOT NULL,
    severity_counts TEXT NOT NULL,
    ml_enabled INTEGER NOT NULL,
    ml_status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    score_explanation TEXT NOT NULL,
    detection_method TEXT NOT NULL,
    source_ip TEXT,
    destination_ip TEXT,
    timestamp TEXT,
    evidence TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigation_notes (
    note_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    note_text TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_category ON alerts(category);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_updated_at ON alerts(updated_at);
CREATE INDEX IF NOT EXISTS idx_notes_alert_id ON investigation_notes(alert_id);
"""


def get_database_path(db_path: str | Path | None = None) -> Path:
    """Resolve the SQLite database path from argument, env var, or config."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("DATABASE_PATH")
    if env_path:
        return Path(env_path)
    return DATABASE_PATH


@contextmanager
def get_connection(db_path: str | Path | None = None) -> Iterator[sqlite3.Connection]:
    """Yield a transactional SQLite connection with foreign keys enabled."""
    path = get_database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | Path | None = None) -> Path:
    """Initialize SQLite tables and indexes without altering existing data."""
    path = get_database_path(db_path)
    with get_connection(path) as conn:
        conn.executescript(SCHEMA_SQL)
    return path
