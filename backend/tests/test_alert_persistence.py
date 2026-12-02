from pathlib import Path
from fastapi.testclient import TestClient
import pytest

from app.database.db import get_connection, init_db
from app.main import app


@pytest.fixture()
def temp_db_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_file = tmp_path / "test_ids.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    init_db(db_file)
    return TestClient(app)


def test_db_initialization_creates_tables(tmp_path: Path) -> None:
    db_file = tmp_path / "init_check.db"
    init_db(db_file)
    assert db_file.exists()
    with get_connection(db_file) as conn:
        tables = {
            r["name"]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    assert {"analysis_runs", "alerts", "investigation_notes"}.issubset(tables)


def test_alert_persistence_and_repeated_ingestion_preserves_status_and_notes(
    temp_db_client: TestClient,
) -> None:
    # First analysis run
    r1 = temp_db_client.post(
        "/api/alerts/analyze",
        json={"use_sample": True, "sample_size": 60, "seed": 42},
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["run_id"].startswith("RUN-")
    assert d1["total_alerts"] >= 1
    target_id = d1["alerts"][0]["alert_id"]

    # Analyst updates status and adds a note
    status_resp = temp_db_client.patch(
        f"/api/alerts/{target_id}/status",
        json={"status": "RESOLVED"},
    )
    assert status_resp.status_code == 200
    assert status_resp.json()["status"] == "RESOLVED"

    note_resp = temp_db_client.post(
        f"/api/alerts/{target_id}/notes",
        json={"note_text": "Verified benign lab traffic."},
    )
    assert note_resp.status_code == 201
    first_seen_before = status_resp.json()["first_seen"]

    # Second identical analysis run
    r2 = temp_db_client.post(
        "/api/alerts/analyze",
        json={"use_sample": True, "sample_size": 60, "seed": 42},
    )
    assert r2.status_code == 200

    detail = temp_db_client.get(f"/api/alerts/{target_id}").json()
    assert detail["occurrence_count"] == 2
    assert detail["first_seen"] == first_seen_before
    assert detail["status"] == "RESOLVED"
    assert len(detail["notes"]) == 1
    assert detail["notes"][0]["note_text"] == "Verified benign lab traffic."


def test_alert_retrieval_filtering_pagination_and_summary(
    temp_db_client: TestClient,
) -> None:
    temp_db_client.post(
        "/api/alerts/analyze",
        json={"use_sample": True, "sample_size": 80, "seed": 42},
    )

    list_resp = temp_db_client.get("/api/alerts?page=1&page_size=2")
    assert list_resp.status_code == 200
    list_data = list_resp.json()
    assert list_data["page"] == 1
    assert list_data["page_size"] == 2
    assert len(list_data["alerts"]) <= 2

    sev_resp = temp_db_client.get("/api/alerts?severity=High")
    assert sev_resp.status_code == 200
    assert all(a["severity"] == "High" for a in sev_resp.json()["alerts"])

    summary_resp = temp_db_client.get("/api/alerts/summary")
    assert summary_resp.status_code == 200
    summary = summary_resp.json()
    assert summary["total_analysis_runs"] == 1
    assert summary["total_alerts"] == list_data["total"]


def test_investigation_validation_and_404_errors(temp_db_client: TestClient) -> None:
    assert temp_db_client.get("/api/alerts/ALT-doesnotexist").status_code == 404
    assert (
        temp_db_client.patch(
            "/api/alerts/ALT-doesnotexist/status", json={"status": "OPEN"}
        ).status_code
        == 404
    )
    assert (
        temp_db_client.post(
            "/api/alerts/ALT-doesnotexist/notes", json={"note_text": "hello"}
        ).status_code
        == 404
    )

    # Seed one alert
    r = temp_db_client.post(
        "/api/alerts/analyze",
        json={"use_sample": True, "sample_size": 60, "seed": 42},
    )
    alert_id = r.json()["alerts"][0]["alert_id"]

    # Invalid status -> 422
    assert (
        temp_db_client.patch(
            f"/api/alerts/{alert_id}/status", json={"status": "INVALID_STATUS"}
        ).status_code
        == 422
    )
    # Empty/blank note -> 422
    assert (
        temp_db_client.post(
            f"/api/alerts/{alert_id}/notes", json={"note_text": "   "}
        ).status_code
        == 422
    )
    # Oversized note -> 422
    assert (
        temp_db_client.post(
            f"/api/alerts/{alert_id}/notes", json={"note_text": "x" * 2001}
        ).status_code
        == 422
    )
