from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_alerts_analyze_sample_ml_disabled() -> None:
    resp = client.post(
        "/api/alerts/analyze",
        json={"use_sample": True, "sample_size": 60, "seed": 42, "enable_ml": False},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_flows_analyzed"] == 60
    assert data["ml_status"]["status"] == "disabled"
    assert "severity_counts" in data
    scores = [a["risk_score"] for a in data["alerts"]]
    assert scores == sorted(scores, reverse=True)


def test_alerts_analyze_sample_ml_enabled() -> None:
    resp = client.post(
        "/api/alerts/analyze",
        json={"use_sample": True, "sample_size": 60, "seed": 42, "enable_ml": True},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ml_status"]["status"] in {"executed", "unavailable"}


def test_alerts_analyze_custom_records_and_errors() -> None:
    empty_resp = client.post("/api/alerts/analyze", json={"records": []})
    assert empty_resp.status_code == 400

    bad_resp = client.post(
        "/api/alerts/analyze",
        json={"records": [{"flow_id": "1", "protocol": "INVALID"}]},
    )
    assert bad_resp.status_code == 422
