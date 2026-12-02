from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_traffic_summary_endpoint() -> None:
    response = client.get("/api/traffic/summary")
    assert response.status_code == 200
    data = response.json()
    assert data["total_records"] == 50
    assert "available_scenarios" in data
    assert "protocol_distribution" in data


def test_traffic_generate_endpoint_valid_and_invalid() -> None:
    ok_resp = client.post("/api/traffic/generate", json={"num_records": 10, "seed": 42})
    assert ok_resp.status_code == 200
    assert ok_resp.json()["count"] == 10

    bad_resp = client.post(
        "/api/traffic/generate",
        json={"num_records": 10, "scenarios": ["nonexistent_scenario"]},
    )
    assert bad_resp.status_code == 400
