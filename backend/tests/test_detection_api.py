from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_detection_analyze_sample_success() -> None:
    resp = client.post(
        "/api/detection/analyze",
        json={"use_sample": True, "sample_size": 60, "seed": 42},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_flows_analyzed"] == 60
    assert "findings" in data


def test_detection_analyze_validation_errors() -> None:
    empty_resp = client.post("/api/detection/analyze", json={"records": []})
    assert empty_resp.status_code == 400

    missing_resp = client.post("/api/detection/analyze", json={})
    assert missing_resp.status_code == 400

    bad_record_resp = client.post(
        "/api/detection/analyze",
        json={"records": [{"flow_id": "1", "protocol": "INVALID"}]},
    )
    assert bad_record_resp.status_code == 422


def test_detection_analyze_custom_records_success() -> None:
    custom_records = [
        {
            "flow_id": f"custom-{i}",
            "timestamp": f"2026-01-01T12:00:0{i}+00:00",
            "source_ip": "192.168.1.77",
            "destination_ip": "10.0.0.10",
            "source_port": 51000 + i,
            "destination_port": 20 + i,
            "protocol": "TCP",
            "duration": 0.02,
            "packets_sent": 1,
            "packets_received": 0,
            "bytes_sent": 60,
            "bytes_received": 0,
            "connection_state": "SYN_SENT",
            "ground_truth_label": "suspicious",
        }
        for i in range(1, 7)
    ]
    resp = client.post("/api/detection/analyze", json={"records": custom_records})
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_flows_analyzed"] == 6
    assert data["rule_based_findings"] >= 1
