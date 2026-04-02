from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)


def test_dashboard_page():
    r = client.get("/dashboard")
    assert r.status_code == 200
    assert "IoT Shield" in r.text or "мониторинг" in r.text


def test_dashboard_snapshot():
    r = client.get("/dashboard/api/snapshot")
    assert r.status_code == 200
    data = r.json()
    assert "host" in data
    assert data["host"]["open_connections"] >= 0
    assert data["host"]["active_sessions"] == data["host"]["open_connections"]
    assert data["host"]["kbytes_sent_per_s"] >= 0
    assert data["host"]["kbytes_recv_per_s"] >= 0
    assert "deviation_score" in data["host"]
    assert data["host"]["kbytes_anomalous_per_s"] >= 0
    assert "kbytes_anomalous" in data["history"][-1]
    assert data["models_used"] == ["best_estim_gradient_boosting.pkl"]
    assert "subnet" in data["topology"]
    assert "/" in data["topology"]["subnet"]
    assert len(data["history"]) >= 70
    assert "predictions_ui" in data
    assert "predictions_ml" in data
    assert isinstance(data.get("packet_flows"), list)
    assert "protocol_mix" in data
    assert "predictions" in data
    assert "history" in data
    assert "findings" in data
    assert isinstance(data["findings"], list)
    for f in data["findings"]:
        assert f["severity"] in ("warning", "critical")
    if data["findings"]:
        assert "threat_category" in data["findings"][0] and "rationale" in data["findings"][0]
    assert "finding" not in data
