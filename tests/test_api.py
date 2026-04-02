import os

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("DETECTOR_API_KEY", "test-secret")

from api.config import API_KEY
from api.main import app

client = TestClient(app)

SAMPLE = {
    "saddr": 1.0,
    "sport": 2.0,
    "daddr": 3.0,
    "dport": 4.0,
    "protocol": 6.0,
    "duration": 1.0,
    "spkts": 2.0,
    "dpkts": 2.0,
    "sbytes": 100.0,
    "dbytes": 100.0,
    "bytes_per_second": 200.0,
    "pkts_per_second": 4.0,
    "spkts_per_second": 2.0,
    "dpkts_per_second": 2.0,
    "bytes": 200.0,
    "TnBPSrcIP": 0.1,
    "pkts": 4.0,
    "TnP_PerProto": 1.0,
    "TnP_Per_Dport": 1.0,
    "TnP_Per_Sport": 1.0,
    "AR_P_Proto_P_SrcIP": 0.1,
    "AR_P_Proto_P_DstIP": 0.1,
    "N_IN_Conn_P_DstIP": 1.0,
    "N_IN_Conn_P_SrcIP": 1.0,
    "AR_P_Proto_P_Sport": 0.1,
    "AR_P_Proto_P_Dport": 0.1,
    "mean": 50.0,
    "max": 100.0,
    "min": 0.0,
    "std": 10.0,
}

HDR = {"X-API-Key": API_KEY}


def test_health():
    r = client.get("/v1/health")
    assert r.status_code == 200
    assert r.json()["status"] == "OK"


def test_models_requires_key():
    r = client.get("/v1/models")
    assert r.status_code == 401


def test_models_with_key():
    r = client.get("/v1/models", headers=HDR)
    assert r.status_code == 200
    data = r.json()
    assert "best_estim_logreg_l1.pkl" in data["available"]


def test_predict_logreg():
    r = client.post(
        "/v1/predict/best_estim_logreg_l1.pkl",
        json=SAMPLE,
        headers=HDR,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["pred"] in ("Normal", "Anomaly")
    assert "inference_time_ms" in body


@pytest.mark.parametrize(
    "model",
    [
        "best_estim_logreg_l1.pkl",
        "best_isolation_forest.pkl",
    ],
)
def test_predict_variants(model):
    r = client.post(f"/v1/predict/{model}", json=SAMPLE, headers=HDR, params={"explain": "true"})
    assert r.status_code == 200
    assert r.json()["pred"] in ("Normal", "Anomaly")


def test_batch_small():
    r = client.post(
        "/v1/predict/best_estim_logreg_l1.pkl/batch",
        json=[SAMPLE, SAMPLE],
        headers=HDR,
    )
    assert r.status_code == 200
    assert len(r.json()["results"]) == 2


def test_unknown_model():
    r = client.post("/v1/predict/unknown.pkl", json=SAMPLE, headers=HDR)
    assert r.status_code == 400


def test_extra_field_rejected():
    bad = {**SAMPLE, "evil": 1}
    r = client.post("/v1/predict/best_estim_logreg_l1.pkl", json=bad, headers=HDR)
    assert r.status_code == 422
