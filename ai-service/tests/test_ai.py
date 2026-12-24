from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["engine"] == "ML_MODEL"
    assert body["modelVersion"] == "iforest-1.0"


def test_file_anomaly_normal_vs_suspicious():
    normal = client.post("/analyze/anomaly", json={"mode": "file", "features": [10.0, 4.5, 0.0, 0.0, 0.0]})
    assert normal.status_code == 200
    n_body = normal.json()

    suspicious = client.post("/analyze/anomaly", json={"mode": "file", "features": [18.0, 7.95, 1.0, 1.0, 1.0]})
    assert suspicious.status_code == 200
    s_body = suspicious.json()
    assert s_body["riskScore"] > n_body["riskScore"]
    assert s_body["anomaly"] is True
    assert len(s_body["findings"]) >= 3


def test_activity_anomaly():
    r = client.post("/analyze/anomaly", json={"mode": "activity", "features": [60.0, 12.0, 0.85, 25.0, 0.6]})
    assert r.status_code == 200
    body = r.json()
    assert body["anomaly"] is True
    assert body["riskScore"] >= 60
