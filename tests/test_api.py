import json
from pathlib import Path

import pandas as pd
from fastapi.testclient import TestClient

from api.main import app
from core.features.nslkdd import COLS, FEATURES

DATA = Path(__file__).resolve().parents[1] / "ml" / "data" / "KDDTest+.txt"
HEADERS = {"X-API-Key": "dev-key-123"}
client = TestClient(app)


def sample_event(label):
    df = pd.read_csv(DATA, names=COLS)
    row = df[df["label"] == label].iloc[[0]][FEATURES]
    features = json.loads(row.to_json(orient="records"))[0]
    return {"system_id": "test_site", "source_ip": "192.0.2.45", "features": features}


def test_health():
    assert client.get("/health").status_code == 200


def test_missing_api_key_is_rejected():
    assert client.post("/analyze", json=sample_event("normal")).status_code == 401


def test_wrong_api_key_is_rejected():
    r = client.post("/analyze", json=sample_event("normal"), headers={"X-API-Key": "nope"})
    assert r.status_code == 401


def test_invalid_ip_is_rejected():
    event = sample_event("normal")
    event["source_ip"] = "not-an-ip"
    assert client.post("/analyze", json=event, headers=HEADERS).status_code == 422


def test_missing_features_are_rejected():
    event = sample_event("normal")
    del event["features"]["duration"]
    assert client.post("/analyze", json=event, headers=HEADERS).status_code == 422


def test_wrong_feature_type_is_rejected():
    event = sample_event("normal")
    event["features"]["duration"] = "abc"
    assert client.post("/analyze", json=event, headers=HEADERS).status_code == 422


def test_flood_attack_gets_high_risk_and_is_only_simulated():
    r = client.post("/analyze", json=sample_event("neptune"), headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["risk_score"] >= 80
    assert body["action"] == "temp_block"
    assert body["simulated"] is True
    assert body["tenant_id"] == "demo_tenant"
