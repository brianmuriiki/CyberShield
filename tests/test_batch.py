import json
from pathlib import Path

import pandas as pd
from fastapi.testclient import TestClient

from api import ratelimit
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


def setup_function():
    ratelimit.limiter.reset()


def test_batch_returns_one_result_per_event():
    body = {"events": [sample_event("normal"), sample_event("neptune")]}
    r = client.post("/analyze/batch", json=body, headers=HEADERS)
    assert r.status_code == 200
    data = r.json()
    assert data["count"] == 2
    assert data["results"][1]["risk_score"] >= 80
    assert data["results"][1]["simulated"] is True


def test_one_bad_event_does_not_fail_the_whole_batch():
    bad = sample_event("normal")
    del bad["features"]["duration"]
    body = {"events": [bad, sample_event("neptune")]}
    data = client.post("/analyze/batch", json=body, headers=HEADERS).json()
    assert data["results"][0]["status"] == "error"
    assert data["results"][1]["status"] == "ok"


def test_empty_and_oversized_batches_are_rejected():
    assert client.post("/analyze/batch", json={"events": []}, headers=HEADERS).status_code == 422
    too_many = {"events": [sample_event("normal")] * 101}
    assert client.post("/analyze/batch", json=too_many, headers=HEADERS).status_code == 422


def test_batch_requires_api_key():
    body = {"events": [sample_event("normal")]}
    assert client.post("/analyze/batch", json=body).status_code == 401
