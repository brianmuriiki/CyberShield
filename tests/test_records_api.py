import json
from pathlib import Path

import pandas as pd
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from api.main import app
from core.features.nslkdd import COLS, FEATURES
from db.models import Alert, Event

HEADERS = {"X-API-Key": "dev-key-123"}
DATA = Path(__file__).resolve().parents[1] / "ml" / "data" / "KDDTest+.txt"
client = TestClient(app)


def clear(factory):
    with factory() as s:
        s.execute(delete(Alert))
        s.execute(delete(Event))
        s.commit()


def login(ip, username, success=False):
    body = {"system_id": "s", "source_ip": ip, "username": username, "success": success}
    return client.post("/analyze/login", json=body, headers=HEADERS)


def sample_event(label):
    df = pd.read_csv(DATA, names=COLS)
    row = df[df["label"] == label].iloc[[0]][FEATURES]
    features = json.loads(row.to_json(orient="records"))[0]
    return {"system_id": "s", "source_ip": "192.0.2.45", "features": features}


def test_attack_is_recorded_as_events_and_two_alerts(seeded_database):
    clear(seeded_database)
    for _ in range(16):
        assert login("198.51.100.150", "mallory_real_name").status_code == 200
    with seeded_database() as s:
        events = s.scalars(select(Event)).all()
        alerts = s.scalars(select(Alert).order_by(Alert.id)).all()
    assert len(events) == 16
    assert [(a.state, a.applied_action) for a in alerts] == [
        ("would_apply", "rate_limit"), ("would_apply", "temp_block")]
    assert alerts[1].reasons and alerts[1].simulated is True
    assert all("mallory_real_name" not in json.dumps(e.details) for e in events)
    assert all("username_hash" in e.details for e in events)


def test_normal_login_is_an_event_without_an_alert(seeded_database):
    clear(seeded_database)
    login("198.51.100.151", "alice", success=True)
    with seeded_database() as s:
        assert len(s.scalars(select(Event)).all()) == 1
        assert s.scalars(select(Alert)).all() == []


def test_batch_events_are_recorded(seeded_database):
    clear(seeded_database)
    body = {"events": [sample_event("normal"), sample_event("neptune")]}
    assert client.post("/analyze/batch", json=body, headers=HEADERS).status_code == 200
    with seeded_database() as s:
        assert len(s.scalars(select(Event)).all()) == 2
