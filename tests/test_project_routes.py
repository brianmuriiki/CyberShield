import json
import uuid
from datetime import timedelta
from pathlib import Path

import pandas as pd
from fastapi.testclient import TestClient

from api.main import app
from core.features.nslkdd import COLS, FEATURES
from db.models import Event, utcnow
from tests.conftest import DEMO, make_key, member_client, onboard, register_client

ingest = TestClient(app)
DATA = Path(__file__).resolve().parents[1] / "ml" / "data" / "KDDTest+.txt"
P = f"/projects/{DEMO}"
DEMO_KEY = {"X-API-Key": "dev-key-123"}


def fail_login(key, ip, system="web"):
    return ingest.post("/analyze/login", headers={"X-API-Key": key},
                       json={"system_id": system, "source_ip": ip,
                             "username": "admin", "success": False})


def sample_event(label):
    df = pd.read_csv(DATA, names=COLS)
    row = df[df["label"] == label].iloc[[0]][FEATURES]
    features = json.loads(row.to_json(orient="records"))[0]
    return {"system_id": "s", "source_ip": "192.0.2.45", "features": features}


def test_settings_show_the_protection_policy_to_every_role(owner, analyst, auditor):
    for who in (owner, analyst, auditor):
        r = who.get(f"{P}/settings")
        assert r.status_code == 200
        body = r.json()
        assert body["project"]["id"] == DEMO
        assert body["protection"]["mode"] == "simulation"
        net = body["thresholds"]["network_model"]
        assert 5 <= net["rate_limit_from"] < net["block_from"] <= 99
        assert body["thresholds"]["login_rules"] == {"rate_limit_from": 20, "block_from": 80}
        assert body["thresholds"]["block_minutes"] == 30
        assert body["retention"] == {"events_days": 30, "alerts_days": 180}
        assert body["limits"]["api_requests_per_minute"] >= 1


def test_settings_follow_changes_to_approvals_and_allowlist(owner):
    before = owner.get(f"{P}/settings").json()
    assert before["approvals"]["required"] is False and before["approvals"]["pending"] == 0
    assert before["allowlist"] == []
    assert owner.post(f"{P}/approvals/setting", json={"required": True}).status_code == 200
    assert owner.post(f"{P}/allowlist", json={"cidr": "203.0.113.50"}).status_code == 200
    after = owner.get(f"{P}/settings").json()
    assert after["approvals"]["required"] is True
    assert after["allowlist"] == ["203.0.113.50/32"]


def test_settings_and_integrations_are_private(stranger):
    for path in ("settings", "integrations"):
        assert stranger.get(f"{P}/{path}").status_code == 404
        visitor = TestClient(app)
        assert visitor.get(f"{P}/{path}").status_code == 401
        assert visitor.get(f"{P}/{path}", headers=DEMO_KEY).status_code == 401


def test_integration_status_follows_the_first_events(seeded_database):
    owner, _ = register_client()
    org_id, project_id = onboard(owner)
    url = f"/projects/{project_id}/integrations"
    first = owner.get(url).json()
    assert first["systems"] == []
    assert first["setup"] == {"has_api_key": False, "first_event_received": False,
                              "mode": "simulation"}
    key = make_key(owner, project_id, "web")
    waiting = owner.get(url).json()
    assert [(s["system_id"], s["status"], s["active_keys"]) for s in waiting["systems"]] == [
        ("web", "waiting", 1)]
    assert waiting["setup"]["has_api_key"] is True
    assert waiting["setup"]["first_event_received"] is False
    assert fail_login(key, "198.51.100.220").status_code == 200
    live = owner.get(url).json()
    web = live["systems"][0]
    assert web["status"] == "connected" and web["events_24h"] == 1 and web["last_event_at"]
    assert web["key_last_used_at"] is not None
    assert live["setup"]["first_event_received"] is True
    assert [k["system_id"] for k in live["keys"]] == ["web"] and key not in str(live)
    analyst = member_client(seeded_database, org_id, "analyst")
    seen = analyst.get(url).json()
    assert "keys" not in seen and seen["systems"][0]["status"] == "connected"
    key_id = owner.get(f"/projects/{project_id}/api-keys").json()["keys"][0]["id"]
    assert owner.post(f"/projects/{project_id}/api-keys/{key_id}/revoke").status_code == 200
    after = owner.get(url).json()["systems"][0]
    assert after["active_keys"] == 0 and after["status"] == "connected"


def test_stale_systems_are_idle_or_silent(seeded_database):
    owner, _ = register_client()
    _, project_id = onboard(owner)
    now = utcnow()
    with seeded_database() as s:
        for name, age in (("idle_site", timedelta(hours=3)), ("old_site", timedelta(days=3))):
            s.add(Event(event_id=f"evt_{uuid.uuid4().hex[:12]}", tenant_id=project_id,
                        system_id=name, source="api", event_type="auth_event",
                        source_ip="198.51.100.9", occurred_at=now - age, details={},
                        created_at=now - age))
        s.commit()
    rows = owner.get(f"/projects/{project_id}/integrations").json()["systems"]
    systems = {x["system_id"]: x for x in rows}
    assert systems["idle_site"]["status"] == "idle" and systems["idle_site"]["events_24h"] == 1
    assert systems["old_site"]["status"] == "silent" and systems["old_site"]["events_24h"] == 0


def test_ingestion_responses_carry_the_project_id():
    login = fail_login("dev-key-123", "198.51.100.221", system="s").json()
    assert login["project_id"] == DEMO == login["tenant_id"]
    one = ingest.post("/analyze", headers=DEMO_KEY, json=sample_event("normal")).json()
    assert one["project_id"] == DEMO
    batch = ingest.post("/analyze/batch", headers=DEMO_KEY,
                        json={"events": [sample_event("normal")]}).json()
    assert batch["project_id"] == DEMO
