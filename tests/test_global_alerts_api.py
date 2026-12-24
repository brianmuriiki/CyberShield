from fastapi.testclient import TestClient
from sqlalchemy import delete

from api.main import app
from db.models import Alert, Event
from tests.conftest import DEMO, DEMO_ORG, STAGING, register_client

ingest = TestClient(app)
DEMO_KEY = {"X-API-Key": "dev-key-123"}
STAGING_KEY = {"X-API-Key": "staging-key-555"}
OTHER_KEY = {"X-API-Key": "other-key-456"}


def clear(factory):
    with factory() as s:
        s.execute(delete(Alert))
        s.execute(delete(Event))
        s.commit()


def attack(headers, ip):
    for _ in range(16):
        response = ingest.post("/analyze/login", headers=headers,
                               json={"system_id": "s", "source_ip": ip,
                                     "username": "admin", "success": False})
        assert response.status_code == 200


def test_global_alert_center_is_scoped_filtered_and_paginated(seeded_database, owner,
                                                              other_owner, stranger):
    clear(seeded_database)
    try:
        attack(DEMO_KEY, "198.51.100.181")
        attack(STAGING_KEY, "198.51.100.182")
        attack(OTHER_KEY, "198.51.100.183")

        first = owner.get("/alerts?limit=3&offset=0").json()
        assert first["total"] == 4 and len(first["alerts"]) == 3
        assert all(a["org_name"] == "Demo Org" for a in first["alerts"])
        assert all(a["project_id"] in (DEMO, STAGING) for a in first["alerts"])
        second = owner.get("/alerts?limit=3&offset=3").json()
        assert second["total"] == 4 and len(second["alerts"]) == 1
        ids = {a["id"] for a in first["alerts"]} | {a["id"] for a in second["alerts"]}
        assert len(ids) == 4
        assert first["counts"] == {"all": 4, "attention": 4, "responding": 0, "monitored": 0}

        high = owner.get("/alerts?level=high").json()
        assert high["total"] == 2 and all(a["level"] == "high" for a in high["alerts"])
        by_ip = owner.get("/alerts?q=198.51.100.181").json()
        assert by_ip["total"] == 2
        by_project = owner.get("/alerts?q=staging").json()
        assert by_project["total"] == 2 and all(a["project_id"] == STAGING
                                                for a in by_project["alerts"])
        assert owner.get("/alerts?category=responding").json()["total"] == 0
        assert owner.get("/alerts?category=attention&level=high").json()["total"] == 2
        assert owner.get("/alerts?state=would_apply").json()["total"] == 4

        other = other_owner.get("/alerts").json()
        assert other["total"] == 2 and all(a["org_name"] == "Other Org" for a in other["alerts"])
        assert stranger.get("/alerts").json()["total"] == 0
        assert ingest.get("/alerts").status_code == 401
        assert ingest.get("/alerts", headers=DEMO_KEY).status_code == 401
        assert owner.get("/alerts?limit=0").status_code == 422
        assert owner.get("/alerts?category=bogus").status_code == 422
    finally:
        clear(seeded_database)
