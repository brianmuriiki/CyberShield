from fastapi.testclient import TestClient
from sqlalchemy import delete

from api.main import app
from db.models import Alert, Event

KEY = {"X-API-Key": "dev-key-123"}
ingest = TestClient(app)


def clear(factory):
    with factory() as s:
        s.execute(delete(Alert))
        s.execute(delete(Event))
        s.commit()


def attack(ip, attempts=16):
    for _ in range(attempts):
        body = {"system_id": "s", "source_ip": ip, "username": "admin", "success": False}
        assert ingest.post("/analyze/login", json=body, headers=KEY).status_code == 200


def test_summary_counts_an_attack(seeded_database, owner):
    clear(seeded_database)
    attack("198.51.100.170")
    body = owner.get("/dashboard/summary").json()
    assert body["events_total"] == 16 and body["alerts_total"] == 2
    assert body["alerts_by_level"] == {"medium": 1, "high": 1}
    assert body["top_sources"] == [{"source_ip": "198.51.100.170", "alerts": 2}]
    assert body["active_restrictions"] == 1 and body["pending_approvals"] == 0
    assert body["approval_required"] is False
    assert sum(t["alerts"] for t in body["timeline"]) == 2


def test_alert_list_filters_and_pages(seeded_database, owner):
    clear(seeded_database)
    attack("198.51.100.171")
    everything = owner.get("/dashboard/alerts").json()
    assert everything["total"] == 2
    assert [a["level"] for a in everything["alerts"]] == ["high", "medium"]
    assert everything["alerts"][0]["reasons"] and everything["alerts"][0]["explanation"] is None
    high = owner.get("/dashboard/alerts?level=high").json()
    assert high["total"] == 1 and high["alerts"][0]["applied_action"] == "temp_block"
    page = owner.get("/dashboard/alerts?limit=1&offset=1").json()
    assert page["total"] == 2 and [a["level"] for a in page["alerts"]] == ["medium"]
    assert owner.get("/dashboard/alerts?source_ip=198.51.100.171").json()["total"] == 2
    nobody = owner.get("/dashboard/alerts?source_ip=203.0.113.1").json()
    assert nobody["total"] == 0 and nobody["alerts"] == []


def test_tenants_cannot_see_each_others_alerts(seeded_database, owner, other_owner):
    clear(seeded_database)
    attack("198.51.100.172")
    alert_id = owner.get("/dashboard/alerts").json()["alerts"][0]["id"]
    assert owner.get(f"/dashboard/alerts/{alert_id}").status_code == 200
    assert other_owner.get(f"/dashboard/alerts/{alert_id}").status_code == 404
    assert other_owner.get("/dashboard/alerts").json()["total"] == 0
    other = other_owner.get("/dashboard/summary").json()
    assert other["alerts_total"] == 0 and other["events_total"] == 0
    assert other["active_restrictions"] == 0 and other["top_sources"] == []


def test_bad_parameters_are_rejected(owner):
    assert owner.get("/dashboard/alerts?limit=1000").status_code == 422
    assert owner.get("/dashboard/alerts?limit=0").status_code == 422
    assert owner.get("/dashboard/alerts?offset=-1").status_code == 422
    assert owner.get("/dashboard/alerts?level=bogus").status_code == 422
    assert owner.get("/dashboard/summary?hours=0").status_code == 422
    assert owner.get("/dashboard/summary?hours=100000").status_code == 422


def test_every_dashboard_endpoint_requires_a_login():
    for path in ("/dashboard/summary", "/dashboard/alerts", "/dashboard/alerts/1"):
        assert ingest.get(path).status_code == 401
        assert ingest.get(path, headers=KEY).status_code == 401    # an API key is not a login
