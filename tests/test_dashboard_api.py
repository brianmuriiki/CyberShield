from fastapi.testclient import TestClient
from sqlalchemy import delete

from api.main import app
from db.models import Alert, Event

DEMO = {"X-API-Key": "dev-key-123"}
OTHER = {"X-API-Key": "other-key-456"}
client = TestClient(app)


def clear(factory):
    with factory() as s:
        s.execute(delete(Alert))
        s.execute(delete(Event))
        s.commit()


def attack(ip, headers=DEMO, attempts=16):
    for _ in range(attempts):
        body = {"system_id": "s", "source_ip": ip, "username": "admin", "success": False}
        assert client.post("/analyze/login", json=body, headers=headers).status_code == 200


def test_summary_counts_an_attack(seeded_database):
    clear(seeded_database)
    attack("198.51.100.170")
    body = client.get("/dashboard/summary", headers=DEMO).json()
    assert body["events_total"] == 16 and body["alerts_total"] == 2
    assert body["alerts_by_level"] == {"medium": 1, "high": 1}
    assert body["top_sources"] == [{"source_ip": "198.51.100.170", "alerts": 2}]
    assert body["active_restrictions"] == 1 and body["pending_approvals"] == 0
    assert body["approval_required"] is False
    assert sum(t["alerts"] for t in body["timeline"]) == 2


def test_alert_list_filters_and_pages(seeded_database):
    clear(seeded_database)
    attack("198.51.100.171")
    everything = client.get("/dashboard/alerts", headers=DEMO).json()
    assert everything["total"] == 2
    assert [a["level"] for a in everything["alerts"]] == ["high", "medium"]   # newest first
    assert everything["alerts"][0]["reasons"] and everything["alerts"][0]["explanation"] is None
    high = client.get("/dashboard/alerts?level=high", headers=DEMO).json()
    assert high["total"] == 1 and high["alerts"][0]["applied_action"] == "temp_block"
    page = client.get("/dashboard/alerts?limit=1&offset=1", headers=DEMO).json()
    assert page["total"] == 2 and [a["level"] for a in page["alerts"]] == ["medium"]
    mine = client.get("/dashboard/alerts?source_ip=198.51.100.171", headers=DEMO).json()
    assert mine["total"] == 2
    nobody = client.get("/dashboard/alerts?source_ip=203.0.113.1", headers=DEMO).json()
    assert nobody["total"] == 0 and nobody["alerts"] == []


def test_tenants_cannot_see_each_others_alerts(seeded_database):
    clear(seeded_database)
    attack("198.51.100.172")
    alert_id = client.get("/dashboard/alerts", headers=DEMO).json()["alerts"][0]["id"]
    assert client.get(f"/dashboard/alerts/{alert_id}", headers=DEMO).status_code == 200
    assert client.get(f"/dashboard/alerts/{alert_id}", headers=OTHER).status_code == 404
    assert client.get("/dashboard/alerts", headers=OTHER).json()["total"] == 0
    other = client.get("/dashboard/summary", headers=OTHER).json()
    assert other["alerts_total"] == 0 and other["events_total"] == 0
    assert other["active_restrictions"] == 0 and other["top_sources"] == []


def test_bad_parameters_are_rejected():
    assert client.get("/dashboard/alerts?limit=1000", headers=DEMO).status_code == 422
    assert client.get("/dashboard/alerts?limit=0", headers=DEMO).status_code == 422
    assert client.get("/dashboard/alerts?offset=-1", headers=DEMO).status_code == 422
    assert client.get("/dashboard/alerts?level=bogus", headers=DEMO).status_code == 422
    assert client.get("/dashboard/summary?hours=0", headers=DEMO).status_code == 422
    assert client.get("/dashboard/summary?hours=100000", headers=DEMO).status_code == 422


def test_every_dashboard_endpoint_requires_a_key():
    for path in ("/dashboard/summary", "/dashboard/alerts", "/dashboard/alerts/1"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"X-API-Key": "nope"}).status_code == 401
