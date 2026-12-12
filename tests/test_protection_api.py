from fastapi.testclient import TestClient

from api.main import app
from tests.conftest import CSRF, DEMO, DEMO_ORG, make_key, onboard, register_client

P = f"/projects/{DEMO}"
KEY = {"X-API-Key": "dev-key-123"}
ingest = TestClient(app)


def attack(ip, key="dev-key-123", attempts=16):
    last = None
    for _ in range(attempts):
        r = ingest.post("/analyze/login", headers={"X-API-Key": key},
                        json={"system_id": "s", "source_ip": ip,
                              "username": "admin", "success": False})
        assert r.status_code == 200
        last = r.json()
    return last


def test_protection_state_for_every_role(owner, analyst, auditor):
    for who in (owner, analyst, auditor):
        r = who.get(f"{P}/protection")
        assert r.status_code == 200
        body = r.json()
        assert body["mode"] == "simulate" and body["enforcement_available"] is False
        assert [m["id"] for m in body["modes"]] == ["observe", "simulate", "approve", "enforce"]
        assert [m["available"] for m in body["modes"]] == [True, True, True, False]
        assert "not available" in body["modes"][3]["reason"].lower()
        assert set(body["readiness"]) == {"has_api_key", "events_received", "days_of_data",
                                          "alerts_last_30_days", "approvals_decided",
                                          "rejection_rate"}


def test_only_owners_and_admins_can_change_the_mode(owner, admin, analyst, auditor):
    for who in (analyst, auditor):
        assert who.put(f"{P}/protection", json={"mode": "observe"}).status_code == 403
    r = admin.put(f"{P}/protection", json={"mode": "observe"})
    assert r.status_code == 200
    assert (r.json()["mode"], r.json()["changed"]) == ("observe", True)
    again = owner.put(f"{P}/protection", json={"mode": "observe"})
    assert (again.json()["mode"], again.json()["changed"]) == ("observe", False)
    assert analyst.get(f"{P}/protection").json()["mode"] == "observe"


def test_enforce_is_not_available_and_bad_modes_are_rejected(owner):
    assert owner.put(f"{P}/protection", json={"mode": "enforce"}).status_code == 409
    assert owner.put(f"{P}/protection", json={"mode": "bogus"}).status_code == 422
    assert owner.put(f"{P}/protection", json={}).status_code == 422
    assert owner.get(f"{P}/protection").json()["mode"] == "simulate"


def test_protection_is_private(stranger):
    assert stranger.get(f"{P}/protection").status_code == 404
    assert stranger.put(f"{P}/protection", json={"mode": "observe"}).status_code == 404
    visitor = TestClient(app)
    assert visitor.get(f"{P}/protection").status_code == 401
    assert visitor.put(f"{P}/protection", json={"mode": "observe"},
                       headers=CSRF).status_code == 401
    assert visitor.get(f"{P}/protection", headers=KEY).status_code == 401


def test_observe_mode_reports_but_restricts_nothing(owner):
    assert owner.put(f"{P}/protection", json={"mode": "observe"}).status_code == 200
    ip = "198.51.100.250"
    last = attack(ip)
    assert last["action"] == "log" and last["enforcement"]["state"] == "observed"
    assert last["enforcement"]["recommended_action"] == "temp_block"
    assert owner.get(f"{P}/blocks").json()["active"] == []
    alerts = owner.get(f"{P}/alerts?source_ip={ip}").json()
    assert alerts["total"] == 1
    a = alerts["alerts"][0]
    assert (a["state"], a["applied_action"], a["recommended_action"]) == (
        "observed", "log", "rate_limit")


def test_switching_to_observe_ends_restrictions_and_going_back_resumes(owner):
    attack("198.51.100.251")
    assert len(owner.get(f"{P}/blocks").json()["active"]) == 1
    assert owner.put(f"{P}/protection", json={"mode": "observe"}).json()["mode"] == "observe"
    assert owner.get(f"{P}/blocks").json()["active"] == []
    assert owner.get(f"{P}/summary").json()["active_restrictions"] == 0
    owner.put(f"{P}/protection", json={"mode": "simulate"})
    assert attack("198.51.100.252")["action"] == "temp_block"


def test_mode_changes_are_audited_with_the_person(owner):
    me = owner.get("/auth/me").json()["user"]
    owner.put(f"{P}/protection", json={"mode": "approve"})
    assert owner.get(f"{P}/approvals").json()["approval_required"] is True
    entries = owner.get(f"/orgs/{DEMO_ORG}/audit").json()["entries"]
    changed = [e for e in entries if e["event"] == "protection_mode_changed"]
    assert changed and changed[0]["actor_email"] == me["email"]
    assert changed[0]["details"] == {"from_mode": "simulate", "to_mode": "approve",
                                     "ended_restrictions": 0}


def test_the_settings_view_shows_the_ladder_level(owner):
    assert owner.get(f"{P}/settings").json()["protection"]["level"] == "simulate"
    owner.put(f"{P}/protection", json={"mode": "observe"})
    assert owner.get(f"{P}/settings").json()["protection"]["level"] == "observe"


def test_readiness_follows_real_data():
    client, _ = register_client()
    _, project_id = onboard(client)
    url = f"/projects/{project_id}/protection"
    assert client.get(url).json()["readiness"] == {
        "has_api_key": False, "events_received": 0, "days_of_data": 0,
        "alerts_last_30_days": 0, "approvals_decided": 0, "rejection_rate": None}
    attack("198.51.100.249", key=make_key(client, project_id))
    assert client.get(url).json()["readiness"] == {
        "has_api_key": True, "events_received": 16, "days_of_data": 0,
        "alerts_last_30_days": 2, "approvals_decided": 0, "rejection_rate": None}
