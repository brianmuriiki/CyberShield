from fastapi.testclient import TestClient

from api.main import app
from tests.conftest import (DEMO, DEMO_ORG, OTHER, make_key, member_client, onboard,
                            register_client)

ingest = TestClient(app)
KEY = {"X-API-Key": "dev-key-123"}


def fail_logins(key, ip, attempts=16):
    for _ in range(attempts):
        r = ingest.post("/analyze/login", headers={"X-API-Key": key},
                        json={"system_id": "web", "source_ip": ip,
                              "username": "admin", "success": False})
        assert r.status_code == 200


def test_project_analysis_reflects_an_attack(seeded_database):
    owner, _ = register_client()
    org_id, project_id = onboard(owner)
    key = make_key(owner, project_id)
    fail_logins(key, "198.51.100.230")
    r = owner.get(f"/projects/{project_id}/analysis?days=7")
    assert r.status_code == 200
    body = r.json()
    assert body["totals"]["events"] == 16 and body["totals"]["alerts"] == 2
    assert body["totals"]["alerts_by_level"] == {"medium": 1, "high": 1}
    assert len(body["timeline"]) == 7 and sum(t["alerts"] for t in body["timeline"]) == 2
    assert body["top_sources"][0]["source_ip"] == "198.51.100.230"
    assert body["top_sources"][0]["projects_hit"] == 1
    assert body["decisions"]["by_state"] == {"would_apply": 2}
    assert body["health"] == {"active_keys": 1}


def test_a_source_hitting_two_projects_is_correlated():
    owner, _ = register_client()
    org_id, first = onboard(owner, project_name="Shop")
    second = owner.post(f"/orgs/{org_id}/projects", json={"name": "Docs"}).json()["project"]["id"]
    for project_id in (first, second):
        fail_logins(make_key(owner, project_id), "198.51.100.231", attempts=7)
    body = owner.get(f"/projects/{first}/analysis").json()
    assert body["top_sources"][0]["projects_hit"] == 2
    overview = owner.get(f"/orgs/{org_id}/overview").json()
    shared = overview["shared_attackers"]
    assert [s["source_ip"] for s in shared] == ["198.51.100.231"]
    assert sorted(p["name"] for p in shared[0]["projects"]) == ["Docs", "Shop"]


def test_analysis_parameters_are_validated_and_access_is_enforced(owner, stranger):
    assert owner.get(f"/projects/{DEMO}/analysis?days=0").status_code == 422
    assert owner.get(f"/projects/{DEMO}/analysis?days=91").status_code == 422
    assert owner.get(f"/projects/{DEMO}/analysis?days=abc").status_code == 422
    assert stranger.get(f"/projects/{DEMO}/analysis").status_code == 404
    visitor = TestClient(app)
    assert visitor.get(f"/projects/{DEMO}/analysis").status_code == 401
    assert visitor.get(f"/projects/{DEMO}/analysis", headers=KEY).status_code == 401


def test_every_role_can_read_the_analysis_views(seeded_database, owner, analyst, auditor):
    for who in (owner, analyst, auditor):
        assert who.get(f"/projects/{DEMO}/analysis").status_code == 200
        assert who.get(f"/orgs/{DEMO_ORG}/overview").status_code == 200
        assert who.get("/overview").status_code == 200


def test_organisation_overview_lists_projects_and_attention(seeded_database):
    owner, _ = register_client()
    org_id, with_key = onboard(owner, project_name="Live site")
    quiet = owner.post(f"/orgs/{org_id}/projects", json={"name": "No setup"}).json()["project"]["id"]
    fail_logins(make_key(owner, with_key), "198.51.100.232")
    body = owner.get(f"/orgs/{org_id}/overview").json()
    assert body["organisation"]["id"] == org_id
    assert body["totals"]["projects"] == 2 and body["totals"]["alerts_24h"] == 2
    assert body["totals"]["active_restrictions"] == 1
    cards = {c["project_id"]: c for c in body["projects"]}
    assert cards[with_key]["status"] == "connected" and cards[with_key]["active_keys"] == 1
    assert cards[quiet]["status"] == "no_key"
    assert [(a["kind"], a["project_id"]) for a in body["attention"]] == [("no_integration", quiet)]
    assert body["top_sources"][0]["source_ip"] == "198.51.100.232"


def test_the_account_overview_spans_organisations_and_isolates_people():
    me, _ = register_client()
    first_org, first_project = onboard(me, org_name="First Org", project_name="One")
    second_org = me.post("/orgs", json={"name": "Second Org"}).json()["organisation"]["id"]
    second_project = me.post(f"/orgs/{second_org}/projects",
                             json={"name": "Two"}).json()["project"]["id"]
    fail_logins(make_key(me, first_project), "198.51.100.233")
    fail_logins(make_key(me, second_project), "198.51.100.233", attempts=7)
    body = me.get("/overview").json()
    assert body["totals"]["organisations"] == 2 and body["totals"]["projects"] == 2
    assert body["totals"]["alerts_24h"] == 3 and body["totals"]["active_restrictions"] == 2
    assert sorted(o["organisation"]["name"] for o in body["organisations"]) == [
        "First Org", "Second Org"]
    assert all(o["role"] == "owner" for o in body["organisations"])
    # The same address hit one project in each organisation. Organisations are separate
    # tenants, so nothing may be correlated across them.
    assert all(o["shared_attackers"] == [] for o in body["organisations"])
    stranger, _ = register_client()
    empty = stranger.get("/overview").json()
    assert empty["totals"]["organisations"] == 0 and empty["organisations"] == []
    assert empty["attention"] == [] and "198.51.100.233" not in str(empty)


def test_members_only_see_their_own_organisations(seeded_database, owner, other_owner):
    mine = owner.get("/overview").json()
    assert [o["organisation"]["id"] for o in mine["organisations"]] == [DEMO_ORG]
    assert OTHER not in str(mine)
    assert other_owner.get(f"/orgs/{DEMO_ORG}/overview").status_code == 404
    assert other_owner.get(f"/projects/{DEMO}/analysis").status_code == 404
    visitor = TestClient(app)
    assert visitor.get("/overview").status_code == 401
    assert visitor.get(f"/orgs/{DEMO_ORG}/overview", headers=KEY).status_code == 401
