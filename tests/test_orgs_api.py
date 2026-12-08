from fastapi.testclient import TestClient

from api.main import app
from tests.conftest import (CSRF, DEMO, DEMO_ORG, OTHER, OTHER_ORG, STAGING, make_key,
                            member_client, onboard, register_client)

ingest = TestClient(app)


def fail_logins(key, ip, attempts=16):
    last = None
    for _ in range(attempts):
        body = {"system_id": "web", "source_ip": ip, "username": "admin", "success": False}
        last = ingest.post("/analyze/login", json=body, headers={"X-API-Key": key})
    return last


def test_onboarding_flow_end_to_end():
    client, _ = register_client()
    assert client.get("/orgs").json() == {"organisations": []}
    org_id, project_id = onboard(client)
    key = make_key(client, project_id)
    last = fail_logins(key, "198.51.100.201")
    assert last.status_code == 200
    body = last.json()
    assert body["action"] == "temp_block" and body["simulated"] is True
    assert body["tenant_id"] == project_id
    summary = client.get(f"/projects/{project_id}/summary").json()
    assert summary["events_total"] == 16 and summary["alerts_total"] == 2
    assert summary["active_restrictions"] == 1
    blocks = client.get(f"/projects/{project_id}/blocks").json()["active"]
    assert [b["source_ip"] for b in blocks] == ["198.51.100.201"]
    me = client.get("/auth/me").json()
    assert [(m["org_id"], m["role"]) for m in me["memberships"]] == [(org_id, "owner")]


def test_organisation_list_shows_roles_and_project_counts():
    client, _ = register_client()
    org_id, _ = onboard(client)
    assert client.post(f"/orgs/{org_id}/projects",
                       json={"name": "Second app", "environment": "staging"}).status_code == 201
    orgs = client.get("/orgs").json()["organisations"]
    assert len(orgs) == 1
    assert (orgs[0]["id"], orgs[0]["role"], orgs[0]["projects"]) == (org_id, "owner", 2)
    detail = client.get(f"/orgs/{org_id}").json()
    assert detail["organisation"]["name"] == "Acme Ltd" and detail["members"] == 1
    assert sorted(p["name"] for p in detail["projects"]) == ["Second app", "Web shop"]
    listing = client.get(f"/orgs/{org_id}/projects").json()["projects"]
    assert sorted(p["environment"] for p in listing) == ["production", "staging"]


def test_other_organisations_and_strangers_see_nothing(owner, other_owner, stranger):
    for client in (other_owner, stranger):
        assert client.get(f"/orgs/{DEMO_ORG}").status_code == 404
        assert client.get(f"/orgs/{DEMO_ORG}/projects").status_code == 404
        assert client.get(f"/projects/{DEMO}").status_code == 404
        assert client.get(f"/projects/{DEMO}/blocks").status_code == 404
        assert client.post(f"/orgs/{DEMO_ORG}/projects", json={"name": "Sneaky app"}).status_code == 404
    assert stranger.get("/orgs").json() == {"organisations": []}
    assert [o["id"] for o in other_owner.get("/orgs").json()["organisations"]] == [OTHER_ORG]
    assert owner.get(f"/projects/{DEMO}").status_code == 200
    assert owner.get("/projects/does_not_exist").status_code == 404


def test_only_owners_and_admins_can_manage(seeded_database):
    owner_client, _ = register_client()
    org_id, project_id = onboard(owner_client)
    analyst = member_client(seeded_database, org_id, "analyst")
    auditor = member_client(seeded_database, org_id, "auditor")
    admin = member_client(seeded_database, org_id, "admin")
    for who in (analyst, auditor):
        assert who.get(f"/orgs/{org_id}").status_code == 200
        assert who.get(f"/projects/{project_id}").status_code == 200
        assert who.post(f"/orgs/{org_id}/projects", json={"name": "Nope app"}).status_code == 403
        assert who.patch(f"/projects/{project_id}", json={"description": "x"}).status_code == 403
        assert who.get(f"/projects/{project_id}/api-keys").status_code == 403
        assert who.post(f"/projects/{project_id}/api-keys", json={"system_id": "web"}).status_code == 403
        assert who.post(f"/projects/{project_id}/archive").status_code == 403
    assert admin.post(f"/orgs/{org_id}/projects", json={"name": "Admin made this"}).status_code == 201
    assert admin.post(f"/projects/{project_id}/api-keys", json={"system_id": "web"}).status_code == 201


def test_member_list_is_for_owners_and_admins(seeded_database):
    owner_client, email = register_client()
    org_id, _ = onboard(owner_client)
    admin = member_client(seeded_database, org_id, "admin")
    analyst = member_client(seeded_database, org_id, "analyst")
    members = owner_client.get(f"/orgs/{org_id}/members").json()["members"]
    assert sorted(m["role"] for m in members) == ["admin", "analyst", "owner"]
    assert email in [m["email"] for m in members]
    assert all("password" not in key for m in members for key in m)
    assert admin.get(f"/orgs/{org_id}/members").status_code == 200
    assert analyst.get(f"/orgs/{org_id}/members").status_code == 403


def test_a_project_can_be_edited_and_edits_are_validated():
    client, _ = register_client()
    org_id, project_id = onboard(client)
    assert client.post(f"/orgs/{org_id}/projects", json={"name": "Docs site"}).status_code == 201
    ok = client.patch(f"/projects/{project_id}",
                      json={"name": "  Web   shop v2 ", "environment": "staging",
                            "description": "Main storefront"})
    assert ok.status_code == 200
    project = ok.json()["project"]
    assert (project["name"], project["environment"], project["description"]) == (
        "Web shop v2", "staging", "Main storefront")
    assert client.patch(f"/projects/{project_id}", json={"environment": "moon"}).status_code == 422
    assert client.patch(f"/projects/{project_id}", json={"name": "x"}).status_code == 422
    assert client.patch(f"/projects/{project_id}",
                        json={"name": "<script>alert(1)</script>"}).status_code == 422
    assert client.patch(f"/projects/{project_id}", json={"name": "docs SITE"}).status_code == 409
    assert client.get(f"/projects/{project_id}").json()["project"]["name"] == "Web shop v2"


def test_archiving_a_project_stops_ingestion_and_restoring_resumes_it():
    client, _ = register_client()
    _, project_id = onboard(client)
    key = make_key(client, project_id)
    assert fail_logins(key, "198.51.100.202", attempts=1).status_code == 200
    assert client.post(f"/projects/{project_id}/archive").status_code == 200
    assert fail_logins(key, "198.51.100.202", attempts=1).status_code == 401
    assert client.get(f"/projects/{project_id}").json()["project"]["archived"] is True
    assert client.get(f"/projects/{project_id}/summary").status_code == 200     # still readable
    assert client.patch(f"/projects/{project_id}", json={"description": "x"}).status_code == 409
    assert client.post(f"/projects/{project_id}/restore").status_code == 200
    assert fail_logins(key, "198.51.100.202", attempts=1).status_code == 200
    assert client.get(f"/projects/{project_id}").json()["project"]["archived"] is False


def test_api_key_lifecycle(monkeypatch):
    client, _ = register_client()
    _, project_id = onboard(client)
    created = client.post(f"/projects/{project_id}/api-keys", json={"system_id": "web"})
    assert created.status_code == 201
    body = created.json()
    key = body["key"]
    assert key.startswith("cs_") and body["key_prefix"] == key[:8]
    assert created.headers["cache-control"] == "no-store"
    listing = client.get(f"/projects/{project_id}/api-keys").json()["keys"]
    assert [k["system_id"] for k in listing] == ["web"]
    assert key not in str(listing) and "key" not in listing[0]
    assert fail_logins(key, "198.51.100.203", attempts=1).status_code == 200
    assert client.post(f"/projects/{project_id}/api-keys", json={"system_id": "bad id!"}).status_code == 422
    intruder, _ = register_client()
    assert intruder.get(f"/projects/{project_id}/api-keys").status_code == 404
    assert intruder.post(f"/projects/{project_id}/api-keys/{body['id']}/revoke").status_code == 404
    revoke = client.post(f"/projects/{project_id}/api-keys/{body['id']}/revoke")
    assert revoke.status_code == 200 and revoke.json() == {"revoked": True}
    assert fail_logins(key, "198.51.100.203", attempts=1).status_code == 401
    assert client.post(f"/projects/{project_id}/api-keys/{body['id']}/revoke").status_code == 404
    assert client.get(f"/projects/{project_id}/api-keys").json()["keys"][0]["revoked"] is True
    monkeypatch.setattr("api.orgs_routes.MAX_KEYS_PER_PROJECT", 1)
    assert client.post(f"/projects/{project_id}/api-keys", json={"system_id": "a"}).status_code == 201
    assert client.post(f"/projects/{project_id}/api-keys", json={"system_id": "b"}).status_code == 409


def test_project_limit_per_organisation(monkeypatch):
    monkeypatch.setattr("db.accounts.MAX_PROJECTS_PER_ORG", 1)
    client, _ = register_client()
    org_id, project_id = onboard(client)
    assert client.post(f"/orgs/{org_id}/projects", json={"name": "One too many"}).status_code == 409
    assert client.post(f"/projects/{project_id}/archive").status_code == 200
    assert client.post(f"/orgs/{org_id}/projects", json={"name": "One too many"}).status_code == 201
    assert client.post(f"/projects/{project_id}/restore").status_code == 409


def test_organisation_limit_per_owner(monkeypatch):
    monkeypatch.setattr("db.accounts.MAX_OWNED_ORGS", 1)
    client, _ = register_client()
    assert client.post("/orgs", json={"name": "First org"}).status_code == 201
    assert client.post("/orgs", json={"name": "Second org"}).status_code == 409


def test_projects_in_one_organisation_are_isolated_from_each_other(owner):
    fail_logins("dev-key-123", "198.51.100.204")
    assert len(owner.get(f"/projects/{DEMO}/blocks").json()["active"]) == 1
    assert owner.get(f"/projects/{STAGING}/blocks").json()["active"] == []
    assert owner.get(f"/projects/{STAGING}/alerts?source_ip=198.51.100.204").json()["total"] == 0
    assert owner.get(f"/projects/{DEMO}/alerts?source_ip=198.51.100.204").json()["total"] == 2
    assert owner.get(f"/projects/{OTHER}/blocks").status_code == 404


def test_creating_an_organisation_requires_a_login_and_the_csrf_header():
    visitor = TestClient(app)
    assert visitor.post("/orgs", json={"name": "Nope org"}, headers=CSRF).status_code == 401
    assert visitor.get("/orgs").status_code == 401
    client, _ = register_client()
    bare = TestClient(app)
    bare.cookies.set("cs_session", client.cookies.get("cs_session"))
    assert bare.post("/orgs", json={"name": "No header"}).status_code == 403
    assert bare.get("/orgs").status_code == 200
