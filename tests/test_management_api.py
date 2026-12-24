from fastapi.testclient import TestClient

from api.main import app
from core.mailer import ConsoleMailer, set_mailer
from tests.conftest import (CSRF, member_client, onboard, register_client,
                            unique_email)


def test_profile_display_name_can_be_updated():
    client, _ = register_client()
    updated = client.patch("/auth/me", json={"name": "  New   Name "})
    assert updated.status_code == 200
    assert updated.json()["user"]["name"] == "New Name"
    assert client.get("/auth/me").json()["user"]["name"] == "New Name"
    assert client.patch("/auth/me", json={"name": "<script>x</script>"}).status_code == 422
    bare = TestClient(app)
    bare.cookies.set("cs_session", client.cookies.get("cs_session"))
    assert bare.patch("/auth/me", json={"name": "No csrf"}).status_code == 403
    assert TestClient(app).patch("/auth/me", json={"name": "Anon"}).status_code == 401


def test_development_outbox_responses_say_outbox_instead_of_sent(tmp_path):
    set_mailer(ConsoleMailer(tmp_path))
    client, email = register_client(verified=False)
    r = client.post("/auth/verify-email/request")
    assert r.status_code == 200 and r.json()["sent"] is True
    assert r.json()["delivery"] == "outbox"
    anon = TestClient(app)
    anon.headers.update(CSRF)
    r = anon.post("/auth/forgot-password", json={"email": email})
    assert r.status_code == 202 and r.json()["delivery"] == "outbox"
    assert list(tmp_path.iterdir())


def test_organisation_can_be_renamed_by_managers_only(seeded_database):
    owner, _ = register_client()
    org_id, _ = onboard(owner, org_name="Old Name")
    renamed = owner.patch(f"/orgs/{org_id}", json={"name": "  New   Name "})
    assert renamed.status_code == 200
    assert renamed.json()["organisation"]["name"] == "New Name"
    assert owner.get(f"/orgs/{org_id}").json()["organisation"]["name"] == "New Name"
    assert owner.patch(f"/orgs/{org_id}", json={"name": " "}).status_code == 422
    admin = member_client(seeded_database, org_id, "admin")
    assert admin.patch(f"/orgs/{org_id}", json={"name": "Admin Name"}).status_code == 200
    analyst = member_client(seeded_database, org_id, "analyst")
    assert analyst.patch(f"/orgs/{org_id}", json={"name": "Nope"}).status_code == 403
    stranger, _ = register_client()
    assert stranger.patch(f"/orgs/{org_id}", json={"name": "Nope"}).status_code == 404
    events = [e["event"] for e in owner.get(f"/orgs/{org_id}/audit").json()["entries"]]
    assert events.count("organisation_renamed") == 2


def test_only_owners_can_archive_an_organisation(seeded_database):
    owner, _ = register_client()
    org_id, _ = onboard(owner, org_name="Retiring Org")
    admin = member_client(seeded_database, org_id, "admin")
    assert admin.delete(f"/orgs/{org_id}").status_code == 403
    assert owner.delete(f"/orgs/{org_id}").json() == {"deleted": True}
    assert owner.get(f"/orgs/{org_id}").status_code == 404
    assert org_id not in [o["id"] for o in owner.get("/orgs").json()["organisations"]]
    assert owner.delete(f"/orgs/{org_id}").status_code == 404


def test_archived_project_can_only_be_deleted_by_its_owner(seeded_database):
    owner, _ = register_client()
    org_id, project_id = onboard(owner)
    assert owner.delete(f"/projects/{project_id}").status_code == 409
    assert owner.post(f"/projects/{project_id}/archive").status_code == 200
    admin = member_client(seeded_database, org_id, "admin")
    assert admin.delete(f"/projects/{project_id}").status_code == 403
    assert owner.delete(f"/projects/{project_id}").json() == {"deleted": True}
    assert owner.get(f"/projects/{project_id}").status_code == 404
    assert owner.get(f"/orgs/{org_id}/projects?include_archived=true").json()["projects"] == []
    detail = owner.get(f"/orgs/{org_id}").json()
    assert detail["organisation"]["name"] and detail["projects"] == []
    events = [e["event"] for e in owner.get(f"/orgs/{org_id}/audit").json()["entries"]]
    assert "project_deleted" in events and "project_created" in events


def test_summary_reports_live_status_and_active_keys():
    client, _ = register_client()
    org_id, project_id = onboard(client)
    summary = client.get(f"/projects/{project_id}/summary").json()
    assert summary["status"] == "no_key" and summary["active_keys"] == 0
    key = client.post(f"/projects/{project_id}/api-keys", json={"system_id": "web"}).json()["key"]
    summary = client.get(f"/projects/{project_id}/summary").json()
    assert summary["status"] == "waiting" and summary["active_keys"] == 1
    response = client.post("/analyze/login", headers={"X-API-Key": key},
                           json={"system_id": "web", "source_ip": "198.51.100.99",
                                 "username": "alice", "success": False})
    assert response.status_code == 200
    summary = client.get(f"/projects/{project_id}/summary").json()
    assert summary["status"] == "connected" and summary["last_event_at"]


def test_resend_invitation_replaces_the_previous_token(seeded_database):
    owner, _ = register_client()
    org_id, _ = onboard(owner)
    email = unique_email("resend")
    first = owner.post(f"/orgs/{org_id}/invitations", json={"email": email, "role": "analyst"})
    assert first.status_code == 201 and first.json()["email_delivery"]
    invitation_id = first.json()["invitation"]["id"]
    resent = owner.post(f"/orgs/{org_id}/invitations/{invitation_id}/resend")
    assert resent.status_code == 201
    new_token = resent.json()["token"]
    assert resent.json()["invitation"]["email"] == email and resent.json()["email_delivery"]
    assert new_token != first.json()["token"]
    invitee, _ = register_client(email)
    assert invitee.post("/invitations/accept", json={"token": first.json()["token"]}).status_code == 404
    assert invitee.post("/invitations/accept", json={"token": new_token}).status_code == 200
    assert len(owner.get(f"/orgs/{org_id}/invitations").json()["invitations"]) == 0
    assert owner.post(f"/orgs/{org_id}/invitations/{invitation_id}/resend").status_code == 404


def test_resend_invitation_permissions(seeded_database):
    owner, _ = register_client()
    org_id, _ = onboard(owner)
    analyst_email = unique_email("resend-analyst")
    analyst_inv = owner.post(f"/orgs/{org_id}/invitations",
                             json={"email": analyst_email, "role": "analyst"}).json()
    owner_inv = owner.post(f"/orgs/{org_id}/invitations",
                           json={"email": unique_email("resend-owner"), "role": "owner"}).json()
    analyst = member_client(seeded_database, org_id, "analyst")
    admin = member_client(seeded_database, org_id, "admin")
    assert analyst.post(f"/orgs/{org_id}/invitations/{analyst_inv['invitation']['id']}/resend").status_code == 403
    assert admin.post(f"/orgs/{org_id}/invitations/{owner_inv['invitation']['id']}/resend").status_code == 403
    assert admin.post(f"/orgs/{org_id}/invitations/{analyst_inv['invitation']['id']}/resend").status_code == 201
    other, _ = register_client()
    other_org, _ = onboard(other)
    assert other.post(f"/orgs/{other_org}/invitations/{analyst_inv['invitation']['id']}/resend").status_code == 404
    assert owner_inv["invitation"]["role"] == "owner" and owner_inv["token"]


def test_archived_organisation_can_be_restored_by_its_owner(seeded_database):
    owner, _ = register_client()
    org_id, _ = onboard(owner, org_name="Restorable Org")
    admin = member_client(seeded_database, org_id, "admin")
    stranger, _ = register_client()
    assert owner.delete(f"/orgs/{org_id}").status_code == 200
    assert org_id not in [o["id"] for o in owner.get("/orgs").json()["organisations"]]
    archived = owner.get("/orgs?include_archived=true").json()["organisations"]
    row = next(o for o in archived if o["id"] == org_id)
    assert row["archived"] is True and row["role"] == "owner"
    assert owner.get(f"/orgs/{org_id}").status_code == 404
    assert admin.post(f"/orgs/{org_id}/restore").status_code == 403
    assert stranger.post(f"/orgs/{org_id}/restore").status_code == 404
    restored = owner.post(f"/orgs/{org_id}/restore")
    assert restored.status_code == 200
    assert restored.json()["organisation"]["archived"] is False
    assert owner.get(f"/orgs/{org_id}").status_code == 200
    assert admin.get(f"/orgs/{org_id}").status_code == 200
    events = [e["event"] for e in owner.get(f"/orgs/{org_id}/audit").json()["entries"]]
    assert "organisation_restored" in events
