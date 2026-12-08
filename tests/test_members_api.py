from fastapi.testclient import TestClient

from api.main import app
from db.members import INVALID
from tests.conftest import (CSRF, make_key, member_client, onboard, register_client,
                            unique_email)


def setup_org():
    owner, _ = register_client()
    org_id, project_id = onboard(owner)
    return owner, org_id, project_id


def invite(owner, org_id, email, role="analyst"):
    r = owner.post(f"/orgs/{org_id}/invitations", json={"email": email, "role": role})
    assert r.status_code == 201, r.text
    return r.json()


def join(owner, org_id, role="analyst"):
    """Invites a brand-new account, which registers and accepts. Returns (client, email)."""
    email = unique_email("mate")
    token = invite(owner, org_id, email, role)["token"]
    client, _ = register_client(email)
    assert client.post("/invitations/accept", json={"token": token}).status_code == 200
    return client, email


def test_invitation_flow_end_to_end():
    owner, org_id, project_id = setup_org()
    email = unique_email("invitee")
    body = invite(owner, org_id, email, "analyst")
    token = body["token"]
    assert token.startswith("inv_") and body["invitation"]["email"] == email
    assert "token" not in body["invitation"]
    listing = owner.get(f"/orgs/{org_id}/invitations").json()["invitations"]
    assert [i["email"] for i in listing] == [email] and "token" not in str(listing)
    invitee, _ = register_client(email)
    assert invitee.get(f"/orgs/{org_id}").status_code == 404           # not a member yet
    r = invitee.post("/invitations/accept", json={"token": token})
    assert r.status_code == 200
    assert r.json()["role"] == "analyst" and r.json()["organisation"]["id"] == org_id
    assert invitee.get(f"/projects/{project_id}/summary").status_code == 200
    assert invitee.get(f"/orgs/{org_id}/members").status_code == 403    # analysts cannot list members
    assert owner.get(f"/orgs/{org_id}/invitations").json()["invitations"] == []
    roles = sorted(m["role"] for m in owner.get(f"/orgs/{org_id}/members").json()["members"])
    assert roles == ["analyst", "owner"]
    assert invitee.post("/invitations/accept", json={"token": token}).status_code == 404


def test_the_wrong_account_cannot_use_an_invitation():
    owner, org_id, _ = setup_org()
    token = invite(owner, org_id, unique_email("target"))["token"]
    eve, _ = register_client()
    r = eve.post("/invitations/accept", json={"token": token})
    assert r.status_code == 404 and r.json() == {"detail": INVALID}
    assert eve.get("/orgs").json() == {"organisations": []}
    assert TestClient(app).post("/invitations/accept", json={"token": token},
                                headers=CSRF).status_code == 401
    bare = TestClient(app)                      # has the cookie but sends no CSRF header
    bare.cookies.set("cs_session", eve.cookies.get("cs_session"))
    assert bare.post("/invitations/accept", json={"token": token}).status_code == 403


def test_only_managers_can_invite_and_only_owners_can_invite_owners(seeded_database):
    owner, org_id, _ = setup_org()
    analyst = member_client(seeded_database, org_id, "analyst")
    auditor = member_client(seeded_database, org_id, "auditor")
    admin = member_client(seeded_database, org_id, "admin")
    for who in (analyst, auditor):
        body = {"email": unique_email(), "role": "analyst"}
        assert who.post(f"/orgs/{org_id}/invitations", json=body).status_code == 403
        assert who.get(f"/orgs/{org_id}/invitations").status_code == 403
    assert admin.post(f"/orgs/{org_id}/invitations",
                      json={"email": unique_email(), "role": "owner"}).status_code == 403
    assert admin.post(f"/orgs/{org_id}/invitations",
                      json={"email": unique_email(), "role": "admin"}).status_code == 201
    assert owner.post(f"/orgs/{org_id}/invitations",
                      json={"email": unique_email(), "role": "owner"}).status_code == 201
    assert owner.post(f"/orgs/{org_id}/invitations",
                      json={"email": "not-an-email", "role": "analyst"}).status_code == 422
    assert owner.post(f"/orgs/{org_id}/invitations",
                      json={"email": unique_email(), "role": "superuser"}).status_code == 422


def test_non_members_cannot_see_or_use_organisation_pages():
    _, org_id, _ = setup_org()
    stranger, _ = register_client()
    assert stranger.get(f"/orgs/{org_id}/invitations").status_code == 404
    assert stranger.post(f"/orgs/{org_id}/invitations",
                         json={"email": unique_email(), "role": "analyst"}).status_code == 404
    assert stranger.get(f"/orgs/{org_id}/audit").status_code == 404
    assert stranger.post(f"/orgs/{org_id}/leave").status_code == 404


def test_revoking_an_invitation():
    owner, org_id, _ = setup_org()
    email = unique_email("late")
    body = invite(owner, org_id, email)
    inv_id, token = body["invitation"]["id"], body["token"]
    other, other_org, _ = setup_org()
    assert other.post(f"/orgs/{other_org}/invitations/{inv_id}/revoke").status_code == 404
    assert len(owner.get(f"/orgs/{org_id}/invitations").json()["invitations"]) == 1
    assert owner.post(f"/orgs/{org_id}/invitations/{inv_id}/revoke").status_code == 200
    invitee, _ = register_client(email)
    assert invitee.post("/invitations/accept", json={"token": token}).status_code == 404
    assert owner.post(f"/orgs/{org_id}/invitations/{inv_id}/revoke").status_code == 404


def test_role_changes_and_removal_through_the_api():
    owner, org_id, _ = setup_org()
    member, member_email = join(owner, org_id, "analyst")
    members = owner.get(f"/orgs/{org_id}/members").json()["members"]
    member_id = next(m["user_id"] for m in members if m["email"] == member_email)
    owner_id = next(m["user_id"] for m in members if m["role"] == "owner")
    r = owner.patch(f"/orgs/{org_id}/members/{member_id}", json={"role": "admin"})
    assert r.status_code == 200 and r.json()["member"] == {"user_id": member_id, "role": "admin"}
    assert member.get(f"/orgs/{org_id}/members").status_code == 200       # now an admin
    assert member.patch(f"/orgs/{org_id}/members/{owner_id}", json={"role": "analyst"}).status_code == 403
    assert member.delete(f"/orgs/{org_id}/members/{owner_id}").status_code == 403
    assert owner.patch(f"/orgs/{org_id}/members/{owner_id}", json={"role": "admin"}).status_code == 409
    assert owner.post(f"/orgs/{org_id}/leave").status_code == 409
    assert owner.delete(f"/orgs/{org_id}/members/{owner_id}").status_code == 409
    assert owner.patch(f"/orgs/{org_id}/members/{member_id}", json={"role": "superuser"}).status_code == 422
    assert owner.patch(f"/orgs/{org_id}/members/999999", json={"role": "admin"}).status_code == 404
    assert owner.delete(f"/orgs/{org_id}/members/{member_id}").status_code == 200
    assert member.get(f"/orgs/{org_id}").status_code == 404                # access ends at once


def test_leaving_an_organisation():
    owner, org_id, _ = setup_org()
    leaver, _ = join(owner, org_id, "analyst")
    assert leaver.get(f"/orgs/{org_id}").status_code == 200
    assert leaver.post(f"/orgs/{org_id}/leave").json() == {"left": True}
    assert leaver.get(f"/orgs/{org_id}").status_code == 404
    assert leaver.get("/orgs").json() == {"organisations": []}
    assert leaver.post(f"/orgs/{org_id}/leave").status_code == 404


def test_the_organisation_audit_log_names_the_people(seeded_database):
    owner, org_id, project_id = setup_org()
    make_key(owner, project_id)
    auditor, auditor_email = join(owner, org_id, "auditor")
    data = owner.get(f"/orgs/{org_id}/audit").json()
    events = [e["event"] for e in data["entries"]]
    for wanted in ("org_created", "project_created", "api_key_created",
                   "member_invited", "invitation_accepted"):
        assert wanted in events
    me = owner.get("/auth/me").json()["user"]
    invited = next(e for e in data["entries"] if e["event"] == "member_invited")
    assert invited["actor"] == f"user:{me['id']}" and invited["actor_email"] == me["email"]
    assert invited["details"]["email"] == auditor_email
    assert "inv_" not in str(data)
    assert auditor.get(f"/orgs/{org_id}/audit").status_code == 200
    analyst = member_client(seeded_database, org_id, "analyst")
    assert analyst.get(f"/orgs/{org_id}/audit").status_code == 403
    page = owner.get(f"/orgs/{org_id}/audit?limit=2&offset=0").json()
    assert len(page["entries"]) == 2 and page["total"] >= 5
    assert owner.get(f"/orgs/{org_id}/audit?limit=1000").status_code == 422
    other, other_org, _ = setup_org()
    other_events = [e["event"] for e in other.get(f"/orgs/{other_org}/audit").json()["entries"]]
    assert "member_invited" not in other_events
