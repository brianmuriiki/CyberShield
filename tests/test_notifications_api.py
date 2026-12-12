from fastapi.testclient import TestClient

from api.main import app
from core.mailer import get_mailer
from tests.conftest import make_key, member_client, onboard, register_client

ingest = TestClient(app)


def fail_logins(key, ip, attempts=16):
    for _ in range(attempts):
        r = ingest.post("/analyze/login", headers={"X-API-Key": key},
                        json={"system_id": "web", "source_ip": ip,
                              "username": "admin", "success": False})
        assert r.status_code == 200


def sent(kind):
    return [m for m in get_mailer().sent if m.kind == kind]


def setup():
    owner, email = register_client()
    org_id, project_id = onboard(owner)
    return owner, email, org_id, project_id, make_key(owner, project_id)


def test_notification_settings_defaults_roles_and_audit(seeded_database):
    owner, email, org_id, project_id, _ = setup()
    analyst = member_client(seeded_database, org_id, "analyst")
    url = f"/projects/{project_id}/notifications"
    for who in (owner, analyst):
        body = who.get(url).json()
        assert (body["pending_approvals"], body["blocks"]) == (True, True)
    assert analyst.put(url, json={"blocks": False}).status_code == 403
    assert owner.put(url, json={}).status_code == 422
    r = owner.put(url, json={"blocks": False})
    assert r.status_code == 200
    assert (r.json()["pending_approvals"], r.json()["blocks"]) == (True, False)
    assert analyst.get(url).json()["blocks"] is False
    assert owner.put(url, json={"blocks": False}).status_code == 200      # no change, no audit
    entries = owner.get(f"/orgs/{org_id}/audit").json()["entries"]
    changed = [e for e in entries if e["event"] == "notification_settings_changed"]
    assert len(changed) == 1 and changed[0]["details"] == {"blocks": False}
    assert changed[0]["actor_email"] == email


def test_a_block_emails_the_owner_once_per_window():
    owner, email, _, project_id, key = setup()
    fail_logins(key, "198.51.100.10")
    emails = sent("block_notice")
    assert [m.to for m in emails] == [email]
    assert "198.51.100.10" in emails[0].body and "Web shop" in emails[0].subject
    assert f"/projects/{project_id}" in emails[0].body and "simulation" in emails[0].body
    fail_logins(key, "198.51.100.11")               # another attacker within 15 minutes
    assert len(sent("block_notice")) == 1
    assert sent("approval_needed") == []


def test_approve_mode_emails_an_approval_request_instead():
    owner, email, _, project_id, key = setup()
    r = owner.put(f"/projects/{project_id}/protection", json={"mode": "approve"})
    assert r.status_code == 200
    fail_logins(key, "198.51.100.12")
    mails = sent("approval_needed")
    assert [m.to for m in mails] == [email]
    assert "waiting for your approval" in mails[0].subject
    assert sent("block_notice") == []


def test_observe_mode_is_silent():
    owner, _, _, project_id, key = setup()
    owner.put(f"/projects/{project_id}/protection", json={"mode": "observe"})
    fail_logins(key, "198.51.100.13")
    assert sent("block_notice") == [] and sent("approval_needed") == []


def test_a_switched_off_kind_sends_nothing():
    owner, _, _, project_id, key = setup()
    owner.put(f"/projects/{project_id}/notifications", json={"blocks": False})
    fail_logins(key, "198.51.100.14")
    assert sent("block_notice") == []


def test_only_owners_and_admins_are_notified(seeded_database):
    owner, owner_email, org_id, project_id, key = setup()
    admin = member_client(seeded_database, org_id, "admin")
    member_client(seeded_database, org_id, "analyst")
    member_client(seeded_database, org_id, "auditor")
    admin_email = admin.get("/auth/me").json()["user"]["email"]
    fail_logins(key, "198.51.100.15")
    assert sorted(m.to for m in sent("block_notice")) == sorted([owner_email, admin_email])
