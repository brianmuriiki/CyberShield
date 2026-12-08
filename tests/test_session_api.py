from fastapi.testclient import TestClient

from api.main import app
from db.models import AuditLog
from db.users import create_user, find_user, set_active
from tests.conftest import CSRF, DEMO, DEMO_ORG, PASSWORD, login_client, unique_email

NEW = "another long passphrase 77"
WRONG = "wrong password entirely 1"
P = f"/projects/{DEMO}"


def raw_login(email, password=PASSWORD, headers=CSRF):
    client = TestClient(app)
    return client, client.post("/auth/login", json={"email": email, "password": password},
                               headers=headers)


def raw_register(email, password=PASSWORD, name="Test Person", headers=CSRF):
    client = TestClient(app)
    return client, client.post("/auth/register",
                               json={"email": email, "password": password, "name": name},
                               headers=headers)


def test_login_sets_a_hardened_cookie_and_returns_no_secrets():
    _, r = raw_login("owner@demo.example")
    assert r.status_code == 200
    body = r.json()
    assert body["user"]["email"] == "owner@demo.example"
    assert [(m["org_id"], m["role"]) for m in body["memberships"]] == [(DEMO_ORG, "owner")]
    assert "password" not in r.text
    cookie = r.headers["set-cookie"].lower()
    for part in ("cs_session=", "httponly", "samesite=strict", "path=/", "max-age=43200"):
        assert part in cookie
    assert r.headers["cache-control"] == "no-store"


def test_login_requires_the_csrf_header():
    _, r = raw_login("owner@demo.example", headers={})
    assert r.status_code == 403
    assert "set-cookie" not in r.headers


def test_wrong_password_and_unknown_user_look_identical():
    _, a = raw_login("owner@demo.example", password=WRONG)
    _, b = raw_login("nobody@demo.example")
    _, c = raw_login("not-an-email")
    expected = (401, {"detail": "Invalid email or password"})
    assert (a.status_code, a.json()) == (b.status_code, b.json()) == (c.status_code, c.json()) == expected
    assert "set-cookie" not in a.headers


def test_repeated_failures_lock_the_account_even_for_the_right_password():
    for _ in range(5):
        assert raw_login("owner@demo.example", password=WRONG)[1].status_code == 401
    _, r = raw_login("owner@demo.example")
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
    for _ in range(5):                       # unknown emails are throttled the same way
        raw_login("ghost@demo.example", password="x" * 12)
    assert raw_login("ghost@demo.example", password="x" * 12)[1].status_code == 429


def test_login_attempts_are_rate_limited_per_address():
    statuses = [raw_login(f"user{i}@demo.example", password="x" * 12)[1].status_code
                for i in range(22)]
    assert statuses[:20] == [401] * 20 and statuses[20:] == [429, 429]


def test_me_needs_a_session_and_reports_memberships(owner, analyst, stranger):
    assert TestClient(app).get("/auth/me").status_code == 401
    me = owner.get("/auth/me").json()
    assert me["user"]["email"] == "owner@demo.example" and me["memberships"][0]["role"] == "owner"
    assert analyst.get("/auth/me").json()["memberships"][0]["role"] == "analyst"
    assert stranger.get("/auth/me").json()["memberships"] == []


def test_logout_ends_the_session_everywhere(owner):
    token = owner.cookies.get("cs_session")
    assert token
    assert owner.post("/auth/logout").json() == {"logged_out": True}
    stolen = TestClient(app)
    stolen.cookies.set("cs_session", token)
    assert stolen.get("/auth/me").status_code == 401


def test_state_changing_requests_need_the_csrf_header(owner):
    bare = TestClient(app)                  # holds the cookie, but sends no header
    bare.cookies.set("cs_session", owner.cookies.get("cs_session"))
    assert bare.get(f"{P}/blocks").status_code == 200
    assert bare.post(f"{P}/allowlist", json={"cidr": "203.0.113.9"}).status_code == 403
    assert owner.post(f"{P}/allowlist", json={"cidr": "203.0.113.9"}).status_code == 200


def test_roles_decide_who_may_read_and_who_may_change(owner, admin, analyst, auditor):
    for who in (owner, admin, analyst, auditor):
        assert who.get(f"{P}/blocks").status_code == 200
        assert who.get(f"{P}/approvals").status_code == 200
        assert who.get(f"{P}/summary").status_code == 200
    body = {"cidr": "203.0.113.10"}
    assert analyst.post(f"{P}/allowlist", json=body).status_code == 403
    assert auditor.post(f"{P}/allowlist", json=body).status_code == 403
    assert admin.post(f"{P}/allowlist", json=body).status_code == 200
    assert analyst.post(f"{P}/approvals/setting", json={"required": True}).status_code == 403
    assert analyst.get(f"{P}/audit").status_code == 403
    assert auditor.get(f"{P}/audit").status_code == 200
    assert admin.get(f"{P}/audit").status_code == 200


def test_visitors_and_api_keys_are_rejected_everywhere():
    visitor = TestClient(app)
    paths = ("/orgs", "/auth/me", f"{P}/blocks", f"{P}/allowlist", f"{P}/approvals",
             f"{P}/audit", f"{P}/summary", f"{P}/alerts", f"/projects/{DEMO}")
    for path in paths:
        assert visitor.get(path).status_code == 401
        assert visitor.get(path, headers={"X-API-Key": "dev-key-123"}).status_code == 401


def test_a_user_outside_the_organisation_cannot_reach_its_projects(stranger):
    for path in ("blocks", "allowlist", "approvals", "audit", "summary", "alerts"):
        assert stranger.get(f"{P}/{path}").status_code == 404
    assert stranger.post(f"{P}/allowlist", json={"cidr": "203.0.113.9"}).status_code == 404


def test_change_password_ends_other_sessions_but_not_this_one(seeded_database):
    with seeded_database() as s:
        create_user(s, "change@demo.example", PASSWORD, "Change", actor="test")
    first = login_client("change@demo.example")
    second = login_client("change@demo.example")
    r = first.post("/auth/change-password",
                   json={"current_password": PASSWORD, "new_password": NEW})
    assert r.status_code == 200
    assert first.get("/auth/me").status_code == 200
    assert second.get("/auth/me").status_code == 401
    assert raw_login("change@demo.example")[1].status_code == 401
    assert raw_login("change@demo.example", password=NEW)[1].status_code == 200


def test_change_password_rejects_a_wrong_current_and_a_weak_new_password(owner):
    bad = owner.post("/auth/change-password",
                     json={"current_password": WRONG, "new_password": NEW})
    assert bad.status_code == 400
    weak = owner.post("/auth/change-password",
                      json={"current_password": PASSWORD, "new_password": "short"})
    assert weak.status_code == 422


def test_a_disabled_user_loses_access_immediately(seeded_database):
    with seeded_database() as s:
        create_user(s, "leaver@demo.example", PASSWORD, "Leaver", actor="test")
    client = login_client("leaver@demo.example")
    assert client.get("/auth/me").status_code == 200
    with seeded_database() as s:
        set_active(s, "leaver@demo.example", False, actor="test")
    assert client.get("/auth/me").status_code == 401
    assert raw_login("leaver@demo.example")[1].status_code == 401


def test_audit_log_names_the_person_who_acted(owner):
    me = owner.get("/auth/me").json()["user"]["id"]
    owner.post(f"{P}/allowlist", json={"cidr": "203.0.113.11"})
    entries = owner.get(f"{P}/audit").json()["entries"]
    added = [e for e in entries if e["event"] == "allowlist_added"]
    assert added and added[0]["actor"] == f"user:{me}"


def test_logins_are_audited(seeded_database):
    login_client("owner@demo.example")
    raw_login("owner@demo.example", password=WRONG)
    with seeded_database() as s:
        events = [a.event for a in s.query(AuditLog).filter(
            AuditLog.event.in_(["login_succeeded", "login_failed"]))]
    assert "login_succeeded" in events and "login_failed" in events


def test_register_creates_an_account_and_logs_in(seeded_database):
    email = unique_email("new")
    client, r = raw_register(email, name="  New   Person ")
    assert r.status_code == 201
    body = r.json()
    assert body["user"]["email"] == email and body["user"]["name"] == "New Person"
    assert body["memberships"] == []
    assert "password" not in r.text and "set-cookie" in r.headers
    client.headers.update(CSRF)
    assert client.get("/auth/me").status_code == 200
    with seeded_database() as s:
        user = find_user(s, email)
        assert user.password_hash.startswith("$argon2id$") and user.email_verified_at is None
        assert user.last_login_at is not None


def test_register_requires_the_csrf_header():
    _, r = raw_register(unique_email(), headers={})
    assert r.status_code == 403 and "set-cookie" not in r.headers


def test_registering_a_taken_email_is_a_conflict():
    email = unique_email("dup")
    assert raw_register(email)[1].status_code == 201
    assert raw_register(email)[1].status_code == 409
    assert raw_register(email.upper())[1].status_code == 409


def test_register_validates_input():
    assert raw_register(unique_email(), password="short")[1].status_code == 422
    assert raw_register("not-an-email")[1].status_code == 422
    assert raw_register(unique_email(), name="<script>")[1].status_code == 422


def test_registration_can_be_closed(monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_REGISTRATION", "closed")
    assert raw_register(unique_email())[1].status_code == 403


def test_registration_is_rate_limited_per_address():
    codes = [raw_register(unique_email())[1].status_code for _ in range(6)]
    assert codes == [201] * 5 + [429]
