from fastapi.testclient import TestClient

from api.main import app
from db.models import AuditLog
from db.users import create_user, set_active
from tests.conftest import CSRF, PASSWORD, login_client

NEW = "another long passphrase 77"
WRONG = "wrong password entirely 1"


def raw_login(email, password=PASSWORD, headers=CSRF):
    client = TestClient(app)
    return client, client.post("/auth/login", json={"email": email, "password": password},
                               headers=headers)


def test_login_sets_a_hardened_cookie_and_returns_no_secrets():
    _, r = raw_login("owner@demo.example")
    assert r.status_code == 200
    user = r.json()["user"]
    assert user["email"] == "owner@demo.example" and user["role"] == "owner"
    assert user["tenant_id"] == "demo_tenant"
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


def test_me_needs_a_session_and_reports_the_role(owner, analyst):
    assert TestClient(app).get("/auth/me").status_code == 401
    assert owner.get("/auth/me").json()["user"]["role"] == "owner"
    assert analyst.get("/auth/me").json()["user"]["role"] == "analyst"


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
    assert bare.get("/blocks").status_code == 200
    assert bare.post("/allowlist", json={"cidr": "203.0.113.9"}).status_code == 403
    assert owner.post("/allowlist", json={"cidr": "203.0.113.9"}).status_code == 200


def test_roles_decide_who_may_read_and_who_may_change(owner, admin, analyst, auditor):
    for who in (owner, admin, analyst, auditor):
        assert who.get("/blocks").status_code == 200
        assert who.get("/approvals").status_code == 200
        assert who.get("/dashboard/summary").status_code == 200
    body = {"cidr": "203.0.113.10"}
    assert analyst.post("/allowlist", json=body).status_code == 403
    assert auditor.post("/allowlist", json=body).status_code == 403
    assert admin.post("/allowlist", json=body).status_code == 200
    assert analyst.post("/approvals/setting", json={"required": True}).status_code == 403
    assert analyst.get("/audit").status_code == 403
    assert auditor.get("/audit").status_code == 200
    assert admin.get("/audit").status_code == 200


def test_admin_endpoints_reject_visitors_and_api_keys():
    visitor = TestClient(app)
    paths = ("/blocks", "/allowlist", "/approvals", "/audit",
             "/dashboard/summary", "/dashboard/alerts", "/auth/me")
    for path in paths:
        assert visitor.get(path).status_code == 401
        assert visitor.get(path, headers={"X-API-Key": "dev-key-123"}).status_code == 401


def test_change_password_ends_other_sessions_but_not_this_one(seeded_database):
    with seeded_database() as s:
        create_user(s, "demo_tenant", "change@demo.example", PASSWORD, "admin", actor="test")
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
        create_user(s, "demo_tenant", "leaver@demo.example", PASSWORD, "analyst", actor="test")
    client = login_client("leaver@demo.example")
    assert client.get("/auth/me").status_code == 200
    with seeded_database() as s:
        set_active(s, "leaver@demo.example", False, actor="test")
    assert client.get("/auth/me").status_code == 401
    assert raw_login("leaver@demo.example")[1].status_code == 401


def test_audit_log_names_the_person_who_acted(owner):
    me = owner.get("/auth/me").json()["user"]["id"]
    owner.post("/allowlist", json={"cidr": "203.0.113.11"})
    entries = owner.get("/audit").json()["entries"]
    added = [e for e in entries if e["event"] == "allowlist_added"]
    assert added and added[0]["actor"] == f"user:{me}"


def test_logins_are_audited(seeded_database):
    login_client("owner@demo.example")
    raw_login("owner@demo.example", password=WRONG)
    with seeded_database() as s:
        events = [a.event for a in s.query(AuditLog).filter_by(tenant_id="demo_tenant")]
    assert "login_succeeded" in events and "login_failed" in events
