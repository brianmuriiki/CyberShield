from fastapi.testclient import TestClient
from sqlalchemy import select

from api.main import app
from db.models import AuditLog
from tests.conftest import CSRF, login_client, register_client


def sessions(client):
    r = client.get("/auth/sessions")
    assert r.status_code == 200
    return r.json()["sessions"]


def test_sessions_list_shows_the_current_one_and_no_secrets():
    client, email = register_client()
    listing = sessions(client)
    assert len(listing) == 1 and listing[0]["current"] is True
    assert client.cookies.get("cs_session") not in str(listing)
    assert "token" not in str(listing) and "hash" not in str(listing)
    login_client(email)
    both = sessions(client)
    assert len(both) == 2 and [s["current"] for s in both].count(True) == 1


def test_ending_another_session_logs_it_out_and_is_audited(seeded_database):
    client, email = register_client()
    other = login_client(email)
    other_id = next(s["id"] for s in sessions(client) if not s["current"])
    assert client.delete(f"/auth/sessions/{other_id}").json() == {"ended": True}
    assert other.get("/auth/me").status_code == 401
    assert client.get("/auth/me").status_code == 200
    assert len(sessions(client)) == 1
    me = client.get("/auth/me").json()["user"]["id"]
    with seeded_database() as s:
        entry = s.scalars(select(AuditLog).where(
            AuditLog.event == "session_revoked", AuditLog.actor == f"user:{me}")).one()
    assert entry.details == {"session_id": other_id}
    assert client.delete(f"/auth/sessions/{other_id}").status_code == 404


def test_the_current_session_and_other_peoples_sessions_cannot_be_ended_here():
    client, _ = register_client()
    current_id = next(s["id"] for s in sessions(client) if s["current"])
    assert client.delete(f"/auth/sessions/{current_id}").status_code == 409
    assert client.get("/auth/me").status_code == 200
    stranger, _ = register_client()
    stranger_id = sessions(stranger)[0]["id"]
    assert client.delete(f"/auth/sessions/{stranger_id}").status_code == 404
    assert stranger.get("/auth/me").status_code == 200
    assert client.delete("/auth/sessions/999999").status_code == 404


def test_ending_all_other_sessions_keeps_this_one():
    client, email = register_client()
    others = [login_client(email) for _ in range(2)]
    r = client.post("/auth/sessions/revoke-others")
    assert r.status_code == 200 and r.json() == {"ended": 2}
    assert [o.get("/auth/me").status_code for o in others] == [401, 401]
    assert len(sessions(client)) == 1 and client.get("/auth/me").status_code == 200
    assert client.post("/auth/sessions/revoke-others").json() == {"ended": 0}


def test_session_endpoints_need_a_login_and_the_csrf_header():
    visitor = TestClient(app)
    assert visitor.get("/auth/sessions").status_code == 401
    assert visitor.delete("/auth/sessions/1", headers=CSRF).status_code == 401
    assert visitor.post("/auth/sessions/revoke-others", headers=CSRF).status_code == 401
    client, email = register_client()
    login_client(email)
    bare = TestClient(app)              # has the cookie but sends no CSRF header
    bare.cookies.set("cs_session", client.cookies.get("cs_session"))
    assert bare.get("/auth/sessions").status_code == 200
    assert bare.post("/auth/sessions/revoke-others").status_code == 403
    assert bare.delete("/auth/sessions/999").status_code == 403
