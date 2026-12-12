import re

from fastapi.testclient import TestClient

from api.main import app
from core.mailer import get_mailer
from db.email_flows import INVALID
from tests.conftest import CSRF, PASSWORD, login_client, onboard, register_client, unique_email

NEW = "another long passphrase 77"


def token_in(message):
    return re.search(r"#token=(\S+)", message.body).group(1)


def last(kind, to=None):
    found = [m for m in get_mailer().sent if m.kind == kind and (to is None or m.to == to)]
    assert found, f"no '{kind}' email was sent"
    return found[-1]


def anonymous():
    client = TestClient(app)
    client.headers.update(CSRF)
    return client


def test_registration_sends_a_verification_email_and_verifying_works():
    client, email = register_client(verified=False)
    assert client.get("/auth/me").json()["user"]["email_verified"] is False
    message = last("verification", email)
    assert message.to == email and "?token=" not in message.body
    r = anonymous().post("/auth/verify-email", json={"token": token_in(message)})
    assert r.status_code == 200 and r.json() == {"verified": True}
    assert client.get("/auth/me").json()["user"]["email_verified"] is True


def test_the_request_endpoint_resends_and_reports_already_verified():
    client, email = register_client(verified=False)
    r = client.post("/auth/verify-email/request")
    assert r.status_code == 200 and r.json() == {"sent": True}
    assert len([m for m in get_mailer().sent if m.kind == "verification"]) == 2
    anonymous().post("/auth/verify-email", json={"token": token_in(last("verification", email))})
    assert client.post("/auth/verify-email/request").json() == {"already_verified": True}
    assert TestClient(app).post("/auth/verify-email/request", headers=CSRF).status_code == 401


def test_bad_verification_links_are_rejected_identically():
    client, email = register_client(verified=False)
    for bad in ("ver_nonsense", "nope", "x" * 250):
        r = anonymous().post("/auth/verify-email", json={"token": bad})
        assert r.status_code == 404 and r.json() == {"detail": INVALID}
    token = token_in(last("verification", email))
    assert anonymous().post("/auth/verify-email", json={"token": token}).status_code == 200
    assert anonymous().post("/auth/verify-email", json={"token": token}).status_code == 404


def test_forgot_password_answers_identically_for_known_unknown_and_invalid_addresses():
    _, email = register_client()
    known = anonymous().post("/auth/forgot-password", json={"email": email})
    unknown = anonymous().post("/auth/forgot-password", json={"email": unique_email("ghost")})
    garbage = anonymous().post("/auth/forgot-password", json={"email": "not-an-email"})
    assert known.status_code == 202
    assert ((known.status_code, known.json()) == (unknown.status_code, unknown.json())
            == (garbage.status_code, garbage.json()))
    assert [m.to for m in get_mailer().sent if m.kind == "password_reset"] == [email]


def test_full_password_reset_flow():
    client, email = register_client()
    other = login_client(email)
    anonymous().post("/auth/forgot-password", json={"email": email})
    token = token_in(last("password_reset", email))
    r = anonymous().post("/auth/reset-password", json={"token": token, "new_password": NEW})
    assert r.status_code == 200 and r.json() == {"reset": True}
    assert client.get("/auth/me").status_code == 401 and other.get("/auth/me").status_code == 401
    fresh = TestClient(app)
    old = fresh.post("/auth/login", json={"email": email, "password": PASSWORD}, headers=CSRF)
    new = fresh.post("/auth/login", json={"email": email, "password": NEW}, headers=CSRF)
    assert (old.status_code, new.status_code) == (401, 200)
    assert last("password_changed", email).to == email
    again = anonymous().post("/auth/reset-password",
                             json={"token": token, "new_password": "yet another passphrase 99"})
    assert again.status_code == 404


def test_a_weak_new_password_is_rejected_and_the_link_survives():
    _, email = register_client()
    anonymous().post("/auth/forgot-password", json={"email": email})
    token = token_in(last("password_reset", email))
    weak = anonymous().post("/auth/reset-password", json={"token": token, "new_password": "short"})
    assert weak.status_code == 422
    ok = anonymous().post("/auth/reset-password", json={"token": token, "new_password": NEW})
    assert ok.status_code == 200


def test_a_reset_clears_a_login_lockout():
    _, email = register_client()
    client = TestClient(app)
    wrong = {"email": email, "password": "wrong password entirely 1"}
    for _ in range(5):
        assert client.post("/auth/login", json=wrong, headers=CSRF).status_code == 401
    right = {"email": email, "password": PASSWORD}
    assert client.post("/auth/login", json=right, headers=CSRF).status_code == 429
    anonymous().post("/auth/forgot-password", json={"email": email})
    token = token_in(last("password_reset", email))
    assert anonymous().post("/auth/reset-password",
                            json={"token": token, "new_password": NEW}).status_code == 200
    login = client.post("/auth/login", json={"email": email, "password": NEW}, headers=CSRF)
    assert login.status_code == 200


def test_forgot_password_is_rate_limited_per_address():
    codes = [anonymous().post("/auth/forgot-password",
                              json={"email": unique_email()}).status_code for _ in range(6)]
    assert codes == [202] * 5 + [429]


def test_invitations_are_emailed_and_survive_a_mail_failure():
    owner, _ = register_client()
    org_id, _ = onboard(owner)
    guest = unique_email("guest")
    r = owner.post(f"/orgs/{org_id}/invitations", json={"email": guest, "role": "analyst"})
    assert r.status_code == 201 and r.json()["email_sent"] is True
    message = last("invitation", guest)
    assert token_in(message) == r.json()["token"]
    assert "Acme Ltd" in message.body and "analyst" in message.body and "?token=" not in message.body
    get_mailer().fail = True
    second = owner.post(f"/orgs/{org_id}/invitations",
                        json={"email": unique_email("guest"), "role": "analyst"})
    assert second.status_code == 201 and second.json()["email_sent"] is False
    assert len(owner.get(f"/orgs/{org_id}/invitations").json()["invitations"]) == 2


def test_accepting_an_invitation_needs_a_verified_email():
    owner, _ = register_client()
    org_id, _ = onboard(owner)
    guest_email = unique_email("guest")
    token = owner.post(f"/orgs/{org_id}/invitations",
                       json={"email": guest_email, "role": "analyst"}).json()["token"]
    guest, _ = register_client(guest_email, verified=False)
    r = guest.post("/invitations/accept", json={"token": token})
    assert r.status_code == 403 and "verify" in r.json()["detail"].lower()
    assert guest.get("/orgs").json() == {"organisations": []}
    link = token_in(last("verification", guest_email))
    assert anonymous().post("/auth/verify-email", json={"token": link}).status_code == 200
    assert guest.post("/invitations/accept", json={"token": token}).status_code == 200
    assert [o["id"] for o in guest.get("/orgs").json()["organisations"]] == [org_id]


def test_a_mail_failure_does_not_break_registration():
    get_mailer().fail = True
    client, _ = register_client(verified=False)       # asserts that registration returned 201
    assert client.get("/auth/me").status_code == 200


def test_email_endpoints_need_the_csrf_header():
    visitor = TestClient(app)
    for path, body in [("/auth/forgot-password", {"email": "a@b.example"}),
                       ("/auth/verify-email", {"token": "ver_x"}),
                       ("/auth/reset-password", {"token": "rst_x", "new_password": NEW})]:
        assert visitor.post(path, json=body).status_code == 403
