from fastapi.testclient import TestClient

from api.main import app

HEADERS = {"X-API-Key": "dev-key-123"}
client = TestClient(app)


def attempt(ip, username="admin", success=False, headers=HEADERS):
    body = {"system_id": "test_site", "source_ip": ip, "username": username, "success": success}
    return client.post("/analyze/login", json=body, headers=headers)


def test_brute_force_escalates_to_a_simulated_block():
    last = None
    for _ in range(20):
        last = attempt("198.51.100.20").json()
    assert last["risk_score"] >= 80
    assert last["action"] == "temp_block"
    assert last["simulated"] is True


def test_a_couple_of_typos_only_get_logged():
    attempt("198.51.100.21")
    body = attempt("198.51.100.21").json()
    assert body["action"] == "log"


def test_password_spraying_is_detected():
    last = None
    for i in range(8):
        last = attempt("198.51.100.22", username=f"user{i}").json()
    assert last["risk_score"] >= 80


def test_login_endpoint_requires_api_key():
    assert attempt("198.51.100.23", headers={}).status_code == 401


def test_invalid_ip_is_rejected():
    assert attempt("not-an-ip").status_code == 422
