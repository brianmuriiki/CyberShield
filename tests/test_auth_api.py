from fastapi.testclient import TestClient

import api.auth
from api.main import app
from tests.conftest import DEMO, OTHER

client = TestClient(app)
DEMO_KEY = {"X-API-Key": "dev-key-123"}
OTHER_KEY = {"X-API-Key": "other-key-456"}
REVOKED_KEY = {"X-API-Key": "revoked-key-789"}
P = f"/projects/{DEMO}"


def login(ip, headers, n=1):
    last = None
    for _ in range(n):
        body = {"system_id": "s", "source_ip": ip, "username": "admin", "success": False}
        last = client.post("/analyze/login", json=body, headers=headers)
    return last


def test_revoked_key_is_rejected():
    assert login("198.51.100.60", REVOKED_KEY).status_code == 401


def test_response_tenant_matches_the_key_used():
    assert login("198.51.100.61", DEMO_KEY).json()["tenant_id"] == DEMO
    assert login("198.51.100.61", OTHER_KEY).json()["tenant_id"] == OTHER


def test_one_projects_blocks_are_invisible_to_another_organisation(owner, other_owner):
    login("198.51.100.62", DEMO_KEY, n=16)
    assert len(owner.get(f"{P}/blocks").json()["active"]) == 1
    assert other_owner.get(f"{P}/blocks").status_code == 404
    assert other_owner.get(f"/projects/{OTHER}/blocks").json()["active"] == []


def test_no_hardcoded_keys_remain_in_the_auth_module():
    assert not hasattr(api.auth, "DEV_KEYS")
