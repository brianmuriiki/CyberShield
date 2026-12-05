from fastapi.testclient import TestClient

import api.auth
from api.main import app

client = TestClient(app)
DEMO = {"X-API-Key": "dev-key-123"}
OTHER = {"X-API-Key": "other-key-456"}
REVOKED = {"X-API-Key": "revoked-key-789"}


def login(ip, headers, n=1):
    last = None
    for _ in range(n):
        body = {"system_id": "s", "source_ip": ip, "username": "admin", "success": False}
        last = client.post("/analyze/login", json=body, headers=headers)
    return last


def test_revoked_key_is_rejected():
    assert login("198.51.100.60", REVOKED).status_code == 401


def test_response_tenant_matches_the_key_used():
    assert login("198.51.100.61", DEMO).json()["tenant_id"] == "demo_tenant"
    assert login("198.51.100.61", OTHER).json()["tenant_id"] == "other_tenant"


def test_one_tenants_blocks_are_invisible_to_another():
    login("198.51.100.62", DEMO, n=16)
    assert len(client.get("/blocks", headers=DEMO).json()["active"]) == 1
    assert client.get("/blocks", headers=OTHER).json()["active"] == []


def test_no_hardcoded_keys_remain_in_the_auth_module():
    assert not hasattr(api.auth, "DEV_KEYS")
