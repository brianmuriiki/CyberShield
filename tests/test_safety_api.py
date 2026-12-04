from fastapi.testclient import TestClient

from api.main import app

HEADERS = {"X-API-Key": "dev-key-123"}
client = TestClient(app)


def fail_login(ip, user="admin"):
    body = {"system_id": "s", "source_ip": ip, "username": user, "success": False}
    return client.post("/analyze/login", json=body, headers=HEADERS)


def attack(ip, attempts=16):
    last = None
    for _ in range(attempts):
        last = fail_login(ip).json()
    return last


def test_allowlisted_attacker_is_not_restricted():
    ip = "198.51.100.31"
    assert client.post("/allowlist", json={"cidr": ip}, headers=HEADERS).status_code == 200
    last = attack(ip)
    assert last["action"] == "log"
    assert last["enforcement"]["state"] == "skipped_allowlisted"
    assert client.get("/blocks", headers=HEADERS).json()["active"] == []


def test_attack_creates_a_listed_expiring_restriction():
    ip = "198.51.100.32"
    last = attack(ip)
    assert last["action"] == "temp_block" and last["simulated"] is True
    active = client.get("/blocks", headers=HEADERS).json()["active"]
    mine = [b for b in active if b["source_ip"] == ip]
    assert len(mine) == 1
    assert mine[0]["action"] == "temp_block"
    assert mine[0]["simulated"] is True and mine[0]["expires_at"]


def test_unblock_removes_restriction():
    ip = "198.51.100.33"
    attack(ip)
    body = {"system_id": "s", "source_ip": ip}
    r = client.post("/blocks/unblock", json=body, headers=HEADERS)
    assert r.json() == {"unblocked": True}
    assert client.get("/blocks", headers=HEADERS).json()["active"] == []


def test_too_broad_allowlist_is_rejected():
    r = client.post("/allowlist", json={"cidr": "0.0.0.0/0"}, headers=HEADERS)
    assert r.status_code == 422


def test_audit_log_records_actions():
    attack("198.51.100.34")
    entries = client.get("/audit", headers=HEADERS).json()["entries"]
    assert "restriction_created" in [e["event"] for e in entries]
