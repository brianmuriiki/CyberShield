from fastapi.testclient import TestClient

from api.main import app
from tests.conftest import DEMO

P = f"/projects/{DEMO}"
KEY = {"X-API-Key": "dev-key-123"}
ingest = TestClient(app)


def attack(ip, attempts=16):
    last = None
    for _ in range(attempts):
        body = {"system_id": "s", "source_ip": ip, "username": "admin", "success": False}
        last = ingest.post("/analyze/login", json=body, headers=KEY).json()
    return last


def test_allowlisted_attacker_is_not_restricted(owner):
    ip = "198.51.100.31"
    assert owner.post(f"{P}/allowlist", json={"cidr": ip}).status_code == 200
    last = attack(ip)
    assert last["action"] == "log"
    assert last["enforcement"]["state"] == "skipped_allowlisted"
    assert owner.get(f"{P}/blocks").json()["active"] == []


def test_attack_creates_a_listed_expiring_restriction(owner):
    ip = "198.51.100.32"
    last = attack(ip)
    assert last["action"] == "temp_block" and last["simulated"] is True
    active = owner.get(f"{P}/blocks").json()["active"]
    mine = [b for b in active if b["source_ip"] == ip]
    assert len(mine) == 1
    assert mine[0]["action"] == "temp_block"
    assert mine[0]["simulated"] is True and mine[0]["expires_at"]


def test_unblock_removes_restriction(owner):
    ip = "198.51.100.33"
    attack(ip)
    body = {"system_id": "s", "source_ip": ip}
    assert owner.post(f"{P}/blocks/unblock", json=body).json() == {"unblocked": True}
    assert owner.get(f"{P}/blocks").json()["active"] == []


def test_too_broad_allowlist_is_rejected(owner):
    assert owner.post(f"{P}/allowlist", json={"cidr": "0.0.0.0/0"}).status_code == 422


def test_audit_log_records_actions(owner):
    attack("198.51.100.34")
    entries = owner.get(f"{P}/audit").json()["entries"]
    assert "restriction_created" in [e["event"] for e in entries]
