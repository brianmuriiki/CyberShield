from fastapi.testclient import TestClient

from api.main import app

HEADERS = {"X-API-Key": "dev-key-123"}
client = TestClient(app)


def attack(ip, attempts=16):
    last = None
    for _ in range(attempts):
        body = {"system_id": "s", "source_ip": ip, "username": "admin", "success": False}
        last = client.post("/analyze/login", json=body, headers=HEADERS).json()
    return last


def enable():
    client.post("/approvals/setting", json={"required": True}, headers=HEADERS)


def test_approvals_are_off_by_default():
    assert client.get("/approvals", headers=HEADERS).json()["approval_required"] is False


def test_block_waits_for_approval_then_is_applied():
    enable()
    ip = "198.51.100.41"
    last = attack(ip)
    assert last["action"] == "rate_limit"
    assert last["enforcement"]["state"] == "pending_approval"
    assert last["enforcement"]["recommended_action"] == "temp_block"
    pending = client.get("/approvals", headers=HEADERS).json()["pending"]
    assert [p["source_ip"] for p in pending] == [ip]
    body = {"system_id": "s", "source_ip": ip}
    r = client.post("/approvals/approve", json=body, headers=HEADERS)
    assert r.status_code == 200 and r.json()["approved"]["action"] == "temp_block"
    active = client.get("/blocks", headers=HEADERS).json()["active"]
    assert [b["action"] for b in active if b["source_ip"] == ip] == ["temp_block"]


def test_rejected_block_is_not_requested_again():
    enable()
    ip = "198.51.100.42"
    attack(ip)
    body = {"system_id": "s", "source_ip": ip}
    assert client.post("/approvals/reject", json=body, headers=HEADERS).json() == {"rejected": True}
    again = attack(ip, attempts=1)
    assert again["enforcement"]["state"] == "block_dismissed"
    assert client.get("/approvals", headers=HEADERS).json()["pending"] == []


def test_approving_with_nothing_pending_is_404():
    body = {"system_id": "s", "source_ip": "198.51.100.43"}
    assert client.post("/approvals/approve", json=body, headers=HEADERS).status_code == 404
