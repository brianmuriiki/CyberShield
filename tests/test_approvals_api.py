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


def enable(owner):
    assert owner.post(f"{P}/approvals/setting", json={"required": True}).status_code == 200


def test_approvals_are_off_by_default(owner):
    assert owner.get(f"{P}/approvals").json()["approval_required"] is False


def test_block_waits_for_approval_then_is_applied_and_names_the_approver(owner):
    enable(owner)
    ip = "198.51.100.41"
    last = attack(ip)
    assert last["action"] == "rate_limit"
    assert last["enforcement"]["state"] == "pending_approval"
    assert last["enforcement"]["recommended_action"] == "temp_block"
    pending = owner.get(f"{P}/approvals").json()["pending"]
    assert [p["source_ip"] for p in pending] == [ip]
    body = {"system_id": "s", "source_ip": ip}
    r = owner.post(f"{P}/approvals/approve", json=body)
    assert r.status_code == 200 and r.json()["approved"]["action"] == "temp_block"
    active = owner.get(f"{P}/blocks").json()["active"]
    assert [b["action"] for b in active if b["source_ip"] == ip] == ["temp_block"]
    me = owner.get("/auth/me").json()["user"]["id"]
    entries = owner.get(f"{P}/audit").json()["entries"]
    granted = [e for e in entries if e["event"] == "approval_granted"]
    assert granted and granted[0]["actor"] == f"user:{me}"


def test_rejected_block_is_not_requested_again(owner):
    enable(owner)
    ip = "198.51.100.42"
    attack(ip)
    body = {"system_id": "s", "source_ip": ip}
    assert owner.post(f"{P}/approvals/reject", json=body).json() == {"rejected": True}
    again = attack(ip, attempts=1)
    assert again["enforcement"]["state"] == "block_dismissed"
    assert owner.get(f"{P}/approvals").json()["pending"] == []


def test_approving_with_nothing_pending_is_404(owner):
    body = {"system_id": "s", "source_ip": "198.51.100.43"}
    assert owner.post(f"{P}/approvals/approve", json=body).status_code == 404
