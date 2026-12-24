from fastapi.testclient import TestClient

from api.main import app
from core.response.engine import engine
from db.store import SqlStore
from tests.conftest import register_client, onboard, make_key

KEY = {"X-API-Key": "dev-key-123"}


class FakeRealAdapter:
    simulated = False
    channel = "fake-real"

    def __init__(self):
        self.enforced = []
        self.reverted = []

    def enforce(self, r):
        self.enforced.append((r.action, r.source_ip))

    def revert(self, r):
        self.reverted.append((r.action, r.source_ip))


def attack(key, ip):
    client = TestClient(app)
    last = None
    for _ in range(16):
        response = client.post("/analyze/login", headers={"X-API-Key": key},
                               json={"system_id": "s", "source_ip": ip,
                                     "username": "admin", "success": False})
        assert response.status_code == 200
        last = response.json()
    return last


def test_real_enforcement_requires_adapter_and_project_evidence(monkeypatch, seeded_database):
    adapter = FakeRealAdapter()
    monkeypatch.setattr(engine, "adapter", adapter)
    monkeypatch.setattr(engine, "store", SqlStore(seeded_database))
    client, _ = register_client()
    org_id, project_id = onboard(client)
    key = make_key(client, project_id)
    base = f"/projects/{project_id}"

    state = client.get(f"{base}/protection").json()
    assert state["enforcement_available"] is False
    assert state["enforcement_gate"]["ready"] is False
    assert state["modes"][3]["available"] is False
    assert "not available" in state["modes"][3]["reason"].lower()
    assert client.put(f"{base}/protection", json={"mode": "enforce"}).status_code == 409

    # Demonstrate a full simulated approval loop so the evidence gate is satisfied.
    assert client.put(f"{base}/protection", json={"mode": "approve"}).status_code == 200
    ip = "198.51.100.221"
    attack(key, ip)
    pending = client.get(f"{base}/approvals").json()["pending"]
    assert [p["source_ip"] for p in pending] == [ip]
    approved = client.post(f"{base}/approvals/approve",
                           json={"system_id": "s", "source_ip": ip})
    assert approved.status_code == 200
    assert adapter.enforced == []  # approve mode is still simulated

    state = client.get(f"{base}/protection").json()
    assert state["enforcement_gate"]["ready"] is True
    assert state["enforcement_available"] is True
    assert state["modes"][3]["available"] is True

    switched = client.put(f"{base}/protection", json={"mode": "enforce"})
    assert switched.status_code == 200
    assert switched.json()["mode"] == "enforce"
    assert switched.json()["changed"] is True

    ip2 = "198.51.100.222"
    last = attack(key, ip2)
    assert last["action"] == "temp_block" and last["simulated"] is False
    assert ("temp_block", ip2) in adapter.enforced
    assert (client.get(f"{base}/settings").json()["protection"]["mode"]) == "enforcing"

    back = client.put(f"{base}/protection", json={"mode": "simulate"})
    assert back.status_code == 200 and back.json()["mode"] == "simulate"
    assert any(item[1] == ip2 for item in adapter.reverted)
    assert client.get(f"{base}/settings").json()["protection"]["mode"] == "simulation"
