from types import SimpleNamespace

import pytest

from core.response.engine import (CommandAdapter, EnforcementError, ResponseEngine,
                                  Restriction, SimulatedAdapter, adapter_from_env)
from core.response.policy import Decision

T = "tenant_a"
IP = "198.51.100.61"


def dec(action="temp_block", score=95):
    level = {"log": "low", "rate_limit": "medium", "temp_block": "high"}[action]
    return Decision(score, level, action, 30 if action == "temp_block" else 0, True)


class FakeRealAdapter:
    simulated = False
    channel = "fake-real"

    def __init__(self):
        self.enforced = []
        self.reverted = []
        self.fail_enforce = False
        self.fail_revert = False

    def enforce(self, r):
        if self.fail_enforce:
            raise RuntimeError("enforce failed")
        self.enforced.append((r.action, r.source_ip))

    def revert(self, r):
        if self.fail_revert:
            raise RuntimeError("revert failed")
        self.reverted.append((r.action, r.source_ip))


def test_real_adapter_is_not_called_while_project_is_simulating():
    adapter = FakeRealAdapter()
    e = ResponseEngine(adapter=adapter)
    assert e.mode(T) == "simulate"
    final, info = e.apply(T, "site", IP, dec(), now=1000)
    assert info["state"] == "would_apply" and final.simulated is True
    assert adapter.enforced == []
    e.set_mode(T, "observe", now=1001)
    assert adapter.reverted == []


def test_enforce_mode_uses_real_adapter_and_reverts_on_exit_and_expiry():
    adapter = FakeRealAdapter()
    e = ResponseEngine(adapter=adapter)
    assert "enforce" in e.MODES
    e.set_mode(T, "enforce", now=1000)
    final, info = e.apply(T, "site", IP, dec(), now=1000)
    assert info["state"] == "applied" and final.simulated is False
    assert adapter.enforced == [("temp_block", IP)]
    assert e.set_mode(T, "simulate", now=1001) == ("enforce", 1)
    assert adapter.reverted == [("temp_block", IP)]
    assert e.active(T, now=1002) == []

    e.set_mode(T, "enforce", now=2000)
    e.apply(T, "site", IP, dec(), now=2000)
    assert e.active(T, now=2000 + 30 * 60 - 1)  # not yet expired
    assert e.active(T, now=2000 + 30 * 60 + 1) == []
    assert adapter.reverted[-1] == ("temp_block", IP)


def test_failed_real_enforcement_fails_open_and_raises_an_audit_entry():
    adapter = FakeRealAdapter()
    adapter.fail_enforce = True
    e = ResponseEngine(adapter=adapter)
    e.set_mode(T, "enforce", now=1000)
    final, info = e.apply(T, "site", IP, dec(), now=1000)
    assert info["state"] == "enforcement_failed"
    assert info["failed_action"] == "temp_block"
    assert final.action == "log" and final.simulated is True
    assert e.active(T, now=1001) == []
    assert e.adapter_errors == 1
    events = [entry["event"] for entry in e.audit_entries(T)]
    assert "adapter_enforce_failed" in events


def test_failed_real_revert_keeps_the_restriction_tracked_and_retries():
    adapter = FakeRealAdapter()
    adapter.fail_revert = True
    e = ResponseEngine(adapter=adapter)
    e.set_mode(T, "enforce", now=1000)
    e.apply(T, "site", IP, dec(), now=1000)
    expired = 1000 + 30 * 60 + 1
    assert len(e.active(T, now=expired)) == 1
    assert e.adapter_errors == 1
    adapter.fail_revert = False
    assert e.active(T, now=expired + 1) == []
    assert adapter.reverted == [("temp_block", IP)]


def test_failed_real_approval_keeps_the_request_pending():
    adapter = FakeRealAdapter()
    e = ResponseEngine(adapter=adapter)
    e.set_mode(T, "enforce", now=1000)
    e.set_approval_required(T, True)
    _, info = e.apply(T, "site", IP, dec(), now=1000)
    assert info["state"] == "pending_approval"
    assert len(e.pending(T, now=1001)) == 1
    adapter.fail_enforce = True
    with pytest.raises(EnforcementError):
        e.approve(T, "site", IP, now=1002)
    assert len(e.pending(T, now=1003)) == 1
    adapter.fail_enforce = False
    approved = e.approve(T, "site", IP, now=1004)
    assert approved and approved["action"] == "temp_block" and approved["simulated"] is False
    assert e.pending(T, now=1005) == []
    assert e.active(T, now=1005)[0]["source_ip"] == IP


def test_command_adapter_runs_commands_without_a_shell(monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("core.response.engine.subprocess.run", fake_run)
    adapter = CommandAdapter(
        "iptables -I INPUT -s {source_ip} -j DROP",
        "iptables -D INPUT -s {source_ip} -j DROP",
        timeout=2.5)
    r = Restriction(T, "site", IP, "temp_block", 95, ["brute force"], 1000, 4600, False)
    adapter.enforce(r)
    adapter.revert(r)
    assert calls[0][0] == ["iptables", "-I", "INPUT", "-s", IP, "-j", "DROP"]
    assert calls[1][0] == ["iptables", "-D", "INPUT", "-s", IP, "-j", "DROP"]
    assert calls[0][1] == {"capture_output": True, "text": True, "check": False, "timeout": 2.5}


def test_command_adapter_raises_on_non_zero_exit(monkeypatch):
    monkeypatch.setattr("core.response.engine.subprocess.run",
                        lambda *a, **k: SimpleNamespace(returncode=2, stdout="",
                                                        stderr="permission denied\n"))
    adapter = CommandAdapter("run {source_ip}", "undo {source_ip}")
    r = Restriction(T, "site", IP, "temp_block", 95, [], 1000, 4600, False)
    with pytest.raises(RuntimeError, match="permission denied"):
        adapter.enforce(r)


def test_adapter_from_env_requires_both_commands(monkeypatch):
    monkeypatch.delenv("CYBERSHIELD_ENFORCE_COMMAND", raising=False)
    monkeypatch.delenv("CYBERSHIELD_REVERT_COMMAND", raising=False)
    assert isinstance(adapter_from_env(), SimulatedAdapter)
    monkeypatch.setenv("CYBERSHIELD_ENFORCE_COMMAND", "block {source_ip}")
    assert isinstance(adapter_from_env(), SimulatedAdapter)
    monkeypatch.setenv("CYBERSHIELD_REVERT_COMMAND", "unblock {source_ip}")
    adapter = adapter_from_env()
    assert isinstance(adapter, CommandAdapter) and adapter.simulated is False
