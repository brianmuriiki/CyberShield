import pytest

from core.response.engine import ResponseEngine
from core.response.policy import Decision

T = "tenant_a"
IP = "198.51.100.1"


def dec(action="temp_block"):
    level = {"log": "low", "rate_limit": "medium", "temp_block": "high"}[action]
    return Decision(95, level, action, 30 if action == "temp_block" else 0, True)


def required_engine():
    e = ResponseEngine()
    e.set_approval_required(T, True)
    return e


def test_block_waits_for_approval_and_rate_limits_meanwhile():
    e = required_engine()
    final, info = e.apply(T, "site", IP, dec(), now=1000)
    assert final.action == "rate_limit" and info["state"] == "pending_approval"
    assert info["recommended_action"] == "temp_block"
    assert [r["action"] for r in e.active(T, now=1001)] == ["rate_limit"]
    assert len(e.pending(T, now=1001)) == 1


def test_approving_creates_an_expiring_block():
    e = required_engine()
    e.apply(T, "site", IP, dec(), now=1000)
    result = e.approve(T, "site", IP, now=1100)
    assert result["action"] == "temp_block"
    assert e.pending(T, now=1101) == []
    assert [r["action"] for r in e.active(T, now=1101)] == ["temp_block"]
    assert e.active(T, now=1100 + 30 * 60 + 1) == []
    assert "approval_granted" in [x["event"] for x in e.audit_entries(T)]


def test_rejecting_stops_repeated_requests_for_a_while():
    e = required_engine()
    e.apply(T, "site", IP, dec(), now=1000)
    assert e.reject(T, "site", IP, now=1100) is True
    _, info = e.apply(T, "site", IP, dec(), now=1200)
    assert info["state"] == "block_dismissed"
    assert e.pending(T, now=1201) == []
    _, later = e.apply(T, "site", IP, dec(), now=1100 + 3600 + 1)
    assert later["state"] == "pending_approval"


def test_pending_approval_expires():
    e = required_engine()
    e.apply(T, "site", IP, dec(), now=1000)
    assert e.pending(T, now=1000 + 30 * 60 + 1) == []
    assert e.approve(T, "site", IP, now=1000 + 30 * 60 + 2) is None


def test_approval_is_refused_if_source_became_allowlisted():
    e = required_engine()
    e.apply(T, "site", IP, dec(), now=1000)
    e.allow_add(T, IP)
    with pytest.raises(ValueError):
        e.approve(T, "site", IP, now=1100)


def test_approving_something_that_is_not_pending_returns_none():
    assert required_engine().approve(T, "site", IP, now=1000) is None


def test_approval_setting_is_per_tenant():
    e = required_engine()
    final, _ = e.apply("tenant_b", "site", IP, dec(), now=1000)
    assert final.action == "temp_block"
