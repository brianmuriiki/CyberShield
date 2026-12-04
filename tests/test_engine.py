import pytest

from core.response.engine import ResponseEngine
from core.response.policy import Decision

T = "tenant_a"


def dec(action, score=90, simulated=True):
    level = {"log": "low", "rate_limit": "medium", "temp_block": "high"}[action]
    minutes = 30 if action == "temp_block" else 0
    return Decision(score, level, action, minutes, simulated)


def test_allowlisted_source_is_never_acted_on():
    e = ResponseEngine()
    e.allow_add(T, "203.0.113.0/24")
    final, info = e.apply(T, "site", "203.0.113.9", dec("temp_block"), now=1000)
    assert final.action == "log"
    assert info["state"] == "skipped_allowlisted"
    assert e.active(T, now=1000) == []


def test_restriction_expires_automatically():
    e = ResponseEngine()
    e.apply(T, "site", "198.51.100.1", dec("temp_block"), now=1000)
    assert len(e.active(T, now=1001)) == 1
    assert e.active(T, now=1000 + 30 * 60 + 1) == []
    assert ("would_revert", "temp_block", "198.51.100.1") in e.adapter.history


def test_block_cap_downgrades_to_rate_limit():
    e = ResponseEngine(max_blocks_per_minute=2)
    states = [e.apply(T, "site", f"198.51.100.{i}", dec("temp_block"), now=1000)[1]["state"]
              for i in (1, 2, 3)]
    assert states == ["would_apply", "would_apply", "downgraded_block_cap"]
    third = [r for r in e.active(T, now=1000) if r["source_ip"] == "198.51.100.3"][0]
    assert third["action"] == "rate_limit"
    # a minute later the cap has freed up
    final, _ = e.apply(T, "site", "198.51.100.4", dec("temp_block"), now=1061)
    assert final.action == "temp_block"


def test_repeat_event_does_not_extend_or_recount():
    e = ResponseEngine()
    _, first = e.apply(T, "site", "198.51.100.1", dec("temp_block"), now=1000)
    _, second = e.apply(T, "site", "198.51.100.1", dec("temp_block"), now=1100)
    assert second["state"] == "already_active"
    assert second["expires_at"] == first["expires_at"]
    assert len(e._block_times[T]) == 1


def test_simulated_flag_cannot_be_turned_off_by_simulated_adapter():
    e = ResponseEngine()
    final, _ = e.apply(T, "site", "198.51.100.1", dec("temp_block", simulated=False), now=1000)
    assert final.simulated is True


def test_overly_broad_allowlist_ranges_are_rejected():
    e = ResponseEngine()
    for bad in ["0.0.0.0/0", "10.0.0.0/8", "::/0"]:
        with pytest.raises(ValueError):
            e.allow_add(T, bad)
    with pytest.raises(ValueError):
        e.allow_add(T, "not-an-ip")
    assert e.allow_add(T, "10.0.0.0/16") == "10.0.0.0/16"


def test_allowlist_is_per_tenant():
    e = ResponseEngine()
    e.allow_add("tenant_a", "203.0.113.9")
    final, _ = e.apply("tenant_b", "site", "203.0.113.9", dec("temp_block"), now=1000)
    assert final.action == "temp_block"


def test_unblock_reverts_and_is_audited():
    e = ResponseEngine()
    e.apply(T, "site", "198.51.100.1", dec("temp_block"), now=1000)
    assert e.unblock(T, "site", "198.51.100.1") is True
    assert e.unblock(T, "site", "198.51.100.1") is False
    assert e.active(T, now=1001) == []
    events = [entry["event"] for entry in e.audit_entries(T)]
    assert "restriction_removed_by_admin" in events


def test_escalation_replaces_weaker_restriction():
    e = ResponseEngine()
    e.apply(T, "site", "198.51.100.1", dec("rate_limit"), now=1000)
    final, info = e.apply(T, "site", "198.51.100.1", dec("temp_block"), now=1010)
    assert final.action == "temp_block" and info["state"] == "would_apply"
    assert [r["action"] for r in e.active(T, now=1011)] == ["temp_block"]
