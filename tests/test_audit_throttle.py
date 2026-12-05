from core.response.engine import ResponseEngine
from core.response.policy import Decision

T = "tenant_a"


def dec():
    return Decision(95, "high", "temp_block", 30, True)


def entries(e, name):
    return [x for x in e.audit_entries(T) if x["event"] == name]


def test_skipped_allowlisted_is_audited_once_per_hour_per_source():
    e = ResponseEngine()
    e.allow_add(T, "203.0.113.9")
    for i in range(5):
        final, info = e.apply(T, "site", "203.0.113.9", dec(), now=1000 + i)
        assert final.action == "log" and info["state"] == "skipped_allowlisted"
    assert len(entries(e, "skipped_allowlisted")) == 1
    e.apply(T, "site", "203.0.113.9", dec(), now=1000 + 3601)
    assert len(entries(e, "skipped_allowlisted")) == 2


def test_block_cap_reached_is_audited_once_per_minute():
    e = ResponseEngine(max_blocks_per_minute=1)
    for i in (1, 2, 3):
        e.apply(T, "site", f"198.51.100.{i}", dec(), now=1000)
    assert len(entries(e, "block_cap_reached")) == 1
