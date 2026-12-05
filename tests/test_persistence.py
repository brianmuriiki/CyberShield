import time

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from core.response.engine import ResponseEngine
from core.response.policy import Decision
from core.response.store import NullStore
from db.base import Base, make_engine
from db.models import Approval, Restriction, Tenant
from db.store import SqlStore

T = "tenant_a"
IP = "198.51.100.1"


@pytest.fixture
def factory(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/persist.db")
    Base.metadata.create_all(eng)
    f = sessionmaker(eng, expire_on_commit=False)
    with f() as s:
        s.add_all([Tenant(id="tenant_a", name="A"), Tenant(id="tenant_b", name="B")])
        s.commit()
    yield f
    eng.dispose()


def new_engine(factory, **kw):
    return ResponseEngine(store=SqlStore(factory), **kw)


def restart(factory, now, **kw):
    """A brand-new engine, as after a server restart."""
    e = new_engine(factory, **kw)
    e.load(now=now)
    return e


def dec(action="temp_block"):
    level = {"log": "low", "rate_limit": "medium", "temp_block": "high"}[action]
    return Decision(95, level, action, 30 if action == "temp_block" else 0, True)


def test_restriction_survives_restart():
    pass


def test_restriction_survives_a_restart(factory):
    e1 = new_engine(factory)
    e1.apply(T, "site", IP, dec(), now=1000)
    e2 = restart(factory, 1100)
    active = e2.active(T, now=1100)
    assert [a["action"] for a in active] == ["temp_block"]
    assert active[0]["expires_at"] == e1.active(T, now=1100)[0]["expires_at"]
    _, info = e2.apply(T, "site", IP, dec(), now=1200)
    assert info["state"] == "already_active"


def test_expired_restriction_is_not_restored_and_is_closed(factory):
    new_engine(factory).apply(T, "site", IP, dec(), now=1000)
    later = 1000 + 31 * 60
    assert restart(factory, later).active(T, now=later) == []
    with factory() as s:
        row = s.scalars(select(Restriction)).one()
        assert row.ended_reason == "expired" and row.ended_at is not None


def test_allowlist_and_approval_setting_survive(factory):
    e1 = new_engine(factory)
    e1.allow_add(T, "203.0.113.0/24")
    e1.set_approval_required(T, True)
    e2 = restart(factory, 1000)
    assert e2.allow_list(T) == ["203.0.113.0/24"]
    assert e2.approval_required(T) is True
    assert e2.approval_required("tenant_b") is False
    final, _ = e2.apply(T, "site", "203.0.113.9", dec(), now=1000)
    assert final.action == "log"
    e2.allow_remove(T, "203.0.113.0/24")
    assert restart(factory, 1001).allow_list(T) == []


def test_pending_approval_survives_and_can_be_approved(factory):
    e1 = new_engine(factory)
    e1.set_approval_required(T, True)
    e1.apply(T, "site", IP, dec(), now=1000)
    e2 = restart(factory, 1100)
    assert len(e2.pending(T, now=1100)) == 1
    assert e2.approve(T, "site", IP, now=1100)["action"] == "temp_block"
    e3 = restart(factory, 1200)
    assert e3.pending(T, now=1200) == []
    assert [r["action"] for r in e3.active(T, now=1200)] == ["temp_block"]
    with factory() as s:
        assert s.scalars(select(Approval)).one().status == "approved"


def test_rejection_cooldown_survives_a_restart(factory):
    e1 = new_engine(factory)
    e1.set_approval_required(T, True)
    e1.apply(T, "site", IP, dec(), now=1000)
    assert e1.reject(T, "site", IP, now=1100) is True
    _, info = restart(factory, 1200).apply(T, "site", IP, dec(), now=1200)
    assert info["state"] == "block_dismissed"
    after = 1100 + 3600 + 1
    _, info = restart(factory, after).apply(T, "site", IP, dec(), now=after)
    assert info["state"] == "pending_approval"


def test_block_cap_survives_a_restart(factory):
    e1 = new_engine(factory, max_blocks_per_minute=2)
    for i in (1, 2):
        e1.apply(T, "site", f"198.51.100.{i}", dec(), now=1000)
    e2 = restart(factory, 1010, max_blocks_per_minute=2)
    _, info = e2.apply(T, "site", "198.51.100.3", dec(), now=1010)
    assert info["state"] == "downgraded_block_cap"


def test_admin_unblock_is_recorded_and_survives(factory):
    e1 = new_engine(factory)
    e1.apply(T, "site", IP, dec(), now=time.time())
    assert e1.unblock(T, "site", IP) is True
    assert restart(factory, time.time()).active(T) == []
    with factory() as s:
        assert s.scalars(select(Restriction)).one().ended_reason == "admin_unblocked"


def test_escalation_is_recorded_as_replaced(factory):
    e1 = new_engine(factory)
    e1.apply(T, "site", IP, dec("rate_limit"), now=1000)
    e1.apply(T, "site", IP, dec("temp_block"), now=1010)
    with factory() as s:
        rows = s.scalars(select(Restriction).order_by(Restriction.id)).all()
    assert [(r.action, r.ended_reason) for r in rows] == [
        ("rate_limit", "replaced"), ("temp_block", None)]


def test_audit_log_is_stored_and_read_from_the_database(factory):
    e1 = new_engine(factory)
    e1.apply(T, "site", IP, dec(), now=1000)
    e1.apply("tenant_b", "site", IP, dec(), now=1000)
    e1.allow_add(T, "203.0.113.5")
    entries = e1.audit_entries(T)
    events = [e["event"] for e in entries]
    assert "restriction_created" in events and "allowlist_added" in events
    assert all(e["tenant_id"] == T for e in entries)
    by_event = {e["event"]: e for e in entries}
    assert by_event["allowlist_added"]["actor"] == "tenant_admin"
    assert by_event["restriction_created"]["actor"] == "system"
    assert [e["event"] for e in restart(factory, 1100).audit_entries(T)] == events


def test_database_failure_does_not_stop_protection():
    class BrokenStore(NullStore):
        def restriction_created(self, restriction):
            raise RuntimeError("database down")

        def audit(self, entry):
            raise RuntimeError("database down")

    e = ResponseEngine(store=BrokenStore())
    final, _ = e.apply(T, "site", IP, dec(), now=1000)
    assert final.action == "temp_block"
    assert e.persist_errors >= 2
    assert len(e.active(T, now=1001)) == 1
