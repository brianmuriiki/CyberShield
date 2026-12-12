import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from core.response.engine import ResponseEngine
from core.response.policy import Decision
from db.base import Base, make_engine
from db.models import Approval, Restriction, Tenant
from db.store import SqlStore

T = "tenant_a"
IP = "198.51.100.1"


@pytest.fixture
def factory(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/protect.db")
    Base.metadata.create_all(eng)
    f = sessionmaker(eng, expire_on_commit=False)
    with f() as s:
        s.add_all([Tenant(id="tenant_a", name="A"), Tenant(id="tenant_b", name="B")])
        s.commit()
    yield f
    eng.dispose()


def new_engine(factory):
    return ResponseEngine(store=SqlStore(factory))


def restart(factory, now):
    e = new_engine(factory)
    e.load(now=now)
    return e


def dec(action="temp_block", score=95):
    level = {"log": "low", "rate_limit": "medium", "temp_block": "high"}[action]
    return Decision(score, level, action, 30 if action == "temp_block" else 0, True)


def test_the_default_mode_is_simulate():
    assert ResponseEngine().mode(T) == "simulate"


def test_observe_mode_restricts_nothing_but_reports_what_would_have_happened():
    e = ResponseEngine()
    assert e.set_mode(T, "observe", now=1000) == ("simulate", 0)
    final, info = e.apply(T, "site", IP, dec(), now=1000)
    assert final.action == "log" and info["state"] == "observed"
    assert info["recommended_action"] == "temp_block"
    assert e.active(T, now=1001) == [] and e.pending(T, now=1001) == []
    _, quiet = e.apply(T, "site", IP, dec("log", 5), now=1002)
    assert quiet["state"] == "no_action"


def test_the_allowlist_still_wins_in_observe_mode():
    e = ResponseEngine()
    e.set_mode(T, "observe")
    e.allow_add(T, "203.0.113.9")
    _, info = e.apply(T, "site", "203.0.113.9", dec(), now=1000)
    assert info["state"] == "skipped_allowlisted"


def test_observe_ends_restrictions_and_cancels_approvals_of_that_project_only():
    e = ResponseEngine()
    e.set_mode(T, "approve", now=1000)
    e.apply(T, "site", IP, dec(), now=1000)              # pending approval + rate limit
    e.apply("tenant_b", "site", IP, dec(), now=1000)     # another project: a full block
    assert e.set_mode(T, "observe", now=1100) == ("approve", 1)
    assert e.active(T, now=1101) == [] and e.pending(T, now=1101) == []
    assert [r["action"] for r in e.active("tenant_b", now=1101)] == ["temp_block"]
    assert e.approve(T, "site", IP, now=1102) is None
    assert ("would_revert", "rate_limit", IP) in e.adapter.history


def test_set_mode_validates_and_is_idempotent():
    e = ResponseEngine()
    for bad in ("enforce", "bogus", "", None):
        with pytest.raises(ValueError):
            e.set_mode(T, bad)
    assert e.set_mode(T, "simulate") == ("simulate", 0)
    e.set_mode(T, "observe")
    assert e.set_mode(T, "observe") == ("observe", 0)


def test_approve_mode_matches_the_approval_setting_and_leaving_it_cancels_pending():
    e = ResponseEngine()
    assert e.set_mode(T, "approve", now=1000) == ("simulate", 0)
    assert e.approval_required(T) is True and e.mode(T) == "approve"
    final, info = e.apply(T, "site", IP, dec(), now=1000)
    assert info["state"] == "pending_approval" and final.action == "rate_limit"
    assert len(e.pending(T, now=1001)) == 1
    assert e.set_mode(T, "simulate", now=1002) == ("approve", 0)
    assert e.approval_required(T) is False and e.pending(T, now=1003) == []
    assert [r["action"] for r in e.active(T, now=1003)] == ["rate_limit"]


def test_the_mode_survives_a_restart(factory):
    e1 = new_engine(factory)
    e1.set_mode(T, "observe", now=1000)
    e2 = restart(factory, 1100)
    assert e2.mode(T) == "observe" and e2.mode("tenant_b") == "simulate"
    e2.set_mode(T, "approve", now=1200)
    e3 = restart(factory, 1300)
    assert e3.mode(T) == "approve" and e3.approval_required(T) is True


def test_standing_down_is_recorded_in_the_database(factory):
    e1 = new_engine(factory)
    e1.set_mode(T, "approve", now=1000)
    e1.apply(T, "site", IP, dec(), now=1000)
    e1.set_mode(T, "observe", now=1100)
    with factory() as s:
        assert s.scalars(select(Restriction)).one().ended_reason == "observe_mode"
        assert s.scalars(select(Approval)).one().status == "cancelled"
    e2 = restart(factory, 1200)
    assert e2.active(T, now=1200) == [] and e2.pending(T, now=1200) == []


def test_changing_the_approval_setting_does_not_undo_observe(factory):
    e1 = new_engine(factory)
    e1.set_mode(T, "observe")
    e1.set_approval_required(T, True)
    e2 = restart(factory, 1000)
    assert e2.mode(T) == "observe" and e2.approval_required(T) is True
