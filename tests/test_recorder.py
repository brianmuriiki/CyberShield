from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from core.response.policy import Decision
from core.schema.events import UnifiedEvent
from db.base import Base, make_engine
from db.models import Alert, Event, Tenant
from db.recorder import Recorder
from db.retention import purge


@pytest.fixture
def factory(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/rec.db")
    Base.metadata.create_all(eng)
    f = sessionmaker(eng, expire_on_commit=False)
    with f() as s:
        s.add(Tenant(id="t1", name="T1"))
        s.commit()
    yield f
    eng.dispose()


def event(ip="198.51.100.1"):
    return UnifiedEvent(tenant_id="t1", system_id="s", source="api", source_ip=ip,
                        event_type="auth_event", details={"username_hash": "abc", "failed": 1})


def decision(action="temp_block", score=90):
    level = {"log": "low", "rate_limit": "medium", "temp_block": "high"}[action]
    return Decision(score, level, action, 30 if action == "temp_block" else 0, True)


def counts(factory):
    with factory() as s:
        return len(s.scalars(select(Event)).all()), len(s.scalars(select(Alert)).all())


def test_plain_log_decision_stores_an_event_but_no_alert(factory):
    r = Recorder()
    r.configure(factory)
    assert r.record(event(), decision("log", 5), {"state": "no_action"}, "d") is True
    assert counts(factory) == (1, 0)


def test_restriction_creates_an_alert_with_the_details(factory):
    r = Recorder()
    r.configure(factory)
    info = {"state": "would_apply", "recommended_action": "temp_block"}
    r.record(event(), decision(), info, "login_rules_v1", ["13 failed logins"])
    with factory() as s:
        alert = s.scalars(select(Alert)).one()
    assert (alert.state, alert.applied_action, alert.recommended_action) == (
        "would_apply", "temp_block", "temp_block")
    assert alert.reasons == ["13 failed logins"] and alert.explanation is None
    assert alert.simulated is True and alert.detector == "login_rules_v1"


def test_repeats_of_an_active_restriction_do_not_create_alerts(factory):
    r = Recorder()
    r.configure(factory)
    r.record(event(), decision(), {"state": "already_active"}, "d")
    r.record(event(), decision(), {"state": "restriction_in_force"}, "d")
    assert counts(factory) == (2, 0)


def test_allowlisted_attacker_alerts_are_throttled(factory):
    r = Recorder()
    r.configure(factory)
    info = {"state": "skipped_allowlisted", "recommended_action": "temp_block"}
    for t in (1000, 1100, 1599):
        r.record(event(), decision("log", 95), info, "d", now=t)
    assert counts(factory) == (3, 1)
    r.record(event(), decision("log", 95), info, "d", now=1700)
    assert counts(factory) == (4, 2)
    r.record(event("198.51.100.2"), decision("log", 95), info, "d", now=1701)
    assert counts(factory) == (5, 3)       # a different source is a separate alert


def test_a_broken_database_never_raises_and_is_counted():
    def broken_factory():
        raise RuntimeError("database down")

    r = Recorder()
    r.configure(broken_factory)
    assert r.record(event(), decision(), {"state": "would_apply"}, "d") is False
    assert r.errors == 1


def test_retention_deletes_only_expired_rows(factory):
    now = datetime.now(timezone.utc)
    with factory() as s:
        for name, age in (("old", 40), ("fresh", 5)):
            s.add(Event(event_id=name, tenant_id="t1", system_id="s", source="api",
                        event_type="auth_event", source_ip="198.51.100.1",
                        occurred_at=now, details={}, created_at=now - timedelta(days=age)))
        for age in (200, 10):
            s.add(Alert(tenant_id="t1", system_id="s", source_ip="198.51.100.1",
                        detector="d", risk_score=90, level="high",
                        recommended_action="temp_block", applied_action="temp_block",
                        state="would_apply", created_at=now - timedelta(days=age)))
        s.commit()
    assert purge(factory) == {"events_deleted": 1, "alerts_deleted": 1}
    with factory() as s:
        assert [e.event_id for e in s.scalars(select(Event))] == ["fresh"]
        assert len(s.scalars(select(Alert)).all()) == 1
