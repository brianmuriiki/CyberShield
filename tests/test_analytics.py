import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.orm import sessionmaker

from db import analytics
from db.accounts import create_organisation, create_project, list_projects
from db.analytics import (clamp_days, organisation_overview, project_analysis,
                          projects_snapshot, shared_attackers, system_status, trend)
from db.base import Base, make_engine
from db.models import Alert, Approval, Event
from db.users import create_user

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
GOOD = "correct horse battery staple 42"


@pytest.fixture
def s(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/analytics.db")
    Base.metadata.create_all(eng)
    session = sessionmaker(eng, expire_on_commit=False)()
    yield session
    session.close()
    eng.dispose()


@pytest.fixture
def world(s):
    owner = create_user(s, "olive@acme.example", GOOD, "Olive", actor="test")
    org = create_organisation(s, owner.id, "Acme Ltd")
    shop = create_project(s, org.id, "Shop")
    api = create_project(s, org.id, "API")
    return org, shop, api


def alert(s, pid, ip="198.51.100.1", hours_ago=1.0, level="high", risk=90, state="would_apply",
          detector="login_rules_v1", simulated=True):
    s.add(Alert(tenant_id=pid, system_id="web", source_ip=ip, detector=detector,
                risk_score=risk, level=level, recommended_action="temp_block",
                applied_action="temp_block", state=state, simulated=simulated,
                created_at=NOW - timedelta(hours=hours_ago)))
    s.commit()


def event(s, pid, hours_ago=1.0, system="web"):
    s.add(Event(event_id=f"evt_{uuid.uuid4().hex[:12]}", tenant_id=pid, system_id=system,
                source="api", event_type="auth_event", source_ip="198.51.100.1",
                occurred_at=NOW - timedelta(hours=hours_ago), details={},
                created_at=NOW - timedelta(hours=hours_ago)))
    s.commit()


def test_day_windows_are_clamped():
    assert clamp_days(0) == 1 and clamp_days(7) == 7 and clamp_days(10_000) == 90


def test_system_status_thresholds():
    assert system_status(None, False, NOW) == "no_key"
    assert system_status(None, True, NOW) == "waiting"
    assert system_status(NOW - timedelta(minutes=5), True, NOW) == "connected"
    assert system_status(NOW - timedelta(hours=3), True, NOW) == "idle"
    assert system_status(NOW - timedelta(days=2), True, NOW) == "silent"


def test_trend_labels():
    assert trend(0, 0) == {"direction": "flat", "change_pct": None}
    assert trend(5, 0) == {"direction": "new", "change_pct": None}
    assert trend(20, 10) == {"direction": "up", "change_pct": 100}
    assert trend(5, 10) == {"direction": "down", "change_pct": -50}
    assert trend(10, 10) == {"direction": "flat", "change_pct": 0}


def test_project_analysis_totals_timeline_and_sources(s, world):
    _, shop, api = world
    alert(s, shop.id, "198.51.100.1", hours_ago=2, level="high", risk=95)
    alert(s, shop.id, "198.51.100.1", hours_ago=3, level="medium", risk=40, state="already_active")
    alert(s, shop.id, "198.51.100.2", hours_ago=30, level="high", risk=85, simulated=False)
    alert(s, shop.id, "198.51.100.9", hours_ago=24 * 20)            # outside a 7-day window
    alert(s, api.id, "198.51.100.1", hours_ago=2)                   # another project
    event(s, shop.id, 1)
    event(s, shop.id, 2)
    r = project_analysis(s, shop.id, days=7, now=NOW)
    assert r["totals"]["alerts"] == 3 and r["totals"]["events"] == 2
    assert r["totals"]["simulated_alerts"] == 2
    assert r["totals"]["alerts_by_level"] == {"high": 2, "medium": 1}
    assert r["totals"]["alerts_by_detector"] == {"login_rules_v1": 3}
    assert r["decisions"]["by_state"] == {"would_apply": 2, "already_active": 1}
    assert [t["day"] for t in r["timeline"]] == [
        "2026-12-03", "2026-12-04", "2026-12-05", "2026-12-06", "2026-12-07",
        "2026-12-08", "2026-12-09"]
    by_day = {t["day"]: t for t in r["timeline"]}
    assert by_day["2026-12-09"]["alerts"] == 2 and by_day["2026-12-09"]["events"] == 2
    assert by_day["2026-12-08"]["alerts"] == 1 and by_day["2026-12-03"]["alerts"] == 0
    assert [(x["source_ip"], x["alerts"], x["max_risk"]) for x in r["top_sources"]] == [
        ("198.51.100.1", 2, 95), ("198.51.100.2", 1, 85)]


def test_approval_statistics_and_rejection_rate(s, world):
    _, shop, _ = world
    for status in ("approved", "rejected", "rejected", "pending", "expired"):
        s.add(Approval(tenant_id=shop.id, system_id="web", source_ip="198.51.100.1",
                       risk_score=90, block_minutes=30, status=status,
                       requested_at=NOW - timedelta(hours=2), expires_at=NOW))
    s.commit()
    r = project_analysis(s, shop.id, days=7, now=NOW)["decisions"]
    assert r["approvals"] == {"approved": 1, "rejected": 2, "pending": 1, "expired": 1}
    assert r["rejection_rate"] == round(2 / 3, 3)
    assert project_analysis(s, world[2].id, 7, NOW)["decisions"]["rejection_rate"] is None


def test_empty_project_analysis_is_well_formed(s, world):
    r = project_analysis(s, world[2].id, days=3, now=NOW)
    assert r["totals"]["alerts"] == 0 and r["top_sources"] == []
    assert len(r["timeline"]) == 3 and all(t["alerts"] == 0 for t in r["timeline"])


def test_snapshot_counts_windows_per_project(s, world):
    _, shop, api = world
    alert(s, shop.id, hours_ago=2)
    alert(s, shop.id, hours_ago=30)
    alert(s, shop.id, hours_ago=24 * 10)
    event(s, shop.id, 1)
    snap = projects_snapshot(s, [shop, api], NOW)
    assert (snap[shop.id]["alerts_24h"], snap[shop.id]["alerts_7d"],
            snap[shop.id]["alerts_prev_7d"], snap[shop.id]["events_24h"]) == (1, 2, 1, 1)
    assert snap[shop.id]["last_event_at"] == NOW - timedelta(hours=1)
    assert snap[api.id] == {"alerts_24h": 0, "alerts_7d": 0, "alerts_prev_7d": 0,
                            "events_24h": 0, "last_event_at": None}
    assert projects_snapshot(s, [], NOW) == {}


def test_shared_attackers_need_two_projects(s, world):
    org, shop, api = world
    alert(s, shop.id, "198.51.100.1")
    alert(s, api.id, "198.51.100.1")
    alert(s, api.id, "198.51.100.1", hours_ago=2)
    alert(s, shop.id, "198.51.100.2")                       # only one project
    found = shared_attackers(s, [shop, api], 7, NOW)
    assert [f["source_ip"] for f in found] == ["198.51.100.1"]
    assert found[0]["total_alerts"] == 3
    assert [(p["name"], p["alerts"]) for p in found[0]["projects"]] == [("API", 2), ("Shop", 1)]
    assert shared_attackers(s, [shop], 7, NOW) == []


def test_organisation_overview_cards_and_attention(s, world):
    org, shop, api = world
    for _ in range(12):
        alert(s, shop.id, "198.51.100.1", hours_ago=1)
    event(s, shop.id, 0.1)
    result = organisation_overview(
        s, org, list_projects(s, org.id), keys_by_project={shop.id: 1},
        approval_state={shop.id: (2, 1)}, now=NOW)
    assert result["totals"]["projects"] == 2 and result["totals"]["alerts_24h"] == 12
    assert result["totals"]["pending_approvals"] == 2 and result["totals"]["active_restrictions"] == 1
    cards = {c["name"]: c for c in result["projects"]}
    assert cards["Shop"]["status"] == "connected" and cards["Shop"]["trend"]["direction"] == "new"
    assert cards["API"]["status"] == "no_key"
    assert result["projects"][0]["name"] == "Shop"          # busiest project first
    kinds = [(a["severity"], a["kind"], a["project_name"]) for a in result["attention"]]
    assert kinds == [("critical", "alert_spike", "Shop"),
                     ("warning", "pending_approvals", "Shop"),
                     ("info", "no_integration", "API")]
    assert result["top_sources"] == [{"source_ip": "198.51.100.1", "alerts": 12, "max_risk": 90}]


def test_silent_projects_are_flagged(s, world):
    org, shop, _ = world
    event(s, shop.id, hours_ago=24 * 3)
    result = organisation_overview(s, org, [shop], {shop.id: 1}, {}, NOW)
    assert [(a["kind"], a["severity"]) for a in result["attention"]] == [("silent", "warning")]
    assert result["projects"][0]["status"] == "silent"
