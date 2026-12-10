"""Read-only analysis queries for projects, organisations and the whole account.
Every function takes explicit project ids chosen by the caller's permissions."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from db.models import Alert, Approval, Event, Tenant, utcnow
from db.users import aware

CONNECTED_MINUTES = 15
IDLE_HOURS = 24
TOP_SOURCES = 10
MAX_DAYS = 90
SPIKE_FACTOR = 3        # last 24h alerts at least this many times the daily average
SPIKE_MIN_ALERTS = 10
SEVERITY = {"critical": 0, "warning": 1, "info": 2}


def clamp_days(days) -> int:
    return max(1, min(int(days), MAX_DAYS))


def day_floor(dt: datetime) -> datetime:
    return aware(dt).replace(hour=0, minute=0, second=0, microsecond=0)


def system_status(last: Optional[datetime], has_key: bool, now: datetime) -> str:
    if last is None:
        return "waiting" if has_key else "no_key"
    age = now - aware(last)
    if age <= timedelta(minutes=CONNECTED_MINUTES):
        return "connected"
    if age <= timedelta(hours=IDLE_HOURS):
        return "idle"
    return "silent"


def _alert_counts(session, pids, since, until=None) -> dict:
    query = select(Alert.tenant_id, func.count()).where(
        Alert.tenant_id.in_(pids), Alert.created_at >= since)
    if until is not None:
        query = query.where(Alert.created_at < until)
    return {pid: n for pid, n in session.execute(query.group_by(Alert.tenant_id))}


def _dated(session, model, pids, since, extra=()):
    """(project id, UTC day) -> count, for rows created since `since`."""
    counts = Counter()
    rows = session.execute(select(model.tenant_id, model.created_at).where(
        model.tenant_id.in_(pids), model.created_at >= since, *extra).limit(200000))
    for pid, created in rows:
        counts[(pid, day_floor(created))] += 1
    return counts


# ---------- project analysis ----------
def project_analysis(session: Session, project_id: str, days: int = 7, now=None) -> dict:
    now = now or utcnow()
    days = clamp_days(days)
    since = day_floor(now) - timedelta(days=days - 1)
    where_alert = (Alert.tenant_id == project_id, Alert.created_at >= since)

    events_total = session.scalar(select(func.count()).select_from(Event).where(
        Event.tenant_id == project_id, Event.created_at >= since)) or 0
    alerts_total = session.scalar(select(func.count()).select_from(Alert).where(*where_alert)) or 0
    simulated = session.scalar(select(func.count()).select_from(Alert).where(
        *where_alert, Alert.simulated.is_(True))) or 0
    by_level = {k: n for k, n in session.execute(
        select(Alert.level, func.count()).where(*where_alert).group_by(Alert.level))}
    by_detector = {k: n for k, n in session.execute(
        select(Alert.detector, func.count()).where(*where_alert).group_by(Alert.detector))}
    states = {k: n for k, n in session.execute(
        select(Alert.state, func.count()).where(*where_alert).group_by(Alert.state))}

    alert_days = _dated(session, Alert, [project_id], since)
    event_days = _dated(session, Event, [project_id], since)
    timeline = []
    for i in range(days):
        day = since + timedelta(days=i)
        timeline.append({"day": day.date().isoformat(),
                         "alerts": alert_days.get((project_id, day), 0),
                         "events": event_days.get((project_id, day), 0)})

    top = []
    for ip, n, worst, last in session.execute(
            select(Alert.source_ip, func.count(), func.max(Alert.risk_score),
                   func.max(Alert.created_at))
            .where(*where_alert).group_by(Alert.source_ip)
            .order_by(func.count().desc(), Alert.source_ip).limit(TOP_SOURCES)):
        top.append({"source_ip": ip, "alerts": n, "max_risk": worst,
                    "last_seen": aware(last).isoformat()})

    approvals = {k: n for k, n in session.execute(
        select(Approval.status, func.count()).where(
            Approval.tenant_id == project_id, Approval.requested_at >= since)
        .group_by(Approval.status))}
    decided = approvals.get("approved", 0) + approvals.get("rejected", 0)
    return {
        "project_id": project_id, "days": days, "since": since.isoformat(),
        "totals": {"events": events_total, "alerts": alerts_total,
                   "simulated_alerts": simulated, "alerts_by_level": by_level,
                   "alerts_by_detector": by_detector},
        "timeline": timeline,
        "top_sources": top,
        "decisions": {"by_state": states,
                      "approvals": approvals,
                      "rejection_rate": round(approvals.get("rejected", 0) / decided, 3)
                      if decided else None},
    }


# ---------- many projects at once ----------
def projects_snapshot(session: Session, projects: list, now=None) -> dict:
    """Per-project numbers for a set of projects, using a handful of queries in total."""
    now = now or utcnow()
    pids = [p.id for p in projects]
    empty = {"alerts_24h": 0, "alerts_7d": 0, "alerts_prev_7d": 0, "events_24h": 0,
             "last_event_at": None}
    out = {pid: dict(empty) for pid in pids}
    if not pids:
        return out
    d1, d7, d14 = now - timedelta(hours=24), now - timedelta(days=7), now - timedelta(days=14)
    for pid, n in _alert_counts(session, pids, d1).items():
        out[pid]["alerts_24h"] = n
    for pid, n in _alert_counts(session, pids, d7).items():
        out[pid]["alerts_7d"] = n
    for pid, n in _alert_counts(session, pids, d14, d7).items():
        out[pid]["alerts_prev_7d"] = n
    for pid, n in session.execute(select(Event.tenant_id, func.count()).where(
            Event.tenant_id.in_(pids), Event.created_at >= d1).group_by(Event.tenant_id)):
        out[pid]["events_24h"] = n
    for pid, last in session.execute(select(Event.tenant_id, func.max(Event.created_at))
                                     .where(Event.tenant_id.in_(pids)).group_by(Event.tenant_id)):
        out[pid]["last_event_at"] = aware(last)
    return out


def trend(current: int, previous: int) -> dict:
    if previous == 0:
        direction = "new" if current else "flat"
        return {"direction": direction, "change_pct": None}
    pct = round((current - previous) / previous * 100)
    direction = "up" if pct > 5 else "down" if pct < -5 else "flat"
    return {"direction": direction, "change_pct": pct}


def shared_attackers(session: Session, projects: list, days: int = 7, now=None) -> list:
    """Addresses that triggered alerts in two or more of the given projects."""
    now = now or utcnow()
    since = now - timedelta(days=clamp_days(days))
    names = {p.id: p.name for p in projects}
    if len(names) < 2:
        return []
    seen = defaultdict(lambda: defaultdict(int))
    for ip, pid, n in session.execute(
            select(Alert.source_ip, Alert.tenant_id, func.count())
            .where(Alert.tenant_id.in_(list(names)), Alert.created_at >= since)
            .group_by(Alert.source_ip, Alert.tenant_id)):
        seen[ip][pid] = n
    result = [{"source_ip": ip, "projects": [{"project_id": pid, "name": names[pid], "alerts": n}
                                             for pid, n in sorted(hit.items(), key=lambda kv: (-kv[1], names[kv[0]].lower()))],
               "total_alerts": sum(hit.values())}
              for ip, hit in seen.items() if len(hit) >= 2]
    result.sort(key=lambda r: (-len(r["projects"]), -r["total_alerts"], r["source_ip"]))
    return result[:TOP_SOURCES]


def top_sources_for(session: Session, pids: list, days: int = 7, now=None) -> list:
    now = now or utcnow()
    since = now - timedelta(days=clamp_days(days))
    if not pids:
        return []
    rows = session.execute(
        select(Alert.source_ip, func.count(), func.max(Alert.risk_score))
        .where(Alert.tenant_id.in_(pids), Alert.created_at >= since)
        .group_by(Alert.source_ip).order_by(func.count().desc(), Alert.source_ip)
        .limit(TOP_SOURCES))
    return [{"source_ip": ip, "alerts": n, "max_risk": worst} for ip, n, worst in rows]


def organisation_overview(session: Session, org, projects: list, keys_by_project: dict,
                          approval_state: dict, now=None) -> dict:
    """projects: active Tenant rows. keys_by_project: project id -> number of active keys.
    approval_state: project id -> (pending approvals, active restrictions)."""
    now = now or utcnow()
    snap = projects_snapshot(session, projects, now)
    cards, attention = [], []
    totals = {"projects": len(projects), "alerts_24h": 0, "alerts_7d": 0, "events_24h": 0,
              "pending_approvals": 0, "active_restrictions": 0}
    for p in projects:
        s = snap[p.id]
        keys = keys_by_project.get(p.id, 0)
        pending, restrictions = approval_state.get(p.id, (0, 0))
        status = system_status(s["last_event_at"], keys > 0, now)
        t = trend(s["alerts_7d"], s["alerts_prev_7d"])
        cards.append({
            "project_id": p.id, "name": p.name, "environment": p.environment,
            "status": status, "alerts_24h": s["alerts_24h"], "alerts_7d": s["alerts_7d"],
            "events_24h": s["events_24h"], "trend": t,
            "last_event_at": s["last_event_at"].isoformat() if s["last_event_at"] else None,
            "active_restrictions": restrictions, "pending_approvals": pending,
            "active_keys": keys})
        for key in ("alerts_24h", "alerts_7d", "events_24h"):
            totals[key] += s[key]
        totals["pending_approvals"] += pending
        totals["active_restrictions"] += restrictions
        base = {"org_id": org.id, "org_name": org.name, "project_id": p.id, "project_name": p.name}
        if pending:
            attention.append({**base, "severity": "warning", "kind": "pending_approvals",
                              "message": f"{pending} block(s) waiting for approval"})
        if keys == 0 and s["last_event_at"] is None and p.environment == "production":
            attention.append({**base, "severity": "info", "kind": "no_integration",
                              "message": "No API key or events yet: this project is not protected"})
        if status == "silent":
            attention.append({**base, "severity": "warning", "kind": "silent",
                              "message": "No events for over 24 hours: check the integration"})
        daily = s["alerts_7d"] / 7
        if s["alerts_24h"] >= SPIKE_MIN_ALERTS and s["alerts_24h"] >= SPIKE_FACTOR * max(daily, 1):
            attention.append({**base, "severity": "critical", "kind": "alert_spike",
                              "message": f"{s['alerts_24h']} alerts in 24 hours, well above normal"})
    attention.sort(key=lambda a: (SEVERITY[a["severity"]], a["project_name"], a["kind"]))
    cards.sort(key=lambda c: (-c["alerts_24h"], c["name"].lower()))
    return {"organisation": {"id": org.id, "name": org.name}, "totals": totals,
            "projects": cards, "attention": attention,
            "shared_attackers": shared_attackers(session, projects, 7, now),
            "top_sources": top_sources_for(session, [p.id for p in projects], 7, now)}
