"""Read-only JSON endpoints for the dashboard. Every query is filtered by tenant."""
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from api.deps import get_db
from api.session_auth import CurrentUser, current_user, read_tenant
from core.response.engine import engine
from db.accounts import list_projects, list_user_orgs
from db.analytics import system_status
from db.keys import list_keys
from db.models import Alert, Event, Organisation, Tenant

router = APIRouter(prefix="/projects/{project_id}")
global_router = APIRouter(prefix="/alerts")
TIMELINE_ROW_CAP = 50000
ATTENTION_STATES = ("pending_approval", "would_apply", "downgraded_block_cap")
RESPONDING_STATES = ("applied", "restriction_in_force", "already_active")
CATEGORIES = ("all", "attention", "responding", "monitored")


def as_utc(dt):
    # SQLite drops the time zone; our values are always UTC.
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def alert_dict(a: Alert) -> dict:
    return {
        "id": a.id, "event_id": a.event_id, "system_id": a.system_id,
        "source_ip": a.source_ip, "detector": a.detector,
        "risk_score": a.risk_score, "level": a.level,
        "recommended_action": a.recommended_action,
        "applied_action": a.applied_action, "state": a.state,
        "simulated": a.simulated, "reasons": list(a.reasons or []),
        "explanation": a.explanation,
        "created_at": as_utc(a.created_at).isoformat(),
    }


@router.get("/summary")
def summary(hours: int = Query(24, ge=1, le=720),
            tenant_id: str = Depends(read_tenant),
            db: Session = Depends(get_db)):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    events_total = db.scalar(select(func.count()).select_from(Event).where(
        Event.tenant_id == tenant_id, Event.created_at >= since)) or 0
    in_window = (Alert.tenant_id == tenant_id) & (Alert.created_at >= since)
    alerts_total = db.scalar(select(func.count()).select_from(Alert).where(in_window)) or 0
    by_level = {level: n for level, n in db.execute(
        select(Alert.level, func.count()).where(in_window).group_by(Alert.level))}
    top_sources = [{"source_ip": ip, "alerts": n} for ip, n in db.execute(
        select(Alert.source_ip, func.count()).where(in_window)
        .group_by(Alert.source_ip)
        .order_by(func.count().desc(), Alert.source_ip).limit(5))]
    buckets = Counter()
    rows = db.execute(select(Alert.created_at).where(in_window).limit(TIMELINE_ROW_CAP))
    for (created,) in rows:
        buckets[as_utc(created).replace(minute=0, second=0, microsecond=0)] += 1
    last_event = db.scalar(select(func.max(Event.created_at)).where(
        Event.tenant_id == tenant_id))
    active_keys = sum(1 for key in list_keys(db, tenant_id) if not key["revoked"])
    return {
        "window_hours": hours,
        "events_total": events_total,
        "alerts_total": alerts_total,
        "alerts_by_level": by_level,
        "top_sources": top_sources,
        "timeline": [{"hour": h.isoformat(), "alerts": n} for h, n in sorted(buckets.items())],
        "active_restrictions": len(engine.active(tenant_id)),
        "pending_approvals": len(engine.pending(tenant_id)),
        "approval_required": engine.approval_required(tenant_id),
        "status": system_status(last_event, active_keys > 0, datetime.now(timezone.utc)),
        "last_event_at": as_utc(last_event).isoformat() if last_event else None,
        "active_keys": active_keys,
    }


@router.get("/alerts")
def list_alerts(limit: int = Query(50, ge=1, le=200),
                offset: int = Query(0, ge=0),
                level: Optional[str] = Query(None, pattern="^(low|medium|high)$"),
                state: Optional[str] = Query(None, max_length=40),
                source_ip: Optional[str] = Query(None, max_length=45),
                tenant_id: str = Depends(read_tenant),
                db: Session = Depends(get_db)):
    conditions = [Alert.tenant_id == tenant_id]
    if level:
        conditions.append(Alert.level == level)
    if state:
        conditions.append(Alert.state == state)
    if source_ip:
        conditions.append(Alert.source_ip == source_ip)
    total = db.scalar(select(func.count()).select_from(Alert).where(*conditions)) or 0
    rows = db.scalars(select(Alert).where(*conditions)
                      .order_by(Alert.id.desc()).limit(limit).offset(offset)).all()
    return {"total": total, "limit": limit, "offset": offset,
            "alerts": [alert_dict(a) for a in rows]}


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int,
              tenant_id: str = Depends(read_tenant),
              db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None or alert.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="alert not found")
    return alert_dict(alert)


def alert_category(state: Optional[str]) -> str:
    if state in ATTENTION_STATES:
        return "attention"
    if state in RESPONDING_STATES:
        return "responding"
    return "monitored"


def global_alert_dict(alert: Alert, project: Tenant, org: Organisation) -> dict:
    return {**alert_dict(alert), "project_id": project.id, "project_name": project.name,
            "org_id": org.id, "org_name": org.name,
            "category": alert_category(alert.state)}


@global_router.get("")
def list_all_alerts(limit: int = Query(50, ge=1, le=200),
                    offset: int = Query(0, ge=0),
                    level: Optional[str] = Query(None, pattern="^(low|medium|high)$"),
                    state: Optional[str] = Query(None, max_length=40),
                    source_ip: Optional[str] = Query(None, max_length=45),
                    q: Optional[str] = Query(None, max_length=200),
                    category: str = Query("all", pattern="^(all|attention|responding|monitored)$"),
                    user: CurrentUser = Depends(current_user),
                    db: Session = Depends(get_db)):
    """All alerts across the caller's active organisations and projects, filtered and
    paged on the server."""
    orgs = [org for org, _ in list_user_orgs(db, user.id)]
    projects = [p for org in orgs for p in list_projects(db, org.id)]
    empty = {"total": 0, "limit": limit, "offset": offset, "alerts": [],
             "counts": {"all": 0, "attention": 0, "responding": 0, "monitored": 0}}
    if not projects:
        return empty
    project_ids = [p.id for p in projects]
    conditions = [Alert.tenant_id.in_(project_ids)]
    if level:
        conditions.append(Alert.level == level)
    if state:
        conditions.append(Alert.state == state)
    if source_ip:
        conditions.append(Alert.source_ip == source_ip)
    if q and q.strip():
        term = f"%{q.strip().lower()}%"
        conditions.append(or_(
            func.lower(func.coalesce(cast(Alert.id, String), "")).like(term),
            func.lower(func.coalesce(Alert.event_id, "")).like(term),
            func.lower(func.coalesce(Alert.source_ip, "")).like(term),
            func.lower(func.coalesce(Alert.system_id, "")).like(term),
            func.lower(func.coalesce(Alert.detector, "")).like(term),
            func.lower(func.coalesce(Alert.state, "")).like(term),
            func.lower(func.coalesce(Alert.explanation, "")).like(term),
            func.lower(Tenant.name).like(term),
            func.lower(Organisation.name).like(term),
        ))

    aggregated = db.execute(
        select(Alert.state, func.count()).join(Tenant, Alert.tenant_id == Tenant.id)
        .join(Organisation, Tenant.org_id == Organisation.id)
        .where(*conditions).group_by(Alert.state)).all()
    counts = {"all": 0, "attention": 0, "responding": 0, "monitored": 0}
    for alert_state, count in aggregated:
        counts["all"] += count
        counts[alert_category(alert_state)] += count

    filtered = list(conditions)
    if category == "attention":
        filtered.append(Alert.state.in_(ATTENTION_STATES))
    elif category == "responding":
        filtered.append(Alert.state.in_(RESPONDING_STATES))
    elif category == "monitored":
        filtered.append(~Alert.state.in_(ATTENTION_STATES + RESPONDING_STATES))
    total = counts[category] if category != "all" else counts["all"]
    rows = db.execute(
        select(Alert, Tenant, Organisation).join(Tenant, Alert.tenant_id == Tenant.id)
        .join(Organisation, Tenant.org_id == Organisation.id)
        .where(*filtered).order_by(Alert.created_at.desc(), Alert.id.desc())
        .limit(limit).offset(offset)).all()
    return {"total": total, "limit": limit, "offset": offset,
            "alerts": [global_alert_dict(alert, project, org)
                       for alert, project, org in rows],
            "counts": counts}
