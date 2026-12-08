"""Read-only JSON endpoints for the dashboard. Every query is filtered by tenant."""
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.deps import get_db
from api.ratelimit import rate_limited_tenant
from core.response.engine import engine
from db.models import Alert, Event

router = APIRouter(prefix="/projects/{project_id}")
TIMELINE_ROW_CAP = 50000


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
            tenant_id: str = Depends(rate_limited_tenant),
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
    }


@router.get("/alerts")
def list_alerts(limit: int = Query(50, ge=1, le=200),
                offset: int = Query(0, ge=0),
                level: Optional[str] = Query(None, pattern="^(low|medium|high)$"),
                state: Optional[str] = Query(None, max_length=40),
                source_ip: Optional[str] = Query(None, max_length=45),
                tenant_id: str = Depends(rate_limited_tenant),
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
              tenant_id: str = Depends(rate_limited_tenant),
              db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None or alert.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="alert not found")
    return alert_dict(alert)
