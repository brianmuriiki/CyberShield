"""Read-only project settings and integration status."""
import json
from datetime import timedelta
from pathlib import Path

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import api.orgs_routes as orgs_routes
from api.deps import get_db
from api.ratelimit import limiter
from api.session_auth import MANAGE_ROLES, READ_ROLES, ProjectContext, project_access
from core.response import policy
from core.response.engine import (APPROVAL_TTL_MINUTES, DISMISS_MINUTES, RATE_LIMIT_MINUTES,
                                  engine)
from db import retention
from db.keys import list_keys
from db.models import Event, System, Tenant, utcnow
from db.users import aware

router = APIRouter(prefix="/projects/{project_id}")
reader = project_access(*READ_ROLES)
CONNECTED_MINUTES = 15
IDLE_HOURS = 24


def iso(dt):
    return aware(dt).isoformat() if dt else None


def calibration() -> dict:
    try:
        return json.loads(Path(policy.THRESHOLD_FILE).read_text())
    except Exception:
        return {}


def system_status(last, has_key, now) -> str:
    if last is None:
        return "waiting" if has_key else "no_key"
    age = now - last
    if age <= timedelta(minutes=CONNECTED_MINUTES):
        return "connected"
    if age <= timedelta(hours=IDLE_HOURS):
        return "idle"
    return "silent"


@router.get("/settings")
def project_settings(ctx: ProjectContext = Depends(reader), db: Session = Depends(get_db)):
    project = db.get(Tenant, ctx.project_id)
    info = calibration()
    enforcing = engine.enforcing(ctx.tenant_id)
    return {
        "project": orgs_routes.project_dict(project, ctx.role),
        "protection": {
            "level": engine.mode(ctx.tenant_id),
            "mode": "enforcing" if enforcing else "simulation",
            "message": ("Decisions are enforced through the configured adapter." if enforcing
                        else "Decisions are recorded as 'would block'. Nothing is actually "
                             "blocked until real enforcement is enabled."),
        },
        "approvals": {
            "required": engine.approval_required(ctx.tenant_id),
            "pending": len(engine.pending(ctx.tenant_id)),
            "expire_after_minutes": APPROVAL_TTL_MINUTES,
            "dismissed_for_minutes": DISMISS_MINUTES,
        },
        "allowlist": engine.allow_list(ctx.tenant_id),
        "thresholds": {
            "network_model": {
                "rate_limit_from": policy.NETWORK_MEDIUM_FROM,
                "block_from": policy.NETWORK_HIGH_FROM,
                "block_precision_target_met": info.get("block_precision_target_met"),
                "calibrated_on": info.get("calibrated_on"),
            },
            "login_rules": {"rate_limit_from": policy.MEDIUM_FROM,
                            "block_from": policy.HIGH_FROM},
            "block_minutes": policy.BLOCK_MINUTES,
            "rate_limit_minutes": RATE_LIMIT_MINUTES,
            "max_blocks_per_minute": engine.max_blocks_per_minute,
        },
        "retention": {"events_days": retention.EVENT_RETENTION_DAYS,
                      "alerts_days": retention.ALERT_RETENTION_DAYS},
        "limits": {"api_requests_per_minute": limiter.limit,
                   "max_api_keys": orgs_routes.MAX_KEYS_PER_PROJECT},
    }


@router.get("/integrations")
def project_integrations(ctx: ProjectContext = Depends(reader), db: Session = Depends(get_db)):
    now = utcnow()
    pid = ctx.tenant_id
    keys = list_keys(db, pid)
    last_events = {sid: aware(ts) for sid, ts in db.execute(
        select(Event.system_id, func.max(Event.created_at))
        .where(Event.tenant_id == pid).group_by(Event.system_id))}
    counts = {sid: n for sid, n in db.execute(
        select(Event.system_id, func.count())
        .where(Event.tenant_id == pid, Event.created_at >= now - timedelta(hours=24))
        .group_by(Event.system_id))}
    names = (set(last_events) | {k["system_id"] for k in keys}
             | set(db.scalars(select(System.system_id).where(System.tenant_id == pid))))
    systems = []
    for name in sorted(names):
        mine = [k for k in keys if k["system_id"] == name]
        active = [k for k in mine if not k["revoked"]]
        used = [aware(k["last_used_at"]) for k in mine if k["last_used_at"]]
        last = last_events.get(name)
        systems.append({
            "system_id": name,
            "status": system_status(last, bool(active), now),
            "last_event_at": iso(last),
            "events_24h": counts.get(name, 0),
            "active_keys": len(active),
            "key_last_used_at": iso(max(used)) if used else None,
        })
    result = {
        "project_id": pid,
        "systems": systems,
        "setup": {"has_api_key": any(not k["revoked"] for k in keys),
                  "first_event_received": bool(last_events),
                  "mode": "enforcing" if engine.enforcing(pid) else "simulation"},
    }
    if ctx.role in MANAGE_ROLES:        # key details are for owners and admins only
        result["keys"] = [{"id": k["id"], "system_id": k["system_id"],
                           "key_prefix": k["key_prefix"], "created_at": iso(k["created_at"]),
                           "last_used_at": iso(k["last_used_at"]), "revoked": k["revoked"]}
                          for k in keys]
    return result
