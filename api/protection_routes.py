"""Protection mode (the safety ladder) and notification settings of a project."""
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.deps import get_db
from api.session_auth import MANAGE_ROLES, READ_ROLES, ProjectContext, project_access
from core.response.engine import engine
from db import notifier as notifier_module
from db.keys import list_keys
from db.models import Alert, Approval, AuditLog, Event, TenantSettings, utcnow
from db.users import aware

router = APIRouter(prefix="/projects/{project_id}")
reader = project_access(*READ_ROLES)
manager = project_access(*MANAGE_ROLES)

MODES = [
    {"id": "observe", "label": "Observe", "available": True,
     "description": "Detect and report only. Nothing is restricted, not even in simulation. "
                    "A good first step for a new project."},
    {"id": "simulate", "label": "Simulate", "available": True,
     "description": "Rate limits and blocks are recorded as what CyberShield would do, "
                    "without enforcing anything. This is the default."},
    {"id": "approve", "label": "Approve", "available": True,
     "description": "Like Simulate, but a block waits for an owner or admin to approve it. "
                    "Meanwhile the source is rate limited."},
    {"id": "enforce", "label": "Enforce", "available": False,
     "description": "Blocks are carried out for real.",
     "reason": "Real enforcement is not available yet: it arrives with lab-verified "
               "adapters (Phase 9) and will require evidence from this project."},
]


class ModeBody(BaseModel):
    mode: str = Field(min_length=1, max_length=20)


class NotifyBody(BaseModel):
    pending_approvals: Optional[bool] = None
    blocks: Optional[bool] = None


def readiness(db: Session, project_id: str) -> dict:
    """Read-only facts that will become the evidence gate for real enforcement."""
    now = utcnow()
    total, first = db.execute(select(func.count(), func.min(Event.created_at)).where(
        Event.tenant_id == project_id)).one()
    days = 0 if first is None else max(0, (now - aware(first)).days)
    keys = sum(1 for k in list_keys(db, project_id) if not k["revoked"])
    alerts = db.scalar(select(func.count()).select_from(Alert).where(
        Alert.tenant_id == project_id, Alert.created_at >= now - timedelta(days=30))) or 0
    approvals = {k: n for k, n in db.execute(
        select(Approval.status, func.count()).where(Approval.tenant_id == project_id)
        .group_by(Approval.status))}
    decided = approvals.get("approved", 0) + approvals.get("rejected", 0)
    return {"has_api_key": keys > 0, "events_received": total, "days_of_data": days,
            "alerts_last_30_days": alerts, "approvals_decided": decided,
            "rejection_rate": round(approvals.get("rejected", 0) / decided, 3)
            if decided else None}


def protection_state(db: Session, project_id: str) -> dict:
    return {"mode": engine.mode(project_id), "modes": MODES, "enforcement_available": False,
            "readiness": readiness(db, project_id)}


def notify_state(db: Session, project_id: str) -> dict:
    row = db.get(TenantSettings, project_id)
    return {"pending_approvals": True if row is None else bool(row.notify_approvals),
            "blocks": True if row is None else bool(row.notify_blocks),
            "recipients": "owners and admins of the organisation",
            "max_one_email_per_kind_every_minutes": notifier_module.THROTTLE_SECONDS // 60}


@router.get("/protection")
def get_protection(ctx: ProjectContext = Depends(reader), db: Session = Depends(get_db)):
    return protection_state(db, ctx.project_id)


@router.put("/protection")
def set_protection(body: ModeBody, ctx: ProjectContext = Depends(manager),
                   db: Session = Depends(get_db)):
    if body.mode == "enforce":
        raise HTTPException(status_code=409, detail="Real enforcement is not available yet")
    if body.mode not in engine.MODES:
        raise HTTPException(status_code=422,
                            detail=f"mode must be one of: {', '.join(engine.MODES)}")
    previous, ended = engine.set_mode(ctx.project_id, body.mode)
    changed = previous != body.mode
    if changed:
        db.add(AuditLog(org_id=ctx.org_id, tenant_id=ctx.project_id, actor=ctx.actor,
                        event="protection_mode_changed",
                        details={"from_mode": previous, "to_mode": body.mode,
                                 "ended_restrictions": ended}))
        db.commit()
    state = protection_state(db, ctx.project_id)
    state["changed"] = changed
    return state


@router.get("/notifications")
def get_notifications(ctx: ProjectContext = Depends(reader), db: Session = Depends(get_db)):
    return notify_state(db, ctx.project_id)


@router.put("/notifications")
def set_notifications(body: NotifyBody, ctx: ProjectContext = Depends(manager),
                      db: Session = Depends(get_db)):
    if body.pending_approvals is None and body.blocks is None:
        raise HTTPException(status_code=422, detail="send pending_approvals and/or blocks")
    row = db.get(TenantSettings, ctx.project_id)
    if row is None:
        row = TenantSettings(tenant_id=ctx.project_id,
                             approve_blocks=engine.approval_required(ctx.project_id),
                             observe_only=engine.observe(ctx.project_id),
                             notify_approvals=True, notify_blocks=True)
        db.add(row)
    changed = {}
    if body.pending_approvals is not None and body.pending_approvals != row.notify_approvals:
        row.notify_approvals = body.pending_approvals
        changed["pending_approvals"] = body.pending_approvals
    if body.blocks is not None and body.blocks != row.notify_blocks:
        row.notify_blocks = body.blocks
        changed["blocks"] = body.blocks
    if changed:
        db.add(AuditLog(org_id=ctx.org_id, tenant_id=ctx.project_id, actor=ctx.actor,
                        event="notification_settings_changed", details=changed))
    db.commit()
    return notify_state(db, ctx.project_id)
