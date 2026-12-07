from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from api.session_auth import (AUDIT_ROLES, OPERATE_ROLES, READ_ROLES, CurrentUser,
                              require_roles)
from core.response.engine import engine

router = APIRouter()
reader = require_roles(*READ_ROLES)
operator = require_roles(*OPERATE_ROLES)
audit_reader = require_roles(*AUDIT_ROLES)


class CidrBody(BaseModel):
    cidr: str = Field(min_length=1, max_length=64)


class UnblockBody(BaseModel):
    system_id: str = Field(min_length=1, max_length=100)
    source_ip: str = Field(min_length=1, max_length=64)


class ApprovalSetting(BaseModel):
    required: bool


@router.get("/blocks")
def list_blocks(user: CurrentUser = Depends(reader)):
    return {"tenant_id": user.tenant_id, "active": engine.active(user.tenant_id)}


@router.post("/blocks/unblock")
def unblock(body: UnblockBody, user: CurrentUser = Depends(operator)):
    done = engine.unblock(user.tenant_id, body.system_id, body.source_ip, actor=user.actor)
    return {"unblocked": done}


@router.get("/allowlist")
def get_allowlist(user: CurrentUser = Depends(reader)):
    return {"allowlist": engine.allow_list(user.tenant_id)}


@router.post("/allowlist")
def add_allowlist(body: CidrBody, user: CurrentUser = Depends(operator)):
    try:
        return {"added": engine.allow_add(user.tenant_id, body.cidr, actor=user.actor)}
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))


@router.post("/allowlist/remove")
def remove_allowlist(body: CidrBody, user: CurrentUser = Depends(operator)):
    try:
        return {"removed": engine.allow_remove(user.tenant_id, body.cidr, actor=user.actor)}
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))


@router.get("/audit")
def audit(limit: int = 100, user: CurrentUser = Depends(audit_reader)):
    return {"entries": engine.audit_entries(user.tenant_id, min(max(limit, 1), 500))}


@router.get("/approvals")
def list_approvals(user: CurrentUser = Depends(reader)):
    return {"approval_required": engine.approval_required(user.tenant_id),
            "pending": engine.pending(user.tenant_id)}


@router.post("/approvals/setting")
def set_approval_setting(body: ApprovalSetting, user: CurrentUser = Depends(operator)):
    engine.set_approval_required(user.tenant_id, body.required, actor=user.actor)
    return {"approval_required": engine.approval_required(user.tenant_id)}


@router.post("/approvals/approve")
def approve_block(body: UnblockBody, user: CurrentUser = Depends(operator)):
    try:
        result = engine.approve(user.tenant_id, body.system_id, body.source_ip,
                                actor=user.actor)
    except ValueError as err:
        raise HTTPException(status_code=409, detail=str(err))
    if result is None:
        raise HTTPException(status_code=404, detail="no pending approval for that source")
    return {"approved": result}


@router.post("/approvals/reject")
def reject_block(body: UnblockBody, user: CurrentUser = Depends(operator)):
    return {"rejected": engine.reject(user.tenant_id, body.system_id, body.source_ip,
                                      actor=user.actor)}
