"""Blocks, allowlist, approvals and audit log of one project."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from api.session_auth import (AUDIT_ROLES, OPERATE_ROLES, READ_ROLES, ProjectContext,
                              project_access)
from core.response.engine import EnforcementError, engine

router = APIRouter(prefix="/projects/{project_id}")
reader = project_access(*READ_ROLES)
operator = project_access(*OPERATE_ROLES)
audit_reader = project_access(*AUDIT_ROLES)


class CidrBody(BaseModel):
    cidr: str = Field(min_length=1, max_length=64)


class UnblockBody(BaseModel):
    system_id: str = Field(min_length=1, max_length=100)
    source_ip: str = Field(min_length=1, max_length=64)


class ApprovalSetting(BaseModel):
    required: bool


@router.get("/blocks")
def list_blocks(ctx: ProjectContext = Depends(reader)):
    return {"tenant_id": ctx.tenant_id, "active": engine.active(ctx.tenant_id)}


@router.post("/blocks/unblock")
def unblock(body: UnblockBody, ctx: ProjectContext = Depends(operator)):
    done = engine.unblock(ctx.tenant_id, body.system_id, body.source_ip, actor=ctx.actor)
    return {"unblocked": done}


@router.get("/allowlist")
def get_allowlist(ctx: ProjectContext = Depends(reader)):
    return {"allowlist": engine.allow_list(ctx.tenant_id)}


@router.post("/allowlist")
def add_allowlist(body: CidrBody, ctx: ProjectContext = Depends(operator)):
    try:
        return {"added": engine.allow_add(ctx.tenant_id, body.cidr, actor=ctx.actor)}
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))


@router.post("/allowlist/remove")
def remove_allowlist(body: CidrBody, ctx: ProjectContext = Depends(operator)):
    try:
        return {"removed": engine.allow_remove(ctx.tenant_id, body.cidr, actor=ctx.actor)}
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))


@router.get("/audit")
def audit(limit: int = 100, ctx: ProjectContext = Depends(audit_reader)):
    return {"entries": engine.audit_entries(ctx.tenant_id, min(max(limit, 1), 500))}


@router.get("/approvals")
def list_approvals(ctx: ProjectContext = Depends(reader)):
    return {"approval_required": engine.approval_required(ctx.tenant_id),
            "pending": engine.pending(ctx.tenant_id)}


@router.post("/approvals/setting")
def set_approval_setting(body: ApprovalSetting, ctx: ProjectContext = Depends(operator)):
    engine.set_approval_required(ctx.tenant_id, body.required, actor=ctx.actor)
    return {"approval_required": engine.approval_required(ctx.tenant_id)}


@router.post("/approvals/approve")
def approve_block(body: UnblockBody, ctx: ProjectContext = Depends(operator)):
    try:
        result = engine.approve(ctx.tenant_id, body.system_id, body.source_ip,
                                actor=ctx.actor)
    except EnforcementError as err:
        raise HTTPException(status_code=502, detail=str(err))
    except ValueError as err:
        raise HTTPException(status_code=409, detail=str(err))
    if result is None:
        raise HTTPException(status_code=404, detail="no pending approval for that source")
    return {"approved": result}


@router.post("/approvals/reject")
def reject_block(body: UnblockBody, ctx: ProjectContext = Depends(operator)):
    return {"rejected": engine.reject(ctx.tenant_id, body.system_id, body.source_ip,
                                      actor=ctx.actor)}
