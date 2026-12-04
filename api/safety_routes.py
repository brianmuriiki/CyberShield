from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from api.ratelimit import rate_limited_tenant
from core.response.engine import engine

router = APIRouter()


class CidrBody(BaseModel):
    cidr: str = Field(min_length=1, max_length=64)


class UnblockBody(BaseModel):
    system_id: str = Field(min_length=1, max_length=100)
    source_ip: str = Field(min_length=1, max_length=64)


@router.get("/blocks")
def list_blocks(tenant_id: str = Depends(rate_limited_tenant)):
    return {"tenant_id": tenant_id, "active": engine.active(tenant_id)}


@router.post("/blocks/unblock")
def unblock(body: UnblockBody, tenant_id: str = Depends(rate_limited_tenant)):
    return {"unblocked": engine.unblock(tenant_id, body.system_id, body.source_ip)}


@router.get("/allowlist")
def get_allowlist(tenant_id: str = Depends(rate_limited_tenant)):
    return {"allowlist": engine.allow_list(tenant_id)}


@router.post("/allowlist")
def add_allowlist(body: CidrBody, tenant_id: str = Depends(rate_limited_tenant)):
    try:
        return {"added": engine.allow_add(tenant_id, body.cidr)}
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))


@router.post("/allowlist/remove")
def remove_allowlist(body: CidrBody, tenant_id: str = Depends(rate_limited_tenant)):
    try:
        return {"removed": engine.allow_remove(tenant_id, body.cidr)}
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))


@router.get("/audit")
def audit(limit: int = 100, tenant_id: str = Depends(rate_limited_tenant)):
    return {"entries": engine.audit_entries(tenant_id, min(max(limit, 1), 500))}


class ApprovalSetting(BaseModel):
    required: bool


@router.get("/approvals")
def list_approvals(tenant_id: str = Depends(rate_limited_tenant)):
    return {"approval_required": engine.approval_required(tenant_id),
            "pending": engine.pending(tenant_id)}


@router.post("/approvals/setting")
def set_approval_setting(body: ApprovalSetting, tenant_id: str = Depends(rate_limited_tenant)):
    engine.set_approval_required(tenant_id, body.required)
    return {"approval_required": engine.approval_required(tenant_id)}


@router.post("/approvals/approve")
def approve_block(body: UnblockBody, tenant_id: str = Depends(rate_limited_tenant)):
    try:
        result = engine.approve(tenant_id, body.system_id, body.source_ip)
    except ValueError as err:
        raise HTTPException(status_code=409, detail=str(err))
    if result is None:
        raise HTTPException(status_code=404, detail="no pending approval for that source")
    return {"approved": result}


@router.post("/approvals/reject")
def reject_block(body: UnblockBody, tenant_id: str = Depends(rate_limited_tenant)):
    return {"rejected": engine.reject(tenant_id, body.system_id, body.source_ip)}
