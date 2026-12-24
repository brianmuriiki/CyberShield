"""Invitations, member management and the organisation audit log."""
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api.deps import get_db
from api.session_auth import (AUDIT_ROLES, MANAGE_ROLES, READ_ROLES, CurrentUser,
                              OrgContext, current_user, org_access)
from core import mailer
from db import members
from db.accounts import Conflict, LimitReached
from db.models import Organisation, User

router = APIRouter()
read_org = org_access(*READ_ROLES)
manage_org = org_access(*MANAGE_ROLES)
audit_org = org_access(*AUDIT_ROLES)


class InviteBody(BaseModel):
    email: str = Field(min_length=1, max_length=320)
    role: str = Field(default="analyst", max_length=20)


class RoleBody(BaseModel):
    role: str = Field(min_length=1, max_length=20)


class AcceptBody(BaseModel):
    token: str = Field(min_length=1, max_length=300)


def fail(err: ValueError) -> HTTPException:
    if isinstance(err, members.NotFound):
        return HTTPException(status_code=404, detail=str(err))
    if isinstance(err, members.Forbidden):
        return HTTPException(status_code=403, detail=str(err))
    if isinstance(err, (Conflict, LimitReached)):
        return HTTPException(status_code=409, detail=str(err))
    return HTTPException(status_code=422, detail=str(err))


# ---------- invitations ----------
def invitation_response(db: Session, ctx: OrgContext, inv, token, response: Response):
    org = db.get(Organisation, ctx.org_id)
    sent = mailer.deliver(mailer.invitation_message(
        inv.email, org.name, ctx.user.name or ctx.user.email, inv.role, token,
        inv.expires_at.date().isoformat()))
    response.headers["Cache-Control"] = "no-store"
    return {"invitation": members.invitation_view(inv), "token": token,
            "email_sent": sent, "email_delivery": mailer.delivery_channel(),
            "notice": "Give this token to the invitee. It cannot be shown again, "
                      f"works once, and expires in {members.INVITE_DAYS} days."}


@router.post("/orgs/{org_id}/invitations", status_code=201)
def invite(body: InviteBody, response: Response, ctx: OrgContext = Depends(manage_org),
           db: Session = Depends(get_db)):
    try:
        inv, token = members.invite_member(db, ctx.org_id, ctx.user.id, ctx.role,
                                           body.email, body.role)
    except ValueError as err:
        raise fail(err)
    return invitation_response(db, ctx, inv, token, response)


@router.post("/orgs/{org_id}/invitations/{invitation_id}/resend", status_code=201)
def resend(invitation_id: int, response: Response,
           ctx: OrgContext = Depends(manage_org), db: Session = Depends(get_db)):
    try:
        inv, token = members.resend_invitation(
            db, ctx.org_id, invitation_id, ctx.user.id, ctx.role)
    except ValueError as err:
        raise fail(err)
    return invitation_response(db, ctx, inv, token, response)


@router.get("/orgs/{org_id}/invitations")
def pending_invitations(ctx: OrgContext = Depends(manage_org), db: Session = Depends(get_db)):
    return {"invitations": members.list_invitations(db, ctx.org_id)}


@router.post("/orgs/{org_id}/invitations/{invitation_id}/revoke")
def revoke_invitation(invitation_id: int, ctx: OrgContext = Depends(manage_org),
                      db: Session = Depends(get_db)):
    try:
        members.revoke_invitation(db, ctx.org_id, invitation_id, ctx.user.id, ctx.role)
    except ValueError as err:
        raise fail(err)
    return {"revoked": True}


@router.post("/invitations/accept")
def accept_invitation(body: AcceptBody, user: CurrentUser = Depends(current_user),
                      db: Session = Depends(get_db)):
    account = db.get(User, user.id)
    if account.email_verified_at is None:
        raise HTTPException(status_code=403,
                            detail="Verify your email address before accepting an invitation")
    try:
        org, role = members.accept_invitation(db, account, body.token)
    except ValueError as err:
        raise fail(err)
    return {"organisation": {"id": org.id, "name": org.name}, "role": role}


# ---------- members ----------
@router.patch("/orgs/{org_id}/members/{user_id}")
def change_member_role(user_id: int, body: RoleBody, ctx: OrgContext = Depends(manage_org),
                       db: Session = Depends(get_db)):
    try:
        target = members.change_role(db, ctx.org_id, ctx.user.id, ctx.role, user_id, body.role)
    except ValueError as err:
        raise fail(err)
    return {"member": {"user_id": user_id, "role": target.role}}


@router.delete("/orgs/{org_id}/members/{user_id}")
def remove_member(user_id: int, ctx: OrgContext = Depends(manage_org),
                  db: Session = Depends(get_db)):
    try:
        members.remove_member(db, ctx.org_id, ctx.user.id, ctx.role, user_id)
    except ValueError as err:
        raise fail(err)
    return {"removed": True}


@router.post("/orgs/{org_id}/leave")
def leave(ctx: OrgContext = Depends(read_org), db: Session = Depends(get_db)):
    try:
        members.leave_org(db, ctx.org_id, ctx.user.id)
    except ValueError as err:
        raise fail(err)
    return {"left": True}


# ---------- organisation audit log ----------
@router.get("/orgs/{org_id}/audit")
def organisation_audit(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                       ctx: OrgContext = Depends(audit_org), db: Session = Depends(get_db)):
    return members.org_audit(db, ctx.org_id, limit, offset)
