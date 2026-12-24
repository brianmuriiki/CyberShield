"""Invitations, member management and the organisation audit log.
The rules live here, not in the routes: only owners create or change owners,
and an organisation always keeps at least one owner."""
import secrets
from datetime import timedelta
from typing import Optional

from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from db.accounts import ORG_ROLES, Conflict, LimitReached
from db.models import (AuditLog, Invitation, Membership, Organisation, Tenant, User,
                       utcnow)
from db.users import aware, find_user, hash_token, normalise_email

INVITE_DAYS = 7
MAX_PENDING_INVITES = 50
MAX_MEMBERS = 50
INVITE_PREFIX = "inv_"
KEY_EVENTS = ("api_key_created", "api_key_revoked")
INVALID = "This invitation is not valid or has expired"


class Forbidden(ValueError):
    pass


class NotFound(ValueError):
    pass


def _audit(session: Session, org_id: str, actor: str, event: str, **details):
    session.add(AuditLog(org_id=org_id, actor=actor, event=event, details=details))


def _membership(session: Session, org_id: str, user_id: int):
    return session.scalar(select(Membership).where(
        Membership.org_id == org_id, Membership.user_id == user_id))


def _count(session: Session, model, *conditions) -> int:
    return session.scalar(select(func.count()).select_from(model).where(*conditions)) or 0


def _owner_count(session: Session, org_id: str) -> int:
    return _count(session, Membership, Membership.org_id == org_id, Membership.role == "owner")


def _pending(org_id: str, now):
    return (Invitation.org_id == org_id, Invitation.accepted_at.is_(None),
            Invitation.revoked_at.is_(None), Invitation.expires_at > now)


def invitation_view(inv: Invitation, now=None) -> dict:
    now = now or utcnow()
    return {"id": inv.id, "email": inv.email, "role": inv.role,
            "invited_by": inv.invited_by,
            "created_at": aware(inv.created_at).isoformat(),
            "expires_at": aware(inv.expires_at).isoformat(),
            "expired": aware(inv.expires_at) <= now}


# ---------- invitations ----------
def invite_member(session: Session, org_id: str, inviter_id: int, inviter_role: str,
                  email, role: str, now=None):
    """Returns (invitation, plain token). The token exists only in this return value."""
    now = now or utcnow()
    clean = normalise_email(email)
    if clean is None:
        raise ValueError("invalid email address")
    if role not in ORG_ROLES:
        raise ValueError(f"role must be one of: {', '.join(ORG_ROLES)}")
    if inviter_role != "owner" and role == "owner":
        raise Forbidden("only an owner can invite another owner")
    if session.get(Organisation, org_id) is None:
        raise NotFound("organisation not found")
    existing = find_user(session, clean)
    if existing is not None and _membership(session, org_id, existing.id) is not None:
        raise Conflict("that person is already a member of this organisation")
    # Limits are checked before anything changes. Re-inviting an address replaces its
    # old invitation, so that one is not counted.
    pending_other = _count(session, Invitation, *_pending(org_id, now), Invitation.email != clean)
    if pending_other >= MAX_PENDING_INVITES:
        raise LimitReached(f"an organisation can have at most {MAX_PENDING_INVITES} pending invitations")
    if _count(session, Membership, Membership.org_id == org_id) + pending_other >= MAX_MEMBERS:
        raise LimitReached(f"an organisation can have at most {MAX_MEMBERS} members")
    for old in session.scalars(select(Invitation).where(
            Invitation.org_id == org_id, Invitation.email == clean,
            Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None))):
        old.revoked_at = now
    token = INVITE_PREFIX + secrets.token_urlsafe(32)
    inv = Invitation(org_id=org_id, email=clean, role=role, token_hash=hash_token(token),
                     invited_by=inviter_id, created_at=now,
                     expires_at=now + timedelta(days=INVITE_DAYS))
    session.add(inv)
    session.flush()
    _audit(session, org_id, f"user:{inviter_id}", "member_invited",
           invitation_id=inv.id, email=clean, role=role)
    session.commit()
    return inv, token


def resend_invitation(session: Session, org_id: str, invitation_id: int,
                      actor_id: int, actor_role: str, now=None):
    now = now or utcnow()
    inv = session.scalar(select(Invitation).where(
        Invitation.id == invitation_id, Invitation.org_id == org_id,
        Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None)))
    if inv is None:
        raise NotFound("invitation not found or no longer pending")
    if inv.role == "owner" and actor_role != "owner":
        raise Forbidden("only an owner can resend an invitation to become an owner")
    return invite_member(session, org_id, actor_id, actor_role, inv.email, inv.role, now)


def list_invitations(session: Session, org_id: str, now=None) -> list:
    """Invitations that are neither accepted nor revoked (expired ones are flagged)."""
    now = now or utcnow()
    rows = session.scalars(select(Invitation).where(
        Invitation.org_id == org_id, Invitation.accepted_at.is_(None),
        Invitation.revoked_at.is_(None)).order_by(Invitation.id.desc()).limit(200)).all()
    return [invitation_view(r, now) for r in rows]


def revoke_invitation(session: Session, org_id: str, invitation_id: int, actor_id: int,
                      actor_role: str, now=None) -> None:
    now = now or utcnow()
    inv = session.scalar(select(Invitation).where(
        Invitation.id == invitation_id, Invitation.org_id == org_id,
        Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None)))
    if inv is None:
        raise NotFound("invitation not found or no longer pending")
    if inv.role == "owner" and actor_role != "owner":
        raise Forbidden("only an owner can revoke an invitation to become an owner")
    inv.revoked_at = now
    _audit(session, org_id, f"user:{actor_id}", "invitation_revoked",
           invitation_id=inv.id, email=inv.email, role=inv.role)
    session.commit()


def accept_invitation(session: Session, user: User, token, now=None):
    """The logged-in user joins the organisation. Every failure looks the same."""
    now = now or utcnow()
    if not isinstance(token, str) or not token.startswith(INVITE_PREFIX) or len(token) > 200:
        raise NotFound(INVALID)
    inv = session.scalar(select(Invitation).where(Invitation.token_hash == hash_token(token)))
    if (inv is None or inv.accepted_at is not None or inv.revoked_at is not None
            or aware(inv.expires_at) <= now):
        raise NotFound(INVALID)
    if normalise_email(user.email) != inv.email:
        raise NotFound(INVALID)
    org = session.get(Organisation, inv.org_id)
    if org is None or org.status != "active":
        raise NotFound(INVALID)
    if _membership(session, inv.org_id, user.id) is not None:
        raise Conflict("you are already a member of this organisation")
    if _count(session, Membership, Membership.org_id == inv.org_id) >= MAX_MEMBERS:
        raise LimitReached(f"an organisation can have at most {MAX_MEMBERS} members")
    session.add(Membership(user_id=user.id, org_id=inv.org_id, role=inv.role))
    inv.accepted_at = now
    inv.accepted_by = user.id
    _audit(session, inv.org_id, f"user:{user.id}", "invitation_accepted",
           invitation_id=inv.id, role=inv.role)
    try:
        session.commit()
    except IntegrityError:          # accepted twice at the same moment
        session.rollback()
        raise Conflict("you are already a member of this organisation")
    return org, inv.role


# ---------- members ----------
def change_role(session: Session, org_id: str, actor_id: int, actor_role: str,
                target_id: int, new_role: str) -> Membership:
    if new_role not in ORG_ROLES:
        raise ValueError(f"role must be one of: {', '.join(ORG_ROLES)}")
    target = _membership(session, org_id, target_id)
    if target is None:
        raise NotFound("member not found")
    if actor_role != "owner" and (target.role == "owner" or new_role == "owner"):
        raise Forbidden("only an owner can change owners or grant ownership")
    if target.role == new_role:
        return target                                   # nothing to do, nothing to audit
    if target.role == "owner" and _owner_count(session, org_id) <= 1:
        raise Conflict("an organisation must keep at least one owner")
    old = target.role
    target.role = new_role
    _audit(session, org_id, f"user:{actor_id}", "member_role_changed",
           user_id=target_id, from_role=old, to_role=new_role)
    session.commit()
    return target


def remove_member(session: Session, org_id: str, actor_id: int, actor_role: str,
                  target_id: int) -> None:
    if target_id == actor_id:
        raise Conflict("use the leave endpoint to leave an organisation")
    target = _membership(session, org_id, target_id)
    if target is None:
        raise NotFound("member not found")
    if actor_role != "owner" and target.role == "owner":
        raise Forbidden("only an owner can remove an owner")
    if target.role == "owner" and _owner_count(session, org_id) <= 1:
        raise Conflict("an organisation must keep at least one owner")
    user = session.get(User, target_id)
    role = target.role
    session.delete(target)
    _audit(session, org_id, f"user:{actor_id}", "member_removed",
           user_id=target_id, email=user.email if user else None, role=role)
    session.commit()


def leave_org(session: Session, org_id: str, user_id: int) -> None:
    target = _membership(session, org_id, user_id)
    if target is None:
        raise NotFound("you are not a member of this organisation")
    if target.role == "owner" and _owner_count(session, org_id) <= 1:
        raise Conflict("you are the only owner: make someone else an owner before leaving")
    role = target.role
    session.delete(target)
    _audit(session, org_id, f"user:{user_id}", "member_left", role=role)
    session.commit()


# ---------- organisation audit log ----------
def org_audit(session: Session, org_id: str, limit: int = 50, offset: int = 0) -> dict:
    """Organisation-level events plus API key events of its projects. The engine's
    per-request events (restrictions and so on) are not part of this view."""
    project_ids = select(Tenant.id).where(Tenant.org_id == org_id)
    condition = or_(AuditLog.org_id == org_id,
                    and_(AuditLog.tenant_id.in_(project_ids), AuditLog.event.in_(KEY_EVENTS)))
    total = _count(session, AuditLog, condition)
    rows = session.scalars(select(AuditLog).where(condition)
                           .order_by(AuditLog.id.desc()).limit(limit).offset(offset)).all()
    ids = set()
    for r in rows:
        if r.actor and r.actor.startswith("user:"):
            try:
                ids.add(int(r.actor[5:]))
            except ValueError:
                pass
    emails = {}
    if ids:
        emails = {f"user:{u.id}": u.email
                  for u in session.scalars(select(User).where(User.id.in_(ids)))}
    return {"total": total,
            "entries": [{"id": r.id, "time": aware(r.time).isoformat(), "actor": r.actor,
                         "actor_email": emails.get(r.actor), "event": r.event,
                         "project_id": r.tenant_id, "details": r.details or {}}
                        for r in rows]}
