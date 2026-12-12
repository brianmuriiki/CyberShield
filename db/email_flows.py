"""Email verification and password reset. Tokens are random, single-use and expire.
Only a hash of each token is stored."""
import secrets
from datetime import timedelta
from typing import Optional

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from db.models import AuditLog, EmailToken, User, utcnow
from db.users import (aware, find_user, hash_password, hash_token, password_problems,
                      revoke_user_sessions)

VERIFY_TTL = timedelta(hours=24)
RESET_TTL = timedelta(minutes=60)
MAX_REQUESTS_PER_HOUR = 3
PREFIXES = {"verify_email": "ver_", "reset_password": "rst_"}
INVALID = "This link is not valid or has expired"


class InvalidToken(ValueError):
    pass


class TooManyRequests(ValueError):
    pass


def _audit(session: Session, user: User, event: str):
    session.add(AuditLog(actor=f"user:{user.id}", event=event, details={}))


def _issue(session: Session, user: User, purpose: str, ttl, now) -> str:
    recent = session.scalar(select(func.count()).select_from(EmailToken).where(
        EmailToken.user_id == user.id, EmailToken.purpose == purpose,
        EmailToken.created_at > now - timedelta(hours=1))) or 0
    if recent >= MAX_REQUESTS_PER_HOUR:
        raise TooManyRequests("too many requests: try again later")
    # A new link replaces any older unused one.
    session.execute(update(EmailToken).where(
        EmailToken.user_id == user.id, EmailToken.purpose == purpose,
        EmailToken.used_at.is_(None)).values(used_at=now))
    token = PREFIXES[purpose] + secrets.token_urlsafe(32)
    session.add(EmailToken(user_id=user.id, purpose=purpose, email=user.email,
                           token_hash=hash_token(token), created_at=now,
                           expires_at=now + ttl))
    session.commit()
    return token


def _lookup(session: Session, token, purpose: str, now):
    """Every failure looks the same, so nothing is revealed about why."""
    prefix = PREFIXES[purpose]
    if not isinstance(token, str) or not token.startswith(prefix) or len(token) > 200:
        raise InvalidToken(INVALID)
    row = session.scalar(select(EmailToken).where(
        EmailToken.token_hash == hash_token(token), EmailToken.purpose == purpose))
    if row is None or row.used_at is not None or aware(row.expires_at) <= now:
        raise InvalidToken(INVALID)
    user = session.get(User, row.user_id)
    if user is None or not user.is_active or user.email != row.email:
        raise InvalidToken(INVALID)
    return row, user


def _consume(session: Session, row: EmailToken, now) -> bool:
    result = session.execute(update(EmailToken).where(
        EmailToken.id == row.id, EmailToken.used_at.is_(None)).values(used_at=now))
    return result.rowcount == 1


# ---------- verify an email address ----------
def request_verification(session: Session, user: User, now=None) -> Optional[str]:
    """Returns a new token, or None if the address is already verified."""
    if user.email_verified_at is not None:
        return None
    return _issue(session, user, "verify_email", VERIFY_TTL, now or utcnow())


def verify_email(session: Session, token, now=None) -> User:
    now = now or utcnow()
    row, user = _lookup(session, token, "verify_email", now)
    if not _consume(session, row, now):
        session.rollback()
        raise InvalidToken(INVALID)
    if user.email_verified_at is None:
        user.email_verified_at = now
    _audit(session, user, "email_verified")
    session.commit()
    return user


# ---------- reset a forgotten password ----------
def request_password_reset(session: Session, email, now=None):
    """Returns (user, token), or None for unknown, disabled or rate-limited accounts.
    The caller must answer identically in every case."""
    now = now or utcnow()
    user = find_user(session, email)
    if user is None or not user.is_active:
        return None
    try:
        token = _issue(session, user, "reset_password", RESET_TTL, now)
    except TooManyRequests:
        return None
    _audit(session, user, "password_reset_requested")
    session.commit()
    return user, token


def reset_password(session: Session, token, new_password, now=None) -> User:
    now = now or utcnow()
    row, user = _lookup(session, token, "reset_password", now)
    problems = password_problems(new_password, user.email)
    if problems:                      # the link stays usable so the person can try again
        raise ValueError("; ".join(problems))
    if not _consume(session, row, now):
        session.rollback()
        raise InvalidToken(INVALID)
    session.execute(update(EmailToken).where(
        EmailToken.user_id == user.id, EmailToken.purpose == "reset_password",
        EmailToken.used_at.is_(None)).values(used_at=now))
    user.password_hash = hash_password(new_password)
    if user.email_verified_at is None:          # they just proved they control the inbox
        user.email_verified_at = now
    _audit(session, user, "password_reset_completed")
    session.commit()
    revoke_user_sessions(session, user.id)
    return user
