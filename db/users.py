"""Dashboard users: argon2 password hashes, roles and server-side sessions.
Only a hash of each session token is ever stored."""
import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from argon2 import PasswordHasher
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from db.models import AuditLog, Tenant, User, UserSession, utcnow

ROLES = ("owner", "admin", "analyst", "auditor")
MIN_PASSWORD = 12
MAX_PASSWORD = 128
SESSION_HOURS = 12            # absolute lifetime of a session
IDLE_MINUTES = 60             # a session ends after this long without activity
TOUCH_SECONDS = 60            # refresh "last seen" at most this often
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$")
COMMON_PASSWORDS = {"password1234", "123456789012", "qwertyuiop12", "letmein12345",
                    "administrator", "welcome12345", "iloveyou1234", "changeme1234"}

_hasher = PasswordHasher()
# A real hash to compare against when the email is unknown, so known and unknown
# accounts take the same time to answer.
_DUMMY_HASH = _hasher.hash("dummy password used only to equalise timing")


class WrongPassword(ValueError):
    pass


def aware(dt: Optional[datetime]) -> Optional[datetime]:
    # SQLite drops the time zone; our values are always UTC.
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def normalise_email(email) -> Optional[str]:
    if not isinstance(email, str):
        return None
    clean = email.strip().lower()
    if len(clean) > 320 or not EMAIL_RE.match(clean):
        return None
    return clean


def password_problems(password, email: Optional[str] = None) -> list:
    if not isinstance(password, str):
        return ["password must be text"]
    problems = []
    if len(password) < MIN_PASSWORD:
        problems.append(f"password must be at least {MIN_PASSWORD} characters")
    if len(password) > MAX_PASSWORD:
        problems.append(f"password must be at most {MAX_PASSWORD} characters")
    if len(set(password)) < 5:
        problems.append("password is too repetitive")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("password is too common")
    if email:
        name = email.split("@")[0].lower()
        if password.lower() == email.lower() or (len(name) >= 4 and name in password.lower()):
            problems.append("password must not contain your email name")
    return problems


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash, password)
    except Exception:       # mismatch, malformed hash, anything else: deny
        return False


# ---------- users ----------
def find_user(session: Session, email) -> Optional[User]:
    clean = normalise_email(email)
    if clean is None:
        return None
    return session.scalar(select(User).where(User.email == clean))


def create_user(session: Session, tenant_id: str, email: str, password: str,
                role: str, actor: str = "cli") -> User:
    clean = normalise_email(email)
    if clean is None:
        raise ValueError("invalid email address")
    if role not in ROLES:
        raise ValueError(f"role must be one of: {', '.join(ROLES)}")
    problems = password_problems(password, clean)
    if problems:
        raise ValueError("; ".join(problems))
    if session.get(Tenant, tenant_id) is None:
        raise ValueError(f"unknown tenant '{tenant_id}'")
    if find_user(session, clean) is not None:
        raise ValueError("a user with that email already exists")
    user = User(tenant_id=tenant_id, email=clean,
                password_hash=hash_password(password), role=role)
    session.add(user)
    session.flush()
    session.add(AuditLog(tenant_id=tenant_id, actor=actor, event="user_created",
                         details={"user_id": user.id, "role": role}))
    session.commit()
    return user


def list_users(session: Session, tenant_id: str) -> list:
    rows = session.scalars(select(User).where(User.tenant_id == tenant_id)
                           .order_by(User.id)).all()
    return [{"id": u.id, "email": u.email, "role": u.role,
             "is_active": u.is_active, "created_at": u.created_at} for u in rows]


def authenticate(session: Session, email, password) -> Optional[User]:
    """Return the user if the email and password are right and the account is usable."""
    user = find_user(session, email)
    stored = user.password_hash if user else _DUMMY_HASH
    ok = verify_password(stored, password if isinstance(password, str) else "")
    if user is None or not ok or not user.is_active:
        return None
    tenant = session.get(Tenant, user.tenant_id)
    if tenant is None or tenant.status != "active":
        return None
    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
        session.commit()
    return user


def set_password(session: Session, email: str, password: str, actor: str = "cli"):
    user = find_user(session, email)
    if user is None:
        raise ValueError("no such user")
    problems = password_problems(password, user.email)
    if problems:
        raise ValueError("; ".join(problems))
    user.password_hash = hash_password(password)
    session.add(AuditLog(tenant_id=user.tenant_id, actor=actor, event="password_changed",
                         details={"user_id": user.id}))
    session.commit()
    revoke_user_sessions(session, user.id)


def set_active(session: Session, email: str, active: bool, actor: str = "cli"):
    user = find_user(session, email)
    if user is None:
        raise ValueError("no such user")
    user.is_active = bool(active)
    session.add(AuditLog(tenant_id=user.tenant_id, actor=actor,
                         event="user_enabled" if active else "user_disabled",
                         details={"user_id": user.id}))
    session.commit()
    if not active:
        revoke_user_sessions(session, user.id)


def change_own_password(session: Session, user_id: int, current_password: str,
                        new_password: str, keep_session_id: Optional[int] = None):
    user = session.get(User, user_id)
    if user is None or not user.is_active:
        raise ValueError("no such user")
    if not verify_password(user.password_hash, current_password):
        raise WrongPassword("current password is incorrect")
    if new_password == current_password:
        raise ValueError("the new password must be different")
    problems = password_problems(new_password, user.email)
    if problems:
        raise ValueError("; ".join(problems))
    user.password_hash = hash_password(new_password)
    session.add(AuditLog(tenant_id=user.tenant_id, actor=f"user:{user.id}",
                         event="password_changed", details={"user_id": user.id}))
    session.commit()
    revoke_user_sessions(session, user.id, except_session_id=keep_session_id)


# ---------- sessions ----------
def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(session: Session, user: User, ip: Optional[str] = None,
                   user_agent: Optional[str] = None, now: Optional[datetime] = None) -> str:
    """Returns the plain token. It exists only in this return value."""
    now = now or utcnow()
    token = secrets.token_urlsafe(32)
    session.add(UserSession(
        user_id=user.id, token_hash=hash_token(token), created_at=now,
        expires_at=now + timedelta(hours=SESSION_HOURS), last_seen_at=now,
        ip=(ip or "")[:45] or None, user_agent=(user_agent or "")[:200] or None))
    session.commit()
    return token


def resolve_session(session: Session, token, now: Optional[datetime] = None):
    """Return (user, session_row) for a live session, else None."""
    if not token or not isinstance(token, str) or len(token) > 200:
        return None
    now = now or utcnow()
    row = session.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if row is None or row.revoked_at is not None:
        return None
    if aware(row.expires_at) <= now:
        return None
    idle = now - aware(row.last_seen_at)
    if idle > timedelta(minutes=IDLE_MINUTES):
        return None
    user = session.get(User, row.user_id)
    if user is None or not user.is_active:
        return None
    tenant = session.get(Tenant, user.tenant_id)
    if tenant is None or tenant.status != "active":
        return None
    if idle.total_seconds() > TOUCH_SECONDS:
        row.last_seen_at = now
        session.commit()
    return user, row


def revoke_session(session: Session, token: str) -> bool:
    row = session.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if row is None or row.revoked_at is not None:
        return False
    row.revoked_at = utcnow()
    session.commit()
    return True


def revoke_user_sessions(session: Session, user_id: int,
                         except_session_id: Optional[int] = None) -> int:
    conditions = [UserSession.user_id == user_id, UserSession.revoked_at.is_(None)]
    if except_session_id is not None:
        conditions.append(UserSession.id != except_session_id)
    result = session.execute(update(UserSession).where(*conditions).values(revoked_at=utcnow()))
    session.commit()
    return result.rowcount
