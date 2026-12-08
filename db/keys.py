"""API key creation and verification. Only a hash of each key is ever stored."""
import hashlib
import re
import secrets
from datetime import timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from db.models import ApiKey, AuditLog, Organisation, System, Tenant, utcnow

KEY_PREFIX = "cs_"
PREFIX_LENGTH = 8                 # shown in lists so a key can be recognised
MAX_KEY_LENGTH = 200
LAST_USED_REFRESH_SECONDS = 60    # avoid a database write on every request
TENANT_RE = re.compile(r"^[a-z0-9_]{2,40}$")
SYSTEM_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def generate_key() -> str:
    return KEY_PREFIX + secrets.token_urlsafe(32)


def _aware(dt):
    # SQLite returns timestamps without a time zone; ours are always UTC.
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def create_tenant(session: Session, tenant_id: str, name: str, actor: str = "cli") -> Tenant:
    if not TENANT_RE.match(tenant_id):
        raise ValueError("tenant id must be 2-40 characters: lowercase letters, digits, underscore")
    if session.get(Tenant, tenant_id) is not None:
        raise ValueError(f"tenant '{tenant_id}' already exists")
    tenant = Tenant(id=tenant_id, name=name.strip()[:200])
    session.add(tenant)
    session.flush()  # insert the tenant before rows that reference it
    session.add(AuditLog(tenant_id=tenant_id, actor=actor, event="tenant_created",
                         details={"name": tenant.name}))
    session.commit()
    return tenant


def store_key(session: Session, tenant_id: str, system_id: str, key: str,
              actor: str = "cli") -> ApiKey:
    """Store the HASH of a key. Used by create_api_key, and by tests with fixed keys."""
    if session.get(Tenant, tenant_id) is None:
        raise ValueError(f"unknown tenant '{tenant_id}'")
    if not SYSTEM_RE.match(system_id):
        raise ValueError("system id may use letters, digits, dot, dash, underscore (max 100)")
    existing = session.scalar(select(System).where(
        System.tenant_id == tenant_id, System.system_id == system_id))
    if existing is None:
        session.add(System(tenant_id=tenant_id, system_id=system_id, kind="api",
                           status="pending"))
    row = ApiKey(tenant_id=tenant_id, system_id=system_id,
                 key_prefix=key[:PREFIX_LENGTH], key_hash=hash_key(key))
    session.add(row)
    session.add(AuditLog(tenant_id=tenant_id, actor=actor, event="api_key_created",
                         details={"system_id": system_id, "key_prefix": row.key_prefix}))
    session.commit()
    return row


def create_api_key(session: Session, tenant_id: str, system_id: str, actor: str = "cli"):
    """Returns (plain_key, row). The plain key exists only in this return value."""
    key = generate_key()
    row = store_key(session, tenant_id, system_id, key, actor)
    return key, row


def verify_key(session: Session, key: Optional[str]) -> Optional[str]:
    """Return the tenant id for a valid, unrevoked key of an active tenant, else None."""
    if not key or len(key) > MAX_KEY_LENGTH:
        return None
    row = session.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(key)))
    if row is None or row.revoked_at is not None:
        return None
    tenant = session.get(Tenant, row.tenant_id)
    if tenant is None or tenant.status != "active" or tenant.archived_at is not None:
        return None
    if tenant.org_id is not None:
        org = session.get(Organisation, tenant.org_id)
        if org is None or org.status != "active":
            return None
    now = utcnow()
    last = _aware(row.last_used_at)
    if last is None or (now - last).total_seconds() > LAST_USED_REFRESH_SECONDS:
        row.last_used_at = now
        session.commit()
    return row.tenant_id


def revoke_key(session: Session, tenant_id: str, key_id: int, actor: str = "cli") -> bool:
    row = session.get(ApiKey, key_id)
    if row is None or row.tenant_id != tenant_id or row.revoked_at is not None:
        return False
    row.revoked_at = utcnow()
    session.add(AuditLog(tenant_id=tenant_id, actor=actor, event="api_key_revoked",
                         details={"system_id": row.system_id, "key_prefix": row.key_prefix}))
    session.commit()
    return True


def list_keys(session: Session, tenant_id: str) -> list:
    rows = session.scalars(select(ApiKey).where(ApiKey.tenant_id == tenant_id)
                           .order_by(ApiKey.id)).all()
    return [{"id": r.id, "system_id": r.system_id, "key_prefix": r.key_prefix,
             "created_at": r.created_at, "last_used_at": r.last_used_at,
             "revoked": r.revoked_at is not None} for r in rows]
