"""Database tables.

Vocabulary: an organisation groups people and projects. A project is the data-isolation
boundary. In the database a project is a row of `tenants`, and every `tenant_id` column
holds a project id. (Renaming tenant to project everywhere is a mechanical change that
is planned before launch.)"""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import expression

from db.base import Base

TS = DateTime(timezone=True)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """A person. What they may do comes from their memberships, not from this table."""
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True)
    name: Mapped[str] = mapped_column(String(100), default="")
    password_hash: Mapped[str] = mapped_column(String(255))   # never the password
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    email_verified_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)


class Organisation(Base):
    __tablename__ = "organisations"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    plan: Mapped[str] = mapped_column(String(40), default="free")
    status: Mapped[str] = mapped_column(String(20), default="active")
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)


class Membership(Base):
    """A user's role in an organisation. The role applies to all its projects."""
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("user_id", "org_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    org_id: Mapped[str] = mapped_column(ForeignKey("organisations.id"), index=True)
    role: Mapped[str] = mapped_column(String(20), default="analyst")
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)


class Tenant(Base):
    """A project: one protected product. Also the data-isolation boundary."""
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    org_id: Mapped[Optional[str]] = mapped_column(
        ForeignKey("organisations.id"), index=True, nullable=True)
    name: Mapped[str] = mapped_column(String(200))
    environment: Mapped[str] = mapped_column(String(20), default="production")
    description: Mapped[str] = mapped_column(String(500), default="")
    status: Mapped[str] = mapped_column(String(20), default="active")
    archived_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    system_id: Mapped[str] = mapped_column(String(100))
    key_prefix: Mapped[str] = mapped_column(String(12))        # to recognise a key in lists
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)  # the key itself is never stored
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)


class System(Base):
    __tablename__ = "systems"
    __table_args__ = (UniqueConstraint("tenant_id", "system_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    system_id: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(20), default="api")
    status: Mapped[str] = mapped_column(String(20), default="pending")
    simulation_mode: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (Index("ix_events_tenant_time", "tenant_id", "occurred_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[str] = mapped_column(String(40), unique=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    system_id: Mapped[str] = mapped_column(String(100))
    source: Mapped[str] = mapped_column(String(30))
    event_type: Mapped[str] = mapped_column(String(30))
    source_ip: Mapped[str] = mapped_column(String(45))
    occurred_at: Mapped[datetime] = mapped_column(TS)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_tenant_time", "tenant_id", "created_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    system_id: Mapped[str] = mapped_column(String(100))
    source_ip: Mapped[str] = mapped_column(String(45))
    detector: Mapped[str] = mapped_column(String(40))
    risk_score: Mapped[int] = mapped_column(Integer)
    level: Mapped[str] = mapped_column(String(10))
    recommended_action: Mapped[str] = mapped_column(String(20))
    applied_action: Mapped[str] = mapped_column(String(20))
    state: Mapped[str] = mapped_column(String(30))
    simulated: Mapped[bool] = mapped_column(Boolean, default=True)
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # filled in Phase 5
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)


class Restriction(Base):
    __tablename__ = "restrictions"
    __table_args__ = (Index("ix_restrictions_tenant_ip", "tenant_id", "source_ip"),
                      Index("ix_restrictions_expires", "expires_at"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    system_id: Mapped[str] = mapped_column(String(100))
    source_ip: Mapped[str] = mapped_column(String(45))
    action: Mapped[str] = mapped_column(String(20))
    risk_score: Mapped[int] = mapped_column(Integer)
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    simulated: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(TS)
    ended_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    ended_reason: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)


class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    system_id: Mapped[str] = mapped_column(String(100))
    source_ip: Mapped[str] = mapped_column(String(45))
    risk_score: Mapped[int] = mapped_column(Integer)
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    block_minutes: Mapped[int] = mapped_column(Integer)
    simulated: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    requested_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(TS)
    decided_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    decided_by: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)


class AllowlistEntry(Base):
    __tablename__ = "allowlist_entries"
    __table_args__ = (UniqueConstraint("tenant_id", "cidr"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    cidr: Mapped[str] = mapped_column(String(64))
    added_by: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)


class TenantSettings(Base):
    __tablename__ = "tenant_settings"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    approve_blocks: Mapped[bool] = mapped_column(Boolean, default=False)
    enforce_blocks: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=expression.false())
    observe_only: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=expression.false())
    notify_approvals: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default=expression.true())
    notify_blocks: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default=expression.true())
    updated_at: Mapped[datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


class AuditLog(Base):
    """Append-only. Application code only ever inserts into this table.
    Organisation-level events have no tenant_id; account events have neither."""
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_tenant_time", "tenant_id", "time"),
                      Index("ix_audit_org_time", "org_id", "time"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    time: Mapped[datetime] = mapped_column(TS, default=utcnow)
    org_id: Mapped[Optional[str]] = mapped_column(ForeignKey("organisations.id"), nullable=True)
    tenant_id: Mapped[Optional[str]] = mapped_column(ForeignKey("tenants.id"), nullable=True)
    actor: Mapped[str] = mapped_column(String(100), default="system")
    event: Mapped[str] = mapped_column(String(60))
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class UserSession(Base):
    """A dashboard login session. Only a hash of the session token is stored."""
    __tablename__ = "user_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(TS)
    last_seen_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)


class Invitation(Base):
    """An invitation to join an organisation. Only a hash of the token is stored."""
    __tablename__ = "invitations"
    __table_args__ = (Index("ix_invitations_org_email", "org_id", "email"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[str] = mapped_column(ForeignKey("organisations.id"))
    email: Mapped[str] = mapped_column(String(320))
    role: Mapped[str] = mapped_column(String(20))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    invited_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(TS)
    accepted_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    accepted_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)


class EmailToken(Base):
    """A single-use link sent by email (verify address, reset password).
    Only a hash of the token is stored."""
    __tablename__ = "email_tokens"
    __table_args__ = (Index("ix_email_tokens_user_purpose", "user_id", "purpose"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    purpose: Mapped[str] = mapped_column(String(20))
    email: Mapped[str] = mapped_column(String(320))      # the address the link was sent to
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(TS)
    used_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
