"""Database persistence for the response engine."""
from datetime import datetime, timezone

from sqlalchemy import delete, select, update

from db import models as m
from db.base import session_scope

# Events a tenant administrator causes. Everything else is the system acting alone.
ADMIN_EVENTS = {"allowlist_added", "allowlist_removed", "restriction_removed_by_admin",
                "approval_granted", "approval_rejected", "approval_setting_changed"}


def to_dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, timezone.utc)


def to_ts(dt: datetime) -> float:
    if dt.tzinfo is None:          # SQLite drops the zone; our values are always UTC
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


class SqlStore:
    persistent = True

    def __init__(self, factory):
        self.factory = factory

    def load(self, now, dismiss_seconds):
        data = {"allow": {}, "settings": {}, "restrictions": [], "pending": [],
                "dismissed": {}, "recent_blocks": {}}
        with session_scope(self.factory) as s:
            for row in s.scalars(select(m.AllowlistEntry)):
                data["allow"].setdefault(row.tenant_id, []).append(row.cidr)
            for row in s.scalars(select(m.TenantSettings)):
                data["settings"][row.tenant_id] = {
                    "approve_blocks": row.approve_blocks, "observe_only": row.observe_only,
                    "enforce_blocks": bool(row.enforce_blocks)}
            for row in s.scalars(select(m.Restriction).where(m.Restriction.ended_at.is_(None))):
                data["restrictions"].append({
                    "tenant_id": row.tenant_id, "system_id": row.system_id,
                    "source_ip": row.source_ip, "action": row.action,
                    "risk_score": row.risk_score, "reasons": list(row.reasons or []),
                    "created_at": to_ts(row.created_at), "expires_at": to_ts(row.expires_at),
                    "simulated": row.simulated})
            for row in s.scalars(select(m.Approval).where(m.Approval.status == "pending")):
                data["pending"].append({
                    "tenant_id": row.tenant_id, "system_id": row.system_id,
                    "source_ip": row.source_ip, "risk_score": row.risk_score,
                    "reasons": list(row.reasons or []), "block_minutes": row.block_minutes,
                    "simulated": row.simulated, "requested_at": to_ts(row.requested_at),
                    "expires_at": to_ts(row.expires_at)})
            rejected = select(m.Approval).where(
                m.Approval.status == "rejected",
                m.Approval.decided_at >= to_dt(now - dismiss_seconds))
            for row in s.scalars(rejected):
                key = (row.tenant_id, row.system_id, row.source_ip)
                data["dismissed"][key] = to_ts(row.decided_at) + dismiss_seconds
            recent = select(m.Restriction).where(
                m.Restriction.action == "temp_block",
                m.Restriction.created_at >= to_dt(now - 60))
            for row in s.scalars(recent):
                data["recent_blocks"].setdefault(row.tenant_id, []).append(to_ts(row.created_at))
        return data

    def allow_added(self, tenant_id, cidr):
        with session_scope(self.factory) as s:
            exists = s.scalar(select(m.AllowlistEntry).where(
                m.AllowlistEntry.tenant_id == tenant_id, m.AllowlistEntry.cidr == cidr))
            if exists is None:
                s.add(m.AllowlistEntry(tenant_id=tenant_id, cidr=cidr, added_by="tenant_admin"))

    def allow_removed(self, tenant_id, cidr):
        with session_scope(self.factory) as s:
            s.execute(delete(m.AllowlistEntry).where(
                m.AllowlistEntry.tenant_id == tenant_id, m.AllowlistEntry.cidr == cidr))

    def settings_changed(self, tenant_id, approve_blocks, observe_only=False,
                         enforce_blocks=False):
        with session_scope(self.factory) as s:
            s.merge(m.TenantSettings(tenant_id=tenant_id, approve_blocks=bool(approve_blocks),
                                     observe_only=bool(observe_only),
                                     enforce_blocks=bool(enforce_blocks)))

    def restriction_created(self, r):
        with session_scope(self.factory) as s:
            s.add(m.Restriction(
                tenant_id=r.tenant_id, system_id=r.system_id, source_ip=r.source_ip,
                action=r.action, risk_score=r.risk_score, reasons=list(r.reasons),
                simulated=r.simulated, created_at=to_dt(r.created_at),
                expires_at=to_dt(r.expires_at)))

    def restriction_ended(self, r, reason, now):
        with session_scope(self.factory) as s:
            s.execute(update(m.Restriction).where(
                m.Restriction.tenant_id == r.tenant_id,
                m.Restriction.system_id == r.system_id,
                m.Restriction.source_ip == r.source_ip,
                m.Restriction.ended_at.is_(None)).values(
                    ended_at=to_dt(now), ended_reason=reason))

    def approval_created(self, tenant_id, system_id, source_ip, p):
        with session_scope(self.factory) as s:
            s.add(m.Approval(
                tenant_id=tenant_id, system_id=system_id, source_ip=source_ip,
                risk_score=p["risk_score"], reasons=list(p["reasons"]),
                block_minutes=p["block_minutes"], simulated=p["simulated"],
                status="pending", requested_at=to_dt(p["requested_at"]),
                expires_at=to_dt(p["expires_at"])))

    def approval_resolved(self, tenant_id, system_id, source_ip, status, now, actor=None):
        decided_by = (actor or "tenant_admin") if status in ("approved", "rejected") else None
        with session_scope(self.factory) as s:
            s.execute(update(m.Approval).where(
                m.Approval.tenant_id == tenant_id, m.Approval.system_id == system_id,
                m.Approval.source_ip == source_ip, m.Approval.status == "pending").values(
                    status=status, decided_at=to_dt(now), decided_by=decided_by))

    def audit(self, entry):
        skip = {"time", "tenant_id", "event", "actor"}
        with session_scope(self.factory) as s:
            s.add(m.AuditLog(
                time=datetime.fromisoformat(entry["time"]), tenant_id=entry["tenant_id"],
                actor=entry.get("actor") or (
                    "tenant_admin" if entry["event"] in ADMIN_EVENTS else "system"),
                event=entry["event"],
                details={k: v for k, v in entry.items() if k not in skip}))

    def audit_entries(self, tenant_id, limit):
        with session_scope(self.factory) as s:
            rows = s.scalars(select(m.AuditLog).where(m.AuditLog.tenant_id == tenant_id)
                             .order_by(m.AuditLog.id.desc()).limit(limit)).all()
            return [{"time": to_dt(to_ts(r.time)).isoformat(), "tenant_id": r.tenant_id,
                     "actor": r.actor, "event": r.event, **(r.details or {})} for r in rows]
