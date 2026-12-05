"""Automatic deletion of old data."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete

from db import models as m
from db.base import session_scope

EVENT_RETENTION_DAYS = 30
ALERT_RETENTION_DAYS = 180


def purge(factory, now=None, event_days=EVENT_RETENTION_DAYS, alert_days=ALERT_RETENTION_DAYS):
    now = now or datetime.now(timezone.utc)
    with session_scope(factory) as s:
        events = s.execute(delete(m.Event).where(
            m.Event.created_at < now - timedelta(days=event_days))).rowcount
        alerts = s.execute(delete(m.Alert).where(
            m.Alert.created_at < now - timedelta(days=alert_days))).rowcount
    return {"events_deleted": events, "alerts_deleted": alerts}
