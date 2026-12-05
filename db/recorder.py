"""Stores every analyzed event, plus an alert when something notable happens."""
import logging
import time

from db.base import session_scope
from db.models import Alert, Event

log = logging.getLogger("cybershield.recorder")

# Enforcement states that deserve an alert, always.
ALERT_ALWAYS = {"would_apply", "applied", "downgraded_block_cap"}
# States that can repeat on every request: alert at most once per window.
ALERT_THROTTLED = {"skipped_allowlisted", "pending_approval", "block_dismissed"}
THROTTLE_SECONDS = 600
SEEN_LIMIT = 10000


class Recorder:
    def __init__(self):
        self.factory = None
        self.errors = 0
        self._seen = {}

    def configure(self, factory):
        self.factory = factory
        self.errors = 0
        self._seen = {}

    def _wants_alert(self, event, state, now):
        if state in ALERT_ALWAYS:
            return True
        if state in ALERT_THROTTLED:
            key = (event.tenant_id, event.system_id, event.source_ip, state)
            last = self._seen.get(key)
            if last is not None and now - last < THROTTLE_SECONDS:
                return False
            if len(self._seen) >= SEEN_LIMIT:
                self._seen = {k: t for k, t in self._seen.items()
                              if now - t < THROTTLE_SECONDS}
            self._seen[key] = now
            return True
        return False

    def record(self, event, decision, info, detector, reasons=None, now=None):
        """Never raises: a storage problem must not stop protection."""
        if self.factory is None:
            return False
        now = time.time() if now is None else now
        try:
            with session_scope(self.factory) as s:
                s.add(Event(
                    event_id=event.event_id, tenant_id=event.tenant_id,
                    system_id=event.system_id, source=event.source,
                    event_type=event.event_type, source_ip=event.source_ip,
                    occurred_at=event.timestamp, details=event.details))
                state = info.get("state")
                if self._wants_alert(event, state, now):
                    s.add(Alert(
                        event_id=event.event_id, tenant_id=event.tenant_id,
                        system_id=event.system_id, source_ip=event.source_ip,
                        detector=detector, risk_score=decision.risk_score,
                        level=decision.level,
                        recommended_action=info.get("recommended_action", decision.action),
                        applied_action=decision.action, state=state,
                        simulated=decision.simulated, reasons=list(reasons or [])))
            return True
        except Exception:
            self.errors += 1
            log.exception("could not record event")
            return False


recorder = Recorder()
