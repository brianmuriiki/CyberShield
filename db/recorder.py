"""Stores every analyzed event, plus an alert when something notable happens.
After an alert is stored it calls the optional on_alert hook (used for notifications)."""
import logging
import time

from db.base import session_scope
from db.models import Alert, Event

log = logging.getLogger("cybershield.recorder")

# Enforcement states that deserve an alert, always.
ALERT_ALWAYS = {"would_apply", "applied", "downgraded_block_cap",
                "enforcement_failed"}
# States that can repeat on every request: alert at most once per window.
ALERT_THROTTLED = {"skipped_allowlisted", "pending_approval", "block_dismissed", "observed"}
THROTTLE_SECONDS = 600
SEEN_LIMIT = 10000


class Recorder:
    def __init__(self):
        self.factory = None
        self.errors = 0
        self.on_alert = None
        self._seen = {}

    def configure(self, factory, on_alert=None):
        self.factory = factory
        self.on_alert = on_alert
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
        alerted = False
        try:
            with session_scope(self.factory) as s:
                s.add(Event(
                    event_id=event.event_id, tenant_id=event.tenant_id,
                    system_id=event.system_id, source=event.source,
                    event_type=event.event_type, source_ip=event.source_ip,
                    occurred_at=event.timestamp, details=event.details))
                state = info.get("state")
                if self._wants_alert(event, state, now):
                    alerted = True
                    s.add(Alert(
                        event_id=event.event_id, tenant_id=event.tenant_id,
                        system_id=event.system_id, source_ip=event.source_ip,
                        detector=detector, risk_score=decision.risk_score,
                        level=decision.level,
                        recommended_action=info.get("recommended_action", decision.action),
                        applied_action=decision.action, state=state,
                        simulated=decision.simulated, reasons=list(reasons or [])))
        except Exception:
            self.errors += 1
            log.exception("could not record event")
            return False
        if alerted and self.on_alert is not None:
            try:
                self.on_alert(event, decision, info, list(reasons or []))
            except Exception:
                log.exception("alert hook failed")
        return True


recorder = Recorder()
