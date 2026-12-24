"""Email notifications about things that need a person. Runs after an alert is stored,
never blocks or breaks event processing, and is throttled."""
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from sqlalchemy import select

from core import mailer
from db.base import session_scope
from db.models import Membership, Organisation, Tenant, TenantSettings, User

log = logging.getLogger("cybershield.notifier")
THROTTLE_SECONDS = 900          # one email of each kind per project per 15 minutes
RECIPIENT_ROLES = ("owner", "admin")
MAX_RECIPIENTS = 10
MAX_TRACKED = 5000


def kind_of(decision, info) -> Optional[str]:
    """Which notification, if any, an alert deserves."""
    state = info.get("state")
    if state == "pending_approval":
        return "approvals"
    if decision.action == "temp_block" and state in ("would_apply", "applied",
                                                       "enforcement_failed"):
        return "blocks"
    return None


class Notifier:
    def __init__(self):
        self.factory = None
        self.inline = False       # tests send in the calling thread
        self.errors = 0
        self.sent = 0
        self._last = {}
        self._lock = threading.Lock()
        self._pool = None

    def configure(self, factory, inline=False):
        self.factory = factory
        self.inline = inline
        self.errors = 0
        self.sent = 0
        self._last = {}

    def reset(self):
        with self._lock:
            self._last = {}
        self.errors = 0
        self.sent = 0

    def _executor(self):
        if self._pool is None:
            self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="cs-notify")
        return self._pool

    def _due(self, key, now) -> bool:
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < THROTTLE_SECONDS:
                return False
            if len(self._last) >= MAX_TRACKED:
                self._last = {k: t for k, t in self._last.items()
                              if now - t < THROTTLE_SECONDS}
            self._last[key] = now
            return True

    def alert_created(self, event, decision, info, reasons=None, now=None):
        """Called after an alert is stored. Never raises."""
        try:
            if self.factory is None:
                return
            kind = kind_of(decision, info)
            if kind is None:
                return
            now = time.time() if now is None else now
            if not self._due((event.tenant_id, kind), now):
                return
            job = (event.tenant_id, kind, event.source_ip, decision.risk_score,
                   list(reasons or []), bool(decision.simulated))
            if self.inline:
                self._send(*job)
            else:
                self._executor().submit(self._send, *job)
        except Exception:
            self.errors += 1
            log.exception("could not queue a notification")

    def _send(self, tenant_id, kind, source_ip, risk, reasons, simulated):
        try:
            with session_scope(self.factory) as s:
                project = s.get(Tenant, tenant_id)
                if project is None or project.org_id is None or project.archived_at is not None:
                    return
                settings = s.get(TenantSettings, tenant_id)
                if settings is not None:
                    enabled = settings.notify_approvals if kind == "approvals" \
                        else settings.notify_blocks
                    if not enabled:
                        return
                org = s.get(Organisation, project.org_id)
                if org is None or org.status != "active":
                    return
                rows = s.execute(
                    select(User.email, User.name)
                    .join(Membership, Membership.user_id == User.id)
                    .where(Membership.org_id == project.org_id,
                           Membership.role.in_(RECIPIENT_ROLES), User.is_active.is_(True))
                    .order_by(Membership.id).limit(MAX_RECIPIENTS)).all()
                recipients = [(email, name) for email, name in rows]
                project_name, org_name = project.name, org.name
            for email, name in recipients:
                if kind == "approvals":
                    message = mailer.approval_needed_message(
                        email, name, org_name, project_name, tenant_id, source_ip, risk, reasons)
                else:
                    message = mailer.block_message(
                        email, name, org_name, project_name, tenant_id, source_ip, risk,
                        reasons, simulated)
                if mailer.deliver(message):
                    self.sent += 1
        except Exception:
            self.errors += 1
            log.exception("could not send a notification")


notifier = Notifier()
