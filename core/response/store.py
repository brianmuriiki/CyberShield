"""Persistence interface for the response engine.
NullStore keeps nothing (unit tests, first run). SqlStore (db/store.py) uses the database."""


class NullStore:
    persistent = False

    def load(self, now, dismiss_seconds):
        return {}

    def allow_added(self, tenant_id, cidr):
        pass

    def allow_removed(self, tenant_id, cidr):
        pass

    def settings_changed(self, tenant_id, approve_blocks, observe_only=False,
                         enforce_blocks=False):
        pass

    def restriction_created(self, restriction):
        pass

    def restriction_ended(self, restriction, reason, now):
        pass

    def approval_created(self, tenant_id, system_id, source_ip, pending):
        pass

    def approval_resolved(self, tenant_id, system_id, source_ip, status, now, actor=None):
        pass

    def audit(self, entry):
        pass

    def audit_entries(self, tenant_id, limit):
        return []
