"""Safety layer between a risk decision and its enforcement.
State lives in memory for speed and is written through to a store (the database)
so it survives restarts. Single process only."""
import ipaddress
import logging
import math
import os
import shlex
import subprocess
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone

from core.response.policy import Decision  # noqa: F401
from core.response.store import NullStore

log = logging.getLogger("cybershield.engine")

RANK = {"log": 0, "rate_limit": 1, "temp_block": 2}
RATE_LIMIT_MINUTES = 5
MAX_BLOCKS_PER_MINUTE = 10      # new temporary blocks per tenant per minute
MAX_ALLOWLIST_ENTRIES = 200
MIN_PREFIX_V4 = 16              # refuse allowlist ranges wider than a /16
MIN_PREFIX_V6 = 48
AUDIT_SIZE = 1000
APPROVAL_TTL_MINUTES = 30       # a pending approval expires after this
DISMISS_MINUTES = 60            # after a rejection, do not ask again for this long


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


@dataclass
class Restriction:
    tenant_id: str
    system_id: str
    source_ip: str
    action: str
    risk_score: int
    reasons: list
    created_at: float
    expires_at: float
    simulated: bool

    def to_dict(self) -> dict:
        data = asdict(self)
        data["created_at"] = iso(self.created_at)
        data["expires_at"] = iso(self.expires_at)
        return data


class OutputAdapter:
    """Every enforcement method (proxy, agent, firewall, cloud) implements this."""
    simulated = False

    def enforce(self, restriction):
        raise NotImplementedError

    def revert(self, restriction):
        raise NotImplementedError


class SimulatedAdapter(OutputAdapter):
    """Records what WOULD happen. Touches nothing real."""
    simulated = True

    def __init__(self):
        self.history = deque(maxlen=1000)

    def enforce(self, r):
        self.history.append(("would_enforce", r.action, r.source_ip))

    def revert(self, r):
        self.history.append(("would_revert", r.action, r.source_ip))


class CommandAdapter(OutputAdapter):
    """Real enforcement through operator-configured commands.

    Commands run without a shell; placeholders become individual arguments:
    {tenant_id}, {system_id}, {source_ip}, {action}, {risk_score}, {expires_at}.
    Both an enforce and a revert command are required so every action is reversible.
    """
    simulated = False
    channel = "command"

    def __init__(self, enforce_command, revert_command, timeout=5.0):
        self.enforce_command = self._parse(enforce_command, "enforce command")
        self.revert_command = self._parse(revert_command, "revert command")
        self.timeout = float(timeout)
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")

    @staticmethod
    def _parse(template, label):
        if not isinstance(template, str) or not template.strip():
            raise ValueError(f"{label} is required")
        try:
            parts = tuple(shlex.split(template))
        except ValueError as err:
            raise ValueError(f"{label} is not valid: {err}") from err
        if not parts:
            raise ValueError(f"{label} is required")
        return parts

    def _run(self, template, r):
        values = {
            "tenant_id": r.tenant_id, "system_id": r.system_id,
            "source_ip": r.source_ip, "action": r.action,
            "risk_score": r.risk_score, "expires_at": iso(r.expires_at),
        }
        try:
            args = [part.format_map(values) for part in template]
        except (KeyError, ValueError) as err:
            raise RuntimeError(f"invalid adapter command placeholder: {err}") from err
        try:
            result = subprocess.run(args, capture_output=True, text=True, check=False,
                                    timeout=self.timeout)
        except (OSError, subprocess.SubprocessError) as err:
            raise RuntimeError(f"adapter command failed: {err}") from err
        if result.returncode != 0:
            lines = (result.stderr or result.stdout or "").strip().splitlines()
            message = lines[0] if lines else "no output"
            raise RuntimeError(f"adapter command exited {result.returncode}: {message[:200]}")

    def enforce(self, r):
        self._run(self.enforce_command, r)

    def revert(self, r):
        self._run(self.revert_command, r)


class EnforcementError(RuntimeError):
    """Raised when a real enforcement action could not be applied."""


class ResponseEngine:
    def __init__(self, adapter=None, max_blocks_per_minute=MAX_BLOCKS_PER_MINUTE, store=None):
        self.adapter = adapter or SimulatedAdapter()
        self.max_blocks_per_minute = max_blocks_per_minute
        self.store = store or NullStore()
        self._lock = threading.RLock()
        self.reset()

    def reset(self):
        """Clear in-memory state (used by tests). Never touches the database."""
        with self._lock:
            self._allow = {}          # tenant -> list of networks
            self._restrictions = {}   # (tenant, system, ip) -> Restriction
            self._block_times = {}    # tenant -> deque of recent block times
            self._audit = deque(maxlen=AUDIT_SIZE)
            self._settings = {}       # tenant -> {"approve_blocks": bool}
            self._pending = {}        # (tenant, system, ip) -> pending approval
            self._dismissed = {}      # (tenant, system, ip) -> do not ask until
            self.persist_errors = 0
            self.adapter_errors = 0
            self._log_seen = {}
            if hasattr(self.adapter, "history"):
                self.adapter.history.clear()

    # ---------- persistence ----------
    def _persist(self, method, *args):
        """Write through to the store. A database failure must never stop protection."""
        try:
            getattr(self.store, method)(*args)
        except Exception:
            self.persist_errors += 1
            log.exception("could not persist (%s)", method)

    def load(self, now=None):
        """Restore state from the store at startup."""
        now = time.time() if now is None else now
        data = self.store.load(now, DISMISS_MINUTES * 60)
        with self._lock:
            for tenant, cidrs in data.get("allow", {}).items():
                self._allow[tenant] = [ipaddress.ip_network(c) for c in cidrs]
            for tenant, flag in data.get("settings", {}).items():
                values = flag if isinstance(flag, dict) else {"approve_blocks": bool(flag)}
                entry = self._settings.setdefault(tenant, {})
                entry["approve_blocks"] = bool(values.get("approve_blocks", False))
                entry["observe_only"] = bool(values.get("observe_only", False))
                entry["enforce_blocks"] = bool(values.get("enforce_blocks", False))
            for d in data.get("restrictions", []):
                r = Restriction(**d)
                self._restrictions[(r.tenant_id, r.system_id, r.source_ip)] = r
            for d in data.get("pending", []):
                key = (d["tenant_id"], d["system_id"], d["source_ip"])
                self._pending[key] = {k: d[k] for k in (
                    "system_id", "source_ip", "risk_score", "reasons", "block_minutes",
                    "simulated", "requested_at", "expires_at")}
            self._dismissed.update(data.get("dismissed", {}))
            for tenant, times in data.get("recent_blocks", {}).items():
                self._block_times[tenant] = deque(sorted(times))
            self._expire(now)   # close anything that ended while we were down
            return {"allowlist_entries": sum(len(v) for v in self._allow.values()),
                    "restrictions": len(self._restrictions),
                    "pending_approvals": len(self._pending)}

    # ---------- allowlist ----------
    def allow_add(self, tenant_id, cidr, actor=None):
        network = ipaddress.ip_network(cidr.strip(), strict=False)
        minimum = MIN_PREFIX_V4 if network.version == 4 else MIN_PREFIX_V6
        if network.prefixlen < minimum:
            raise ValueError(f"range too wide: use /{minimum} or narrower")
        with self._lock:
            entries = self._allow.setdefault(tenant_id, [])
            if network not in entries:
                if len(entries) >= MAX_ALLOWLIST_ENTRIES:
                    raise ValueError("allowlist is full")
                entries.append(network)
                self._persist("allow_added", tenant_id, str(network))
                self._log(tenant_id, "allowlist_added", actor=actor, detail=str(network))
        return str(network)

    def allow_remove(self, tenant_id, cidr, actor=None):
        network = ipaddress.ip_network(cidr.strip(), strict=False)
        with self._lock:
            entries = self._allow.get(tenant_id, [])
            if network in entries:
                entries.remove(network)
                self._persist("allow_removed", tenant_id, str(network))
                self._log(tenant_id, "allowlist_removed", actor=actor, detail=str(network))
                return True
        return False

    def allow_list(self, tenant_id):
        with self._lock:
            return [str(n) for n in self._allow.get(tenant_id, [])]

    def _is_allowed(self, tenant_id, source_ip):
        try:
            ip = ipaddress.ip_address(source_ip)
        except ValueError:
            return False
        return any(ip in net for net in self._allow.get(tenant_id, []))

    # ---------- ad adapter calls ----------
    def _note_adapter_error(self, r, operation, err, now):
        self.adapter_errors += 1
        log.error("enforcement adapter %s failed for %s %s: %s", operation,
                  r.system_id, r.source_ip, err)
        self._log_throttled(
            (r.tenant_id, f"adapter_{operation}_failed", r.system_id, r.source_ip), 60, now,
            r.tenant_id, f"adapter_{operation}_failed", system_id=r.system_id,
            source_ip=r.source_ip, action=r.action, error=str(err)[:200])

    def _call_enforce(self, restriction, real, now):
        if not real:
            if self.adapter.simulated:
                self.adapter.enforce(restriction)
            return True
        try:
            self.adapter.enforce(restriction)
            return True
        except Exception as err:
            self._note_adapter_error(restriction, "enforce", err, now)
            return False

    def _call_revert(self, restriction, real, now):
        if not real:
            if self.adapter.simulated:
                self.adapter.revert(restriction)
            return True
        try:
            self.adapter.revert(restriction)
            return True
        except Exception as err:
            self._note_adapter_error(restriction, "revert", err, now)
            return False

    # ---------- protection mode ----------
    @property
    def MODES(self):
        return (("observe", "simulate", "approve", "enforce")
                if not self.adapter.simulated else ("observe", "simulate", "approve"))

    def observe(self, tenant_id):
        return bool(self._settings.get(tenant_id, {}).get("observe_only", False))

    def enforcing(self, tenant_id):
        return (not self.adapter.simulated
                and bool(self._settings.get(tenant_id, {}).get("enforce_blocks", False)))

    def mode(self, tenant_id):
        """observe: report only. simulate: record what would be done. approve: like
        simulate, but blocks wait for a person. enforce: carry out blocks for real."""
        if self.observe(tenant_id):
            return "observe"
        if self.enforcing(tenant_id):
            return "enforce"
        return "approve" if self.approval_required(tenant_id) else "simulate"

    def set_mode(self, tenant_id, mode, now=None):
        """Returns (previous mode, restrictions ended). Moving to observe or away from
        enforce ends every restriction of the project. Leaving approve cancels its
        pending approvals."""
        if mode not in self.MODES:
            raise ValueError(f"mode must be one of: {', '.join(self.MODES)}")
        if mode == "enforce" and self.adapter.simulated:
            raise ValueError("real enforcement is not available without a real adapter")
        now = time.time() if now is None else now
        with self._lock:
            previous = self.mode(tenant_id)
            if mode == previous:
                return previous, 0
            settings = self._settings.setdefault(tenant_id, {})
            settings["observe_only"] = mode == "observe"
            settings["enforce_blocks"] = mode == "enforce"
            settings["approve_blocks"] = mode == "approve"
            self._persist("settings_changed", tenant_id, settings["approve_blocks"],
                          settings["observe_only"], settings["enforce_blocks"])
            leaving_enforce = previous == "enforce" and mode != "enforce"
            if mode == "observe" or leaving_enforce:
                reason = "observe_mode" if mode == "observe" else "enforce_disabled"
                ended = self._end_restrictions(tenant_id, now, reason)
            else:
                ended = 0
            if previous == "approve" or mode == "observe":
                self._cancel_pending(tenant_id, now)
            return previous, ended

    def _end_restrictions(self, tenant_id, now, reason="observe_mode"):
        ended = 0
        for key, r in list(self._restrictions.items()):
            if key[0] == tenant_id:
                if not self._call_revert(r, not r.simulated, now):
                    continue
                del self._restrictions[key]
                self._persist("restriction_ended", r, reason, now)
                ended += 1
        return ended

    def _cancel_pending(self, tenant_id, now):
        for key in [k for k in self._pending if k[0] == tenant_id]:
            del self._pending[key]
            self._persist("approval_resolved", key[0], key[1], key[2], "cancelled", now)

    # ---------- approvals ----------
    def set_approval_required(self, tenant_id, required, actor=None):
        with self._lock:
            self._settings.setdefault(tenant_id, {})["approve_blocks"] = bool(required)
            self._persist("settings_changed", tenant_id, bool(required),
                          self.observe(tenant_id), self.enforcing(tenant_id))
            self._log(tenant_id, "approval_setting_changed", actor=actor,
                      required=bool(required))

    def approval_required(self, tenant_id):
        return self._settings.get(tenant_id, {}).get("approve_blocks", False)

    def pending(self, tenant_id, now=None):
        now = time.time() if now is None else now
        with self._lock:
            self._expire(now)
            items = [dict(p, requested_at=iso(p["requested_at"]),
                          expires_at=iso(p["expires_at"]))
                     for key, p in self._pending.items() if key[0] == tenant_id]
        return sorted(items, key=lambda item: item["expires_at"])

    def approve(self, tenant_id, system_id, source_ip, now=None, actor=None):
        """A human approves a pending block. Returns the new restriction or None."""
        now = time.time() if now is None else now
        key = (tenant_id, system_id, source_ip)
        with self._lock:
            self._expire(now)
            p = self._pending.get(key)
            if p is None:
                return None
            if self._is_allowed(tenant_id, source_ip):
                raise ValueError("source is on the allowlist; remove it first to block it")
            real = (not p.get("simulated", True) and not self.adapter.simulated
                    and self.enforcing(tenant_id))
            restriction = Restriction(
                tenant_id, system_id, source_ip, "temp_block", p["risk_score"],
                p["reasons"], now, now + p["block_minutes"] * 60, not real)
            current = self._restrictions.get(key)
            if current and not self._call_revert(current, not current.simulated, now):
                raise EnforcementError("could not replace existing restriction; "
                                       "approval stays pending")
            if not self._call_enforce(restriction, real, now):
                if current is not None:
                    self._restrictions.pop(key, None)
                    self._persist("restriction_ended", current, "replaced", now)
                raise EnforcementError("could not apply real enforcement; approval stays pending")
            del self._pending[key]
            self._persist("approval_resolved", tenant_id, system_id, source_ip, "approved", now,
                          actor)
            if current is not None:
                self._persist("restriction_ended", current, "replaced", now)
            self._restrictions[key] = restriction
            self._persist("restriction_created", restriction)
            self._block_times.setdefault(tenant_id, deque()).append(now)
            self._log(tenant_id, "approval_granted", actor=actor, system_id=system_id,
                      source_ip=source_ip, simulated=restriction.simulated)
            return restriction.to_dict()

    def reject(self, tenant_id, system_id, source_ip, now=None, actor=None):
        """A human says: do not block. Logged as a false-alarm signal."""
        now = time.time() if now is None else now
        key = (tenant_id, system_id, source_ip)
        with self._lock:
            self._expire(now)
            if self._pending.pop(key, None) is None:
                return False
            self._dismissed[key] = now + DISMISS_MINUTES * 60
            self._persist("approval_resolved", tenant_id, system_id, source_ip, "rejected", now,
                          actor)
            self._log(tenant_id, "approval_rejected", actor=actor, system_id=system_id,
                      source_ip=source_ip)
            return True

    # ---------- restrictions ----------
    def active(self, tenant_id, now=None):
        now = time.time() if now is None else now
        with self._lock:
            self._expire(now)
            items = [r.to_dict() for r in self._restrictions.values()
                     if r.tenant_id == tenant_id]
        return sorted(items, key=lambda item: item["expires_at"])

    def unblock(self, tenant_id, system_id, source_ip, actor=None):
        with self._lock:
            key = (tenant_id, system_id, source_ip)
            r = self._restrictions.get(key)
            if r is None:
                return False
            now = time.time()
            if not self._call_revert(r, not r.simulated, now):
                return False
            del self._restrictions[key]
            self._persist("restriction_ended", r, "admin_unblocked", now)
            self._log(tenant_id, "restriction_removed_by_admin", actor=actor, system_id=system_id,
                      source_ip=source_ip, action=r.action)
            return True

    def audit_entries(self, tenant_id, limit=100):
        if self.store.persistent:
            try:
                return self.store.audit_entries(tenant_id, limit)
            except Exception:
                self.persist_errors += 1
                log.exception("could not read the audit log from the database")
        with self._lock:
            entries = [e for e in reversed(self._audit) if e["tenant_id"] == tenant_id]
        return entries[:limit]

    def _expire(self, now):
        for key, p in list(self._pending.items()):
            if p["expires_at"] <= now:
                del self._pending[key]
                self._persist("approval_resolved", key[0], key[1], key[2], "expired", now)
                self._log(key[0], "approval_expired", system_id=key[1], source_ip=key[2])
        for key, until in list(self._dismissed.items()):
            if until <= now:
                del self._dismissed[key]
        for key, r in list(self._restrictions.items()):
            if r.expires_at <= now:
                if not self._call_revert(r, not r.simulated, now):
                    continue
                del self._restrictions[key]
                self._persist("restriction_ended", r, "expired", now)
                self._log(r.tenant_id, "restriction_expired", system_id=r.system_id,
                          source_ip=r.source_ip, action=r.action)

    def _log(self, tenant_id, event, **fields):
        entry = {"time": iso(time.time()), "tenant_id": tenant_id, "event": event, **fields}
        self._audit.append(entry)
        self._persist("audit", entry)

    def _log_throttled(self, key, seconds, now, tenant_id, event, **fields):
        """Audit entries that could repeat on every request are written once per window."""
        last = self._log_seen.get(key)
        if last is not None and now - last < seconds:
            return
        if len(self._log_seen) > 5000:
            self._log_seen = {k: t for k, t in self._log_seen.items() if now - t < 3600}
        self._log_seen[key] = now
        self._log(tenant_id, event, **fields)

    def _final(self, decision, action, block_minutes, real=False):
        # The simulated flag can only be False when a real adapter is enforcing this project.
        return replace(decision, action=action, block_minutes=block_minutes,
                       simulated=not real)

    @staticmethod
    def _minutes_left(r, now):
        if r.action != "temp_block":
            return 0
        return max(1, math.ceil((r.expires_at - now) / 60))

    # ---------- the main entry point ----------
    def apply(self, tenant_id, system_id, source_ip, decision, reasons=None, now=None):
        """Turn a policy decision into a safe, recorded outcome.
        Returns (final_decision, info)."""
        now = time.time() if now is None else now
        reasons = list(reasons or [])
        key = (tenant_id, system_id, source_ip)

        with self._lock:
            self._expire(now)
            info = {"recommended_action": decision.action, "state": "no_action"}

            # 1. Allowlisted sources are never acted on.
            if self._is_allowed(tenant_id, source_ip):
                if RANK[decision.action] > 0:
                    info["state"] = "skipped_allowlisted"
                    self._log_throttled(
                        (tenant_id, "skipped_allowlisted", system_id, source_ip), 3600, now,
                        tenant_id, "skipped_allowlisted", system_id=system_id,
                        source_ip=source_ip, recommended_action=decision.action)
                return self._final(decision, "log", 0), info

            # 1b. Observe mode: report what would have happened, restrict nothing.
            if self.observe(tenant_id):
                if RANK[decision.action] > 0:
                    info["state"] = "observed"
                return self._final(decision, "log", 0), info

            real_enforcement = (not self.adapter.simulated and self.enforcing(tenant_id))
            current = self._restrictions.get(key)
            wanted = decision.action

            # 2. Low risk: nothing new, but report any restriction still in force.
            if wanted == "log":
                if current:
                    info.update(state="restriction_in_force",
                                expires_at=iso(current.expires_at))
                    return self._final(decision, current.action,
                                       self._minutes_left(current, now),
                                       real=not current.simulated), info
                return self._final(decision, "log", 0), info

            # 3. An equal or stronger restriction is already active: do not extend it.
            if current and RANK[current.action] >= RANK[wanted]:
                info.update(state="already_active", expires_at=iso(current.expires_at))
                return self._final(decision, current.action,
                                   self._minutes_left(current, now),
                                   real=not current.simulated), info

            # 4. Block cap: too many new blocks this minute, so downgrade to rate limit.
            capped = False
            if wanted == "temp_block":
                times = self._block_times.setdefault(tenant_id, deque())
                while times and times[0] <= now - 60:
                    times.popleft()
                if len(times) >= self.max_blocks_per_minute:
                    capped, wanted = True, "rate_limit"
                    self._log_throttled(
                        (tenant_id, "block_cap_reached"), 60, now, tenant_id,
                        "block_cap_reached", system_id=system_id, source_ip=source_ip)
                    if current and RANK[current.action] >= RANK[wanted]:
                        info.update(state="already_active",
                                    expires_at=iso(current.expires_at))
                        return self._final(decision, current.action,
                                           self._minutes_left(current, now),
                                           real=not current.simulated), info

            # 4b. Blocks may need a human decision first. Meanwhile: rate limit.
            pending_state = None
            if wanted == "temp_block" and self.approval_required(tenant_id):
                if key in self._dismissed:
                    wanted, pending_state = "rate_limit", "block_dismissed"
                else:
                    if key not in self._pending:
                        pending = {
                            "system_id": system_id, "source_ip": source_ip,
                            "risk_score": decision.risk_score, "reasons": reasons,
                            "block_minutes": max(decision.block_minutes, 1),
                            "simulated": not real_enforcement,
                            "requested_at": now,
                            "expires_at": now + APPROVAL_TTL_MINUTES * 60}
                        self._pending[key] = pending
                        self._persist("approval_created", tenant_id, system_id,
                                      source_ip, pending)
                        self._log(tenant_id, "approval_requested", system_id=system_id,
                                  source_ip=source_ip, risk_score=decision.risk_score)
                    wanted, pending_state = "rate_limit", "pending_approval"
                if current and RANK[current.action] >= RANK[wanted]:
                    info.update(state=pending_state, expires_at=iso(current.expires_at))
                    return self._final(decision, current.action,
                                       self._minutes_left(current, now),
                                       real=not current.simulated), info

            # 5. Create the restriction, always with an expiry.
            if wanted == "temp_block":
                minutes = max(decision.block_minutes, 1)
            else:
                minutes = RATE_LIMIT_MINUTES
            restriction = Restriction(
                tenant_id, system_id, source_ip, wanted, decision.risk_score, reasons,
                now, now + minutes * 60, not real_enforcement)
            if current:
                if not self._call_revert(current, not current.simulated, now):
                    info.update(state="enforcement_failed", failed_action=wanted)
                    return self._final(decision, "log", 0), info
                self._persist("restriction_ended", current, "replaced", now)
            if not self._call_enforce(restriction, real_enforcement, now):
                info.update(state="enforcement_failed", failed_action=wanted)
                return self._final(decision, "log", 0), info
            self._restrictions[key] = restriction
            self._persist("restriction_created", restriction)
            if wanted == "temp_block":
                self._block_times[tenant_id].append(now)

            if pending_state:
                state = pending_state
            elif capped:
                state = "downgraded_block_cap"
            elif restriction.simulated:
                state = "would_apply"
            else:
                state = "applied"
            info.update(state=state, expires_at=iso(restriction.expires_at))
            self._log(tenant_id, "restriction_created", system_id=system_id,
                      source_ip=source_ip, action=wanted, risk_score=decision.risk_score,
                      simulated=restriction.simulated, state=state)
            return self._final(decision, wanted,
                               minutes if wanted == "temp_block" else 0,
                               real=real_enforcement), info


def adapter_from_env():
    """Build the configured real adapter, or keep the safe simulated default."""
    enforce = os.environ.get("CYBERSHIELD_ENFORCE_COMMAND", "").strip()
    if not enforce:
        return SimulatedAdapter()
    revert = os.environ.get("CYBERSHIELD_REVERT_COMMAND", "").strip()
    if not revert:
        log.error("CYBERSHIELD_ENFORCE_COMMAND is set without CYBERSHIELD_REVERT_COMMAND; "
                  "keeping simulation mode")
        return SimulatedAdapter()
    try:
        timeout = float(os.environ.get("CYBERSHIELD_ENFORCE_TIMEOUT", "5"))
        return CommandAdapter(enforce, revert, timeout=timeout)
    except Exception:
        log.exception("could not configure real enforcement; keeping simulation mode")
        return SimulatedAdapter()


engine = ResponseEngine()
