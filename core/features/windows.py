"""Sliding-window features for login events. Held in memory for now;
Phase 4 moves this state to Redis so it survives restarts."""
import hashlib
import threading
import time
from collections import deque

WINDOW_SECONDS = 60
MAX_EVENTS_PER_KEY = 500   # protects memory from one very noisy source
MAX_KEYS = 50000           # protects memory from many sources


def hash_username(username: str) -> str:
    return hashlib.sha256(username.strip().lower().encode()).hexdigest()[:16]


class LoginWindow:
    def __init__(self, window_seconds: int = WINDOW_SECONDS):
        self.window = window_seconds
        self._events = {}
        self._lock = threading.Lock()

    def record(self, key, username: str, success: bool, now: float = None) -> dict:
        """Record one login attempt and return the current window features.
        key identifies the source, e.g. (tenant_id, system_id, source_ip)."""
        now = time.time() if now is None else now
        with self._lock:
            queue = self._events.get(key)
            if queue is None:
                if len(self._events) >= MAX_KEYS:
                    self._prune(now)
                if len(self._events) >= MAX_KEYS:
                    return self._features([])   # full: do not track, never crash
                queue = self._events[key] = deque(maxlen=MAX_EVENTS_PER_KEY)
            queue.append((now, hash_username(username), bool(success)))
            self._trim(queue, now)
            return self._features(queue)

    def _trim(self, queue, now):
        while queue and queue[0][0] < now - self.window:
            queue.popleft()

    def _prune(self, now):
        for key in list(self._events):
            queue = self._events[key]
            self._trim(queue, now)
            if not queue:
                del self._events[key]

    def _features(self, queue) -> dict:
        attempts = len(queue)
        failed = sum(1 for _, _, ok in queue if not ok)
        users_failed = len({user for _, user, ok in queue if not ok})
        return {
            "window_seconds": self.window,
            "attempts": attempts,
            "failed": failed,
            "distinct_users_failed": users_failed,
            "failure_ratio": round(failed / attempts, 3) if attempts else 0.0,
        }
