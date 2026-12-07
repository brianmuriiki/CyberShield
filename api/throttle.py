"""Locks an email address after repeated failed logins. It applies equally to
unknown emails, so responses never reveal which accounts exist. In memory only."""
import threading
import time


class LoginThrottle:
    MAX_KEYS = 20000

    def __init__(self, max_failures: int = 5, window: int = 900, lock_seconds: int = 900):
        self.max_failures = max_failures
        self.window = window
        self.lock_seconds = lock_seconds
        self._lock = threading.Lock()
        self._state = {}     # key -> (failure count, window start)
        self._locked = {}    # key -> locked until

    def reset(self):
        with self._lock:
            self._state.clear()
            self._locked.clear()

    def locked_for(self, key, now: float = None) -> int:
        """Seconds still locked (0 when not locked)."""
        now = time.time() if now is None else now
        with self._lock:
            until = self._locked.get(key)
            if until is None:
                return 0
            if until <= now:
                del self._locked[key]
                self._state.pop(key, None)
                return 0
            return int(until - now) + 1

    def failure(self, key, now: float = None):
        now = time.time() if now is None else now
        with self._lock:
            if len(self._state) >= self.MAX_KEYS:
                self._prune(now)
            count, start = self._state.get(key, (0, now))
            if now - start > self.window:
                count, start = 0, now
            count += 1
            self._state[key] = (count, start)
            if count >= self.max_failures:
                self._locked[key] = now + self.lock_seconds

    def success(self, key):
        with self._lock:
            self._state.pop(key, None)
            self._locked.pop(key, None)

    def _prune(self, now):
        for key, (_count, start) in list(self._state.items()):
            if now - start > self.window and key not in self._locked:
                del self._state[key]
        for key, until in list(self._locked.items()):
            if until <= now:
                del self._locked[key]
                self._state.pop(key, None)
        if len(self._state) >= self.MAX_KEYS:      # still full: forget unlocked entries
            for key in [k for k in self._state if k not in self._locked]:
                del self._state[key]
