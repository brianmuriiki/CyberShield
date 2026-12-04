"""Per-tenant rate limiting (in memory; Phase 4 moves counters to Redis)."""
import threading
import time

from fastapi import Depends, HTTPException

from api.auth import get_tenant


class RateLimiter:
    def __init__(self, limit: int = 300, window: int = 60):
        self.limit = limit        # requests allowed per window
        self.window = window      # window length in seconds
        self._counts = {}         # key -> (window_start, count)
        self._lock = threading.Lock()

    def reset(self):
        with self._lock:
            self._counts.clear()

    def check(self, key, now: float = None):
        """Return (allowed, seconds_until_retry)."""
        now = time.time() if now is None else now
        with self._lock:
            start, count = self._counts.get(key, (now, 0))
            if now - start >= self.window:
                start, count = now, 0
            if count >= self.limit:
                return False, int(start + self.window - now) + 1
            self._counts[key] = (start, count + 1)
            return True, 0


limiter = RateLimiter()


def rate_limited_tenant(tenant_id: str = Depends(get_tenant)) -> str:
    """Authenticate the API key, then enforce the tenant's request limit."""
    allowed, retry_after = limiter.check(tenant_id)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    return tenant_id
