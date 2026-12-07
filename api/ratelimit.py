"""Per-tenant rate limiting. Uses Redis when available, memory otherwise."""
import math
import threading
import time

from fastapi import Depends, HTTPException

from api.auth import get_tenant
from core.redis_client import RedisUnavailable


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


class RedisBackedLimiter(RateLimiter):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.handle = None

    def attach(self, handle):
        self.handle = handle

    def check(self, key, now: float = None):
        if self.handle is not None:
            now = time.time() if now is None else now
            try:
                return self._check_redis(key, now)
            except RedisUnavailable:
                pass
        return super().check(key, now)

    def _check_redis(self, key, now):
        bucket = int(now // self.window)
        rkey = f"cs:rl:{key}:{bucket}"

        def op(client):
            pipe = client.pipeline(transaction=True)
            pipe.incr(rkey)
            pipe.expire(rkey, self.window + 5)
            return pipe.execute()[0]

        count = self.handle.call(op)
        if count > self.limit:
            return False, max(1, math.ceil((bucket + 1) * self.window - now))
        return True, 0


limiter = RedisBackedLimiter()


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
