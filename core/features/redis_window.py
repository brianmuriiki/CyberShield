"""Login windows kept in Redis, with an in-memory fallback."""
import hashlib
import time
import uuid

from core.features.windows import MAX_EVENTS_PER_KEY, LoginWindow, hash_username
from core.redis_client import RedisUnavailable


class RedisLoginWindow:
    def __init__(self, fallback: LoginWindow):
        self.fallback = fallback
        self.handle = None

    def attach(self, handle):
        self.handle = handle

    def record(self, key, username: str, success: bool, now: float = None) -> dict:
        now = time.time() if now is None else now
        if self.handle is not None:
            try:
                return self._record_redis(key, username, success, now)
            except RedisUnavailable:
                pass
        return self.fallback.record(key, username, success, now)

    def _record_redis(self, key, username, success, now):
        tenant, system, ip = key
        window = self.fallback.window
        # The system name is hashed so no caller-supplied text can shape a Redis key.
        rkey = f"cs:lw:{tenant}:{hashlib.sha256(system.encode()).hexdigest()[:16]}:{ip}"
        member = f"{hash_username(username)}|{int(bool(success))}|{uuid.uuid4().hex[:8]}"

        def op(client):
            pipe = client.pipeline(transaction=True)
            pipe.zadd(rkey, {member: now})
            pipe.zremrangebyscore(rkey, 0, now - window)
            pipe.zremrangebyrank(rkey, 0, -(MAX_EVENTS_PER_KEY + 1))
            pipe.expire(rkey, window * 2)
            pipe.zrange(rkey, 0, -1, withscores=True)
            return pipe.execute()[-1]

        entries = []
        for raw, score in self.handle.call(op):
            text = raw.decode() if isinstance(raw, bytes) else raw
            user_hash, ok, _token = text.split("|")
            entries.append((score, user_hash, ok == "1"))
        return self.fallback._features(entries)
