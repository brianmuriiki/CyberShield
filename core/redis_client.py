"""Shared Redis connection. Redis holds short-lived counters; CyberShield must
keep working, with in-memory fallbacks, when it is unavailable."""
import logging
import os
import time

log = logging.getLogger("cybershield.redis")
RETRY_AFTER_SECONDS = 5.0


class RedisUnavailable(Exception):
    pass


class RedisHandle:
    def __init__(self, client):
        self.client = client
        self.errors = 0
        self._down_until = 0.0

    @classmethod
    def from_env(cls):
        url = os.environ.get("CYBERSHIELD_REDIS_URL", "redis://127.0.0.1:6379/0")
        try:
            import redis
            client = redis.Redis.from_url(url, socket_timeout=0.25, socket_connect_timeout=0.25)
        except Exception:
            client = None
        return cls(client)

    def call(self, fn):
        """Run fn(client). Raises RedisUnavailable on any problem, and skips Redis
        entirely for a few seconds after a failure."""
        now = time.time()
        if self.client is None or now < self._down_until:
            raise RedisUnavailable()
        try:
            result = fn(self.client)
        except Exception:
            self.errors += 1
            self._down_until = now + RETRY_AFTER_SECONDS
            log.warning("Redis unavailable; using in-memory fallback")
            raise RedisUnavailable()
        self._down_until = 0.0
        return result

    def check(self):
        try:
            return bool(self.call(lambda client: client.ping()))
        except RedisUnavailable:
            return False
