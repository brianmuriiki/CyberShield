from fastapi.testclient import TestClient

from api.main import app
from api.ratelimit import RedisBackedLimiter
from core.features.redis_window import RedisLoginWindow
from core.features.windows import LoginWindow
from core.redis_client import RedisHandle

KEY = ("tenant_a", "site", "203.0.113.5")


class FakeClient:
    """Just enough of Redis for our code. Set .down = True to simulate an outage."""

    def __init__(self):
        self.zsets, self.counters, self.expiries = {}, {}, {}
        self.down = False
        self.attempts = 0

    def ping(self):
        self.attempts += 1
        if self.down:
            raise ConnectionError("redis down")
        return True

    def pipeline(self, transaction=True):
        return FakePipeline(self)


class FakePipeline:
    def __init__(self, client):
        self.client, self.ops = client, []

    def _add(self, *op):
        self.ops.append(op)
        return self

    def zadd(self, key, mapping):
        return self._add("zadd", key, mapping)

    def zremrangebyscore(self, key, low, high):
        return self._add("zrs", key, low, high)

    def zremrangebyrank(self, key, start, stop):
        return self._add("zrr", key, start, stop)

    def expire(self, key, seconds):
        return self._add("expire", key, seconds)

    def zrange(self, key, start, stop, withscores=False):
        return self._add("zrange", key)

    def incr(self, key):
        return self._add("incr", key)

    def execute(self):
        c = self.client
        c.attempts += 1
        if c.down:
            raise ConnectionError("redis down")
        results = []
        for op in self.ops:
            name, key = op[0], op[1]
            if name == "zadd":
                c.zsets.setdefault(key, {}).update(
                    {m.encode(): score for m, score in op[2].items()})
                results.append(len(op[2]))
            elif name == "zrs":
                z = c.zsets.get(key, {})
                for m in [m for m, s in z.items() if op[2] <= s <= op[3]]:
                    del z[m]
                results.append(0)
            elif name == "zrr":
                z = c.zsets.get(key, {})
                ordered = sorted(z, key=lambda m: z[m])
                n, start, stop = len(ordered), op[2], op[3]
                if start < 0:
                    start = max(n + start, 0)
                if stop < 0:
                    stop = n + stop
                if start <= stop and start < n:
                    for m in ordered[start:min(stop, n - 1) + 1]:
                        del z[m]
                results.append(0)
            elif name == "expire":
                c.expiries[key] = op[2]
                results.append(True)
            elif name == "zrange":
                z = c.zsets.get(key, {})
                results.append(sorted(z.items(), key=lambda kv: kv[1]))
            elif name == "incr":
                c.counters[key] = c.counters.get(key, 0) + 1
                results.append(c.counters[key])
        return results


def make(client=None):
    client = client or FakeClient()
    handle = RedisHandle(client)
    window = RedisLoginWindow(LoginWindow(window_seconds=60))
    window.attach(handle)
    return client, handle, window


def test_counts_are_shared_between_instances():
    client, _, w1 = make()
    for i in range(5):
        w1.record(KEY, "admin", False, now=100 + i)
    w2 = RedisLoginWindow(LoginWindow(window_seconds=60))   # like a restarted server
    w2.attach(RedisHandle(client))
    assert w2.record(KEY, "admin", False, now=106)["failed"] == 6


def test_old_events_expire():
    _, _, w = make()
    for i in range(5):
        w.record(KEY, "admin", False, now=100 + i)
    assert w.record(KEY, "admin", False, now=300)["attempts"] == 1


def test_tenants_are_isolated():
    _, _, w = make()
    for i in range(5):
        w.record(("tenant_a", "site", "203.0.113.5"), "admin", False, now=100 + i)
    assert w.record(("tenant_b", "site", "203.0.113.5"), "admin", False, now=106)["attempts"] == 1


def test_no_plain_username_is_stored():
    client, _, w = make()
    w.record(KEY, "Mallory@Example.com", False, now=100)
    assert client.zsets
    for key, members in client.zsets.items():
        assert "mallory" not in key.lower()
        assert all(b"mallory" not in m.lower() for m in members)


def test_window_is_capped():
    _, _, w = make()
    last = None
    for i in range(510):
        last = w.record(KEY, "admin", False, now=100 + i * 0.001)
    assert last["attempts"] == 500


def test_outage_falls_back_to_memory_and_does_not_hammer_redis():
    client, handle, w = make()
    client.down = True
    w.record(KEY, "a", False, now=100)
    second = w.record(KEY, "a", False, now=101)
    assert second["failed"] == 2                 # in-memory counting carries on
    assert handle.errors == 1 and client.attempts == 1   # second call skipped Redis


def test_recovery_returns_to_redis():
    client, handle, w = make()
    client.down = True
    w.record(KEY, "a", False, now=100)
    client.down = False
    handle._down_until = 0.0
    assert w.record(KEY, "a", False, now=102)["failed"] == 1
    assert client.zsets                           # this one was stored in Redis


def test_rate_limiter_uses_redis_buckets():
    lim = RedisBackedLimiter(limit=2, window=60)
    lim.attach(RedisHandle(FakeClient()))
    assert lim.check("t", now=120)[0] is True
    assert lim.check("t", now=121)[0] is True
    allowed, retry = lim.check("t", now=122)
    assert allowed is False and 1 <= retry <= 60
    assert lim.check("t", now=181)[0] is True     # a new minute
    assert lim.check("other", now=122)[0] is True


def test_rate_limiter_falls_back_to_memory_during_an_outage():
    client = FakeClient()
    client.down = True
    lim = RedisBackedLimiter(limit=1, window=60)
    lim.attach(RedisHandle(client))
    assert lim.check("t", now=100)[0] is True
    assert lim.check("t", now=101)[0] is False


def test_health_reports_redis_state(monkeypatch):
    client = FakeClient()
    monkeypatch.setattr(app.state, "redis", RedisHandle(client), raising=False)
    http = TestClient(app)
    assert http.get("/health").json()["redis"] == "up"
    client.down = True
    body = http.get("/health").json()
    assert body["redis"] == "down" and body["status"] == "degraded"
