from fastapi.testclient import TestClient

from api import ratelimit
from api.main import app
from api.ratelimit import RateLimiter


def test_allows_up_to_the_limit():
    r = RateLimiter(limit=3, window=60)
    assert all(r.check("a", now=100)[0] for _ in range(3))


def test_blocks_after_limit_and_gives_retry_time():
    r = RateLimiter(limit=2, window=60)
    r.check("a", now=100)
    r.check("a", now=101)
    allowed, retry = r.check("a", now=110)
    assert allowed is False and 1 <= retry <= 60


def test_window_resets():
    r = RateLimiter(limit=1, window=60)
    r.check("a", now=100)
    assert r.check("a", now=100)[0] is False
    assert r.check("a", now=161)[0] is True


def test_keys_are_independent():
    r = RateLimiter(limit=1, window=60)
    r.check("a", now=100)
    assert r.check("b", now=100)[0] is True


def test_api_returns_429_when_limit_exceeded(monkeypatch):
    ratelimit.limiter.reset()
    monkeypatch.setattr(ratelimit.limiter, "limit", 2)
    client = TestClient(app)
    body = {"system_id": "s", "source_ip": "198.51.100.50", "username": "u", "success": True}
    headers = {"X-API-Key": "dev-key-123"}
    responses = [client.post("/analyze/login", json=body, headers=headers) for _ in range(3)]
    ratelimit.limiter.reset()
    assert [r.status_code for r in responses] == [200, 200, 429]
    assert "retry-after" in responses[2].headers
