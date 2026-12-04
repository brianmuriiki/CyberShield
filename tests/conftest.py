import pytest

from api import ratelimit
from core.response.engine import engine


@pytest.fixture(autouse=True)
def clean_state():
    engine.reset()
    ratelimit.limiter.reset()
    yield
