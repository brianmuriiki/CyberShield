import pytest
from sqlalchemy.orm import sessionmaker

from api import ratelimit
from api.deps import get_db
from api.main import app
from core.response.engine import engine
from db.base import Base, make_engine
from db.keys import store_key
from db.models import Tenant, utcnow
from db.recorder import recorder


@pytest.fixture(scope="session", autouse=True)
def seeded_database(tmp_path_factory):
    path = tmp_path_factory.mktemp("db") / "test.db"
    db_engine = make_engine(f"sqlite:///{path}")
    Base.metadata.create_all(db_engine)
    factory = sessionmaker(db_engine, expire_on_commit=False)

    with factory() as s:
        s.add_all([Tenant(id="demo_tenant", name="Demo"),
                   Tenant(id="other_tenant", name="Other")])
        s.commit()
        # Test-only keys. They exist only in this throwaway database.
        store_key(s, "demo_tenant", "test_site", "dev-key-123", actor="test")
        store_key(s, "other_tenant", "other_site", "other-key-456", actor="test")
        revoked = store_key(s, "demo_tenant", "old_site", "revoked-key-789", actor="test")
        revoked.revoked_at = utcnow()
        s.commit()

    def override_get_db():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    recorder.configure(factory)
    yield factory
    recorder.configure(None)
    app.dependency_overrides.clear()
    db_engine.dispose()


@pytest.fixture(autouse=True)
def clean_state():
    engine.reset()
    ratelimit.limiter.reset()
    yield
