import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from api import auth_routes, ratelimit
from api.deps import get_db
from api.main import app
from core.response.engine import engine
from db.base import Base, make_engine
from db.keys import store_key
from db.models import Tenant, utcnow
from db.recorder import recorder
from db.users import create_user

PASSWORD = "correct horse battery staple 42"
CSRF = {"X-Requested-With": "cybershield-dashboard"}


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
        # Test-only keys and users. They exist only in this throwaway database.
        store_key(s, "demo_tenant", "test_site", "dev-key-123", actor="test")
        store_key(s, "other_tenant", "other_site", "other-key-456", actor="test")
        revoked = store_key(s, "demo_tenant", "old_site", "revoked-key-789", actor="test")
        revoked.revoked_at = utcnow()
        s.commit()
        create_user(s, "demo_tenant", "owner@demo.example", PASSWORD, "owner", actor="test")
        create_user(s, "demo_tenant", "admin@demo.example", PASSWORD, "admin", actor="test")
        create_user(s, "demo_tenant", "analyst@demo.example", PASSWORD, "analyst", actor="test")
        create_user(s, "demo_tenant", "auditor@demo.example", PASSWORD, "auditor", actor="test")
        create_user(s, "other_tenant", "owner@other.example", PASSWORD, "owner", actor="test")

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
    auth_routes.login_throttle.reset()
    auth_routes.ip_limiter.reset()
    yield


def login_client(email, password=PASSWORD):
    """A test client that is logged in and sends the CSRF header like the dashboard will."""
    client = TestClient(app)
    response = client.post("/auth/login", json={"email": email, "password": password},
                           headers=CSRF)
    assert response.status_code == 200, response.text
    client.headers.update(CSRF)
    return client


@pytest.fixture
def owner(seeded_database):
    return login_client("owner@demo.example")


@pytest.fixture
def admin(seeded_database):
    return login_client("admin@demo.example")


@pytest.fixture
def analyst(seeded_database):
    return login_client("analyst@demo.example")


@pytest.fixture
def auditor(seeded_database):
    return login_client("auditor@demo.example")


@pytest.fixture
def other_owner(seeded_database):
    return login_client("owner@other.example")
