import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from api import auth_routes, email_routes, ratelimit
from api.deps import get_db
from api.main import app
from core.mailer import MemoryMailer, set_mailer
from core.response.engine import engine
from db.base import Base, make_engine
from db.keys import store_key
from db.models import Membership, Organisation, Tenant, utcnow
from db.notifier import notifier
from db.recorder import recorder
from db.users import create_user, find_user

PASSWORD = "correct horse battery staple 42"
CSRF = {"X-Requested-With": "cybershield-dashboard"}
FACTORY = {}
DEMO_ORG, OTHER_ORG = "org_demo", "org_other"
DEMO, STAGING, OTHER = "demo_tenant", "demo_staging", "other_tenant"   # project ids

SEED_USERS = [
    ("owner@demo.example", DEMO_ORG, "owner"),
    ("admin@demo.example", DEMO_ORG, "admin"),
    ("analyst@demo.example", DEMO_ORG, "analyst"),
    ("auditor@demo.example", DEMO_ORG, "auditor"),
    ("owner@other.example", OTHER_ORG, "owner"),
]


@pytest.fixture(scope="session", autouse=True)
def seeded_database(tmp_path_factory):
    path = tmp_path_factory.mktemp("db") / "test.db"
    db_engine = make_engine(f"sqlite:///{path}")
    Base.metadata.create_all(db_engine)
    factory = sessionmaker(db_engine, expire_on_commit=False)
    FACTORY["make"] = factory

    with factory() as s:
        s.add_all([Organisation(id=DEMO_ORG, name="Demo Org"),
                   Organisation(id=OTHER_ORG, name="Other Org")])
        s.commit()
        s.add_all([Tenant(id=DEMO, org_id=DEMO_ORG, name="Shop"),
                   Tenant(id=STAGING, org_id=DEMO_ORG, name="Shop staging",
                          environment="staging"),
                   Tenant(id=OTHER, org_id=OTHER_ORG, name="Other app")])
        s.commit()
        # Test-only keys and users. They exist only in this throwaway database.
        store_key(s, DEMO, "test_site", "dev-key-123", actor="test")
        store_key(s, OTHER, "other_site", "other-key-456", actor="test")
        store_key(s, STAGING, "stg_site", "staging-key-555", actor="test")
        revoked = store_key(s, DEMO, "old_site", "revoked-key-789", actor="test")
        revoked.revoked_at = utcnow()
        s.commit()
        for email, org_id, role in SEED_USERS:
            user = create_user(s, email, PASSWORD, email.split("@")[0].title(), actor="test")
            s.add(Membership(user_id=user.id, org_id=org_id, role=role))
        create_user(s, "stranger@nowhere.example", PASSWORD, "Stranger", actor="test")
        s.commit()

    def override_get_db():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    notifier.configure(factory, inline=True)
    recorder.configure(factory, on_alert=notifier.alert_created)
    yield factory
    recorder.configure(None)
    notifier.configure(None)
    app.dependency_overrides.clear()
    db_engine.dispose()


@pytest.fixture(autouse=True)
def clean_state():
    engine.reset()
    ratelimit.limiter.reset()
    set_mailer(MemoryMailer())
    notifier.reset()
    auth_routes.login_throttle.reset()
    auth_routes.ip_limiter.reset()
    auth_routes.register_limiter.reset()
    email_routes.forgot_limiter.reset()
    email_routes.token_limiter.reset()
    email_routes.verify_request_limiter.reset()
    yield


# ---------- helpers ----------
def unique_email(tag="u"):
    return f"{tag}{uuid.uuid4().hex[:10]}@test.example"


def login_client(email, password=PASSWORD):
    """A logged-in test client that sends the CSRF header like the dashboard will."""
    client = TestClient(app)
    response = client.post("/auth/login", json={"email": email, "password": password},
                           headers=CSRF)
    assert response.status_code == 200, response.text
    client.headers.update(CSRF)
    return client


def mark_verified(email):
    with FACTORY["make"]() as s:
        find_user(s, email).email_verified_at = utcnow()
        s.commit()


def register_client(email=None, password=PASSWORD, name="Test Person", verified=True):
    """Registers a brand-new account through the API. Returns (client, email)."""
    email = email or unique_email()
    client = TestClient(app)
    response = client.post("/auth/register",
                           json={"email": email, "password": password, "name": name},
                           headers=CSRF)
    assert response.status_code == 201, response.text
    client.headers.update(CSRF)
    if verified:
        mark_verified(email)
    return client, email


def member_client(factory, org_id, role):
    """A new user who is a member of the organisation with the given role, logged in."""
    email = unique_email(role)
    with factory() as s:
        user = create_user(s, email, PASSWORD, role.title(), actor="test")
        s.add(Membership(user_id=user.id, org_id=org_id, role=role))
        s.commit()
    return login_client(email)


def onboard(client, org_name="Acme Ltd", project_name="Web shop", environment="production"):
    """Creates an organisation and a project through the API. Returns (org_id, project_id)."""
    org = client.post("/orgs", json={"name": org_name})
    assert org.status_code == 201, org.text
    org_id = org.json()["organisation"]["id"]
    project = client.post(f"/orgs/{org_id}/projects",
                          json={"name": project_name, "environment": environment})
    assert project.status_code == 201, project.text
    return org_id, project.json()["project"]["id"]


def make_key(client, project_id, system_id="web"):
    response = client.post(f"/projects/{project_id}/api-keys", json={"system_id": system_id})
    assert response.status_code == 201, response.text
    return response.json()["key"]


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


@pytest.fixture
def stranger(seeded_database):
    return login_client("stranger@nowhere.example")
