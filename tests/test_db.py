from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from db.base import Base, make_engine
from db.models import (AllowlistEntry, ApiKey, Membership, Organisation, Restriction,
                       Tenant, User)
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {"users", "organisations", "memberships", "tenants", "api_keys", "systems",
            "events", "alerts", "restrictions", "approvals", "allowlist_entries",
            "tenant_settings", "audit_log", "user_sessions", "invitations", "email_tokens"}


@pytest.fixture
def session(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path}/test.db")
    Base.metadata.create_all(engine)
    s = sessionmaker(engine, expire_on_commit=False)()
    yield s
    s.close()
    engine.dispose()


def add_tenant(session, tenant_id="t1"):
    session.add(Tenant(id=tenant_id, name=tenant_id.upper()))
    session.commit()


def test_all_expected_tables_exist():
    assert set(Base.metadata.tables) == EXPECTED


def test_foreign_keys_are_enforced(session):
    session.add(Membership(user_id=999, org_id="ghost", role="owner"))
    with pytest.raises(IntegrityError):
        session.commit()


def test_a_user_has_one_membership_per_organisation(session):
    session.add_all([User(email="a@example.com", password_hash="h"),
                     Organisation(id="org_1", name="One")])
    session.commit()
    user_id = session.query(User).one().id
    session.add(Membership(user_id=user_id, org_id="org_1", role="owner"))
    session.commit()
    session.add(Membership(user_id=user_id, org_id="org_1", role="admin"))
    with pytest.raises(IntegrityError):
        session.commit()


def test_duplicate_allowlist_entries_are_rejected(session):
    add_tenant(session)
    session.add(AllowlistEntry(tenant_id="t1", cidr="203.0.113.5/32"))
    session.commit()
    session.add(AllowlistEntry(tenant_id="t1", cidr="203.0.113.5/32"))
    with pytest.raises(IntegrityError):
        session.commit()


def test_duplicate_api_key_hashes_are_rejected(session):
    add_tenant(session)
    session.add(ApiKey(tenant_id="t1", system_id="s", key_prefix="abcd", key_hash="x" * 64))
    session.commit()
    session.add(ApiKey(tenant_id="t1", system_id="s2", key_prefix="abcd", key_hash="x" * 64))
    with pytest.raises(IntegrityError):
        session.commit()


def test_json_and_defaults_roundtrip(session):
    add_tenant(session)
    session.add(Restriction(tenant_id="t1", system_id="s", source_ip="198.51.100.1",
                            action="temp_block", risk_score=90,
                            reasons=["13 failed logins"], simulated=True,
                            expires_at=datetime.now(timezone.utc)))
    session.commit()
    r = session.query(Restriction).one()
    assert r.reasons == ["13 failed logins"]
    assert r.created_at is not None and r.ended_at is None
    project = session.get(Tenant, "t1")
    assert (project.environment, project.status, project.archived_at) == (
        "production", "active", None)


def test_migrations_produce_the_same_tables_as_the_models(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path}/migrated.db"
    monkeypatch.setenv("CYBERSHIELD_DB_URL", url)
    monkeypatch.chdir(ROOT)
    command.upgrade(Config(str(ROOT / "alembic.ini")), "head")
    engine = make_engine(url)
    names = set(inspect(engine).get_table_names())
    engine.dispose()
    assert names - {"alembic_version"} == EXPECTED
