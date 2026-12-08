import pytest
from sqlalchemy.orm import sessionmaker

from db.base import Base, make_engine
from db.cli import main as cli_main
from db.keys import (create_api_key, create_tenant, hash_key, list_keys,
                     revoke_key, verify_key)
from db.models import AuditLog, Tenant


@pytest.fixture
def factory(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/keys.db")
    Base.metadata.create_all(eng)
    yield sessionmaker(eng, expire_on_commit=False)
    eng.dispose()


@pytest.fixture
def s(factory):
    session = factory()
    create_tenant(session, "acme", "Acme Ltd")
    yield session
    session.close()


def test_key_is_random_and_only_its_hash_is_stored(s):
    key1, row1 = create_api_key(s, "acme", "site")
    key2, _ = create_api_key(s, "acme", "site")
    assert key1 != key2 and key1.startswith("cs_") and len(key1) > 40
    assert row1.key_hash == hash_key(key1) and len(row1.key_hash) == 64
    assert row1.key_prefix == key1[:8]
    assert key1 not in (row1.key_hash, row1.key_prefix, row1.system_id)


def test_valid_key_verifies_to_its_tenant(s):
    key, _ = create_api_key(s, "acme", "site")
    assert verify_key(s, key) == "acme"


def test_unknown_and_garbage_keys_are_rejected(s):
    create_api_key(s, "acme", "site")
    for bad in ["nope", "", "x" * 500, None, "cs_"]:
        assert verify_key(s, bad) is None


def test_revoked_key_is_rejected(s):
    key, row = create_api_key(s, "acme", "site")
    assert revoke_key(s, "acme", row.id) is True
    assert verify_key(s, key) is None
    assert revoke_key(s, "acme", row.id) is False


def test_suspended_tenant_keys_are_rejected(s):
    key, _ = create_api_key(s, "acme", "site")
    s.get(Tenant, "acme").status = "suspended"
    s.commit()
    assert verify_key(s, key) is None


def test_keys_are_scoped_to_their_tenant(s):
    create_tenant(s, "other", "Other")
    key_a, row_a = create_api_key(s, "acme", "site")
    key_b, _ = create_api_key(s, "other", "site")
    assert verify_key(s, key_a) == "acme" and verify_key(s, key_b) == "other"
    assert revoke_key(s, "other", row_a.id) is False   # cannot revoke another tenant's key
    assert verify_key(s, key_a) == "acme"
    assert [k["system_id"] for k in list_keys(s, "other")] == ["site"]


def test_creating_a_key_for_an_unknown_tenant_fails(s):
    with pytest.raises(ValueError):
        create_api_key(s, "ghost", "site")


def test_invalid_names_are_rejected(s):
    with pytest.raises(ValueError):
        create_tenant(s, "Bad Name!", "x")
    with pytest.raises(ValueError):
        create_tenant(s, "acme", "duplicate")
    with pytest.raises(ValueError):
        create_api_key(s, "acme", "bad id with spaces")


def test_last_used_is_recorded(s):
    key, row = create_api_key(s, "acme", "site")
    assert row.last_used_at is None
    verify_key(s, key)
    s.refresh(row)
    assert row.last_used_at is not None


def test_creation_and_revocation_are_audited_without_the_key(s):
    key, row = create_api_key(s, "acme", "site")
    revoke_key(s, "acme", row.id)
    events = [a.event for a in s.query(AuditLog).filter_by(tenant_id="acme")]
    assert {"tenant_created", "api_key_created", "api_key_revoked"} <= set(events)
    for entry in s.query(AuditLog).all():
        assert key not in str(entry.details)   # only the short prefix may be logged


def test_cli_creates_tenant_and_key(factory, capsys):
    with factory() as session:
        create_tenant(session, "corp", "Corp Inc")
    cli_main(["create-key", "corp", "website"], factory=factory)
    out = capsys.readouterr().out
    assert "KEY: cs_" in out
    key = out.split("KEY: ")[1].split()[0]
    with factory() as session:
        assert verify_key(session, key) == "corp"
