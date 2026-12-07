from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.orm import sessionmaker

from api.throttle import LoginThrottle
from db.base import Base, make_engine
from db.cli import main as cli_main
from db.keys import create_tenant
from db.models import AuditLog, Tenant, UserSession
from db.users import (WrongPassword, authenticate, change_own_password, create_session,
                      create_user, normalise_email, password_problems, resolve_session,
                      revoke_session, set_active, set_password)

GOOD = "correct horse battery staple 42"
NEW = "another long passphrase 77"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def factory(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/users.db")
    Base.metadata.create_all(eng)
    f = sessionmaker(eng, expire_on_commit=False)
    with f() as s:
        create_tenant(s, "acme", "Acme Ltd")
    yield f
    eng.dispose()


@pytest.fixture
def s(factory):
    session = factory()
    yield session
    session.close()


def make_user(s, email="ann@acme.example", role="admin"):
    return create_user(s, "acme", email, GOOD, role, actor="test")


def test_password_policy_rejects_weak_passwords():
    assert password_problems("short1")
    assert password_problems("a" * 30)                 # too repetitive
    assert password_problems("password1234")           # too common
    assert password_problems("x" * 129 + "yz1")        # too long
    assert password_problems("ann.smith.2026!", "ann.smith@acme.example")


def test_password_policy_accepts_a_good_passphrase():
    assert password_problems(GOOD, "ann@acme.example") == []


def test_create_user_stores_an_argon2_hash_only(s):
    user = make_user(s)
    assert user.password_hash.startswith("$argon2id$")
    assert GOOD not in user.password_hash
    assert user.role == "admin" and user.is_active is True
    events = [a.event for a in s.query(AuditLog).filter_by(tenant_id="acme")]
    assert "user_created" in events
    for entry in s.query(AuditLog).all():
        assert GOOD not in str(entry.details)


def test_create_user_validates_everything(s):
    make_user(s)
    cases = [
        ("not-an-email", "admin", "acme", GOOD),
        ("bob@acme.example", "superuser", "acme", GOOD),
        ("bob@acme.example", "admin", "ghost", GOOD),
        ("bob@acme.example", "admin", "acme", "short"),
        ("ann@acme.example", "admin", "acme", GOOD),       # duplicate
        ("ANN@acme.example", "admin", "acme", GOOD),       # duplicate, other case
    ]
    for email, role, tenant, password in cases:
        with pytest.raises(ValueError):
            create_user(s, tenant, email, password, role)


def test_emails_are_case_insensitive_and_trimmed(s):
    assert normalise_email("  Ann@Acme.Example ") == "ann@acme.example"
    assert normalise_email("nope") is None and normalise_email(None) is None
    make_user(s, "Ann@Acme.Example")
    assert authenticate(s, "  ANN@acme.example", GOOD) is not None


def test_authenticate_accepts_only_the_right_password(s):
    make_user(s)
    assert authenticate(s, "ann@acme.example", GOOD).email == "ann@acme.example"
    assert authenticate(s, "ann@acme.example", GOOD + "x") is None
    assert authenticate(s, "ghost@acme.example", GOOD) is None
    assert authenticate(s, "not-an-email", GOOD) is None
    assert authenticate(s, "ann@acme.example", "") is None


def test_inactive_user_and_suspended_tenant_cannot_authenticate(s):
    make_user(s)
    set_active(s, "ann@acme.example", False, actor="test")
    assert authenticate(s, "ann@acme.example", GOOD) is None
    set_active(s, "ann@acme.example", True, actor="test")
    assert authenticate(s, "ann@acme.example", GOOD) is not None
    s.get(Tenant, "acme").status = "suspended"
    s.commit()
    assert authenticate(s, "ann@acme.example", GOOD) is None


def test_session_token_is_stored_only_as_a_hash(s):
    user = make_user(s)
    token = create_session(s, user, "203.0.113.5", "pytest", now=NOW)
    row = s.query(UserSession).one()
    assert token not in (row.token_hash, row.ip or "", row.user_agent or "")
    assert len(row.token_hash) == 64 and len(token) >= 40
    found_user, found_row = resolve_session(s, token, now=NOW + timedelta(minutes=1))
    assert found_user.id == user.id and found_row.id == row.id
    assert resolve_session(s, token + "x", now=NOW) is None
    assert resolve_session(s, "", now=NOW) is None


def test_session_expires_after_its_absolute_lifetime(s):
    user = make_user(s)
    token = create_session(s, user, now=NOW)
    t = NOW
    for _ in range(23):                      # stay active every 30 minutes for 11.5 hours
        t += timedelta(minutes=30)
        assert resolve_session(s, token, now=t) is not None
    assert resolve_session(s, token, now=NOW + timedelta(hours=12, seconds=1)) is None


def test_session_expires_when_idle(s):
    user = make_user(s)
    token = create_session(s, user, now=NOW)
    assert resolve_session(s, token, now=NOW + timedelta(minutes=59)) is not None
    assert resolve_session(s, token, now=NOW + timedelta(minutes=120)) is None


def test_activity_keeps_a_session_alive(s):
    user = make_user(s)
    token = create_session(s, user, now=NOW)
    for minutes in (50, 100, 150):
        assert resolve_session(s, token, now=NOW + timedelta(minutes=minutes)) is not None


def test_revoked_session_is_rejected(s):
    user = make_user(s)
    token = create_session(s, user, now=NOW)
    assert revoke_session(s, token) is True
    assert resolve_session(s, token, now=NOW) is None
    assert revoke_session(s, token) is False
    assert revoke_session(s, "nope") is False


def test_changing_a_password_or_disabling_ends_all_sessions(s):
    user = make_user(s)
    t1, t2 = create_session(s, user), create_session(s, user)
    set_password(s, "ann@acme.example", NEW, actor="test")
    assert resolve_session(s, t1) is None and resolve_session(s, t2) is None
    assert authenticate(s, "ann@acme.example", GOOD) is None
    assert authenticate(s, "ann@acme.example", NEW) is not None
    t3 = create_session(s, user)
    set_active(s, "ann@acme.example", False, actor="test")
    assert resolve_session(s, t3) is None


def test_change_own_password_checks_current_and_keeps_this_session(s):
    user = make_user(s)
    keep, other = create_session(s, user), create_session(s, user)
    keep_id = resolve_session(s, keep)[1].id
    with pytest.raises(WrongPassword):
        change_own_password(s, user.id, "wrong password entirely 1", NEW, keep_id)
    with pytest.raises(ValueError):
        change_own_password(s, user.id, GOOD, "short", keep_id)
    with pytest.raises(ValueError):
        change_own_password(s, user.id, GOOD, GOOD, keep_id)
    change_own_password(s, user.id, GOOD, NEW, keep_id)
    assert resolve_session(s, keep) is not None and resolve_session(s, other) is None
    assert "password_changed" in [a.event for a in s.query(AuditLog)]


def test_login_throttle_locks_and_unlocks():
    t = LoginThrottle(max_failures=3, window=100, lock_seconds=50)
    t.failure("a@x", now=1000)
    t.failure("a@x", now=1001)
    assert t.locked_for("a@x", now=1002) == 0
    t.failure("a@x", now=1003)
    assert 1 <= t.locked_for("a@x", now=1004) <= 50
    assert t.locked_for("a@x", now=1054) == 0
    t.failure("a@x", now=1100)
    assert t.locked_for("a@x", now=1101) == 0


def test_login_throttle_is_per_key_forgives_success_and_old_failures():
    t = LoginThrottle(max_failures=2, window=100, lock_seconds=50)
    t.failure("a", now=1000)
    t.failure("a", now=1001)
    assert t.locked_for("a", now=1002) > 0 and t.locked_for("b", now=1002) == 0
    t.failure("c", now=1000)
    t.success("c")
    t.failure("c", now=1001)
    assert t.locked_for("c", now=1002) == 0
    t.failure("d", now=1000)
    t.failure("d", now=1200)                 # the first failure is outside the window
    assert t.locked_for("d", now=1201) == 0


def test_login_throttle_memory_is_bounded():
    t = LoginThrottle(max_failures=5, window=100, lock_seconds=50)
    t.MAX_KEYS = 100
    for i in range(1000):
        t.failure(f"user{i}@x", now=1000 + i * 0.001)
    assert len(t._state) <= 101


def test_cli_user_commands(factory, capsys, monkeypatch):
    monkeypatch.setattr("db.cli.read_password", lambda: GOOD)
    cli_main(["create-user", "acme", "Ann@Acme.Example", "owner"], factory=factory)
    cli_main(["list-users", "acme"], factory=factory)
    out = capsys.readouterr().out
    assert "ann@acme.example" in out and "owner" in out and GOOD not in out
    monkeypatch.setattr("db.cli.read_password", lambda: NEW)
    cli_main(["set-password", "ann@acme.example"], factory=factory)
    cli_main(["disable-user", "ann@acme.example"], factory=factory)
    with factory() as session:
        assert authenticate(session, "ann@acme.example", NEW) is None
    cli_main(["enable-user", "ann@acme.example"], factory=factory)
    with factory() as session:
        assert authenticate(session, "ann@acme.example", NEW) is not None


def test_cli_rejects_a_weak_password(factory, monkeypatch):
    monkeypatch.setattr("db.cli.read_password", lambda: "short")
    with pytest.raises(SystemExit):
        cli_main(["create-user", "acme", "bob@acme.example", "admin"], factory=factory)
