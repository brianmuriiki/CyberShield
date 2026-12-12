from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.orm import sessionmaker

from db import email_flows
from db.base import Base, make_engine
from db.email_flows import (InvalidToken, TooManyRequests, request_password_reset,
                            request_verification, reset_password, verify_email)
from db.models import AuditLog, EmailToken
from db.users import (authenticate, create_session, create_user, hash_token,
                      resolve_session, set_active)

GOOD = "correct horse battery staple 42"
NEW = "another long passphrase 77"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def s(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/flows.db")
    Base.metadata.create_all(eng)
    session = sessionmaker(eng, expire_on_commit=False)()
    yield session
    session.close()
    eng.dispose()


@pytest.fixture
def user(s):
    return create_user(s, "ann@acme.example", GOOD, "Ann", actor="test")


def minutes(n):
    return NOW + timedelta(minutes=n)


def test_verification_token_is_random_hashed_and_verifies(s, user):
    token = request_verification(s, user, now=NOW)
    assert token.startswith("ver_") and len(token) > 40
    row = s.query(EmailToken).one()
    assert row.token_hash == hash_token(token) and token not in row.token_hash
    assert user.email_verified_at is None
    verified = verify_email(s, token, now=minutes(5))
    assert verified.id == user.id and verified.email_verified_at is not None
    assert "email_verified" in [a.event for a in s.query(AuditLog)]


def test_tokens_expire_and_cannot_be_reused(s, user):
    token = request_verification(s, user, now=NOW)
    with pytest.raises(InvalidToken):
        verify_email(s, token, now=NOW + timedelta(hours=25))
    verify_email(s, token, now=NOW + timedelta(hours=1))
    with pytest.raises(InvalidToken):
        verify_email(s, token, now=NOW + timedelta(hours=2))


def test_garbage_and_wrong_purpose_tokens_look_the_same(s, user):
    verify_token = request_verification(s, user, now=NOW)
    _, reset_token = request_password_reset(s, "ann@acme.example", now=NOW)
    for bad in ("ver_nonsense", "", None, "x" * 300, reset_token):
        with pytest.raises(InvalidToken) as info:
            verify_email(s, bad, now=NOW)
        assert str(info.value) == email_flows.INVALID
    with pytest.raises(InvalidToken):
        reset_password(s, verify_token, NEW, now=NOW)


def test_a_changed_email_address_invalidates_the_token(s, user):
    token = request_verification(s, user, now=NOW)
    user.email = "new@acme.example"
    s.commit()
    with pytest.raises(InvalidToken):
        verify_email(s, token, now=NOW)


def test_a_new_request_replaces_the_old_token_and_verified_users_need_none(s, user):
    first = request_verification(s, user, now=NOW)
    second = request_verification(s, user, now=minutes(1))
    with pytest.raises(InvalidToken):
        verify_email(s, first, now=minutes(2))
    verify_email(s, second, now=minutes(2))
    assert request_verification(s, user, now=minutes(3)) is None


def test_token_requests_are_rate_limited(s, user):
    for i in range(3):
        request_verification(s, user, now=minutes(i))
    with pytest.raises(TooManyRequests):
        request_verification(s, user, now=minutes(5))
    assert request_verification(s, user, now=NOW + timedelta(hours=2)) is not None


def test_password_reset_request_is_silent_for_unknown_and_inactive_accounts(s, user):
    assert request_password_reset(s, "ghost@acme.example", now=NOW) is None
    assert request_password_reset(s, "not-an-email", now=NOW) is None
    set_active(s, "ann@acme.example", False, actor="test")
    assert request_password_reset(s, "ann@acme.example", now=NOW) is None
    assert s.query(EmailToken).count() == 0


def test_password_reset_changes_the_password_ends_sessions_and_verifies_the_email(s, user):
    session_token = create_session(s, user, now=NOW)
    found = request_password_reset(s, " ANN@acme.example ", now=NOW)
    assert found[0].id == user.id and found[1].startswith("rst_")
    reset = reset_password(s, found[1], NEW, now=minutes(5))
    assert reset.email_verified_at is not None
    assert authenticate(s, "ann@acme.example", GOOD) is None
    assert authenticate(s, "ann@acme.example", NEW) is not None
    assert resolve_session(s, session_token, now=minutes(6)) is None
    assert "password_reset_completed" in [a.event for a in s.query(AuditLog)]


def test_a_weak_password_keeps_the_link_usable(s, user):
    _, token = request_password_reset(s, "ann@acme.example", now=NOW)
    for weak in ("short", "password1234"):
        with pytest.raises(ValueError) as info:
            reset_password(s, token, weak, now=minutes(1))
        assert not isinstance(info.value, InvalidToken)
    assert reset_password(s, token, NEW, now=minutes(2)).id == user.id


def test_reset_links_are_single_use_and_replace_each_other(s, user):
    _, first = request_password_reset(s, "ann@acme.example", now=NOW)
    _, second = request_password_reset(s, "ann@acme.example", now=minutes(1))
    with pytest.raises(InvalidToken):
        reset_password(s, first, NEW, now=minutes(2))
    reset_password(s, second, NEW, now=minutes(2))
    with pytest.raises(InvalidToken):
        reset_password(s, second, "yet another passphrase 99", now=minutes(3))


def test_reset_request_rate_limit_is_silent(s, user):
    for i in range(3):
        assert request_password_reset(s, "ann@acme.example", now=minutes(i)) is not None
    assert request_password_reset(s, "ann@acme.example", now=minutes(5)) is None


def test_audit_entries_never_contain_tokens(s, user):
    verify_token = request_verification(s, user, now=NOW)
    _, reset_token = request_password_reset(s, "ann@acme.example", now=NOW)
    verify_email(s, verify_token, now=minutes(1))
    reset_password(s, reset_token, NEW, now=minutes(2))
    entries = s.query(AuditLog).all()
    assert {"email_verified", "password_reset_requested", "password_reset_completed"} <= {
        a.event for a in entries}
    for entry in entries:
        assert verify_token not in str(entry.details) and reset_token not in str(entry.details)
