from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.orm import sessionmaker

from db.base import Base, make_engine
from db.users import (create_session, create_user, list_active_sessions, resolve_session,
                      revoke_own_session)

GOOD = "correct horse battery staple 42"


@pytest.fixture
def s(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/sessions.db")
    Base.metadata.create_all(eng)
    session = sessionmaker(eng, expire_on_commit=False)()
    yield session
    session.close()
    eng.dispose()


def test_only_live_sessions_are_listed(s):
    now = datetime.now(timezone.utc)
    user = create_user(s, "ann@acme.example", GOOD, "Ann", actor="test")
    create_session(s, user, now=now - timedelta(hours=2))        # idle for too long
    create_session(s, user, now=now - timedelta(hours=13))       # past its 12-hour lifetime
    create_session(s, user, "203.0.113.5", "pytest-agent", now=now - timedelta(minutes=10))
    gone = create_session(s, user, now=now - timedelta(minutes=5))
    assert revoke_own_session(s, user.id, resolve_session(s, gone, now=now)[1].id) is True
    live = list_active_sessions(s, user.id, now=now)
    assert len(live) == 1
    assert (live[0].ip, live[0].user_agent) == ("203.0.113.5", "pytest-agent")


def test_users_can_only_end_their_own_sessions(s):
    ann = create_user(s, "ann@acme.example", GOOD, "Ann", actor="test")
    bob = create_user(s, "bob@acme.example", GOOD, "Bob", actor="test")
    token = create_session(s, ann)
    row = resolve_session(s, token)[1]
    assert revoke_own_session(s, bob.id, row.id) is False
    assert resolve_session(s, token) is not None
    assert revoke_own_session(s, ann.id, row.id) is True
    assert revoke_own_session(s, ann.id, row.id) is False
    assert resolve_session(s, token) is None
