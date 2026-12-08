from datetime import timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from db import members
from db.accounts import (Conflict, LimitReached, create_organisation, create_project,
                         get_org_membership)
from db.base import Base, make_engine
from db.keys import create_api_key, revoke_key
from db.members import (Forbidden, NotFound, accept_invitation, change_role, invite_member,
                        leave_org, list_invitations, org_audit, remove_member,
                        revoke_invitation)
from db.models import AuditLog, Invitation, Membership, utcnow
from db.users import create_user, hash_token

GOOD = "correct horse battery staple 42"


@pytest.fixture
def factory(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/members.db")
    Base.metadata.create_all(eng)
    yield sessionmaker(eng, expire_on_commit=False)
    eng.dispose()


@pytest.fixture
def s(factory):
    session = factory()
    yield session
    session.close()


def person(s, email):
    return create_user(s, email, GOOD, email.split("@")[0], actor="test")


def add_member(s, org_id, email, role):
    user = person(s, email)
    s.add(Membership(user_id=user.id, org_id=org_id, role=role))
    s.commit()
    return user


@pytest.fixture
def world(s):
    owner = person(s, "olive@acme.example")
    org = create_organisation(s, owner.id, "Acme Ltd")
    return owner, org


def audit_events(s, org_id):
    return [a.event for a in s.query(AuditLog).filter_by(org_id=org_id).order_by(AuditLog.id)]


def test_invitation_token_is_random_and_only_its_hash_is_stored(s, world):
    owner, org = world
    inv, token = invite_member(s, org.id, owner.id, "owner", "New@Acme.Example", "analyst")
    assert token.startswith("inv_") and len(token) > 40
    row = s.get(Invitation, inv.id)
    assert row.token_hash == hash_token(token) and token not in row.token_hash
    assert row.email == "new@acme.example" and row.accepted_at is None
    assert audit_events(s, org.id) == ["org_created", "member_invited"]
    for entry in s.query(AuditLog).all():
        assert token not in str(entry.details)


def test_accepting_creates_the_membership_and_cannot_be_reused(s, world):
    owner, org = world
    _, token = invite_member(s, org.id, owner.id, "owner", "ann@acme.example", "auditor")
    ann = person(s, "ann@acme.example")
    joined, role = accept_invitation(s, ann, token)
    assert joined.id == org.id and role == "auditor"
    assert get_org_membership(s, ann.id, org.id)[1].role == "auditor"
    assert "invitation_accepted" in audit_events(s, org.id)
    with pytest.raises(NotFound):
        accept_invitation(s, ann, token)


def test_wrong_account_expired_revoked_and_garbage_tokens_look_the_same(s, world):
    owner, org = world
    inv, token = invite_member(s, org.id, owner.id, "owner", "ann@acme.example", "analyst")
    eve = person(s, "eve@evil.example")
    for bad in (token, "inv_nonsense", "", None, "x" * 300):
        with pytest.raises(NotFound) as info:
            accept_invitation(s, eve, bad)
        assert str(info.value) == members.INVALID
    assert s.scalar(select(func.count()).select_from(Membership)
                    .where(Membership.user_id == eve.id)) == 0
    ann = person(s, "ann@acme.example")
    with pytest.raises(NotFound):
        accept_invitation(s, ann, token, now=utcnow() + timedelta(days=8))
    revoke_invitation(s, org.id, inv.id, owner.id, "owner")
    with pytest.raises(NotFound):
        accept_invitation(s, ann, token)


def test_reinviting_replaces_the_previous_invitation(s, world):
    owner, org = world
    _, first = invite_member(s, org.id, owner.id, "owner", "ann@acme.example", "analyst")
    _, second = invite_member(s, org.id, owner.id, "owner", "ANN@acme.example", "admin")
    ann = person(s, "ann@acme.example")
    with pytest.raises(NotFound):
        accept_invitation(s, ann, first)
    assert accept_invitation(s, ann, second)[1] == "admin"


def test_invitation_validation(s, world):
    owner, org = world
    with pytest.raises(ValueError):
        invite_member(s, org.id, owner.id, "owner", "not-an-email", "analyst")
    with pytest.raises(ValueError):
        invite_member(s, org.id, owner.id, "owner", "a@b.example", "superuser")
    add_member(s, org.id, "bob@acme.example", "analyst")
    with pytest.raises(Conflict):
        invite_member(s, org.id, owner.id, "owner", "BOB@acme.example", "analyst")
    with pytest.raises(NotFound):
        invite_member(s, "org_missing", owner.id, "owner", "x@acme.example", "analyst")


def test_admins_cannot_invite_owners_but_owners_can(s, world):
    owner, org = world
    with pytest.raises(Forbidden):
        invite_member(s, org.id, owner.id, "admin", "x@acme.example", "owner")
    invite_member(s, org.id, owner.id, "admin", "y@acme.example", "admin")
    invite_member(s, org.id, owner.id, "owner", "z@acme.example", "owner")


def test_invitation_and_member_limits(s, world, monkeypatch):
    owner, org = world
    monkeypatch.setattr(members, "MAX_PENDING_INVITES", 2)
    invite_member(s, org.id, owner.id, "owner", "a1@acme.example", "analyst")
    invite_member(s, org.id, owner.id, "owner", "a2@acme.example", "analyst")
    with pytest.raises(LimitReached):
        invite_member(s, org.id, owner.id, "owner", "a3@acme.example", "analyst")
    _, token = invite_member(s, org.id, owner.id, "owner", "a1@acme.example", "admin")  # replacing is allowed
    monkeypatch.setattr(members, "MAX_PENDING_INVITES", 50)
    monkeypatch.setattr(members, "MAX_MEMBERS", 3)
    with pytest.raises(LimitReached):
        invite_member(s, org.id, owner.id, "owner", "a4@acme.example", "analyst")
    monkeypatch.setattr(members, "MAX_MEMBERS", 1)
    with pytest.raises(LimitReached):
        accept_invitation(s, person(s, "a1@acme.example"), token)


def test_listing_and_revoking_invitations(s, world):
    owner, org = world
    inv, _ = invite_member(s, org.id, owner.id, "owner", "ann@acme.example", "analyst")
    inv_owner, _ = invite_member(s, org.id, owner.id, "owner", "zed@acme.example", "owner")
    listing = list_invitations(s, org.id)
    assert sorted((i["email"], i["role"], i["expired"]) for i in listing) == [
        ("ann@acme.example", "analyst", False), ("zed@acme.example", "owner", False)]
    assert "token" not in str(listing)
    with pytest.raises(NotFound):
        revoke_invitation(s, "org_other", inv.id, owner.id, "owner")     # another organisation
    with pytest.raises(Forbidden):
        revoke_invitation(s, org.id, inv_owner.id, owner.id, "admin")    # admins cannot cancel owner invites
    revoke_invitation(s, org.id, inv.id, owner.id, "owner")
    revoke_invitation(s, org.id, inv_owner.id, owner.id, "owner")
    assert list_invitations(s, org.id) == []
    with pytest.raises(NotFound):
        revoke_invitation(s, org.id, inv.id, owner.id, "owner")           # already revoked


def test_role_changes_follow_the_rules(s, world):
    owner, org = world
    admin = add_member(s, org.id, "adam@acme.example", "admin")
    analyst = add_member(s, org.id, "ann@acme.example", "analyst")
    assert change_role(s, org.id, admin.id, "admin", analyst.id, "auditor").role == "auditor"
    with pytest.raises(Forbidden):
        change_role(s, org.id, admin.id, "admin", analyst.id, "owner")
    with pytest.raises(Forbidden):
        change_role(s, org.id, admin.id, "admin", owner.id, "analyst")
    with pytest.raises(ValueError):
        change_role(s, org.id, owner.id, "owner", analyst.id, "superuser")
    with pytest.raises(NotFound):
        change_role(s, org.id, owner.id, "owner", 9999, "analyst")
    before = s.query(AuditLog).count()
    change_role(s, org.id, owner.id, "owner", analyst.id, "auditor")     # no change, no audit entry
    assert s.query(AuditLog).count() == before
    entry = s.query(AuditLog).filter_by(event="member_role_changed").one()
    assert entry.details == {"user_id": analyst.id, "from_role": "analyst", "to_role": "auditor"}
    assert entry.actor == f"user:{admin.id}"


def test_the_last_owner_is_protected(s, world):
    owner, org = world
    with pytest.raises(Conflict):
        change_role(s, org.id, owner.id, "owner", owner.id, "admin")
    with pytest.raises(Conflict):
        leave_org(s, org.id, owner.id)
    second = add_member(s, org.id, "olga@acme.example", "analyst")
    change_role(s, org.id, owner.id, "owner", second.id, "owner")
    change_role(s, org.id, owner.id, "owner", owner.id, "admin")          # allowed: another owner exists
    with pytest.raises(Conflict):
        leave_org(s, org.id, second.id)
    with pytest.raises(Forbidden):
        remove_member(s, org.id, owner.id, "admin", second.id)


def test_removing_and_leaving(s, world):
    owner, org = world
    admin = add_member(s, org.id, "adam@acme.example", "admin")
    analyst = add_member(s, org.id, "ann@acme.example", "analyst")
    with pytest.raises(Conflict):
        remove_member(s, org.id, admin.id, "admin", admin.id)             # use leave instead
    with pytest.raises(Forbidden):
        remove_member(s, org.id, admin.id, "admin", owner.id)
    with pytest.raises(NotFound):
        remove_member(s, org.id, owner.id, "owner", 9999)
    remove_member(s, org.id, admin.id, "admin", analyst.id)
    assert get_org_membership(s, analyst.id, org.id) is None
    leave_org(s, org.id, admin.id)
    assert get_org_membership(s, admin.id, org.id) is None
    with pytest.raises(NotFound):
        leave_org(s, org.id, admin.id)
    events = audit_events(s, org.id)
    assert "member_removed" in events and "member_left" in events


def test_org_audit_lists_organisation_and_key_events_only(s, world):
    owner, org = world
    project = create_project(s, org.id, "Web shop")
    _, row = create_api_key(s, project.id, "web", actor=f"user:{owner.id}")
    revoke_key(s, project.id, row.id, actor=f"user:{owner.id}")
    invite_member(s, org.id, owner.id, "owner", "ann@acme.example", "analyst")
    s.add(AuditLog(tenant_id=project.id, actor="system", event="restriction_created", details={}))
    s.commit()
    other_owner = person(s, "zed@other.example")
    create_organisation(s, other_owner.id, "Other Org")
    result = org_audit(s, org.id)
    events = [e["event"] for e in result["entries"]]
    assert set(events) == {"org_created", "project_created", "api_key_created",
                           "api_key_revoked", "member_invited"}
    assert result["total"] == len(events) == 5
    invited = next(e for e in result["entries"] if e["event"] == "member_invited")
    assert invited["actor_email"] == "olive@acme.example"
    assert invited["details"]["email"] == "ann@acme.example"
    assert len(org_audit(s, org.id, limit=2)["entries"]) == 2
    paged = org_audit(s, org.id, limit=2, offset=4)
    assert len(paged["entries"]) == 1 and paged["total"] == 5
