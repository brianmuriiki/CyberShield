import re

import pytest
from sqlalchemy.orm import sessionmaker

from db import accounts
from db.accounts import (Conflict, LimitReached, count_projects, create_organisation,
                         create_project, get_org_membership, list_members, list_projects,
                         list_user_orgs, project_for_user, set_archived, update_project)
from db.base import Base, make_engine
from db.cli import main as cli_main
from db.keys import verify_key
from db.models import (AuditLog, Membership, Organisation, Tenant, TenantSettings)
from db.users import create_user

GOOD = "correct horse battery staple 42"


@pytest.fixture
def factory(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/accounts.db")
    Base.metadata.create_all(eng)
    yield sessionmaker(eng, expire_on_commit=False)
    eng.dispose()


@pytest.fixture
def s(factory):
    session = factory()
    yield session
    session.close()


def make_user(s, email="ann@acme.example"):
    return create_user(s, email, GOOD, "Ann", actor="test")


def test_creating_an_organisation_makes_the_creator_the_owner(s):
    user = make_user(s)
    org = create_organisation(s, user.id, "  Acme   Ltd ")
    assert org.id.startswith("org_") and org.name == "Acme Ltd" and org.plan == "free"
    assert get_org_membership(s, user.id, org.id)[1].role == "owner"
    assert [a.event for a in s.query(AuditLog).filter_by(org_id=org.id)] == ["org_created"]


def test_owned_organisations_are_limited(s, monkeypatch):
    monkeypatch.setattr(accounts, "MAX_OWNED_ORGS", 2)
    ann, bob = make_user(s), make_user(s, "bob@acme.example")
    create_organisation(s, ann.id, "First org")
    create_organisation(s, ann.id, "Second org")
    with pytest.raises(LimitReached):
        create_organisation(s, ann.id, "Third org")
    create_organisation(s, bob.id, "Bob org")           # the limit is per person


def test_names_are_validated(s):
    user = make_user(s)
    for bad in ["x", "a" * 101, "<b>bold</b>", "evil\x00name", 123, None]:
        with pytest.raises(ValueError):
            create_organisation(s, user.id, bad)


def test_new_project_defaults(s):
    user = make_user(s)
    org = create_organisation(s, user.id, "Acme Ltd")
    project = create_project(s, org.id, "Web shop")
    assert project.id.startswith("prj_") and project.org_id == org.id
    assert (project.environment, project.status, project.archived_at, project.description) == (
        "production", "active", None, "")
    assert s.get(TenantSettings, project.id).approve_blocks is False
    entry = s.query(AuditLog).filter_by(tenant_id=project.id).one()
    assert entry.event == "project_created" and entry.org_id == org.id


def test_project_names_are_unique_within_an_organisation(s):
    user = make_user(s)
    first, second = create_organisation(s, user.id, "First"), create_organisation(s, user.id, "Second")
    create_project(s, first.id, "Web shop")
    with pytest.raises(Conflict):
        create_project(s, first.id, "  WEB   shop ")
    create_project(s, second.id, "Web shop")             # another organisation may reuse it


def test_project_environment_is_validated(s):
    user = make_user(s)
    org = create_organisation(s, user.id, "Acme Ltd")
    with pytest.raises(ValueError):
        create_project(s, org.id, "Web shop", environment="moon")
    with pytest.raises(ValueError):
        create_project(s, "org_missing", "Web shop")
    assert create_project(s, org.id, "Web shop", environment="staging").environment == "staging"


def test_active_projects_are_limited_and_archiving_frees_a_slot(s, monkeypatch):
    monkeypatch.setattr(accounts, "MAX_PROJECTS_PER_ORG", 2)
    user = make_user(s)
    org = create_organisation(s, user.id, "Acme Ltd")
    first = create_project(s, org.id, "App one")
    create_project(s, org.id, "App two")
    with pytest.raises(LimitReached):
        create_project(s, org.id, "App three")
    set_archived(s, first, True)
    third = create_project(s, org.id, "App three")
    with pytest.raises(LimitReached):
        set_archived(s, first, False)
    assert third.archived_at is None


def test_project_access_follows_memberships(s):
    owner, stranger = make_user(s), make_user(s, "eve@evil.example")
    org = create_organisation(s, owner.id, "Acme Ltd")
    project = create_project(s, org.id, "Web shop")
    found = project_for_user(s, owner.id, project.id)
    assert found[0].id == project.id and found[1].role == "owner"
    assert project_for_user(s, stranger.id, project.id) is None
    assert project_for_user(s, owner.id, "prj_missing") is None
    s.add(Tenant(id="orphan", name="Orphan"))
    s.commit()
    assert project_for_user(s, owner.id, "orphan") is None      # a project with no organisation
    s.get(Organisation, org.id).status = "suspended"
    s.commit()
    assert project_for_user(s, owner.id, project.id) is None
    assert list_user_orgs(s, owner.id) == []


def test_updating_a_project_changes_and_audits_only_real_changes(s):
    user = make_user(s)
    org = create_organisation(s, user.id, "Acme Ltd")
    project = create_project(s, org.id, "Web shop")
    update_project(s, project, name="Storefront", environment="staging",
                   description="  Main   site ", actor="user:1")
    assert (project.name, project.environment, project.description) == (
        "Storefront", "staging", "Main site")
    update_project(s, project, name="Storefront")                # nothing changed
    events = [a.event for a in s.query(AuditLog).filter_by(tenant_id=project.id).order_by(AuditLog.id)]
    assert events == ["project_created", "project_updated"]
    with pytest.raises(ValueError):
        update_project(s, project, environment="moon")


def test_archive_and_restore(s):
    user = make_user(s)
    org = create_organisation(s, user.id, "Acme Ltd")
    project = create_project(s, org.id, "Web shop")
    set_archived(s, project, True, actor="test")
    assert project.archived_at is not None
    assert list_projects(s, org.id) == []
    assert [p.id for p in list_projects(s, org.id, include_archived=True)] == [project.id]
    replacement = create_project(s, org.id, "Web shop")          # the name is free while archived
    with pytest.raises(Conflict):
        set_archived(s, project, False)
    set_archived(s, replacement, True)
    set_archived(s, project, False)
    assert project.archived_at is None
    events = [a.event for a in s.query(AuditLog).filter_by(tenant_id=project.id)]
    assert "project_archived" in events and "project_restored" in events


def test_listing_organisations_and_counting_active_projects(s):
    user = make_user(s)
    beta = create_organisation(s, user.id, "Beta Org")
    alpha = create_organisation(s, user.id, "Alpha Org")
    create_project(s, beta.id, "One")
    create_project(s, beta.id, "Two")
    set_archived(s, create_project(s, beta.id, "Three"), True)
    assert [org.name for org, _ in list_user_orgs(s, user.id)] == ["Alpha Org", "Beta Org"]
    assert count_projects(s, [beta.id, alpha.id]) == {beta.id: 2}
    assert count_projects(s, []) == {}


def test_listing_members(s):
    ann, bob = make_user(s), make_user(s, "bob@acme.example")
    org = create_organisation(s, ann.id, "Acme Ltd")
    s.add(Membership(user_id=bob.id, org_id=org.id, role="analyst"))
    s.commit()
    members = list_members(s, org.id)
    assert [(m["email"], m["role"]) for m in members] == [
        ("ann@acme.example", "owner"), ("bob@acme.example", "analyst")]
    assert all("password" not in key for m in members for key in m)


def test_cli_organisation_project_and_key_flow(factory, capsys, monkeypatch):
    monkeypatch.setattr("db.cli.read_password", lambda: GOOD)
    cli_main(["create-user", "ann@acme.example", "--name", "Ann"], factory=factory)
    cli_main(["create-org", "ann@acme.example", "Acme Ltd"], factory=factory)
    org_id = re.search(r"org_[0-9a-f]{12}", capsys.readouterr().out).group(0)
    cli_main(["create-project", org_id, "Web shop", "--env", "staging"], factory=factory)
    project_id = re.search(r"prj_[0-9a-f]{12}", capsys.readouterr().out).group(0)
    cli_main(["list-projects", org_id], factory=factory)
    cli_main(["list-members", org_id], factory=factory)
    listing = capsys.readouterr().out
    assert project_id in listing and "env=staging" in listing and "ann@acme.example role=owner" in listing
    cli_main(["create-key", project_id, "website"], factory=factory)
    key = re.search(r"KEY: (\S+)", capsys.readouterr().out).group(1)
    with factory() as session:
        assert verify_key(session, key) == project_id
