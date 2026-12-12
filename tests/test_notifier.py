from types import SimpleNamespace

import pytest
from sqlalchemy.orm import sessionmaker

from core.mailer import MemoryMailer, set_mailer
from core.response.policy import Decision
from core.schema.events import UnifiedEvent
from db.accounts import create_organisation, create_project, set_archived
from db.base import Base, make_engine
from db.models import Membership, Organisation, Tenant, TenantSettings
from db.notifier import Notifier, kind_of
from db.users import create_user, set_active

GOOD = "correct horse battery staple 42"
BLOCK = {"state": "would_apply", "recommended_action": "temp_block"}
PENDING = {"state": "pending_approval", "recommended_action": "temp_block"}


def block(simulated=True):
    return Decision(90, "high", "temp_block", 30, simulated)


def rate(simulated=True):
    return Decision(90, "high", "rate_limit", 0, simulated)


def event(project_id, ip="198.51.100.1"):
    return UnifiedEvent(tenant_id=project_id, system_id="web", source="api", source_ip=ip,
                        event_type="auth_event", details={})


@pytest.fixture
def w(tmp_path):
    eng = make_engine(f"sqlite:///{tmp_path}/notify.db")
    Base.metadata.create_all(eng)
    factory = sessionmaker(eng, expire_on_commit=False)
    memory = MemoryMailer()
    set_mailer(memory)
    with factory() as s:
        owner = create_user(s, "olive@acme.example", GOOD, "Olive", actor="test")
        org = create_organisation(s, owner.id, "Acme Ltd")
        project = create_project(s, org.id, "Web shop")
        adam = create_user(s, "adam@acme.example", GOOD, "Adam", actor="test")
        ann = create_user(s, "ann@acme.example", GOOD, "Ann", actor="test")
        s.add_all([Membership(user_id=adam.id, org_id=org.id, role="admin"),
                   Membership(user_id=ann.id, org_id=org.id, role="analyst")])
        s.commit()
        org_id, project_id = org.id, project.id
    notifier = Notifier()
    notifier.configure(factory, inline=True)
    yield SimpleNamespace(factory=factory, mail=memory, n=notifier, org=org_id,
                          project=project_id)
    eng.dispose()


def recipients(w):
    return sorted(m.to for m in w.mail.sent)


def test_which_alerts_deserve_an_email():
    assert kind_of(block(), BLOCK) == "blocks"
    assert kind_of(block(False), {"state": "applied"}) == "blocks"
    assert kind_of(rate(), {"state": "would_apply"}) is None
    assert kind_of(rate(), PENDING) == "approvals"
    for state in ("observed", "skipped_allowlisted", "already_active", "block_dismissed",
                  "downgraded_block_cap"):
        assert kind_of(block(), {"state": state}) is None


def test_a_block_emails_owners_and_admins_only(w):
    w.n.alert_created(event(w.project), block(), BLOCK, ["13 failed logins"], now=1000)
    assert recipients(w) == ["adam@acme.example", "olive@acme.example"]
    assert {m.kind for m in w.mail.sent} == {"block_notice"} and w.n.sent == 2
    message = w.mail.sent[0]
    assert "198.51.100.1" in message.body and "13 failed logins" in message.body
    assert f"/projects/{w.project}" in message.body and "Web shop" in message.subject
    assert "simulation" in message.body


def test_a_real_block_is_described_as_a_block(w):
    w.n.alert_created(event(w.project), block(simulated=False), {"state": "applied"}, [],
                      now=1000)
    body = w.mail.sent[0].body
    assert "simulation" not in body and "blocked 198.51.100.1" in body


def test_a_pending_approval_emails_a_request_for_a_decision(w):
    w.n.alert_created(event(w.project), rate(), PENDING, ["13 failed logins"], now=1000)
    assert recipients(w) == ["adam@acme.example", "olive@acme.example"]
    assert {m.kind for m in w.mail.sent} == {"approval_needed"}
    message = w.mail.sent[0]
    assert "waiting for your approval" in message.subject and "rate limited" in message.body


def test_emails_are_throttled_per_project_and_kind(w):
    with w.factory() as s:
        other = create_project(s, w.org, "Docs").id
    w.n.alert_created(event(w.project), block(), BLOCK, [], now=1000)
    w.n.alert_created(event(w.project, "198.51.100.2"), block(), BLOCK, [], now=1100)
    assert len(w.mail.sent) == 2                      # the second one is within 15 minutes
    w.n.alert_created(event(w.project), rate(), PENDING, [], now=1100)
    assert len(w.mail.sent) == 4                      # a different kind is independent
    w.n.alert_created(event(other), block(), BLOCK, [], now=1100)
    assert len(w.mail.sent) == 6                      # so is another project
    w.n.alert_created(event(w.project), block(), BLOCK, [], now=1000 + 901)
    assert len(w.mail.sent) == 8


def test_switches_turn_each_kind_off(w):
    with w.factory() as s:
        s.get(TenantSettings, w.project).notify_blocks = False
        s.commit()
    w.n.alert_created(event(w.project), block(), BLOCK, [], now=1000)
    assert w.mail.sent == []
    w.n.alert_created(event(w.project), rate(), PENDING, [], now=1000)
    assert len(w.mail.sent) == 2


def test_archived_projects_inactive_people_and_suspended_organisations_get_nothing(w):
    with w.factory() as s:
        set_archived(s, s.get(Tenant, w.project), True)
    w.n.alert_created(event(w.project), block(), BLOCK, [], now=1000)
    assert w.mail.sent == []
    with w.factory() as s:
        set_archived(s, s.get(Tenant, w.project), False)
        set_active(s, "adam@acme.example", False, actor="test")
    w.n.alert_created(event(w.project), block(), BLOCK, [], now=5000)
    assert recipients(w) == ["olive@acme.example"]
    with w.factory() as s:
        s.get(Organisation, w.org).status = "suspended"
        s.commit()
    w.n.alert_created(event(w.project), block(), BLOCK, [], now=9000)
    assert recipients(w) == ["olive@acme.example"]    # nothing new


def test_failures_never_raise(w):
    w.mail.fail = True
    w.n.alert_created(event(w.project), block(), BLOCK, [], now=1000)
    assert w.n.sent == 0 and w.n.errors == 0          # deliver() swallows mail errors

    def broken():
        raise RuntimeError("database down")

    w.n.configure(broken, inline=True)
    w.n.alert_created(event(w.project), block(), BLOCK, [], now=1000)
    assert w.n.errors == 1
    w.n.configure(None)
    w.n.alert_created(event(w.project), block(), BLOCK, [], now=2000)    # not configured


def test_background_delivery_uses_a_worker_thread(w):
    w.n.configure(w.factory, inline=False)
    w.n.alert_created(event(w.project), block(), BLOCK, [], now=1000)
    w.n._pool.shutdown(wait=True)
    assert recipients(w) == ["adam@acme.example", "olive@acme.example"]
