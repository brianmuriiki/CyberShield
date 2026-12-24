"""Organisations, memberships and projects.
A project is a row of `tenants` (the data-isolation boundary)."""
import re
import secrets
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sqlalchemy import delete

from db.models import (Alert, AllowlistEntry, ApiKey, Approval, AuditLog, Event,
                       Membership, Organisation, Restriction, System, Tenant,
                       TenantSettings, User, utcnow)

ORG_ROLES = ("owner", "admin", "analyst", "auditor")
ENVIRONMENTS = ("production", "staging", "development")
MAX_OWNED_ORGS = 5
MAX_PROJECTS_PER_ORG = 20      # active (not archived) projects
NAME_MIN = 2
NAME_MAX = 100
DESCRIPTION_MAX = 500
_BAD_CHARS = re.compile(r"[<>\x00-\x1f\x7f]")


class LimitReached(ValueError):
    pass


class Conflict(ValueError):
    pass


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


def clean_name(value, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    clean = " ".join(value.split())
    if not NAME_MIN <= len(clean) <= NAME_MAX:
        raise ValueError(f"{label} must be {NAME_MIN}-{NAME_MAX} characters")
    if _BAD_CHARS.search(clean):
        raise ValueError(f"{label} contains characters that are not allowed")
    return clean


def clean_description(value) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("description must be text")
    clean = " ".join(value.split())
    if len(clean) > DESCRIPTION_MAX:
        raise ValueError(f"description must be at most {DESCRIPTION_MAX} characters")
    if _BAD_CHARS.search(clean):
        raise ValueError("description contains characters that are not allowed")
    return clean


def check_environment(environment) -> str:
    if environment not in ENVIRONMENTS:
        raise ValueError(f"environment must be one of: {', '.join(ENVIRONMENTS)}")
    return environment


# ---------- organisations ----------
def create_organisation(session: Session, user_id: int, name: str,
                        actor: Optional[str] = None) -> Organisation:
    clean = clean_name(name, "organisation name")
    owned = session.scalar(select(func.count()).select_from(Membership).where(
        Membership.user_id == user_id, Membership.role == "owner")) or 0
    if owned >= MAX_OWNED_ORGS:
        raise LimitReached(f"you can own at most {MAX_OWNED_ORGS} organisations")
    org = Organisation(id=new_id("org"), name=clean, created_by=user_id)
    session.add(org)
    session.flush()
    session.add(Membership(user_id=user_id, org_id=org.id, role="owner"))
    session.add(AuditLog(org_id=org.id, actor=actor or f"user:{user_id}",
                         event="org_created", details={"name": clean}))
    session.commit()
    return org


def update_organisation(session: Session, org: Organisation, name: str,
                        actor: str = "cli") -> Organisation:
    clean = clean_name(name, "organisation name")
    if clean != org.name:
        old = org.name
        org.name = clean
        session.add(AuditLog(org_id=org.id, actor=actor, event="organisation_renamed",
                             details={"from": old, "to": clean}))
        session.commit()
    return org


def archive_organisation(session: Session, org: Organisation,
                         actor: str = "cli") -> Organisation:
    if org.status == "active":
        org.status = "archived"
        session.add(AuditLog(org_id=org.id, actor=actor, event="organisation_archived",
                             details={"name": org.name}))
        session.commit()
    return org


def restore_organisation(session: Session, org: Organisation,
                         actor: str = "cli") -> Organisation:
    if org.status != "active":
        org.status = "active"
        session.add(AuditLog(org_id=org.id, actor=actor, event="organisation_restored",
                             details={"name": org.name}))
        session.commit()
    return org


def get_org_membership(session: Session, user_id: int, org_id: str,
                       include_archived: bool = False):
    """Return (organisation, membership) if the user belongs to this organisation."""
    query = (select(Organisation, Membership)
             .join(Membership, Membership.org_id == Organisation.id)
             .where(Membership.user_id == user_id, Organisation.id == org_id))
    if not include_archived:
        query = query.where(Organisation.status == "active")
    row = session.execute(query).first()
    return (row[0], row[1]) if row else None


def list_user_orgs(session: Session, user_id: int, include_archived: bool = False) -> list:
    query = (select(Organisation, Membership)
             .join(Membership, Membership.org_id == Organisation.id)
             .where(Membership.user_id == user_id))
    if not include_archived:
        query = query.where(Organisation.status == "active")
    rows = session.execute(query.order_by(Organisation.name, Organisation.id)).all()
    return [(org, membership) for org, membership in rows]


def list_members(session: Session, org_id: str) -> list:
    rows = session.execute(
        select(User, Membership)
        .join(Membership, Membership.user_id == User.id)
        .where(Membership.org_id == org_id)
        .order_by(Membership.id)).all()
    return [{"user_id": u.id, "email": u.email, "name": u.name, "role": m.role,
             "is_active": u.is_active, "joined_at": m.created_at} for u, m in rows]


# ---------- projects ----------
def _active_count(session: Session, org_id: str) -> int:
    return session.scalar(select(func.count()).select_from(Tenant).where(
        Tenant.org_id == org_id, Tenant.archived_at.is_(None))) or 0


def _name_taken(session: Session, org_id: str, name: str, exclude_id: Optional[str] = None) -> bool:
    query = select(func.count()).select_from(Tenant).where(
        Tenant.org_id == org_id, Tenant.archived_at.is_(None),
        func.lower(Tenant.name) == name.lower())
    if exclude_id is not None:
        query = query.where(Tenant.id != exclude_id)
    return (session.scalar(query) or 0) > 0


def create_project(session: Session, org_id: str, name: str,
                   environment: str = "production", description: str = "",
                   actor: str = "cli") -> Tenant:
    if session.get(Organisation, org_id) is None:
        raise ValueError("unknown organisation")
    clean = clean_name(name, "project name")
    check_environment(environment)
    desc = clean_description(description)
    if _name_taken(session, org_id, clean):
        raise Conflict("a project with that name already exists in this organisation")
    if _active_count(session, org_id) >= MAX_PROJECTS_PER_ORG:
        raise LimitReached(f"an organisation can have at most {MAX_PROJECTS_PER_ORG} active projects")
    project = Tenant(id=new_id("prj"), org_id=org_id, name=clean,
                     environment=environment, description=desc)
    session.add(project)
    session.flush()
    session.add(TenantSettings(tenant_id=project.id, approve_blocks=False))
    session.add(AuditLog(org_id=org_id, tenant_id=project.id, actor=actor,
                         event="project_created",
                         details={"name": clean, "environment": environment}))
    session.commit()
    return project


def list_projects(session: Session, org_id: str, include_archived: bool = False) -> list:
    query = select(Tenant).where(Tenant.org_id == org_id)
    if not include_archived:
        query = query.where(Tenant.archived_at.is_(None))
    return list(session.scalars(query.order_by(Tenant.name, Tenant.id)))


def count_projects(session: Session, org_ids: list) -> dict:
    """Active projects per organisation. Organisations with none are left out."""
    if not org_ids:
        return {}
    rows = session.execute(
        select(Tenant.org_id, func.count())
        .where(Tenant.org_id.in_(org_ids), Tenant.archived_at.is_(None))
        .group_by(Tenant.org_id))
    return {org_id: n for org_id, n in rows}


def project_for_user(session: Session, user_id: int, project_id: str):
    """Return (project, membership) if this user may see the project, else None.
    Non-members get None whether or not the project exists."""
    project = session.get(Tenant, project_id)
    if project is None or project.org_id is None:
        return None
    found = get_org_membership(session, user_id, project.org_id)
    if found is None:
        return None
    return project, found[1]


def update_project(session: Session, project: Tenant, name=None, environment=None,
                   description=None, actor: str = "cli") -> Tenant:
    changes = {}
    if name is not None:
        clean = clean_name(name, "project name")
        if clean != project.name:
            if _name_taken(session, project.org_id, clean, exclude_id=project.id):
                raise Conflict("a project with that name already exists in this organisation")
            changes["name"] = clean
    if environment is not None:
        check_environment(environment)
        if environment != project.environment:
            changes["environment"] = environment
    if description is not None:
        desc = clean_description(description)
        if desc != project.description:
            changes["description"] = desc
    if changes:
        for field, value in changes.items():
            setattr(project, field, value)
        session.add(AuditLog(org_id=project.org_id, tenant_id=project.id, actor=actor,
                             event="project_updated", details={"changed": sorted(changes)}))
        session.commit()
    return project


def delete_project(session: Session, project: Tenant, actor: str = "cli") -> None:
    """Permanently remove an archived project and its project-scoped data.
    Organisation audit entries are kept; their tenant reference is cleared."""
    if project.archived_at is None:
        raise Conflict("archive the project before deleting it")
    pid, org_id, name = project.id, project.org_id, project.name
    for model in (AllowlistEntry, Approval, Restriction, Alert, Event, ApiKey, System,
                  TenantSettings):
        session.execute(delete(model).where(model.tenant_id == pid))
    session.execute(AuditLog.__table__.update().where(
        AuditLog.tenant_id == pid).values(tenant_id=None))
    session.delete(project)
    session.add(AuditLog(org_id=org_id, tenant_id=None, actor=actor,
                         event="project_deleted", details={"project_id": pid, "name": name}))
    session.commit()


def set_archived(session: Session, project: Tenant, archived: bool,
                 actor: str = "cli") -> Tenant:
    if archived == (project.archived_at is not None):
        return project
    if archived:
        project.archived_at = utcnow()
    else:
        if _name_taken(session, project.org_id, project.name, exclude_id=project.id):
            raise Conflict("another active project already uses this name; rename one first")
        if _active_count(session, project.org_id) >= MAX_PROJECTS_PER_ORG:
            raise LimitReached(
                f"an organisation can have at most {MAX_PROJECTS_PER_ORG} active projects")
        project.archived_at = None
    session.add(AuditLog(org_id=project.org_id, tenant_id=project.id, actor=actor,
                         event="project_archived" if archived else "project_restored",
                         details={}))
    session.commit()
    return project
