"""Organisations, projects and project API keys."""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api.deps import get_db
from api.session_auth import (MANAGE_ROLES, READ_ROLES, CurrentUser, OrgContext,
                              ProjectContext, current_user, org_access, project_access)
from db.accounts import (Conflict, LimitReached, archive_organisation, count_projects,
                         create_organisation, create_project, delete_project,
                         list_members, list_projects, list_user_orgs,
                         restore_organisation, set_archived, update_organisation,
                         update_project)
from db.keys import create_api_key, list_keys, revoke_key
from db.models import Organisation, Tenant
from db.users import aware

router = APIRouter()
MAX_KEYS_PER_PROJECT = 20

read_org = org_access(*READ_ROLES)
manage_org = org_access(*MANAGE_ROLES)
own_org = org_access("owner")
own_org_any_state = org_access("owner", allow_archived=True)
read_project = project_access(*READ_ROLES)
manage_project = project_access(*MANAGE_ROLES)
manage_project_any_state = project_access(*MANAGE_ROLES, allow_archived=True)
own_project_any_state = project_access("owner", allow_archived=True)


class OrgBody(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class ProjectBody(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    environment: str = "production"
    description: str = Field(default="", max_length=1000)


class ProjectPatch(BaseModel):
    name: Optional[str] = Field(default=None, max_length=200)
    environment: Optional[str] = None
    description: Optional[str] = Field(default=None, max_length=1000)


class KeyBody(BaseModel):
    system_id: str = Field(min_length=1, max_length=100)


def iso(dt):
    return aware(dt).isoformat() if dt else None


def fail(err: ValueError) -> HTTPException:
    if isinstance(err, (Conflict, LimitReached)):
        return HTTPException(status_code=409, detail=str(err))
    return HTTPException(status_code=422, detail=str(err))


def org_dict(org, role, **extra) -> dict:
    return {"id": org.id, "name": org.name, "plan": org.plan, "role": role,
            "archived": org.status != "active",
            "created_at": iso(org.created_at), **extra}


def project_dict(project, role=None) -> dict:
    data = {"id": project.id, "org_id": project.org_id, "name": project.name,
            "environment": project.environment, "description": project.description,
            "status": project.status, "archived": project.archived_at is not None,
            "created_at": iso(project.created_at)}
    if role is not None:
        data["role"] = role
    return data


# ---------- organisations ----------
@router.get("/orgs")
def my_organisations(include_archived: bool = False,
                     user: CurrentUser = Depends(current_user),
                     db: Session = Depends(get_db)):
    rows = list_user_orgs(db, user.id, include_archived=include_archived)
    counts = count_projects(db, [org.id for org, _ in rows])
    return {"organisations": [org_dict(org, m.role, projects=counts.get(org.id, 0))
                              for org, m in rows]}


@router.post("/orgs", status_code=201)
def new_organisation(body: OrgBody, user: CurrentUser = Depends(current_user),
                     db: Session = Depends(get_db)):
    try:
        org = create_organisation(db, user.id, body.name, actor=user.actor)
    except ValueError as err:
        raise fail(err)
    return {"organisation": org_dict(org, "owner", projects=0)}


@router.get("/orgs/{org_id}")
def get_org(include_archived: bool = False, ctx: OrgContext = Depends(read_org),
            db: Session = Depends(get_db)):
    org = db.get(Organisation, ctx.org_id)
    projects = [project_dict(p) for p in list_projects(db, ctx.org_id, include_archived)]
    return {"organisation": org_dict(org, ctx.role), "projects": projects,
            "members": len(list_members(db, ctx.org_id))}


@router.patch("/orgs/{org_id}")
def edit_org(body: OrgBody, ctx: OrgContext = Depends(manage_org),
             db: Session = Depends(get_db)):
    org = db.get(Organisation, ctx.org_id)
    try:
        update_organisation(db, org, body.name, actor=ctx.actor)
    except ValueError as err:
        raise fail(err)
    return {"organisation": org_dict(org, ctx.role)}


@router.delete("/orgs/{org_id}")
def delete_org(ctx: OrgContext = Depends(own_org), db: Session = Depends(get_db)):
    org = db.get(Organisation, ctx.org_id)
    archive_organisation(db, org, actor=ctx.actor)
    return {"deleted": True}


@router.post("/orgs/{org_id}/restore")
def restore_org(ctx: OrgContext = Depends(own_org_any_state),
                db: Session = Depends(get_db)):
    org = db.get(Organisation, ctx.org_id)
    restore_organisation(db, org, actor=ctx.actor)
    return {"organisation": org_dict(org, ctx.role)}


@router.get("/orgs/{org_id}/projects")
def org_projects(include_archived: bool = False, ctx: OrgContext = Depends(read_org),
                 db: Session = Depends(get_db)):
    return {"projects": [project_dict(p) for p in
                         list_projects(db, ctx.org_id, include_archived)]}


@router.post("/orgs/{org_id}/projects", status_code=201)
def new_project(body: ProjectBody, ctx: OrgContext = Depends(manage_org),
                db: Session = Depends(get_db)):
    try:
        project = create_project(db, ctx.org_id, body.name, body.environment,
                                 body.description, actor=ctx.actor)
    except ValueError as err:
        raise fail(err)
    return {"project": project_dict(project, ctx.role)}


@router.get("/orgs/{org_id}/members")
def org_members(ctx: OrgContext = Depends(manage_org), db: Session = Depends(get_db)):
    return {"members": list_members(db, ctx.org_id)}


# ---------- projects ----------
@router.get("/projects/{project_id}")
def get_project(ctx: ProjectContext = Depends(read_project), db: Session = Depends(get_db)):
    return {"project": project_dict(db.get(Tenant, ctx.project_id), ctx.role)}


@router.patch("/projects/{project_id}")
def edit_project(body: ProjectPatch, ctx: ProjectContext = Depends(manage_project),
                 db: Session = Depends(get_db)):
    project = db.get(Tenant, ctx.project_id)
    try:
        update_project(db, project, body.name, body.environment, body.description,
                       actor=ctx.actor)
    except ValueError as err:
        raise fail(err)
    return {"project": project_dict(project, ctx.role)}


@router.post("/projects/{project_id}/archive")
def archive_project(ctx: ProjectContext = Depends(manage_project_any_state),
                    db: Session = Depends(get_db)):
    project = db.get(Tenant, ctx.project_id)
    try:
        set_archived(db, project, True, actor=ctx.actor)
    except ValueError as err:
        raise fail(err)
    return {"project": project_dict(project, ctx.role)}


@router.post("/projects/{project_id}/restore")
def restore_project(ctx: ProjectContext = Depends(manage_project_any_state),
                    db: Session = Depends(get_db)):
    project = db.get(Tenant, ctx.project_id)
    try:
        set_archived(db, project, False, actor=ctx.actor)
    except ValueError as err:
        raise fail(err)
    return {"project": project_dict(project, ctx.role)}


@router.delete("/projects/{project_id}")
def delete_project_route(ctx: ProjectContext = Depends(own_project_any_state),
                         db: Session = Depends(get_db)):
    project = db.get(Tenant, ctx.project_id)
    try:
        delete_project(db, project, actor=ctx.actor)
    except ValueError as err:
        raise fail(err)
    return {"deleted": True}


# ---------- project API keys (for sending events) ----------
@router.get("/projects/{project_id}/api-keys")
def project_keys(ctx: ProjectContext = Depends(manage_project), db: Session = Depends(get_db)):
    return {"keys": list_keys(db, ctx.project_id)}


@router.post("/projects/{project_id}/api-keys", status_code=201)
def new_project_key(body: KeyBody, response: Response,
                    ctx: ProjectContext = Depends(manage_project),
                    db: Session = Depends(get_db)):
    active = [k for k in list_keys(db, ctx.project_id) if not k["revoked"]]
    if len(active) >= MAX_KEYS_PER_PROJECT:
        raise HTTPException(status_code=409,
                            detail=f"a project can have at most {MAX_KEYS_PER_PROJECT} active keys")
    try:
        key, row = create_api_key(db, ctx.project_id, body.system_id, actor=ctx.actor)
    except ValueError as err:
        raise fail(err)
    response.headers["Cache-Control"] = "no-store"
    return {"key": key, "id": row.id, "system_id": row.system_id,
            "key_prefix": row.key_prefix,
            "notice": "Copy this key now. It cannot be shown again."}


@router.post("/projects/{project_id}/api-keys/{key_id}/revoke")
def revoke_project_key(key_id: int, ctx: ProjectContext = Depends(manage_project),
                       db: Session = Depends(get_db)):
    if not revoke_key(db, ctx.project_id, key_id, actor=ctx.actor):
        raise HTTPException(status_code=404, detail="key not found or already revoked")
    return {"revoked": True}
