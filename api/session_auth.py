"""Dashboard authentication: cookie sessions, CSRF protection, and access to
organisations and projects through memberships."""
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from api.deps import get_db
from api.ratelimit import limiter
from db.accounts import get_org_membership, project_for_user
from db.users import resolve_session

COOKIE_NAME = "cs_session"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "cybershield-dashboard"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

READ_ROLES = ("owner", "admin", "analyst", "auditor")
OPERATE_ROLES = ("owner", "admin")          # change blocks, allowlist, approvals
AUDIT_ROLES = ("owner", "admin", "auditor")
MANAGE_ROLES = ("owner", "admin")           # projects, API keys, members


@dataclass
class CurrentUser:
    id: int
    email: str
    name: str
    session_id: int

    @property
    def actor(self) -> str:
        return f"user:{self.id}"


@dataclass
class OrgContext:
    user: CurrentUser
    org_id: str
    role: str

    @property
    def actor(self) -> str:
        return self.user.actor


@dataclass
class ProjectContext:
    user: CurrentUser
    project_id: str          # the tenant id
    org_id: str
    role: str
    archived: bool

    @property
    def tenant_id(self) -> str:
        return self.project_id

    @property
    def actor(self) -> str:
        return self.user.actor


def _unavailable() -> HTTPException:
    return HTTPException(status_code=503, detail="Authentication service unavailable")


def _throttle(key: str):
    ok, retry = limiter.check(key)
    if not ok:
        raise HTTPException(status_code=429, detail="Rate limit exceeded",
                            headers={"Retry-After": str(retry)})


def authenticate_request(request: Request, db: Session) -> CurrentUser:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Not logged in")
    try:
        found = resolve_session(db, token)
    except SQLAlchemyError:
        raise _unavailable()
    if found is None:
        raise HTTPException(status_code=401, detail="Not logged in")
    if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != CSRF_VALUE:
        raise HTTPException(status_code=403, detail="Missing X-Requested-With header")
    user, row = found
    return CurrentUser(user.id, user.email, user.name, row.id)


def current_user(request: Request, db: Session = Depends(get_db)) -> CurrentUser:
    """Any logged-in user, whatever organisations they belong to."""
    user = authenticate_request(request, db)
    _throttle(f"dash:user:{user.id}")
    return user


def org_access(*roles, allow_archived: bool = False):
    """The caller must belong to the organisation in the URL with one of these roles.
    Non-members get 404, so the existence of organisations is not revealed."""
    allowed = set(roles)

    def dependency(org_id: str, request: Request, db: Session = Depends(get_db)) -> OrgContext:
        user = authenticate_request(request, db)
        try:
            found = get_org_membership(db, user.id, org_id,
                                       include_archived=allow_archived)
        except SQLAlchemyError:
            raise _unavailable()
        if found is None:
            raise HTTPException(status_code=404, detail="Organisation not found")
        if found[1].role not in allowed:
            raise HTTPException(status_code=403, detail="Your role cannot do this")
        _throttle(f"dash:org:{org_id}")
        return OrgContext(user, org_id, found[1].role)

    return dependency


def project_access(*roles, allow_archived: bool = False):
    """The caller must belong to the organisation that owns the project in the URL.
    Archived projects are read-only unless allow_archived is set."""
    allowed = set(roles)

    def dependency(project_id: str, request: Request,
                   db: Session = Depends(get_db)) -> ProjectContext:
        user = authenticate_request(request, db)
        try:
            found = project_for_user(db, user.id, project_id)
        except SQLAlchemyError:
            raise _unavailable()
        if found is None:
            raise HTTPException(status_code=404, detail="Project not found")
        project, membership = found
        if membership.role not in allowed:
            raise HTTPException(status_code=403, detail="Your role cannot do this")
        archived = project.archived_at is not None
        if archived and not allow_archived and request.method not in SAFE_METHODS:
            raise HTTPException(status_code=409, detail="This project is archived")
        _throttle(f"dash:{project_id}")
        return ProjectContext(user, project.id, project.org_id, membership.role, archived)

    return dependency


def project_tenant(*roles, allow_archived: bool = False):
    """Like project_access, but hands the route just the project (tenant) id."""
    inner = project_access(*roles, allow_archived=allow_archived)

    def dependency(ctx: ProjectContext = Depends(inner)) -> str:
        return ctx.tenant_id

    return dependency


read_tenant = project_tenant(*READ_ROLES)
