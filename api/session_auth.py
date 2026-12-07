"""Dashboard authentication: cookie sessions, roles and CSRF protection."""
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from api.deps import get_db
from api.ratelimit import limiter
from db.users import resolve_session

COOKIE_NAME = "cs_session"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "cybershield-dashboard"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

READ_ROLES = ("owner", "admin", "analyst", "auditor")
OPERATE_ROLES = ("owner", "admin")          # change blocks, allowlist, approvals
AUDIT_ROLES = ("owner", "admin", "auditor")


@dataclass
class CurrentUser:
    id: int
    tenant_id: str
    email: str
    role: str
    session_id: int

    @property
    def actor(self) -> str:
        return f"user:{self.id}"


def authenticate_request(request: Request, db: Session) -> CurrentUser:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Not logged in")
    try:
        found = resolve_session(db, token)
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication service unavailable")
    if found is None:
        raise HTTPException(status_code=401, detail="Not logged in")
    if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != CSRF_VALUE:
        raise HTTPException(status_code=403, detail="Missing X-Requested-With header")
    user, row = found
    return CurrentUser(user.id, user.tenant_id, user.email, user.role, row.id)


def require_roles(*roles):
    """A FastAPI dependency: the caller must be logged in with one of these roles.
    The tenant always comes from the session, never from the request."""
    allowed = set(roles)

    def dependency(request: Request, db: Session = Depends(get_db)) -> CurrentUser:
        user = authenticate_request(request, db)
        if user.role not in allowed:
            raise HTTPException(status_code=403, detail="Your role cannot do this")
        ok, retry = limiter.check(f"dash:{user.tenant_id}")
        if not ok:
            raise HTTPException(status_code=429, detail="Rate limit exceeded",
                                headers={"Retry-After": str(retry)})
        return user

    return dependency


def tenant_dependency(*roles):
    inner = require_roles(*roles)

    def dependency(user: CurrentUser = Depends(inner)) -> str:
        return user.tenant_id

    return dependency


read_tenant = tenant_dependency(*READ_ROLES)
