"""Dashboard login, logout and password change."""
import os

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from api.deps import get_db
from api.ratelimit import RateLimiter
from api.session_auth import (COOKIE_NAME, CSRF_HEADER, CSRF_VALUE, READ_ROLES,
                              CurrentUser, require_roles)
from api.throttle import LoginThrottle
from db.models import AuditLog
from db.users import (SESSION_HOURS, WrongPassword, authenticate, change_own_password,
                      create_session, find_user, normalise_email, revoke_session)

router = APIRouter(prefix="/auth")
login_throttle = LoginThrottle()
ip_limiter = RateLimiter(limit=20, window=60)
COOKIE_SECURE = os.environ.get("CYBERSHIELD_COOKIE_SECURE", "0") == "1"
any_user = require_roles(*READ_ROLES)


class LoginBody(BaseModel):
    email: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=128)


class PasswordBody(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def require_csrf(request: Request):
    if request.headers.get(CSRF_HEADER) != CSRF_VALUE:
        raise HTTPException(status_code=403, detail="Missing X-Requested-With header")


def too_many(seconds: int) -> HTTPException:
    return HTTPException(status_code=429, detail="Too many attempts. Try again later.",
                         headers={"Retry-After": str(max(1, int(seconds)))})


def user_info(user) -> dict:
    return {"id": user.id, "email": user.email, "role": user.role,
            "tenant_id": user.tenant_id}


@router.post("/login")
def login(body: LoginBody, request: Request, response: Response,
          db: Session = Depends(get_db)):
    require_csrf(request)
    ip = client_ip(request)
    allowed, retry = ip_limiter.check(ip)
    if not allowed:
        raise too_many(retry)
    key = normalise_email(body.email) or "invalid-email-format"
    wait = login_throttle.locked_for(key)
    if wait:
        raise too_many(wait)
    try:
        user = authenticate(db, body.email, body.password)
        if user is None:
            login_throttle.failure(key)
            known = find_user(db, body.email)
            if known is not None:
                db.add(AuditLog(tenant_id=known.tenant_id, actor=f"user:{known.id}",
                                event="login_failed", details={"ip": ip}))
                db.commit()
            raise HTTPException(status_code=401, detail="Invalid email or password")
        token = create_session(db, user, ip, request.headers.get("user-agent"))
        db.add(AuditLog(tenant_id=user.tenant_id, actor=f"user:{user.id}",
                        event="login_succeeded", details={"ip": ip}))
        db.commit()
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication service unavailable")
    login_throttle.success(key)
    response.set_cookie(COOKIE_NAME, token, max_age=SESSION_HOURS * 3600, httponly=True,
                        samesite="strict", secure=COOKIE_SECURE, path="/")
    response.headers["Cache-Control"] = "no-store"
    return {"user": user_info(user)}


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    require_csrf(request)
    token = request.cookies.get(COOKIE_NAME)
    if token:
        try:
            revoke_session(db, token)
        except SQLAlchemyError:
            raise HTTPException(status_code=503, detail="Authentication service unavailable")
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"logged_out": True}


@router.get("/me")
def me(response: Response, user: CurrentUser = Depends(any_user)):
    response.headers["Cache-Control"] = "no-store"
    return {"user": user_info(user)}


@router.post("/change-password")
def change_password(body: PasswordBody, db: Session = Depends(get_db),
                    user: CurrentUser = Depends(any_user)):
    key = f"pw:{user.id}"
    wait = login_throttle.locked_for(key)
    if wait:
        raise too_many(wait)
    try:
        change_own_password(db, user.id, body.current_password, body.new_password,
                            keep_session_id=user.session_id)
    except WrongPassword:
        login_throttle.failure(key)
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication service unavailable")
    login_throttle.success(key)
    return {"changed": True, "other_sessions_ended": True}
