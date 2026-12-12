"""Accounts: registration, login, logout and password change."""
import os

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from api.deps import get_db
from api.mail_helpers import send_verification_email
from api.ratelimit import RateLimiter
from api.session_auth import (COOKIE_NAME, CSRF_HEADER, CSRF_VALUE, CurrentUser,
                              current_user)
from api.throttle import LoginThrottle
from db.accounts import list_user_orgs
from db.models import AuditLog, User, utcnow
from db.users import (SESSION_HOURS, EmailTaken, WrongPassword, authenticate,
                      change_own_password, create_session, create_user, find_user,
                      normalise_email, revoke_session)

router = APIRouter(prefix="/auth")
login_throttle = LoginThrottle()
ip_limiter = RateLimiter(limit=20, window=60)           # login attempts per address
register_limiter = RateLimiter(limit=5, window=3600)    # registrations per address
COOKIE_SECURE = os.environ.get("CYBERSHIELD_COOKIE_SECURE", "0") == "1"


class RegisterBody(BaseModel):
    email: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=128)
    name: str = Field(default="", max_length=100)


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
    return {"id": user.id, "email": user.email, "name": user.name,
            "email_verified": user.email_verified_at is not None}


def memberships_for(db: Session, user_id: int) -> list:
    return [{"org_id": org.id, "org_name": org.name, "role": m.role}
            for org, m in list_user_orgs(db, user_id)]


def start_session(db: Session, request: Request, response: Response, user) -> None:
    token = create_session(db, user, client_ip(request), request.headers.get("user-agent"))
    response.set_cookie(COOKIE_NAME, token, max_age=SESSION_HOURS * 3600, httponly=True,
                        samesite="strict", secure=COOKIE_SECURE, path="/")
    response.headers["Cache-Control"] = "no-store"


def registration_open() -> bool:
    return os.environ.get("CYBERSHIELD_REGISTRATION", "open") == "open"


@router.post("/register", status_code=201)
def register(body: RegisterBody, request: Request, response: Response,
             db: Session = Depends(get_db)):
    require_csrf(request)
    if not registration_open():
        raise HTTPException(status_code=403, detail="Registration is closed")
    allowed, retry = register_limiter.check(client_ip(request))
    if not allowed:
        raise too_many(retry)
    try:
        user = create_user(db, body.email, body.password, body.name, actor="self")
        user.last_login_at = utcnow()
        db.commit()
        start_session(db, request, response, user)
        send_verification_email(db, user)
    except EmailTaken as err:
        raise HTTPException(status_code=409, detail=str(err))
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication service unavailable")
    return {"user": user_info(user), "memberships": []}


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
                db.add(AuditLog(actor=f"user:{known.id}", event="login_failed",
                                details={"ip": ip}))
                db.commit()
            raise HTTPException(status_code=401, detail="Invalid email or password")
        user.last_login_at = utcnow()
        db.add(AuditLog(actor=f"user:{user.id}", event="login_succeeded", details={"ip": ip}))
        db.commit()
        start_session(db, request, response, user)
        memberships = memberships_for(db, user.id)
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication service unavailable")
    login_throttle.success(key)
    return {"user": user_info(user), "memberships": memberships}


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
def me(response: Response, user: CurrentUser = Depends(current_user),
       db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    return {"user": user_info(db.get(User, user.id)),
            "memberships": memberships_for(db, user.id)}


@router.post("/change-password")
def change_password(body: PasswordBody, db: Session = Depends(get_db),
                    user: CurrentUser = Depends(current_user)):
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
