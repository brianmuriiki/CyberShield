"""Email verification and password reset."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api.auth_routes import client_ip, login_throttle, require_csrf, too_many
from api.deps import get_db
from api.ratelimit import RateLimiter
from api.session_auth import CurrentUser, current_user
from core import mailer
from db import email_flows
from db.models import User

router = APIRouter(prefix="/auth")
forgot_limiter = RateLimiter(limit=5, window=3600)           # per address
token_limiter = RateLimiter(limit=30, window=60)             # per address
verify_request_limiter = RateLimiter(limit=5, window=3600)   # per account
GENERIC = "If that address belongs to an account, a reset email has been prepared."


class EmailBody(BaseModel):
    email: str = Field(min_length=1, max_length=320)


class TokenBody(BaseModel):
    token: str = Field(min_length=1, max_length=300)


class ResetBody(BaseModel):
    token: str = Field(min_length=1, max_length=300)
    new_password: str = Field(min_length=1, max_length=128)


def _guard(request: Request, limiter: RateLimiter):
    require_csrf(request)
    allowed, retry = limiter.check(client_ip(request))
    if not allowed:
        raise too_many(retry)


@router.post("/verify-email/request")
def request_verification(user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    allowed, retry = verify_request_limiter.check(f"verify:{user.id}")
    if not allowed:
        raise too_many(retry)
    account = db.get(User, user.id)
    try:
        token = email_flows.request_verification(db, account)
    except email_flows.TooManyRequests:
        raise too_many(3600)
    if token is None:
        return {"already_verified": True, **mailer.delivery_metadata()}
    return {"sent": mailer.deliver(mailer.verification_message(account.email, account.name, token)),
            **mailer.delivery_metadata()}


@router.post("/verify-email")
def verify_email(body: TokenBody, request: Request, db: Session = Depends(get_db)):
    _guard(request, token_limiter)
    try:
        email_flows.verify_email(db, body.token)
    except email_flows.InvalidToken:
        raise HTTPException(status_code=404, detail=email_flows.INVALID)
    return {"verified": True}


@router.post("/forgot-password", status_code=202)
def forgot_password(body: EmailBody, request: Request, db: Session = Depends(get_db)):
    _guard(request, forgot_limiter)
    found = email_flows.request_password_reset(db, body.email)
    if found is not None:
        user, token = found
        mailer.deliver(mailer.reset_message(user.email, user.name, token))
    return {"message": GENERIC, **mailer.delivery_metadata()}


@router.post("/reset-password")
def reset_password(body: ResetBody, request: Request, db: Session = Depends(get_db)):
    _guard(request, token_limiter)
    try:
        user = email_flows.reset_password(db, body.token, body.new_password)
    except email_flows.InvalidToken:
        raise HTTPException(status_code=404, detail=email_flows.INVALID)
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))
    login_throttle.success(user.email)          # a reset also clears a login lockout
    mailer.deliver(mailer.password_changed_message(user.email, user.name))
    return {"reset": True}
