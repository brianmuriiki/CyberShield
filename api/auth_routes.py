"""Accounts: password and OAuth login, logout and password change."""
import base64
import hashlib
import hmac
import logging
import os
import secrets
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from fastapi.responses import RedirectResponse

from api.deps import get_db
from api.mail_helpers import send_verification_email
from api.ratelimit import RateLimiter
from api.session_auth import (COOKIE_NAME, CSRF_HEADER, CSRF_VALUE, CurrentUser,
                              current_user)
from api.throttle import LoginThrottle
from db.accounts import list_user_orgs
from db.models import AuditLog, User, utcnow
from db.users import (SESSION_HOURS, EmailTaken, WrongPassword, authenticate,
                      change_own_password, clean_display_name, create_session,
                      create_user, find_user, hash_password, normalise_email,
                      revoke_session, update_display_name)

router = APIRouter(prefix="/auth")
login_throttle = LoginThrottle()
ip_limiter = RateLimiter(limit=20, window=60)           # login attempts per address
register_limiter = RateLimiter(limit=5, window=3600)    # registrations per address
COOKIE_SECURE = os.environ.get("CYBERSHIELD_COOKIE_SECURE", "0") == "1"
log = logging.getLogger("cybershield.auth")
OAUTH_STATE_TTL = 600
OAUTH_STATE_COOKIE = "cs_oauth_{provider}_state"
OAUTH_VERIFIER_COOKIE = "cs_oauth_{provider}_verifier"
OAUTH_PROVIDERS = {
    "google": {
        "client_id_env": "CYBERSHIELD_GOOGLE_CLIENT_ID",
        "client_secret_env": "CYBERSHIELD_GOOGLE_CLIENT_SECRET",
        "redirect_env": "CYBERSHIELD_GOOGLE_REDIRECT_URI",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
    },
    "github": {
        "client_id_env": "CYBERSHIELD_GITHUB_CLIENT_ID",
        "client_secret_env": "CYBERSHIELD_GITHUB_CLIENT_SECRET",
        "redirect_env": "CYBERSHIELD_GITHUB_REDIRECT_URI",
        "authorize_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
    },
}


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


class ProfileBody(BaseModel):
    name: str = Field(max_length=100)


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


@router.patch("/me")
def update_me(body: ProfileBody, user: CurrentUser = Depends(current_user),
              db: Session = Depends(get_db)):
    try:
        updated = update_display_name(db, user.id, body.name)
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err))
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication service unavailable")
    return {"user": user_info(updated)}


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


def oauth_redirect_uri(provider: str) -> str:
    settings = OAUTH_PROVIDERS[provider]
    configured = os.environ.get(settings["redirect_env"])
    if configured:
        return configured
    app_url = os.environ.get("CYBERSHIELD_APP_URL", "http://127.0.0.1:3000").rstrip("/")
    return f"{app_url}/api/auth/oauth/{provider}/callback"


def oauth_result(provider: str, error: str | None = None) -> RedirectResponse:
    app_url = os.environ.get("CYBERSHIELD_APP_URL", "http://127.0.0.1:3000").rstrip("/")
    target = f"{app_url}/login"
    if error:
        target = f"{target}?oauth_error={error}"
    response = RedirectResponse(target, status_code=303)
    response.delete_cookie(OAUTH_STATE_COOKIE.format(provider=provider), path="/")
    response.delete_cookie(OAUTH_VERIFIER_COOKIE.format(provider=provider), path="/")
    return response


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


@router.get("/oauth/{provider}/start")
def oauth_start(provider: str):
    if provider not in OAUTH_PROVIDERS:
        raise HTTPException(status_code=404, detail="Unknown identity provider")
    settings = OAUTH_PROVIDERS[provider]
    client_id = os.environ.get(settings["client_id_env"])
    client_secret = os.environ.get(settings["client_secret_env"])
    if not client_id or not client_secret:
        return oauth_result(provider, "provider_not_configured")

    state = secrets.token_urlsafe(32)
    verifier, challenge = pkce_pair()
    redirect_uri = oauth_redirect_uri(provider)
    if provider == "google":
        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    else:
        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "user:email",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    response = RedirectResponse(
        f"{settings['authorize_url']}?{urlencode(params)}", status_code=302)
    cookie_options = {
        "max_age": OAUTH_STATE_TTL,
        "httponly": True,
        "secure": COOKIE_SECURE,
        "samesite": "lax",
        "path": "/",
    }
    response.set_cookie(OAUTH_STATE_COOKIE.format(provider=provider), state,
                        **cookie_options)
    response.set_cookie(OAUTH_VERIFIER_COOKIE.format(provider=provider), verifier,
                        **cookie_options)
    response.headers["Cache-Control"] = "no-store"
    return response


async def oauth_profile(provider: str, code: str, verifier: str) -> tuple[str, str, bool]:
    settings = OAUTH_PROVIDERS[provider]
    client_id = os.environ[settings["client_id_env"]]
    client_secret = os.environ[settings["client_secret_env"]]
    token_form = {
        "client_id": client_id,
        "client_secret": client_secret,
        "code": code,
        "redirect_uri": oauth_redirect_uri(provider),
        "code_verifier": verifier,
        "grant_type": "authorization_code",
    }
    headers = {"Accept": "application/json"}
    async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
        token_response = await client.post(settings["token_url"], data=token_form,
                                           headers=headers)
        token_response.raise_for_status()
        token_data = token_response.json()
        access_token = token_data.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise ValueError("Provider did not return an access token")
        auth_headers = {"Authorization": f"Bearer {access_token}"}

        if provider == "google":
            profile_response = await client.get(
                "https://openidconnect.googleapis.com/v1/userinfo", headers=auth_headers)
            profile_response.raise_for_status()
            profile = profile_response.json()
            email = profile.get("email", "")
            verified = profile.get("email_verified") is True
            display_name = profile.get("name") or ""
            if not profile.get("sub"):
                raise ValueError("Provider profile is missing its subject")
        else:
            api_headers = {
                **auth_headers,
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "CyberShield",
            }
            profile_response = await client.get("https://api.github.com/user",
                                                headers=api_headers)
            profile_response.raise_for_status()
            profile = profile_response.json()
            emails_response = await client.get("https://api.github.com/user/emails",
                                               headers=api_headers)
            emails_response.raise_for_status()
            emails = emails_response.json()
            if not isinstance(emails, list):
                raise ValueError("Provider email response is invalid")
            verified_emails = [entry for entry in emails if isinstance(entry, dict)
                               and entry.get("verified") is True
                               and isinstance(entry.get("email"), str)]
            selected = next((entry for entry in verified_emails
                             if entry.get("primary") is True),
                            verified_emails[0] if verified_emails else None)
            email = selected["email"] if selected else ""
            verified = selected is not None
            display_name = profile.get("name") or profile.get("login") or ""
            if not profile.get("id"):
                raise ValueError("Provider profile is missing its subject")

    clean_email = normalise_email(email)
    if not verified or not clean_email:
        raise PermissionError("Provider has no verified email address")
    try:
        clean_name = clean_display_name(display_name)
    except ValueError:
        clean_name = ""
    return clean_email, clean_name, verified


@router.get("/oauth/{provider}/callback")
async def oauth_callback(provider: str, request: Request, code: str | None = None,
                         state: str | None = None, error: str | None = None,
                         db: Session = Depends(get_db)):
    if provider not in OAUTH_PROVIDERS:
        raise HTTPException(status_code=404, detail="Unknown identity provider")
    expected_state = request.cookies.get(OAUTH_STATE_COOKIE.format(provider=provider), "")
    verifier = request.cookies.get(OAUTH_VERIFIER_COOKIE.format(provider=provider), "")
    if not state or not expected_state or not hmac.compare_digest(state, expected_state):
        return oauth_result(provider, "invalid_state")
    if error or not code or not verifier:
        return oauth_result(provider, "cancelled")
    settings = OAUTH_PROVIDERS[provider]
    if not os.environ.get(settings["client_id_env"]) or not os.environ.get(settings["client_secret_env"]):
        return oauth_result(provider, "provider_not_configured")

    try:
        email, name, _verified = await oauth_profile(provider, code, verifier)
    except PermissionError:
        return oauth_result(provider, "verified_email_required")
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        log.exception("OAuth profile exchange failed for %s", provider)
        return oauth_result(provider, "provider_error")

    user = find_user(db, email)
    if user is None:
        if not registration_open():
            return oauth_result(provider, "registration_closed")
        user = User(
            email=email,
            name=name,
            password_hash=hash_password(secrets.token_urlsafe(48)),
            email_verified_at=utcnow(),
        )
        db.add(user)
        try:
            db.flush()
            db.add(AuditLog(actor=f"oauth:{provider}", event="user_created",
                            details={"user_id": user.id}))
        except SQLAlchemyError:
            db.rollback()
            user = find_user(db, email)
            if user is None:
                log.exception("Could not create OAuth user for %s", provider)
                return oauth_result(provider, "account_error")
    if not user.is_active:
        db.rollback()
        return oauth_result(provider, "account_disabled")

    try:
        if user.email_verified_at is None:
            user.email_verified_at = utcnow()
        if not user.name and name:
            user.name = name
        user.last_login_at = utcnow()
        db.add(AuditLog(actor=f"user:{user.id}", event="login_succeeded",
                        details={"provider": provider, "ip": client_ip(request)}))
        db.commit()
        response = RedirectResponse(
            os.environ.get("CYBERSHIELD_APP_URL", "http://127.0.0.1:3000").rstrip("/") + "/",
            status_code=303)
        response.set_cookie(COOKIE_NAME,
                            create_session(db, user, client_ip(request),
                                           request.headers.get("user-agent")),
                            max_age=SESSION_HOURS * 3600, httponly=True,
                            samesite="lax", secure=COOKIE_SECURE, path="/")
        response.delete_cookie(OAUTH_STATE_COOKIE.format(provider=provider), path="/")
        response.delete_cookie(OAUTH_VERIFIER_COOKIE.format(provider=provider), path="/")
        response.headers["Cache-Control"] = "no-store"
        return response
    except SQLAlchemyError:
        db.rollback()
        log.exception("Could not create session for OAuth user")
        return oauth_result(provider, "account_error")
