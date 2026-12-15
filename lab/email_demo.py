"""Email verification, password reset and invitation emails against a running CyberShield.
Uses throwaway accounts. In development, emails are saved in data/outbox and this script
reads them like an inbox. Never prints passwords or tokens.
Usage: python lab/email_demo.py"""
import os
import re
import secrets
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.mailer import ConsoleMailer  # noqa: E402

BASE = os.environ.get("BASE", "http://127.0.0.1:8010")
CSRF = {"X-Requested-With": "cybershield-dashboard"}
OUTBOX = ConsoleMailer().directory


def client():
    return httpx.Client(base_url=BASE, headers=CSRF, timeout=15)


def check(response, expected, what):
    if response.status_code != expected:
        sys.exit(f"{what} failed: HTTP {response.status_code} {response.text[:300]}")
    return response.json()


def inbox_token(to, kind):
    """The token in the newest saved email of this kind addressed to `to`."""
    for path in sorted(OUTBOX.glob(f"*-{kind}.txt"), reverse=True):
        text = path.read_text()
        if f"To: {to}\n" in text:
            found = re.search(r"#token=(\S+)", text)
            if found:
                return found.group(1)
    sys.exit(f"No '{kind}' email for {to} in {OUTBOX}. Is the server using the console mailer?")


def verified(c):
    return c.get("/auth/me").json()["user"]["email_verified"]


def main():
    email = f"demo.{secrets.token_hex(4)}@example.com"
    password = secrets.token_urlsafe(18)
    me = client()
    check(me.post("/auth/register", json={"email": email, "password": password,
                                          "name": "Email Demo"}), 201, "register")
    print(f"1. Registered {email}. Email verified: {verified(me)} (expected False)")

    link = inbox_token(email, "verification")
    anon = client()
    check(anon.post("/auth/verify-email", json={"token": link}), 200, "verify")
    print(f"2. After opening the link: verified = {verified(me)} (expected True); "
          f"opening it again gives {anon.post('/auth/verify-email', json={'token': link}).status_code} "
          "(expected 404)")

    known = anon.post("/auth/forgot-password", json={"email": email})
    ghost = anon.post("/auth/forgot-password", json={"email": f"ghost.{secrets.token_hex(3)}@example.com"})
    print(f"3. Forgot password: known address -> {known.status_code} {known.json()['message'][:40]}...; "
          f"unknown address -> {ghost.status_code} (identical: {known.json() == ghost.json()})")

    new_password = secrets.token_urlsafe(18)
    reset = inbox_token(email, "password_reset")
    check(anon.post("/auth/reset-password", json={"token": reset, "new_password": new_password}),
          200, "reset")
    again = client()
    old = again.post("/auth/login", json={"email": email, "password": password}).status_code
    new = again.post("/auth/login", json={"email": email, "password": new_password}).status_code
    print(f"4. Password reset. Old session now: {me.get('/auth/me').status_code} (expected 401); "
          f"old password: {old} (expected 401); new password: {new} (expected 200)")

    org = check(again.post("/orgs", json={"name": "Email Demo Org"}), 201, "org")["organisation"]["id"]
    guest_email = f"guest.{secrets.token_hex(4)}@example.com"
    invite = check(again.post(f"/orgs/{org}/invitations", json={"email": guest_email, "role": "analyst"}),
                   201, "invite")
    print(f"5. Invited {guest_email}. email_sent = {invite['email_sent']}")

    guest = client()
    check(guest.post("/auth/register", json={"email": guest_email, "password": secrets.token_urlsafe(18),
                                             "name": "Guest"}), 201, "register guest")
    first = guest.post("/invitations/accept", json={"token": invite["token"]})
    print(f"6. Accepting before verifying the email: {first.status_code} (expected 403)")
    check(anon.post("/auth/verify-email", json={"token": inbox_token(guest_email, "verification")}),
          200, "verify guest")
    second = guest.post("/invitations/accept", json={"token": invite["token"]})
    print(f"   After verifying: {second.status_code} (expected 200) as {second.json().get('role')}")
    print(f"7. Dev outbox ({OUTBOX}) now holds:",
          [p.name.split('-', 3)[-1] for p in sorted(OUTBOX.glob('*.txt'))[-6:]])


if __name__ == "__main__":
    main()
