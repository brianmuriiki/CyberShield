"""Outgoing email. A mailer has one method, send(message). In development the mailer
saves each message as a private file instead of sending it. A real sender (SMTP or an
email provider) is another class with the same method."""
import logging
import os
import smtplib
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Optional

log = logging.getLogger("cybershield.mailer")
ROOT = Path(__file__).resolve().parents[1]


def one_line(text) -> str:
    """Header values must never contain line breaks."""
    return " ".join(str(text).split())


@dataclass
class Message:
    to: str
    subject: str
    body: str
    kind: str

    def __post_init__(self):
        self.to = one_line(self.to)
        self.subject = one_line(self.subject)


class ConsoleMailer:
    """Development only: writes each message to data/outbox. The files contain live
    links, so they are private (mode 600) and git-ignored."""
    channel = "outbox"

    def __init__(self, directory=None):
        self.directory = Path(directory) if directory else ROOT / "data" / "outbox"

    def send(self, message: Message):
        self.directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
        path = self.directory / f"{stamp}-{message.kind}.txt"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(f"To: {message.to}\nSubject: {message.subject}\n\n{message.body}\n")
        log.info("Email '%s' for %s saved in the development outbox", message.kind, message.to)


class SmtpMailer:
    """Sends messages through an operator-configured SMTP server.

    Enabled only when CYBERSHIELD_SMTP_HOST is set, so local development keeps
    using the safe outbox by default. Credentials stay in the environment.
    """
    channel = "smtp"

    def __init__(self, host, port=587, username=None, password=None, sender=None,
                 starttls=True, use_ssl=False, timeout=10):
        if not host:
            raise ValueError("SMTP host is required")
        self.host = str(host)
        self.port = int(port)
        self.username = username or None
        self.password = password or None
        self.sender = sender or self.username or f"noreply@{self.host}"
        self.starttls = bool(starttls) and not bool(use_ssl)
        self.use_ssl = bool(use_ssl)
        self.timeout = float(timeout)

    def _compose(self, message: Message) -> EmailMessage:
        email = EmailMessage()
        email["From"] = self.sender
        email["To"] = message.to
        email["Subject"] = message.subject
        email.set_content(message.body)
        return email

    def _connect(self):
        if self.use_ssl:
            return smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout)
        return smtplib.SMTP(self.host, self.port, timeout=self.timeout)

    def send(self, message: Message):
        email = self._compose(message)
        with self._connect() as client:
            client.ehlo()
            if self.starttls:
                client.starttls()
                client.ehlo()
            if self.username:
                client.login(self.username, self.password or "")
            client.send_message(email)
        log.info("Email '%s' sent to %s via SMTP", message.kind, message.to)


class MemoryMailer:
    """For tests. Set .fail = True to simulate a mail server outage."""
    channel = "memory"

    def __init__(self):
        self.sent = []
        self.fail = False

    def send(self, message: Message):
        if self.fail:
            raise RuntimeError("mail server down")
        self.sent.append(message)


def _env_flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {"", "0", "false", "no", "off"}


def mailer_from_env():
    """Choose the mailer from the environment: SMTP when configured, else outbox."""
    host = os.environ.get("CYBERSHIELD_SMTP_HOST", "").strip()
    if not host:
        return ConsoleMailer()
    port = int(os.environ.get("CYBERSHIELD_SMTP_PORT", "465" if
                              _env_flag("CYBERSHIELD_SMTP_SSL", False) else "587"))
    use_ssl = _env_flag("CYBERSHIELD_SMTP_SSL", port == 465)
    starttls = _env_flag("CYBERSHIELD_SMTP_STARTTLS", not use_ssl)
    username = os.environ.get("CYBERSHIELD_SMTP_USERNAME") or None
    password = os.environ.get("CYBERSHIELD_SMTP_PASSWORD") or None
    sender = os.environ.get("CYBERSHIELD_MAIL_FROM") or username
    return SmtpMailer(host, port=port, username=username, password=password,
                      sender=sender, starttls=starttls, use_ssl=use_ssl,
                      timeout=float(os.environ.get("CYBERSHIELD_SMTP_TIMEOUT", "10")))


_current: Optional[object] = None


def get_mailer():
    global _current
    if _current is None:
        _current = mailer_from_env()
    return _current


def set_mailer(mailer):
    global _current
    _current = mailer


def delivery_channel() -> str:
    """How the configured mailer delivers: outbox (development), memory, or custom."""
    return getattr(get_mailer(), "channel", "custom")


def delivery_metadata() -> dict:
    """Only surface delivery details that change what the message means to the user.

    In development the outbox writes a local file instead of sending mail, so the UI
    must say so. Real delivery channels keep the existing response shape.
    """
    if delivery_channel() == "outbox":
        return {"delivery": "outbox"}
    return {}


def deliver(message: Message) -> bool:
    """Send a message. Never raises: a mail problem must not break the request."""
    try:
        get_mailer().send(message)
        return True
    except Exception:
        log.exception("could not send the '%s' email", message.kind)
        return False


# ---------- the messages ----------
def app_url() -> str:
    return os.environ.get("CYBERSHIELD_APP_URL", "http://127.0.0.1:3000").rstrip("/")


def link(path: str, token: str) -> str:
    # The token goes in the fragment, which is never sent to servers or in Referer headers.
    return f"{app_url()}{path}#token={token}"


def verification_message(to, name, token) -> Message:
    return Message(to, "Confirm your email address for CyberShield",
                   f"Hello {name or 'there'},\n\n"
                   "Confirm your email address to finish setting up your CyberShield account:\n\n"
                   f"{link('/verify-email', token)}\n\n"
                   "This link works once and expires in 24 hours. If you did not create an "
                   "account, you can ignore this email.\n", "verification")


def reset_message(to, name, token) -> Message:
    return Message(to, "Reset your CyberShield password",
                   f"Hello {name or 'there'},\n\n"
                   "Someone asked to reset the password for this account. To choose a new "
                   f"password, open:\n\n{link('/reset-password', token)}\n\n"
                   "This link works once and expires in 1 hour. If this was not you, ignore "
                   "this email: your password has not changed.\n", "password_reset")


def password_changed_message(to, name) -> Message:
    return Message(to, "Your CyberShield password was changed",
                   f"Hello {name or 'there'},\n\n"
                   "The password for your CyberShield account was just changed, and every "
                   "device was signed out. If this was not you, reset your password now and "
                   "contact your organisation's owner.\n", "password_changed")


def invitation_message(to, org_name, inviter, role, token, expires_on) -> Message:
    return Message(to, f"You are invited to join {org_name} on CyberShield",
                   f"{inviter} invited you to join {org_name} on CyberShield as {role}.\n\n"
                   "Create an account or sign in with this email address, verify it, and then "
                   f"accept the invitation:\n\n{link('/accept-invite', token)}\n\n"
                   f"This invitation works once and expires on {expires_on}.\n", "invitation")


def _why(reasons) -> str:
    return "\n".join(f"  - {one_line(r)}" for r in list(reasons)[:5]) or "  - high risk score"


def _footer(org_name) -> str:
    return (f"You receive this because you are an owner or admin of {org_name}. You can turn "
            "these emails off in the project's notification settings. Similar emails for "
            "this project are limited to one every 15 minutes.\n")


def approval_needed_message(to, name, org_name, project_name, project_id, source_ip,
                            risk, reasons) -> Message:
    return Message(
        to, f"[{project_name}] A block is waiting for your approval",
        f"Hello {name or 'there'},\n\n"
        f"CyberShield recommends blocking {source_ip} on {project_name} ({org_name}), risk "
        "score "
        f"{risk}/100, and is waiting for your decision. Until then the address is only rate "
        f"limited.\n\nWhy:\n{_why(reasons)}\n\n"
        f"Review it: {app_url()}/projects/{project_id}\n\n{_footer(org_name)}",
        "approval_needed")


def block_message(to, name, org_name, project_name, project_id, source_ip, risk, reasons,
                  simulated) -> Message:
    if simulated:
        subject = f"[{project_name}] {source_ip} would be blocked"
        what = (f"CyberShield would have blocked {source_ip} on {project_name} ({org_name}), "
                f"risk score {risk}/100. This project is in a simulation mode, so nothing was "
                "actually blocked.")
    else:
        subject = f"[{project_name}] {source_ip} was blocked"
        what = (f"CyberShield blocked {source_ip} on {project_name} ({org_name}), risk score "
                f"{risk}/100. The block ends automatically.")
    return Message(
        to, subject,
        f"Hello {name or 'there'},\n\n{what}\n\nWhy:\n{_why(reasons)}\n\n"
        f"Details: {app_url()}/projects/{project_id}\n\n{_footer(org_name)}",
        "block_notice")
