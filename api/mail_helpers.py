import logging

from core import mailer
from db import email_flows

log = logging.getLogger("cybershield.mail")


def send_verification_email(db, user) -> bool:
    """Best effort: a problem sending this email must never break the request."""
    try:
        token = email_flows.request_verification(db, user)
        if token is None:
            return False
        return mailer.deliver(mailer.verification_message(user.email, user.name, token))
    except Exception:
        log.exception("could not prepare a verification email")
        return False
