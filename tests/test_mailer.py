import stat

from core import mailer
from core.mailer import ConsoleMailer, MemoryMailer, Message, deliver, set_mailer


def test_console_mailer_writes_a_private_file(tmp_path):
    ConsoleMailer(tmp_path / "outbox").send(
        Message("ann@acme.example", "Hello", "Body text", "verification"))
    files = list((tmp_path / "outbox").glob("*-verification.txt"))
    assert len(files) == 1
    assert stat.S_IMODE(files[0].stat().st_mode) == 0o600
    text = files[0].read_text()
    assert "To: ann@acme.example" in text and "Subject: Hello" in text and "Body text" in text


def test_deliver_reports_failure_instead_of_raising():
    memory = MemoryMailer()
    set_mailer(memory)
    assert deliver(Message("a@b.example", "s", "b", "k")) is True and len(memory.sent) == 1
    memory.fail = True
    assert deliver(Message("a@b.example", "s", "b", "k")) is False
    assert len(memory.sent) == 1


def test_links_use_the_fragment_and_the_configured_app_url(monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_APP_URL", "https://app.example.com/")
    cases = [
        (mailer.verification_message("a@b.example", "Ann", "ver_abc"), "/verify-email"),
        (mailer.reset_message("a@b.example", "Ann", "rst_abc"), "/reset-password"),
        (mailer.invitation_message("a@b.example", "Acme", "Olive", "analyst", "inv_abc",
                                   "2026-12-18"), "/accept-invite"),
    ]
    for message, path in cases:
        assert f"https://app.example.com{path}#token=" in message.body
        assert "?token=" not in message.body


def test_header_injection_is_stripped():
    message = Message("ann@acme.example\nBcc: evil@x.example", "Hi\r\nBcc: evil@x.example",
                      "body", "k")
    assert "\n" not in message.to and "\r" not in message.subject


def test_smtp_mailer_connects_and_sends_message(monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            calls.append(("connect", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *args):
            calls.append(("quit",))

        def ehlo(self):
            calls.append(("ehlo",))

        def starttls(self):
            calls.append(("starttls",))

        def login(self, user, password):
            calls.append(("login", user, password))

        def send_message(self, message):
            calls.append(("send", message["From"], message["To"], message["Subject"],
                          message.get_content()))

    monkeypatch.setattr(mailer.smtplib, "SMTP", FakeSMTP)
    smtp = mailer.SmtpMailer("smtp.example", 587, username="u", password="p",
                             sender="from@example.com", starttls=True)
    smtp.send(Message("to@example.com", "Subject", "Body text", "verification"))
    assert calls[0] == ("connect", "smtp.example", 587, 10.0)
    assert ("starttls",) in calls and ("login", "u", "p") in calls
    assert calls[-2] == ("send", "from@example.com", "to@example.com", "Subject",
                         "Body text\n")
    assert calls[-1] == ("quit",)


def test_smtp_from_env_and_delivery_metadata(monkeypatch, tmp_path):
    monkeypatch.delenv("CYBERSHIELD_SMTP_HOST", raising=False)
    assert isinstance(mailer.mailer_from_env(), ConsoleMailer)
    set_mailer(ConsoleMailer(tmp_path / "outbox"))
    assert mailer.delivery_metadata() == {"delivery": "outbox"}

    monkeypatch.setenv("CYBERSHIELD_SMTP_HOST", "smtp.example")
    monkeypatch.setenv("CYBERSHIELD_SMTP_PORT", "465")
    monkeypatch.setenv("CYBERSHIELD_SMTP_SSL", "1")
    monkeypatch.setenv("CYBERSHIELD_SMTP_USERNAME", "mailer")
    monkeypatch.setenv("CYBERSHIELD_SMTP_PASSWORD", "secret")
    monkeypatch.setenv("CYBERSHIELD_MAIL_FROM", "noreply@example.com")
    smtp = mailer.mailer_from_env()
    assert isinstance(smtp, mailer.SmtpMailer)
    assert (smtp.host, smtp.port, smtp.use_ssl, smtp.starttls, smtp.sender) == (
        "smtp.example", 465, True, False, "noreply@example.com")
    set_mailer(smtp)
    assert mailer.delivery_channel() == "smtp"
    assert mailer.delivery_metadata() == {}
