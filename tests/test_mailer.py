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
