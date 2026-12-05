import io
import urllib.error
import urllib.request

from sdk.cybershield_sdk import CyberShieldClient


def test_rejected_key_warns_loudly_once_and_fails_open(monkeypatch, capsys):
    def reject(*args, **kwargs):
        raise urllib.error.HTTPError("http://x", 401, "Unauthorized", {}, io.BytesIO(b"{}"))

    monkeypatch.setattr(urllib.request, "urlopen", reject)
    client = CyberShieldClient("http://x", "bad-key", "site")
    first = client.report_login("192.0.2.1", "alice", False)
    assert first["fail_open"] is True
    assert "rejected the API key" in capsys.readouterr().err
    client.report_login("192.0.2.1", "alice", False)
    assert capsys.readouterr().err == ""      # throttled: not repeated on every call
