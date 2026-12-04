from sdk.cybershield_sdk import CyberShieldClient


def test_sdk_fails_open_when_cybershield_is_unreachable():
    # Port 1 has nothing listening, so the connection is refused immediately.
    client = CyberShieldClient("http://127.0.0.1:1", "any-key", "site", timeout=1.0)
    result = client.report_login("192.0.2.1", "alice", False)
    assert result["action"] == "allow"
    assert result["fail_open"] is True


def test_sdk_never_needs_a_password_argument():
    import inspect
    params = inspect.signature(CyberShieldClient.report_login).parameters
    assert "password" not in params
