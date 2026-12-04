"""Minimal CyberShield client. Standard library only."""
import json
import urllib.request


class CyberShieldClient:
    def __init__(self, base_url: str, api_key: str, system_id: str, timeout: float = 2.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.system_id = system_id
        self.timeout = timeout

    def _post(self, path: str, body: dict):
        request = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "X-API-Key": self.api_key},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read())
        except Exception:
            return None  # unreachable, timeout, bad key, rate limited...

    def report_login(self, source_ip: str, username: str, success: bool) -> dict:
        """Report a login attempt. Never send passwords.
        Fails open: if CyberShield cannot be reached, returns action 'allow'."""
        result = self._post("/analyze/login", {
            "system_id": self.system_id,
            "source_ip": source_ip,
            "username": username,
            "success": success,
        })
        if result is None:
            return {"action": "allow", "risk_score": 0, "simulated": True, "fail_open": True}
        return result
