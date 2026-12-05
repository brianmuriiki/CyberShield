"""Minimal CyberShield client. Standard library only."""
import json
import sys
import time
import urllib.error
import urllib.request


class CyberShieldClient:
    def __init__(self, base_url: str, api_key: str, system_id: str, timeout: float = 2.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.system_id = system_id
        self.timeout = timeout
        self._last_warning = 0.0

    def _warn(self, message: str):
        """Fail-open must not be silent. Warn on stderr, at most once a minute."""
        now = time.time()
        if now - self._last_warning > 60:
            self._last_warning = now
            print(f"[cybershield-sdk] WARNING: {message}", file=sys.stderr)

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
        except urllib.error.HTTPError as err:
            if err.code in (401, 403):
                self._warn(f"CyberShield rejected the API key (HTTP {err.code}); "
                           "protection is OFF and requests are being allowed")
            elif err.code == 429:
                self._warn("CyberShield rate limit reached; requests are being allowed")
            return None
        except Exception:
            return None  # unreachable or timed out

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
