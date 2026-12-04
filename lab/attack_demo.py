"""Simulates a password-guessing attack against the demo shop (localhost only)."""
import json
import sys
import urllib.error
import urllib.request

URL = "http://127.0.0.1:9000/login"
ATTEMPTS = int(sys.argv[1]) if len(sys.argv) > 1 else 16


def try_login(username, password):
    request = urllib.request.Request(
        URL,
        data=json.dumps({"username": username, "password": password}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


for i in range(1, ATTEMPTS + 1):
    status, data = try_login("alice", f"guess-{i}")
    shield = data.get("cybershield", {})
    print(f"attempt {i:2d}: login={data.get('login')} "
          f"risk={shield.get('risk_score')} action={shield.get('action')}")
