"""A fake shop used to demo CyberShield. DEMO ONLY: never hard-code passwords."""
import hmac
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from sdk.cybershield_sdk import CyberShieldClient

app = FastAPI(title="Demo Shop")
shield = CyberShieldClient(os.environ.get("CYBERSHIELD_URL", "http://127.0.0.1:8000"),
                           os.environ.get("CYBERSHIELD_API_KEY", ""), "demo_shop")
USERS = {"alice": "correct-horse-battery"}


class Login(BaseModel):
    username: str
    password: str


@app.post("/login")
def login(body: Login, request: Request):
    ip = request.client.host
    stored = USERS.get(body.username)
    ok = stored is not None and hmac.compare_digest(stored.encode(), body.password.encode())

    # Only the username and the result go to CyberShield. Never the password.
    decision = shield.report_login(ip, body.username, ok)
    action = decision.get("action")
    simulated = decision.get("simulated", True)
    print(f"[CyberShield] risk={decision.get('risk_score')} action={action} simulated={simulated}")

    if action == "temp_block" and not simulated:
        return JSONResponse({"login": "blocked"}, status_code=429)

    return {
        "login": "ok" if ok else "failed",
        "cybershield": {
            "risk_score": decision.get("risk_score"),
            "action": action,
            "simulated": simulated,
        },
    }
