"""Walks your Demo shop project through the protection ladder (observe, simulate,
approve) with an attack at each rung, then shows the notification emails that were
saved in the development outbox. Leaves the project in Simulate mode.
Usage: python lab/ladder_demo.py   (log in with the account from lab/onboard_demo.py)
Never prints passwords, API keys or email links."""
import getpass
import os
import secrets
import sys
from itertools import groupby
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.mailer import ConsoleMailer  # noqa: E402

BASE = os.environ.get("BASE", "http://127.0.0.1:8010")
CSRF = {"X-Requested-With": "cybershield-dashboard"}
OUTBOX = ConsoleMailer().directory


def check(response, expected, what):
    if response.status_code != expected:
        sys.exit(f"{what} failed: HTTP {response.status_code} {response.text[:300]}")
    return response.json()


def attack(key):
    ip = f"203.0.113.{secrets.randbelow(200) + 20}"
    results = []
    for _ in range(16):
        r = httpx.post(BASE + "/analyze/login", headers={"X-API-Key": key}, timeout=15,
                       json={"system_id": "web", "source_ip": ip, "username": "admin",
                             "success": False})
        if r.status_code != 200:
            sys.exit(f"attack step failed: HTTP {r.status_code} {r.text[:200]}")
        results.append(r.json())
    actions = " -> ".join(f"{a} x{len(list(g))}" for a, g in
                          groupby(x["action"] for x in results))
    return ip, actions, results[-1]["enforcement"]["state"]


def outbox_files():
    return set(OUTBOX.glob("*.txt")) if OUTBOX.exists() else set()


def main():
    email = input("Your email: ").strip()
    password = getpass.getpass("Your password: ")
    me = httpx.Client(base_url=BASE, headers=CSRF, timeout=15)
    check(me.post("/auth/login", json={"email": email, "password": password}), 200, "login")
    orgs = check(me.get("/orgs"), 200, "organisations")["organisations"]
    org = next((o for o in orgs if o["name"] == "My Company"), None)
    if org is None:
        sys.exit("Run lab/onboard_demo.py first.")
    project = next((p for p in check(me.get(f"/orgs/{org['id']}/projects"), 200,
                                     "projects")["projects"] if p["name"] == "Demo shop"), None)
    if project is None:
        sys.exit("No 'Demo shop' project. Run lab/onboard_demo.py first.")
    pid = project["id"]
    key = check(me.post(f"/projects/{pid}/api-keys", json={"system_id": "web"}), 201,
                "create key")["key"]
    before = outbox_files()

    state = check(me.get(f"/projects/{pid}/protection"), 200, "protection")
    print(f"1. Project {project['name']}: mode={state['mode']} | enforcement available: "
          f"{state['enforcement_available']} | ladder: {[m['id'] for m in state['modes']]}")
    print(f"   readiness: {state['readiness']}")
    enforce = me.put(f"/projects/{pid}/protection", json={"mode": "enforce"})
    print(f"   asking for 'enforce': {enforce.status_code} (expected 409) - {enforce.json()['detail']}")

    check(me.put(f"/projects/{pid}/protection", json={"mode": "observe"}), 200, "observe")
    ip, actions, last = attack(key)
    blocks = check(me.get(f"/projects/{pid}/blocks"), 200, "blocks")["active"]
    alerts = check(me.get(f"/projects/{pid}/alerts?source_ip={ip}"), 200, "alerts")
    print(f"2. OBSERVE  {ip}: {actions} | last state: {last} | restrictions: {len(blocks)} "
          f"(expected 0) | alerts: {[(a['state'], a['recommended_action'], a['applied_action']) for a in alerts['alerts']]}")

    check(me.put(f"/projects/{pid}/protection", json={"mode": "simulate"}), 200, "simulate")
    ip, actions, last = attack(key)
    blocks = [b for b in check(me.get(f"/projects/{pid}/blocks"), 200, "blocks")["active"]
              if b["source_ip"] == ip]
    print(f"3. SIMULATE {ip}: {actions} | last state: {last} | restriction: "
          f"{[(b['action'], b['simulated']) for b in blocks]}")

    check(me.put(f"/projects/{pid}/protection", json={"mode": "approve"}), 200, "approve")
    ip, actions, last = attack(key)
    pending = check(me.get(f"/projects/{pid}/approvals"), 200, "approvals")["pending"]
    print(f"4. APPROVE  {ip}: {actions} | last state: {last} | pending approvals for it: "
          f"{[p['source_ip'] for p in pending if p['source_ip'] == ip]}")

    done = check(me.put(f"/projects/{pid}/protection", json={"mode": "simulate"}), 200, "reset")
    still = check(me.get(f"/projects/{pid}/approvals"), 200, "approvals")["pending"]
    print(f"5. Back to {done['mode']}. Pending approvals after leaving Approve: {len(still)} (expected 0)")

    audit = check(me.get(f"/orgs/{org['id']}/audit?limit=6"), 200, "audit")["entries"]
    print("6. Organisation audit (newest first):")
    for e in audit:
        extra = e["details"] if e["event"] == "protection_mode_changed" else ""
        print(f"   {e['time'][:19]}  {(e['actor_email'] or e['actor']):<30} {e['event']} {extra}")

    new = sorted(outbox_files() - before)
    mails = []
    for path in new:
        text = path.read_text()
        if f"To: {email}\n" in text and ("-block_notice" in path.name or "-approval_needed" in path.name):
            subject = next((line[9:] for line in text.splitlines() if line.startswith("Subject: ")), "")
            mails.append(f"{path.name.split('-', 3)[-1][:-4]}: {subject}")
    print(f"7. Notification emails saved for you during this run: {len(mails)}")
    for line in mails:
        print("   ", line)
    if not mails:
        print("   (none: one email per kind per project every 15 minutes, so a second run "
              "within 15 minutes sends none. Observe mode sends none either.)")


if __name__ == "__main__":
    main()
