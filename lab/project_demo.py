"""Shows a project's settings and integration status, and your login sessions.
Usage: python lab/project_demo.py   (log in with the account from lab/onboard_demo.py)
Never prints passwords or API keys."""
import getpass
import os
import sys

import httpx

BASE = os.environ.get("BASE", "http://127.0.0.1:8010")
CSRF = {"X-Requested-With": "cybershield-dashboard"}


def check(response, expected, what):
    if response.status_code != expected:
        sys.exit(f"{what} failed: HTTP {response.status_code} {response.text[:300]}")
    return response.json()


def main():
    email = input("Your email: ").strip()
    password = getpass.getpass("Your password: ")
    me = httpx.Client(base_url=BASE, headers=CSRF, timeout=15)
    check(me.post("/auth/login", json={"email": email, "password": password}), 200, "login")
    orgs = check(me.get("/orgs"), 200, "organisations")["organisations"]
    if not orgs:
        sys.exit("No organisation yet. Run lab/onboard_demo.py first.")
    projects = check(me.get(f"/orgs/{orgs[0]['id']}/projects"), 200, "projects")["projects"]
    if not projects:
        sys.exit("No project yet. Run lab/onboard_demo.py first.")
    project = projects[0]
    pid = project["id"]
    print(f"1. Project {project['name']} ({pid}, {project['environment']})")

    s = check(me.get(f"/projects/{pid}/settings"), 200, "settings")
    net = s["thresholds"]["network_model"]
    print(f"2. Protection mode: {s['protection']['mode']} | approvals required: "
          f"{s['approvals']['required']} | allowlist entries: {len(s['allowlist'])}")
    print(f"   Network model: rate-limit from {net['rate_limit_from']}, block from "
          f"{net['block_from']} (block precision target met: {net['block_precision_target_met']})")
    print(f"   Login rules: {s['thresholds']['login_rules']} | retention: {s['retention']}")

    i = check(me.get(f"/projects/{pid}/integrations"), 200, "integrations")
    print(f"3. Setup: {i['setup']}")
    for row in i["systems"]:
        print(f"   system {row['system_id']}: {row['status']} | last event {row['last_event_at']} | "
              f"events (24h) {row['events_24h']} | active keys {row['active_keys']}")
    if not i["systems"]:
        print("   (no systems yet)")

    other = httpx.Client(base_url=BASE, headers=CSRF, timeout=15)
    check(other.post("/auth/login", json={"email": email, "password": password}), 200, "second login")
    sessions = check(me.get("/auth/sessions"), 200, "sessions")["sessions"]
    print(f"4. You have {len(sessions)} active sessions:")
    for x in sessions:
        print(f"   id={x['id']} current={x['current']} ip={x['ip']} last seen {x['last_seen_at'][:19]}")
    ended = check(me.post("/auth/sessions/revoke-others"), 200, "sign out others")["ended"]
    print(f"5. Signed out {ended} other session(s) (expected at least 1). "
          f"The second login now gets: {other.get('/auth/me').status_code} (expected 401)")


if __name__ == "__main__":
    main()
