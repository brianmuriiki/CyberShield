"""Walks through the whole onboarding path against a running CyberShield:
sign up, organisation, project, API key, a simulated attack, the project's dashboard
data, and a check that a second account cannot see any of it.
Usage: python lab/onboard_demo.py      (never prints passwords or the API key)"""
import getpass
import os
import secrets
import sys
from itertools import groupby

import httpx

BASE = os.environ.get("BASE", "http://127.0.0.1:8010")
CSRF = {"X-Requested-With": "cybershield-dashboard"}
KEY_FILE = os.path.expanduser("~/.cybershield_key")


def check(response, expected, what):
    if response.status_code != expected:
        sys.exit(f"{what} failed: HTTP {response.status_code} {response.text[:300]}")
    return response.json()


def main():
    email = input("Your email: ").strip()
    password = getpass.getpass("Choose a password (12+ characters): ")
    client = httpx.Client(base_url=BASE, headers=CSRF, timeout=15)

    r = client.post("/auth/register", json={"email": email, "password": password, "name": "Demo"})
    if r.status_code == 409:
        print("1. Email already registered, logging in instead")
        check(client.post("/auth/login", json={"email": email, "password": password}),
              200, "login")
    else:
        check(r, 201, "registration")
        print("1. Registered and logged in")

    orgs = check(client.get("/orgs"), 200, "list organisations")["organisations"]
    if orgs:
        org = orgs[0]
        print(f"2. Using your organisation {org['id']} ({org['name']})")
    else:
        org = check(client.post("/orgs", json={"name": "My Company"}), 201,
                    "create organisation")["organisation"]
        print(f"2. Created organisation {org['id']}")

    projects = check(client.get(f"/orgs/{org['id']}/projects"), 200, "list projects")["projects"]
    project = next((p for p in projects if p["name"] == "Demo shop"), None)
    if project is None:
        project = check(client.post(f"/orgs/{org['id']}/projects", json={
            "name": "Demo shop", "environment": "staging",
            "description": "My first protected site"}), 201, "create project")["project"]
        print(f"3. Created project {project['id']} (staging)")
    else:
        print(f"3. Using your project {project['id']}")
    pid = project["id"]

    created = check(client.post(f"/projects/{pid}/api-keys", json={"system_id": "demo_shop"}),
                    201, "create API key")
    key = created["key"]
    fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key + "\n")
    os.chmod(KEY_FILE, 0o600)
    print(f"4. API key {created['key_prefix']}... saved to {KEY_FILE}")

    actions = []
    for _ in range(16):
        resp = httpx.post(BASE + "/analyze/login", headers={"X-API-Key": key}, timeout=15,
                          json={"system_id": "demo_shop", "source_ip": "198.51.100.150",
                                "username": "admin", "success": False})
        if resp.status_code != 200:
            sys.exit(f"attack step failed: HTTP {resp.status_code} {resp.text[:200]}")
        actions.append(resp.json()["action"])
    print("5. Simulated attack:", " -> ".join(f"{a} x{len(list(g))}" for a, g in groupby(actions)))

    summary = check(client.get(f"/projects/{pid}/summary"), 200, "project summary")
    print(f"6. Project summary: events={summary['events_total']} alerts={summary['alerts_total']} "
          f"by level={summary['alerts_by_level']} active restrictions={summary['active_restrictions']}")
    print(f"   top sources: {summary['top_sources']}")
    blocks = check(client.get(f"/projects/{pid}/blocks"), 200, "blocks")["active"]
    for b in blocks:
        print(f"   restriction: {b['source_ip']} {b['action']} until {b['expires_at'][:19]} "
              f"(simulated={b['simulated']})")
    orgs = check(client.get("/orgs"), 200, "list organisations")["organisations"]
    print(f"   your organisations: {[(o['name'], o['role'], o['projects']) for o in orgs]}")

    other = httpx.Client(base_url=BASE, headers=CSRF, timeout=15)
    other_email = f"second.{secrets.token_hex(4)}@example.com"
    check(other.post("/auth/register", json={"email": other_email,
                                             "password": secrets.token_urlsafe(18),
                                             "name": "Second"}), 201, "second registration")
    print("7. A second, unrelated account sees: project ->", other.get(f"/projects/{pid}").status_code,
          "| organisation ->", other.get(f"/orgs/{org['id']}").status_code,
          "| its own organisations ->", other.get("/orgs").json()["organisations"])
    print("   (expected: 404, 404 and an empty list)")


if __name__ == "__main__":
    main()
