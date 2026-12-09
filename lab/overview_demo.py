"""Shows the three analysis levels for your account: project analysis, organisation
overview, and the account overview. Also creates a second project and a second
organisation so the roll-ups have something to add up.
Usage: python lab/overview_demo.py   (log in with the account from lab/onboard_demo.py)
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


def attack(key, ip, attempts):
    for _ in range(attempts):
        r = httpx.post(BASE + "/analyze/login", headers={"X-API-Key": key}, timeout=15,
                       json={"system_id": "web", "source_ip": ip, "username": "admin",
                             "success": False})
        if r.status_code != 200:
            sys.exit(f"attack step failed: HTTP {r.status_code} {r.text[:200]}")


def ensure_project(me, org_id, name):
    projects = check(me.get(f"/orgs/{org_id}/projects"), 200, "projects")["projects"]
    found = next((p for p in projects if p["name"] == name), None)
    if found:
        return found["id"]
    return check(me.post(f"/orgs/{org_id}/projects", json={"name": name}), 201,
                 "create project")["project"]["id"]


def new_key(me, pid):
    return check(me.post(f"/projects/{pid}/api-keys", json={"system_id": "web"}), 201,
                 "create key")["key"]


def main():
    email = input("Your email: ").strip()
    password = getpass.getpass("Your password: ")
    me = httpx.Client(base_url=BASE, headers=CSRF, timeout=15)
    check(me.post("/auth/login", json={"email": email, "password": password}), 200, "login")
    orgs = check(me.get("/orgs"), 200, "organisations")["organisations"]
    first = next((o for o in orgs if o["name"] == "My Company"), None)
    if first is None:
        sys.exit("Run lab/onboard_demo.py first.")
    docs = ensure_project(me, first["id"], "Docs site")
    second = next((o for o in orgs if o["name"] == "Side Project"), None)
    if second is None:
        second = check(me.post("/orgs", json={"name": "Side Project"}), 201,
                       "create organisation")["organisation"]
    blog = ensure_project(me, second["id"], "Blog")
    shop = next(p for p in check(me.get(f"/orgs/{first['id']}/projects"), 200,
                                 "projects")["projects"] if p["name"] == "Demo shop")["id"]
    print("1. Projects ready: Demo shop, Docs site (My Company); Blog (Side Project)")

    attack(new_key(me, shop), "198.51.100.240", 16)
    attack(new_key(me, docs), "198.51.100.240", 8)      # the same address hits a second project
    attack(new_key(me, blog), "198.51.100.241", 16)
    print("2. Simulated attacks sent (one address hit two projects of My Company)")

    a = check(me.get(f"/projects/{shop}/analysis?days=7"), 200, "analysis")
    print(f"3. Demo shop analysis: events={a['totals']['events']} alerts={a['totals']['alerts']} "
          f"by level={a['totals']['alerts_by_level']}")
    print("   timeline (last 3 days):", [(t['day'][5:], t['alerts']) for t in a['timeline'][-3:]])
    for src in a["top_sources"][:3]:
        print(f"   source {src['source_ip']}: {src['alerts']} alerts, max risk {src['max_risk']}, "
              f"hit {src['projects_hit']} of your projects")

    o = check(me.get(f"/orgs/{first['id']}/overview"), 200, "organisation overview")
    print(f"4. {o['organisation']['name']}: {o['totals']}")
    for c in o["projects"]:
        print(f"   {c['name']:<10} {c['status']:<10} 24h={c['alerts_24h']} 7d={c['alerts_7d']} "
              f"trend={c['trend']['direction']} restrictions={c['active_restrictions']}")
    for s in o["shared_attackers"]:
        print(f"   shared attacker {s['source_ip']}: "
              f"{[(p['name'], p['alerts']) for p in s['projects']]}")

    acct = check(me.get("/overview"), 200, "account overview")
    print(f"5. Account overview: {acct['totals']}")
    for org in acct["organisations"]:
        print(f"   {org['organisation']['name']:<14} role={org['role']:<6} "
              f"projects={org['totals']['projects']} alerts 24h={org['totals']['alerts_24h']} "
              f"shared attackers={len(org['shared_attackers'])}")
    print(f"   needs attention ({len(acct['attention'])}):")
    for item in acct["attention"][:6]:
        print(f"   [{item['severity']}] {item['org_name']} / {item['project_name']}: {item['message']}")


if __name__ == "__main__":
    main()
