"""Team walkthrough: invite a teammate, accept, change their role, check the rules, remove
them, and read the organisation audit log.
Usage: python lab/team_demo.py   (log in with the account created by lab/onboard_demo.py)
Never prints passwords or invitation tokens."""
import getpass
import os
import secrets
import sys

import httpx

BASE = os.environ.get("BASE", "http://127.0.0.1:8010")
CSRF = {"X-Requested-With": "cybershield-dashboard"}


def check(response, expected, what):
    if response.status_code != expected:
        sys.exit(f"{what} failed: HTTP {response.status_code} {response.text[:300]}")
    return response.json()


def code(client, path):
    return client.get(path).status_code


def main():
    email = input("Your email: ").strip()
    password = getpass.getpass("Your password: ")
    owner = httpx.Client(base_url=BASE, headers=CSRF, timeout=15)
    check(owner.post("/auth/login", json={"email": email, "password": password}), 200, "login")
    orgs = check(owner.get("/orgs"), 200, "list organisations")["organisations"]
    org = next((o for o in orgs if o["role"] == "owner"), None)
    if org is None:
        sys.exit("You do not own an organisation yet. Run lab/onboard_demo.py first.")
    oid = org["id"]
    print(f"1. Working in {org['name']} ({oid})")

    mate_email = f"teammate.{secrets.token_hex(4)}@example.com"
    inv = check(owner.post(f"/orgs/{oid}/invitations",
                           json={"email": mate_email, "role": "analyst"}), 201, "invite")
    print(f"2. Invited {mate_email} as analyst (expires {inv['invitation']['expires_at'][:10]})")

    mate = httpx.Client(base_url=BASE, headers=CSRF, timeout=15)
    check(mate.post("/auth/register", json={"email": mate_email,
                                            "password": secrets.token_urlsafe(18),
                                            "name": "Teammate"}), 201, "register teammate")
    print("3. Before accepting, the teammate sees the organisation:",
          code(mate, f"/orgs/{oid}"), "(expected 404)")
    accepted = check(mate.post("/invitations/accept", json={"token": inv["token"]}), 200, "accept")
    print(f"4. Accepted as {accepted['role']}. Organisation page: {code(mate, f'/orgs/{oid}')} "
          f"(expected 200); member list: {code(mate, f'/orgs/{oid}/members')} (expected 403)")

    people = check(owner.get(f"/orgs/{oid}/members"), 200, "members")["members"]
    mate_id = next(m["user_id"] for m in people if m["email"] == mate_email)
    check(owner.patch(f"/orgs/{oid}/members/{mate_id}", json={"role": "admin"}), 200, "promote")
    print(f"5. Promoted to admin. Member list now: {code(mate, f'/orgs/{oid}/members')} (expected 200)")

    r = owner.post(f"/orgs/{oid}/leave")
    print(f"6. The only owner tries to leave: {r.status_code} (expected 409) - {r.json()['detail']}")

    check(owner.delete(f"/orgs/{oid}/members/{mate_id}"), 200, "remove teammate")
    print(f"7. Teammate removed. Their access now: {code(mate, f'/orgs/{oid}')} (expected 404)")

    audit = check(owner.get(f"/orgs/{oid}/audit?limit=8"), 200, "audit")
    print("8. Latest organisation audit entries:")
    for e in audit["entries"]:
        print(f"   {e['time'][:19]}  {(e['actor_email'] or e['actor']):<30} {e['event']}")


if __name__ == "__main__":
    main()
