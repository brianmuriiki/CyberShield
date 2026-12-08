"""Usage:
  python -m db.cli create-user <email> [--name "Full Name"]   (asks for the password)
  python -m db.cli create-org <owner_email> "<organisation name>"
  python -m db.cli create-project <org_id> "<project name>" [--env production|staging|development]
  python -m db.cli list-projects <org_id>
  python -m db.cli list-members <org_id>
  python -m db.cli create-key <project_id> <system_id>
  python -m db.cli list-keys <project_id>
  python -m db.cli revoke-key <project_id> <key_id>
  python -m db.cli set-password <email>                       (asks for the new password)
  python -m db.cli disable-user <email> | enable-user <email>"""
import argparse
import getpass
import sys

from db.accounts import (ENVIRONMENTS, create_organisation, create_project, list_members,
                         list_projects)
from db.base import session_scope
from db.keys import create_api_key, list_keys, revoke_key
from db.users import create_user, find_user, set_active, set_password


def read_password() -> str:
    first = getpass.getpass("Password: ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        raise ValueError("the two passwords do not match")
    return first


def main(argv=None, factory=None):
    parser = argparse.ArgumentParser(prog="python -m db.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create-user")
    p.add_argument("email")
    p.add_argument("--name", default="")
    p = sub.add_parser("create-org")
    p.add_argument("owner_email")
    p.add_argument("name")
    p = sub.add_parser("create-project")
    p.add_argument("org_id")
    p.add_argument("name")
    p.add_argument("--env", default="production", choices=ENVIRONMENTS)
    p = sub.add_parser("list-projects")
    p.add_argument("org_id")
    p = sub.add_parser("list-members")
    p.add_argument("org_id")
    p = sub.add_parser("create-key")
    p.add_argument("project_id")
    p.add_argument("system_id")
    p = sub.add_parser("list-keys")
    p.add_argument("project_id")
    p = sub.add_parser("revoke-key")
    p.add_argument("project_id")
    p.add_argument("key_id", type=int)
    for name in ("set-password", "disable-user", "enable-user"):
        p = sub.add_parser(name)
        p.add_argument("email")
    args = parser.parse_args(argv)

    try:
        with session_scope(factory) as session:
            if args.command == "create-user":
                user = create_user(session, args.email, read_password(), args.name, actor="cli")
                print(f"User created: {user.email}")
            elif args.command == "create-org":
                owner = find_user(session, args.owner_email)
                if owner is None:
                    raise ValueError("no such user")
                org = create_organisation(session, owner.id, args.name, actor="cli")
                print(f"Organisation created: {org.id} ({org.name})")
            elif args.command == "create-project":
                project = create_project(session, args.org_id, args.name, args.env, actor="cli")
                print(f"Project created: {project.id} ({project.name}, {project.environment})")
            elif args.command == "list-projects":
                projects = list_projects(session, args.org_id, include_archived=True)
                if not projects:
                    print("No projects.")
                for pr in projects:
                    state = "ARCHIVED" if pr.archived_at else "active"
                    print(f"id={pr.id} name={pr.name} env={pr.environment} {state}")
            elif args.command == "list-members":
                members = list_members(session, args.org_id)
                if not members:
                    print("No members.")
                for m in members:
                    print(f"{m['email']} role={m['role']}")
            elif args.command == "create-key":
                key, _row = create_api_key(session, args.project_id, args.system_id)
                print(f"API key created for project '{args.project_id}', system '{args.system_id}'.")
                print(f"KEY: {key}")
                print("Copy it now. It cannot be shown again; only its hash is stored.")
            elif args.command == "list-keys":
                keys = list_keys(session, args.project_id)
                if not keys:
                    print("No keys.")
                for k in keys:
                    state = "REVOKED" if k["revoked"] else "active"
                    print(f"id={k['id']} system={k['system_id']} prefix={k['key_prefix']}... "
                          f"{state} last_used={k['last_used_at']}")
            elif args.command == "revoke-key":
                done = revoke_key(session, args.project_id, args.key_id)
                print("Revoked." if done else "Nothing revoked (wrong id, project, or already revoked).")
            elif args.command == "set-password":
                set_password(session, args.email, read_password())
                print("Password changed. All of that user's sessions were ended.")
            elif args.command == "disable-user":
                set_active(session, args.email, False)
                print("User disabled. Their sessions were ended.")
            elif args.command == "enable-user":
                set_active(session, args.email, True)
                print("User enabled.")
    except ValueError as err:
        sys.exit(f"error: {err}")


if __name__ == "__main__":
    main()
