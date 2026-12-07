"""Usage:
  python -m db.cli create-tenant <tenant_id> "<name>"
  python -m db.cli create-key <tenant_id> <system_id>
  python -m db.cli list-keys <tenant_id>
  python -m db.cli revoke-key <tenant_id> <key_id>
  python -m db.cli create-user <tenant_id> <email> <role>   (asks for the password)
  python -m db.cli list-users <tenant_id>
  python -m db.cli set-password <email>                     (asks for the new password)
  python -m db.cli disable-user <email>
  python -m db.cli enable-user <email>"""
import argparse
import getpass
import sys

from db.base import session_scope
from db.keys import create_api_key, create_tenant, list_keys, revoke_key
from db.users import ROLES, create_user, list_users, set_active, set_password


def read_password() -> str:
    first = getpass.getpass("Password: ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        raise ValueError("the two passwords do not match")
    return first


def main(argv=None, factory=None):
    parser = argparse.ArgumentParser(prog="python -m db.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create-tenant")
    p.add_argument("tenant_id")
    p.add_argument("name")
    p = sub.add_parser("create-key")
    p.add_argument("tenant_id")
    p.add_argument("system_id")
    p = sub.add_parser("list-keys")
    p.add_argument("tenant_id")
    p = sub.add_parser("revoke-key")
    p.add_argument("tenant_id")
    p.add_argument("key_id", type=int)
    p = sub.add_parser("create-user")
    p.add_argument("tenant_id")
    p.add_argument("email")
    p.add_argument("role", choices=ROLES)
    p = sub.add_parser("list-users")
    p.add_argument("tenant_id")
    p = sub.add_parser("set-password")
    p.add_argument("email")
    p = sub.add_parser("disable-user")
    p.add_argument("email")
    p = sub.add_parser("enable-user")
    p.add_argument("email")
    args = parser.parse_args(argv)

    try:
        with session_scope(factory) as session:
            if args.command == "create-tenant":
                create_tenant(session, args.tenant_id, args.name)
                print(f"Tenant '{args.tenant_id}' created.")
            elif args.command == "create-key":
                key, row = create_api_key(session, args.tenant_id, args.system_id)
                print(f"API key created for tenant '{args.tenant_id}', system '{args.system_id}'.")
                print(f"KEY: {key}")
                print("Copy it now. It cannot be shown again; only its hash is stored.")
            elif args.command == "list-keys":
                keys = list_keys(session, args.tenant_id)
                if not keys:
                    print("No keys.")
                for k in keys:
                    state = "REVOKED" if k["revoked"] else "active"
                    print(f"id={k['id']} system={k['system_id']} prefix={k['key_prefix']}... "
                          f"{state} last_used={k['last_used_at']}")
            elif args.command == "revoke-key":
                done = revoke_key(session, args.tenant_id, args.key_id)
                print("Revoked." if done else "Nothing revoked (wrong id, tenant, or already revoked).")
            elif args.command == "create-user":
                password = read_password()
                user = create_user(session, args.tenant_id, args.email, password, args.role)
                print(f"User {user.email} created with role {user.role}.")
            elif args.command == "list-users":
                users = list_users(session, args.tenant_id)
                if not users:
                    print("No users.")
                for u in users:
                    state = "active" if u["is_active"] else "DISABLED"
                    print(f"id={u['id']} email={u['email']} role={u['role']} {state}")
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
