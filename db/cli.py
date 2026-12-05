"""Usage:
  python -m db.cli create-tenant <tenant_id> "<name>"
  python -m db.cli create-key <tenant_id> <system_id>
  python -m db.cli list-keys <tenant_id>
  python -m db.cli revoke-key <tenant_id> <key_id>"""
import argparse
import sys

from db.base import session_scope
from db.keys import create_api_key, create_tenant, list_keys, revoke_key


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
    except ValueError as err:
        sys.exit(f"error: {err}")


if __name__ == "__main__":
    main()
