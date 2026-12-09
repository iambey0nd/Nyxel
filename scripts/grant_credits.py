#!/usr/bin/env python3
"""
Adds (or removes) scan credits for a customer's workspace: support
goodwill, a manual invoice, or correcting a mistake. Every change is a
ledger line, so it shows up in the customer's Billing history.

Usage (from the repo root):
  .venv/bin/python scripts/grant_credits.py customer@example.com 10 --note "Invoice #123"
  .venv/bin/python scripts/grant_credits.py customer@example.com -2 --note "Duplicate grant"
  .venv/bin/python scripts/grant_credits.py customer@example.com --show

The email can be any member of the workspace. Uses DBAS_DATABASE_URL, like
the server.
"""
import argparse
import os
import sys

ENGINE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "DBAS_Engine")
sys.path.insert(0, ENGINE_DIR)
os.chdir(ENGINE_DIR)

from dotenv import load_dotenv  # noqa: E402

load_dotenv()

from core import billing  # noqa: E402
from core.auth.db import SessionLocal  # noqa: E402
from core.auth.models import User  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("email", help="Email of any member of the workspace")
    parser.add_argument("credits", nargs="?", type=int, help="Credits to add (negative to remove)")
    parser.add_argument("--note", default="Manual adjustment", help="Shown in the customer's billing history")
    parser.add_argument("--show", action="store_true", help="Only print the current balance")
    args = parser.parse_args()

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == args.email.lower()).first()
        if not user or not user.workspace_id:
            print(f"No account found for {args.email}.")
            return 1
        ws_name = user.workspace.name if user.workspace else user.workspace_id
        current = billing.balance(db, user.workspace_id)
        if args.show or args.credits is None:
            print(f"{ws_name}: {current} credit(s)")
            return 0
        if args.credits == 0:
            print("Nothing to do: credits is 0.")
            return 1
        if current + args.credits < 0:
            print(f"Refusing: {ws_name} has {current} credit(s); removing {-args.credits} would go negative.")
            return 1
        billing.add_credits(db, user.workspace_id, args.credits, "manual", note=args.note[:200])
        db.commit()
        print(f"{ws_name}: {current} -> {billing.balance(db, user.workspace_id)} credit(s)")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
