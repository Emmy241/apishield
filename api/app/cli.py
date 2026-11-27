"""Operator CLI. There is no self-service signup; accounts are created here.

    python -m app.cli create-user --email you@example.local --name "Your Name"
    python -m app.cli seed-demo

Passwords are read interactively (or from APISHIELD_NEW_USER_PASSWORD for automation) and
are never accepted as command-line arguments, which would leak into shell history and
process listings. Demo passwords are random and printed once.
"""

from __future__ import annotations

import argparse
import getpass
import os
import secrets
import sys

from sqlalchemy.orm import Session as DbSession

from app.config import load_settings
from app.db import Database
from app.models import ProjectMember, ProjectRole, User
from app.security.passwords import PasswordPolicyError
from app.services import auth as auth_service
from app.services import projects as project_service

DEMO_USERS = [
    ("owner@demo.apishield.local", "Demo Owner"),
    ("analyst@demo.apishield.local", "Demo Analyst"),
    ("viewer@demo.apishield.local", "Demo Viewer"),
    ("outsider@demo.apishield.local", "Demo Outsider"),
]


def _read_password() -> str:
    from_env = os.environ.get("APISHIELD_NEW_USER_PASSWORD")
    if from_env:
        return from_env
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise SystemExit("Passwords do not match.")
    return first


def create_user_cmd(db: DbSession, email: str, name: str) -> int:
    try:
        user = auth_service.create_user(
            db, email=email, display_name=name, password=_read_password()
        )
    except (PasswordPolicyError, ValueError) as exc:
        print(f"Could not create user: {exc}", file=sys.stderr)
        return 1
    print(f"Created user {user.email} ({user.id})")
    return 0


def seed_demo_cmd(db: DbSession) -> int:
    if auth_service.find_user_by_email(db, DEMO_USERS[0][0]) is not None:
        print("Demo data already present; nothing changed. (Passwords were shown at first seed.)")
        return 0

    created: dict[str, User] = {}
    print("DEMO ACCOUNTS (synthetic; shown once - store them in your password manager):")
    for email, name in DEMO_USERS:
        password = secrets.token_urlsafe(15)
        created[email] = auth_service.create_user(
            db, email=email, display_name=name, password=password
        )
        print(f"  {email:34} {password}")

    owner = created[DEMO_USERS[0][0]]
    project = project_service.create(
        db,
        owner=owner,
        name="Demo: Target Lab assessment",
        description="Synthetic demo project for the bundled target lab.",
        is_demo=True,
    )
    db.add_all(
        [
            ProjectMember(
                project_id=project.id,
                user_id=created[DEMO_USERS[1][0]].id,
                role=ProjectRole.ANALYST,
            ),
            ProjectMember(
                project_id=project.id, user_id=created[DEMO_USERS[2][0]].id, role=ProjectRole.VIEWER
            ),
        ]
    )
    db.commit()
    project_service.create(
        db,
        owner=created[DEMO_USERS[3][0]],
        name="Demo: Outsider's private project",
        description="Exists to demonstrate project isolation; other demo users cannot see it.",
        is_demo=True,
    )
    print("Created demo projects. The outsider account cannot see the owner's project.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    cu = sub.add_parser("create-user", help="create an account (password prompted)")
    cu.add_argument("--email", required=True)
    cu.add_argument("--name", required=True)
    sub.add_parser("seed-demo", help="create synthetic demo accounts and projects")
    args = parser.parse_args(argv)

    database = Database(load_settings())
    try:
        with database.session_factory() as db:
            if args.command == "create-user":
                return create_user_cmd(db, args.email, args.name)
            return seed_demo_cmd(db)
    finally:
        database.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
