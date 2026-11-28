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

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.config import Settings, load_settings
from app.db import Database
from app.db_roles import RoleConfigError, provision_app_role
from app.models import Environment, Project, ProjectMember, ProjectRole, User
from app.security.crypto import SecretBox
from app.security.passwords import PasswordPolicyError
from app.services import auth as auth_service
from app.services import environments as environment_service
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


DEMO_PROJECT = "Demo: Target Lab assessment"
DEMO_ENVIRONMENTS = [
    ("Target lab (vulnerable)", "http://target-lab:8000/vuln"),
    ("Target lab (fixed)", "http://target-lab:8000/fixed"),
]
DEMO_IDENTITIES = [("Alice", "user", "alice"), ("Bob", "user", "bob"), ("Carol", "admin", "carol")]


def seed_demo_environments(db: DbSession, settings: Settings) -> None:
    """Idempotent: registers the bundled target lab (vulnerable + fixed) in the demo project
    as the default scan target, plus lab identities when TARGET_LAB_PASSWORD is available."""
    owner = auth_service.find_user_by_email(db, DEMO_USERS[0][0])
    project = db.scalar(select(Project).where(Project.name == DEMO_PROJECT, Project.is_demo))
    if owner is None or project is None:
        return
    lab_password = os.environ.get("TARGET_LAB_PASSWORD", "")
    box = SecretBox(settings.secret_key.get_secret_value())
    for label, url in DEMO_ENVIRONMENTS:
        env = db.scalar(
            select(Environment).where(
                Environment.project_id == project.id, Environment.base_url == url
            )
        )
        if env is None:
            try:
                env = environment_service.register(
                    db,
                    actor=owner,
                    project=project,
                    label=label,
                    base_url=url,
                    allowlist=settings.target_host_allowlist,
                    is_demo=True,
                    login_path="/auth/login",
                )
            except environment_service.InvalidTargetError:
                print(f"Skipped {label}: target-lab is not on APISHIELD_TARGET_HOST_ALLOWLIST.")
                continue
            print(f"Registered demo environment: {label} ({url})")
        if not lab_password:
            continue
        for id_label, role, username in DEMO_IDENTITIES:
            try:
                environment_service.create_identity(
                    db,
                    actor=owner,
                    env=env,
                    box=box,
                    label=id_label,
                    role_label=role,
                    username=username,
                    secret=lab_password,
                )
            except environment_service.DuplicateError:
                continue
    if not lab_password:
        print("TARGET_LAB_PASSWORD not set: demo test identities were not created.")


def seed_demo_cmd(db: DbSession, settings: Settings) -> int:
    if auth_service.find_user_by_email(db, DEMO_USERS[0][0]) is not None:
        print("Demo accounts already present (passwords were shown at first seed).")
        seed_demo_environments(db, settings)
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
        name=DEMO_PROJECT,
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
    seed_demo_environments(db, settings)
    return 0


def provision_app_role_cmd(database: Database) -> int:
    role = os.environ.get("APISHIELD_APP_DB_USER", "apishield_app")
    password = os.environ.get("APISHIELD_APP_DB_PASSWORD", "")
    try:
        provision_app_role(database.engine, role, password)
    except RoleConfigError as exc:
        print(f"Could not provision runtime role: {exc}", file=sys.stderr)
        return 1
    print(f"Runtime database role '{role}' provisioned (least privilege).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    cu = sub.add_parser("create-user", help="create an account (password prompted)")
    cu.add_argument("--email", required=True)
    cu.add_argument("--name", required=True)
    sub.add_parser("seed-demo", help="create synthetic demo accounts and projects")
    sub.add_parser(
        "provision-app-role",
        help="create/update the least-privilege runtime DB role (run as the DB owner)",
    )
    args = parser.parse_args(argv)

    settings = load_settings()
    database = Database(settings)
    try:
        with database.session_factory() as db:
            if args.command == "create-user":
                return create_user_cmd(db, args.email, args.name)
            if args.command == "provision-app-role":
                return provision_app_role_cmd(database)
            return seed_demo_cmd(db, settings)
    finally:
        database.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
