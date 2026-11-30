"""Operator CLI. There is no self-service signup and no API route that creates workspaces.

    python -m app.cli create-user --email you@example.local --name "Your Name"
    python -m app.cli create-workspace --name "Acme" --slug acme --owner-email you@example.local
        [--timezone Europe/London]
    python -m app.cli seed-demo
    python -m app.cli provision-app-role     # run as the database owner (compose `migrate`)

Passwords are read interactively (or from CONTROLROOM_NEW_USER_PASSWORD for automation) and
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

from app.config import load_settings
from app.db import Database
from app.db_roles import RoleConfigError, provision_app_role
from app.evidence.store import EvidenceStore, LocalFsEvidenceStore
from app.models import User, Workspace, WorkspaceRole
from app.security.passwords import PasswordPolicyError
from app.seed.assessments import seed_assessments
from app.seed.evidence import seed_evidence
from app.seed.findings import seed_findings
from app.seed.register import seed_register
from app.seed.remediation import seed_remediation
from app.services import auth as auth_service
from app.services import workspaces as workspace_service

# Synthetic demo organisation (docs/limitations.md: all demo data is labelled).
DEMO_USERS = [
    ("alice@demo.controlroom.local", "Alice (Northwind owner)"),
    ("lee@demo.controlroom.local", "Lee (Northwind owner)"),
    ("dana@demo.controlroom.local", "Dana (Northwind assessor)"),
    ("sam@demo.controlroom.local", "Sam (Northwind contributor)"),
    ("erin@demo.controlroom.local", "Erin (Northwind viewer, Contoso owner)"),
]
DEMO_WORKSPACES = [
    (
        "Northwind Payments (demo)",
        "northwind",
        "Europe/London",
        "alice@demo.controlroom.local",
        [
            ("lee@demo.controlroom.local", WorkspaceRole.OWNER),
            ("dana@demo.controlroom.local", WorkspaceRole.ASSESSOR),
            ("sam@demo.controlroom.local", WorkspaceRole.CONTRIBUTOR),
            ("erin@demo.controlroom.local", WorkspaceRole.VIEWER),
        ],
    ),
    ("Contoso Health (demo)", "contoso", "UTC", "erin@demo.controlroom.local", []),
]


def _read_password() -> str:
    from_env = os.environ.get("CONTROLROOM_NEW_USER_PASSWORD")
    if from_env:
        return from_env
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise SystemExit("Passwords do not match.")
    return first


def register_user_cmd(db: DbSession, email: str, name: str) -> int:
    try:
        user = auth_service.register_user(
            db, email=email, display_name=name, password=_read_password()
        )
    except (PasswordPolicyError, ValueError) as exc:
        print(f"Could not create user: {exc}", file=sys.stderr)
        return 1
    print(f"Created user {user.email} ({user.id})")
    return 0


def register_workspace_cmd(
    db: DbSession, name: str, slug: str, owner_email: str, timezone: str = "UTC"
) -> int:
    owner = auth_service.find_user_by_email(db, owner_email)
    if owner is None or not owner.is_active:
        print("Could not create workspace: no active user with that email", file=sys.stderr)
        return 1
    try:
        workspace = workspace_service.create(
            db, name=name, slug=slug, owner=owner, timezone=timezone
        )
    except workspace_service.InvalidWorkspaceError as exc:
        print(f"Could not create workspace: {exc}", file=sys.stderr)
        return 1
    print(f"Created workspace {workspace.slug} ({workspace.id}) with owner {owner.email}")
    return 0


def seed_demo_cmd(db: DbSession, store: EvidenceStore) -> int:
    """Idempotent. Creates synthetic users (passwords printed once) and two workspaces."""
    created: dict[str, User] = {}
    new_accounts: list[tuple[str, str]] = []
    for email, name in DEMO_USERS:
        user = auth_service.find_user_by_email(db, email)
        if user is None:
            password = secrets.token_urlsafe(15)
            user = auth_service.register_user(db, email=email, display_name=name, password=password)
            new_accounts.append((email, password))
        created[email] = user

    if new_accounts:
        print("DEMO ACCOUNTS (synthetic; shown once - store them in your password manager):")
        for email, password in new_accounts:
            print(f"  {email:32} {password}")
    else:
        print("Demo accounts already present (passwords were shown at first seed).")

    for name, slug, timezone, owner_email, members in DEMO_WORKSPACES:
        workspace = db.scalar(select(Workspace).where(Workspace.slug == slug))
        if workspace is None:
            workspace = workspace_service.create(
                db,
                name=name,
                slug=slug,
                owner=created[owner_email],
                is_demo=True,
                timezone=timezone,
            )
            print(f"Created demo workspace {slug}")
        for email, role in members:
            try:  # through the service, so demo memberships are audited like real ones
                workspace_service.add_member(
                    db, actor=created[owner_email], workspace=workspace, email=email, role=role
                )
            except workspace_service.MemberExistsError:
                continue
    northwind = db.scalar(select(Workspace).where(Workspace.slug == "northwind"))
    if northwind is not None and seed_register(
        db,
        northwind,
        created["alice@demo.controlroom.local"],
        staff={
            "risk": created["lee@demo.controlroom.local"],
            "control": created["sam@demo.controlroom.local"],
        },
    ):
        print("Seeded the Northwind register: 6 assets, 5 risks, 6 controls (synthetic).")
    if northwind is not None and seed_evidence(
        db,
        northwind,
        store,
        owner=created["sam@demo.controlroom.local"],
        restricted_owner=created["dana@demo.controlroom.local"],
    ):
        print("Seeded Northwind evidence: current, due soon, expired and restricted (synthetic).")
    if northwind is not None and seed_assessments(
        db, northwind, store, assessor=created["dana@demo.controlroom.local"]
    ):
        print("Seeded Northwind assessments: one control in every effectiveness state.")
    if northwind is not None and seed_remediation(
        db,
        northwind,
        store,
        owner=created["sam@demo.controlroom.local"],
        validator=created["dana@demo.controlroom.local"],
        approver=created["alice@demo.controlroom.local"],
    ):
        print("Seeded Northwind remediation and risk acceptances (open, overdue, expired).")
    if northwind is not None and seed_findings(
        db, northwind, store, actor=created["sam@demo.controlroom.local"]
    ):
        print("Imported the bundled APIShield report into Northwind (synthetic findings).")
    print("Only Erin belongs to both workspaces, with a different role in each.")
    return 0


def provision_app_role_cmd(database: Database) -> int:
    role = os.environ.get("CONTROLROOM_APP_DB_USER", "controlroom_app")
    password = os.environ.get("CONTROLROOM_APP_DB_PASSWORD", "")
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
    ct = sub.add_parser("create-workspace", help="create a workspace with its first owner")
    ct.add_argument("--name", required=True)
    ct.add_argument("--slug", required=True)
    ct.add_argument("--owner-email", required=True)
    ct.add_argument("--timezone", default="UTC", help="IANA name, e.g. Europe/London")
    sub.add_parser("seed-demo", help="create synthetic demo accounts and workspaces")
    sub.add_parser(
        "provision-app-role",
        help="create/update the least-privilege runtime DB role (run as the DB owner)",
    )
    args = parser.parse_args(argv)

    settings = load_settings()
    database = Database(settings)
    try:
        if args.command == "provision-app-role":
            return provision_app_role_cmd(database)
        with database.session_factory() as db:
            if args.command == "create-user":
                return register_user_cmd(db, args.email, args.name)
            if args.command == "create-workspace":
                return register_workspace_cmd(
                    db, args.name, args.slug, args.owner_email, args.timezone
                )
            return seed_demo_cmd(db, LocalFsEvidenceStore(settings.evidence_dir))
    finally:
        database.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
