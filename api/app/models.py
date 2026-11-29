"""ORM models. Imported by migrations/env.py so every table registers on Base.metadata.

Every workspace-owned table carries ``workspace_id``. Humans reach a workspace only through
``workspace_members``, resolved server-side from the session. Nothing a client sends can
select a workspace or grant a role.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class Permission(StrEnum):
    """What a workspace member may do. Checked server-side on every protected route."""

    WORKSPACE_READ = "workspace.read"  # read everything except restricted evidence files
    RECORDS_EDIT = "records.edit"  # assets, risks, controls, ratings, evidence, actions, imports
    ASSURANCE_PERFORM = "assurance.perform"  # assessments, tests, conclusions, validation
    GOVERNANCE_DECIDE = "governance.decide"  # matrix versions, settings, acceptance decisions
    MEMBERS_MANAGE = "members.manage"
    AUDIT_READ = "audit.read"
    DATA_DELETE = "data.delete"  # destructive-action protocol (ADR-007)


class WorkspaceRole(StrEnum):
    VIEWER = "viewer"
    CONTRIBUTOR = "contributor"
    ASSESSOR = "assessor"
    OWNER = "owner"

    def can(self, permission: Permission) -> bool:
        return permission in ROLE_PERMISSIONS[self]


# A ladder (PLAN §1.3): viewer < contributor < assessor < owner. Contributors maintain the
# register; assessors test and conclude; only owners decide acceptances, manage members, read
# the audit trail and delete data. Separation of duties (who may approve *what*) is enforced
# on top of this ladder by domain rules from M5-M6.
_VIEWER = frozenset({Permission.WORKSPACE_READ})
_CONTRIBUTOR = _VIEWER | {Permission.RECORDS_EDIT}
_ASSESSOR = _CONTRIBUTOR | {Permission.ASSURANCE_PERFORM}
ROLE_PERMISSIONS: dict[WorkspaceRole, frozenset[Permission]] = {
    WorkspaceRole.VIEWER: _VIEWER,
    WorkspaceRole.CONTRIBUTOR: _CONTRIBUTOR,
    WorkspaceRole.ASSESSOR: _ASSESSOR,
    WorkspaceRole.OWNER: frozenset(Permission),
}


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def _created_at() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


def _enum(cls: type[StrEnum], name: str) -> Enum:
    return Enum(cls, name=name, values_callable=lambda e: [m.value for m in e])


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = _uuid_pk()
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    display_name: Mapped[str] = mapped_column(String(100), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (Index("uq_users_email_lower", func.lower(email), unique=True),)

    def __repr__(self) -> str:  # never include password_hash
        return f"User(id={self.id}, email={self.email!r})"


class Session(Base):
    """Server-side session. Only the SHA-256 of the session token is stored."""

    __tablename__ = "sessions"

    id: Mapped[uuid.UUID] = _uuid_pk()
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = _created_at()
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    user: Mapped[User] = relationship(lazy="joined")


class Workspace(Base):
    """An organisation. Created by the operator CLI only; there is no self-service."""

    __tablename__ = "workspaces"

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    is_demo: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    created_at: Mapped[datetime] = _created_at()


class WorkspaceMember(Base):
    __tablename__ = "workspace_members"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[WorkspaceRole] = mapped_column(
        _enum(WorkspaceRole, "workspace_role"), nullable=False
    )
    created_at: Mapped[datetime] = _created_at()

    user: Mapped[User] = relationship(lazy="joined")

    __table_args__ = (
        UniqueConstraint("workspace_id", "user_id", name="uq_workspace_members_pair"),
    )


class ActorType(StrEnum):
    USER = "user"
    SYSTEM = "system"  # the CLI and the run worker


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    FAILURE = "failure"


class AuditEvent(Base):
    """Append-only (database triggers + least-privilege role). No foreign keys, so history
    outlives the users, workspaces, accounts and runs it mentions, including deletions."""

    __tablename__ = "audit_events"

    id: Mapped[uuid.UUID] = _uuid_pk()
    occurred_at: Mapped[datetime] = _created_at()
    actor_type: Mapped[ActorType] = mapped_column(_enum(ActorType, "actor_type"), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[AuditOutcome] = mapped_column(
        _enum(AuditOutcome, "audit_outcome"), nullable=False
    )
    resource_type: Mapped[str | None] = mapped_column(String(64))
    resource_id: Mapped[str | None] = mapped_column(String(64))
    correlation_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
