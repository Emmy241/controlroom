"""ORM models. Imported by migrations/env.py so every table registers on Base.metadata.

Every workspace-owned table carries ``workspace_id``. Humans reach a workspace only through
``workspace_members``, resolved server-side from the session. Nothing a client sends can
select a workspace or grant a role.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Date,
    DateTime,
    Enum,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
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
    EVIDENCE_RESTRICTED_READ = "evidence.restricted_read"  # download restricted files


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
_ASSESSOR = _CONTRIBUTOR | {Permission.ASSURANCE_PERFORM, Permission.EVIDENCE_RESTRICTED_READ}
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
    # IANA name; evidence freshness is judged by the date in this timezone (M4).
    timezone: Mapped[str] = mapped_column(
        String(64), nullable=False, default="UTC", server_default="UTC"
    )
    # A concluded assessment stays current until period end + this many months (M5, ADR-005).
    assessment_validity_months: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, default=12, server_default=text("12")
    )
    # An approved risk acceptance may run at most this many days (M6).
    acceptance_max_days: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, default=365, server_default=text("365")
    )
    # The active risk matrix version (ADR-006). Versions themselves are immutable.
    active_matrix_version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("matrix_versions.id", ondelete="SET NULL", use_alter=True)
    )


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


# --- The register (M2) ---------------------------------------------------------------------
# Enumerations are stored as strings with CHECK constraints (migration 0003).


class AssetKind(StrEnum):
    BUSINESS_SERVICE = "business_service"
    APPLICATION = "application"
    DATA_STORE = "data_store"
    INFRASTRUCTURE = "infrastructure"
    THIRD_PARTY = "third_party"


class Classification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class Treatment(StrEnum):
    MITIGATE = "mitigate"
    ACCEPT = "accept"
    TRANSFER = "transfer"
    AVOID = "avoid"


class RiskStatus(StrEnum):
    DRAFT = "draft"
    OPEN = "open"
    ACCEPTED = "accepted"  # set only by an approved risk acceptance (M6), never by a client
    CLOSED = "closed"


class ControlType(StrEnum):
    PREVENTIVE = "preventive"
    DETECTIVE = "detective"
    CORRECTIVE = "corrective"


class ControlNature(StrEnum):
    MANUAL = "manual"
    AUTOMATED = "automated"
    HYBRID = "hybrid"


class ControlFrequency(StrEnum):
    CONTINUOUS = "continuous"
    PER_EVENT = "per_event"
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"
    QUARTERLY = "quarterly"
    ANNUALLY = "annually"


class ControlStatus(StrEnum):
    ACTIVE = "active"
    RETIRED = "retired"


class WorkspaceCounter(Base):
    """Per-workspace human references (AST-001, RSK-001, CTL-001), allocated atomically."""

    __tablename__ = "workspace_counters"

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    prefix: Mapped[str] = mapped_column(String(8), primary_key=True)
    last_value: Mapped[int] = mapped_column(nullable=False)


class _RegisterEntity:
    """Columns shared by assets, risks and controls. `archived_at` makes archiving reversible
    (ADR-007: archive, not delete, is the default for the register)."""

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ref: Mapped[str] = mapped_column(String(12), nullable=False)
    owner_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _created_at()


class Asset(_RegisterEntity, Base):
    __tablename__ = "assets"

    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    classification: Mapped[str] = mapped_column(String(16), nullable=False)
    criticality: Mapped[int] = mapped_column(SmallInteger, nullable=False)

    owner: Mapped[User] = relationship(lazy="joined")

    __table_args__ = (
        UniqueConstraint("workspace_id", "id", name="uq_assets_workspace_id_id"),
        UniqueConstraint("workspace_id", "ref", name="uq_assets_ref"),
    )


class AssetDependency(Base):
    __tablename__ = "asset_dependencies"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    from_asset_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    to_asset_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "from_asset_id"],
            ["assets.workspace_id", "assets.id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["workspace_id", "to_asset_id"],
            ["assets.workspace_id", "assets.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("workspace_id", "from_asset_id", "to_asset_id"),
    )


class Risk(_RegisterEntity, Base):
    __tablename__ = "risks"

    title: Mapped[str] = mapped_column(String(200), nullable=False)
    scenario: Mapped[str] = mapped_column(Text, nullable=False)
    threat: Mapped[str] = mapped_column(Text, nullable=False)
    vulnerability: Mapped[str] = mapped_column(Text, nullable=False)
    impact_description: Mapped[str] = mapped_column(Text, nullable=False)
    treatment: Mapped[str] = mapped_column(String(12), nullable=False)
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    review_date: Mapped[date] = mapped_column(Date, nullable=False)

    owner: Mapped[User] = relationship(lazy="joined")

    __table_args__ = (
        UniqueConstraint("workspace_id", "id", name="uq_risks_workspace_id_id"),
        UniqueConstraint("workspace_id", "ref", name="uq_risks_ref"),
    )


class Control(_RegisterEntity, Base):
    __tablename__ = "controls"

    title: Mapped[str] = mapped_column(String(200), nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    objective: Mapped[str] = mapped_column(Text, nullable=False)
    type: Mapped[str] = mapped_column(String(12), nullable=False)
    nature: Mapped[str] = mapped_column(String(12), nullable=False)
    frequency: Mapped[str] = mapped_column(String(12), nullable=False)
    status: Mapped[str] = mapped_column(String(8), nullable=False)

    owner: Mapped[User] = relationship(lazy="joined")

    __table_args__ = (
        UniqueConstraint("workspace_id", "id", name="uq_controls_workspace_id_id"),
        UniqueConstraint("workspace_id", "ref", name="uq_controls_ref"),
    )


class RiskAsset(Base):
    __tablename__ = "risk_assets"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    asset_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "risk_id"], ["risks.workspace_id", "risks.id"], ondelete="CASCADE"
        ),
        ForeignKeyConstraint(
            ["workspace_id", "asset_id"], ["assets.workspace_id", "assets.id"], ondelete="CASCADE"
        ),
        UniqueConstraint("risk_id", "asset_id"),
    )


class RiskControl(Base):
    __tablename__ = "risk_controls"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    control_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    note: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "risk_id"], ["risks.workspace_id", "risks.id"], ondelete="CASCADE"
        ),
        ForeignKeyConstraint(
            ["workspace_id", "control_id"],
            ["controls.workspace_id", "controls.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("risk_id", "control_id"),
    )


class FrameworkRef(Base):
    """Global, seeded, read-only catalog (ADR-009)."""

    __tablename__ = "framework_refs"

    id: Mapped[int] = mapped_column(Integer, Identity(), primary_key=True)
    framework: Mapped[str] = mapped_column(String(16), nullable=False)
    framework_version: Mapped[str] = mapped_column(String(8), nullable=False)
    ref_id: Mapped[str] = mapped_column(String(16), nullable=False)
    label: Mapped[str] = mapped_column(String(80), nullable=False)

    __table_args__ = (UniqueConstraint("framework", "ref_id"),)


class ControlMapping(Base):
    __tablename__ = "control_mappings"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    control_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    framework_ref_id: Mapped[int] = mapped_column(ForeignKey("framework_refs.id"), nullable=False)
    rationale: Mapped[str] = mapped_column(String(1000), nullable=False)
    created_at: Mapped[datetime] = _created_at()

    framework_ref: Mapped[FrameworkRef] = relationship(lazy="joined")

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "control_id"],
            ["controls.workspace_id", "controls.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("control_id", "framework_ref_id"),
    )


class RiskFieldHistory(Base):
    """Append-only (trigger + runtime grants). Before/after values of material fields."""

    __tablename__ = "risk_field_history"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    field: Mapped[str] = mapped_column(String(32), nullable=False)
    before: Mapped[str | None] = mapped_column(String(200))
    after: Mapped[str | None] = mapped_column(String(200))
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column()
    changed_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "risk_id"], ["risks.workspace_id", "risks.id"], ondelete="CASCADE"
        ),
    )


# --- Risk matrix and ratings (M3, ADR-006) --------------------------------------------------


class RatingKind(StrEnum):
    INHERENT = "inherent"
    RESIDUAL = "residual"


class MatrixVersion(Base):
    """Immutable once created (trigger + runtime grants). Activation moves the workspace's
    pointer; it never edits a version."""

    __tablename__ = "matrix_versions"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(nullable=False)
    likelihood_levels: Mapped[list[dict[str, str]]] = mapped_column(JSON, nullable=False)
    impact_levels: Mapped[list[dict[str, str]]] = mapped_column(JSON, nullable=False)
    bands: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    cells: Mapped[list[list[str]]] = mapped_column(JSON, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        UniqueConstraint("workspace_id", "version", name="uq_matrix_versions_version"),
        UniqueConstraint("workspace_id", "id", name="uq_matrix_versions_workspace_id_id"),
    )


class RiskRating(Base):
    """Append-only. A risk's current rating of a kind is its latest one."""

    __tablename__ = "risk_ratings"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    likelihood: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    impact: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    band: Mapped[str] = mapped_column(String(20), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    matrix_version_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "risk_id"], ["risks.workspace_id", "risks.id"], ondelete="CASCADE"
        ),
        ForeignKeyConstraint(
            ["workspace_id", "matrix_version_id"],
            ["matrix_versions.workspace_id", "matrix_versions.id"],
            ondelete="CASCADE",
        ),
        Index("ix_risk_ratings_risk_kind", "risk_id", "kind", "created_at"),
    )


# --- Evidence (M4, ADR-003) -----------------------------------------------------------------


class SourceKind(StrEnum):
    SYSTEM_EXPORT = "system_export"
    SCREENSHOT = "screenshot"
    DOCUMENT = "document"
    ATTESTATION = "attestation"
    TOOL_REPORT = "tool_report"


class VerificationResult(StrEnum):
    MATCH = "match"
    MISMATCH = "mismatch"
    MISSING = "missing"


class Evidence(Base):
    """Evidence metadata. Its files are immutable versions; the current version is the
    latest one. Freshness is derived at read time from `review_by`, never stored."""

    __tablename__ = "evidence"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ref: Mapped[str] = mapped_column(String(12), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source: Mapped[str] = mapped_column(String(200), nullable=False)
    source_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    owner_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    collected_at: Mapped[date] = mapped_column(Date, nullable=False)
    review_by: Mapped[date] = mapped_column(Date, nullable=False)
    confidentiality: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _created_at()

    owner: Mapped[User] = relationship(lazy="joined")

    __table_args__ = (
        UniqueConstraint("workspace_id", "id", name="uq_evidence_workspace_id_id"),
        UniqueConstraint("workspace_id", "ref", name="uq_evidence_ref"),
    )


class EvidenceVersion(Base):
    """Immutable (trigger + runtime grants). Either a stored file (key, sanitised filename,
    validated type, size, sha256) or metadata-only with a note, e.g. a physical attestation."""

    __tablename__ = "evidence_versions"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    evidence_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    version_no: Mapped[int] = mapped_column(nullable=False)
    storage_key: Mapped[str | None] = mapped_column(String(32), unique=True)
    original_filename: Mapped[str | None] = mapped_column(String(120))
    media_type: Mapped[str | None] = mapped_column(String(40))
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    sha256: Mapped[str | None] = mapped_column(String(64))
    note: Mapped[str | None] = mapped_column(Text)
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column()
    uploaded_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "evidence_id"],
            ["evidence.workspace_id", "evidence.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("evidence_id", "version_no", name="uq_evidence_versions_no"),
        UniqueConstraint("workspace_id", "id", name="uq_evidence_versions_workspace_id_id"),
    )


class EvidenceVerification(Base):
    """Append-only: each "Verify checksum" recomputes the hash from storage and records it."""

    __tablename__ = "evidence_verifications"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    evidence_version_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    result: Mapped[str] = mapped_column(String(10), nullable=False)
    computed_sha256: Mapped[str | None] = mapped_column(String(64))
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column()
    verified_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "evidence_version_id"],
            ["evidence_versions.workspace_id", "evidence_versions.id"],
            ondelete="CASCADE",
        ),
    )


# --- Assessments, test records and derived effectiveness (M5, ADR-005) ---------------------


class AssessmentStatus(StrEnum):
    PLANNED = "planned"
    IN_PROGRESS = "in_progress"
    CONCLUDED = "concluded"


class Conclusion(StrEnum):
    NOT_TESTED = "not_tested"
    INEFFECTIVE = "ineffective"
    PARTIALLY_EFFECTIVE = "partially_effective"
    EFFECTIVE = "effective"


class TestKind(StrEnum):
    DESIGN = "design"
    OPERATING = "operating"


class TestResult(StrEnum):
    PASS = "pass"  # noqa: S105 - an enum value, not a password
    PASS_WITH_EXCEPTIONS = "pass_with_exceptions"  # noqa: S105
    FAIL = "fail"
    NOT_PERFORMED = "not_performed"


class Assessment(Base):
    """One control, one period. Conclusions are recorded once; a concluded assessment is
    immutable (trigger). There is no effectiveness column anywhere: a control's current
    effectiveness is derived at read time from its concluded assessments (ADR-005)."""

    __tablename__ = "assessments"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    ref: Mapped[str] = mapped_column(String(12), nullable=False)
    control_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    period_start: Mapped[date] = mapped_column(Date, nullable=False)
    period_end: Mapped[date] = mapped_column(Date, nullable=False)
    assessor_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    design_conclusion: Mapped[str] = mapped_column(String(20), nullable=False)
    design_rationale: Mapped[str | None] = mapped_column(Text)
    operating_conclusion: Mapped[str] = mapped_column(String(20), nullable=False)
    operating_rationale: Mapped[str | None] = mapped_column(Text)
    concluded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    concluded_by: Mapped[uuid.UUID | None] = mapped_column()
    valid_until: Mapped[date | None] = mapped_column(Date)
    created_by: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _created_at()

    assessor: Mapped[User] = relationship(lazy="joined")

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "control_id"],
            ["controls.workspace_id", "controls.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("workspace_id", "id", name="uq_assessments_workspace_id_id"),
        UniqueConstraint("workspace_id", "ref", name="uq_assessments_ref"),
    )


class TestRecord(Base):
    """Append-only (trigger + runtime grants), and only while its assessment is open."""

    __tablename__ = "test_records"
    __test__ = False  # not a pytest class

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    assessment_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    ref: Mapped[str] = mapped_column(String(12), nullable=False)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    procedure: Mapped[str] = mapped_column(Text, nullable=False)
    population_description: Mapped[str] = mapped_column(Text, nullable=False)
    population_size: Mapped[int | None] = mapped_column(Integer)
    sample_size: Mapped[int] = mapped_column(Integer, nullable=False)
    sampling_method: Mapped[str] = mapped_column(Text, nullable=False)
    expected_result: Mapped[str] = mapped_column(Text, nullable=False)
    observed_result: Mapped[str] = mapped_column(Text, nullable=False)
    exceptions_count: Mapped[int] = mapped_column(Integer, nullable=False)
    exceptions_detail: Mapped[str] = mapped_column(Text, nullable=False)
    exception_rationale: Mapped[str] = mapped_column(Text, nullable=False)
    result: Mapped[str] = mapped_column(String(24), nullable=False)
    performed_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    performed_at: Mapped[date] = mapped_column(Date, nullable=False)
    created_at: Mapped[datetime] = _created_at()

    performer: Mapped[User] = relationship(lazy="joined")

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "assessment_id"],
            ["assessments.workspace_id", "assessments.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("workspace_id", "id", name="uq_test_records_workspace_id_id"),
        UniqueConstraint("workspace_id", "ref", name="uq_test_records_ref"),
    )


class TestEvidence(Base):
    """Binds a test record to an immutable evidence version and the hash it had when bound.
    A bound version cannot be deleted (guard trigger + deletion blocking reason)."""

    __tablename__ = "test_evidence"
    __test__ = False

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    test_record_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    evidence_version_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    sha256_at_binding: Mapped[str | None] = mapped_column(String(64))
    bound_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "test_record_id"],
            ["test_records.workspace_id", "test_records.id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["workspace_id", "evidence_version_id"],
            ["evidence_versions.workspace_id", "evidence_versions.id"],
            ondelete="CASCADE",  # refused by trigger unless the test or workspace is going
        ),
        UniqueConstraint("test_record_id", "evidence_version_id", name="uq_test_evidence_pair"),
    )


# --- Remediation and risk acceptance (M6) ---------------------------------------------------


class RemediationStatus(StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    READY_FOR_VALIDATION = "ready_for_validation"
    CLOSED = "closed"  # only through validation, by someone other than the action owner
    CANCELLED = "cancelled"


class RemediationAction(Base):
    """Linked to a risk and/or a control (external findings join in M8). Overdue is derived
    at read time from `due_date` in the workspace timezone, never stored."""

    __tablename__ = "remediation_actions"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    ref: Mapped[str] = mapped_column(String(12), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    risk_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    control_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    external_finding_id: Mapped[uuid.UUID | None] = mapped_column(index=True)  # M8
    owner_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    due_date: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    validated_by: Mapped[uuid.UUID | None] = mapped_column()
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    validation_note: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _created_at()

    owner: Mapped[User] = relationship(lazy="joined")

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "risk_id"], ["risks.workspace_id", "risks.id"], ondelete="CASCADE"
        ),
        ForeignKeyConstraint(
            ["workspace_id", "control_id"],
            ["controls.workspace_id", "controls.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("workspace_id", "id", name="uq_remediation_actions_workspace_id_id"),
        UniqueConstraint("workspace_id", "ref", name="uq_remediation_actions_ref"),
    )


class RemediationEvidence(Base):
    """Validation evidence: append-only, bound with the version hash at validation."""

    __tablename__ = "remediation_validation_evidence"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    remediation_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    evidence_version_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    sha256_at_binding: Mapped[str | None] = mapped_column(String(64))
    bound_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "remediation_id"],
            ["remediation_actions.workspace_id", "remediation_actions.id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["workspace_id", "evidence_version_id"],
            ["evidence_versions.workspace_id", "evidence_versions.id"],
            ondelete="CASCADE",  # refused by trigger unless the action or workspace is going
        ),
        UniqueConstraint("remediation_id", "evidence_version_id", name="uq_remediation_evidence"),
    )


class AcceptanceStatus(StrEnum):
    """Stored states. `expired` and `superseded` are derived at read time (ADR-001)."""

    REQUESTED = "requested"
    APPROVED = "approved"
    REJECTED = "rejected"
    REVOKED = "revoked"
    WITHDRAWN = "withdrawn"  # an open request taken back by the requester or an owner (M7)


class RiskAcceptance(Base):
    __tablename__ = "risk_acceptances"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    ref: Mapped[str] = mapped_column(String(12), nullable=False)
    risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    requested_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    approver_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    expires_on: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(String(10), nullable=False)
    bound_residual_rating_id: Mapped[uuid.UUID | None] = mapped_column()
    decided_by: Mapped[uuid.UUID | None] = mapped_column()
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None] = mapped_column(Text)
    revoked_by: Mapped[uuid.UUID | None] = mapped_column()
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoke_note: Mapped[str | None] = mapped_column(Text)
    withdrawn_by: Mapped[uuid.UUID | None] = mapped_column()
    withdrawn_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requested_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "risk_id"], ["risks.workspace_id", "risks.id"], ondelete="CASCADE"
        ),
        UniqueConstraint("workspace_id", "ref", name="uq_risk_acceptances_ref"),
    )


# --- Imported findings (M8, ADR-008) ---------------------------------------------------------


class FindingStatus(StrEnum):
    """What the source tool last said. Set only by imports; never a business judgement."""

    OPEN = "open"
    RESOLVED = "resolved"  # re-tested by the tool and now passing
    NOT_RETESTED = "not_retested"


class FindingImport(Base):
    """Append-only record of one committed import: the file's hash, size and counts only."""

    __tablename__ = "finding_imports"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ref: Mapped[str] = mapped_column(String(12), nullable=False)
    source_tool: Mapped[str] = mapped_column(String(32), nullable=False)
    source_format: Mapped[str] = mapped_column(String(32), nullable=False)
    format_version: Mapped[str] = mapped_column(String(16), nullable=False)
    source_run_id: Mapped[str] = mapped_column(String(200), nullable=False)
    source_generated_at: Mapped[str] = mapped_column(String(40), nullable=False)
    source_is_demo: Mapped[bool] = mapped_column(nullable=False)
    file_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    counts: Mapped[dict[str, int]] = mapped_column(JSON, nullable=False)
    warnings: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("evidence.id", ondelete="SET NULL")
    )
    imported_by: Mapped[uuid.UUID | None] = mapped_column()
    imported_at: Mapped[datetime] = _created_at()

    __table_args__ = (UniqueConstraint("workspace_id", "ref", name="uq_finding_imports_ref"),)


class ExternalFinding(Base):
    """A tool's finding, matched on (workspace, tool, key). Imports update what the tool said;
    people link it to an asset and a risk. Its severity is the tool's, never a risk rating."""

    __tablename__ = "external_findings"

    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ref: Mapped[str] = mapped_column(String(12), nullable=False)
    source_tool: Mapped[str] = mapped_column(String(32), nullable=False)
    source_key: Mapped[str] = mapped_column(String(200), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(16), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    severity: Mapped[str] = mapped_column(String(8), nullable=False)
    confidence: Mapped[str] = mapped_column(String(8), nullable=False)
    status_in_source: Mapped[str] = mapped_column(String(16), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(16), nullable=False)
    asset_identifier: Mapped[str] = mapped_column(String(200), nullable=False)
    asset_display: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    observed: Mapped[str] = mapped_column(Text, nullable=False)
    inference: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_hint: Mapped[str] = mapped_column(Text, nullable=False)
    verification: Mapped[str] = mapped_column(Text, nullable=False)
    framework_hints: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    asset_id: Mapped[uuid.UUID | None] = mapped_column()
    risk_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    first_import_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    last_import_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    first_seen_at: Mapped[datetime] = _created_at()
    last_seen_at: Mapped[datetime] = _created_at()
    status_changed_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        UniqueConstraint("workspace_id", "id", name="uq_external_findings_workspace_id_id"),
        UniqueConstraint("workspace_id", "ref", name="uq_external_findings_ref"),
        UniqueConstraint(
            "workspace_id", "source_tool", "source_key", name="uq_external_findings_source_key"
        ),
    )
