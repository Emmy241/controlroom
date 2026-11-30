"""Request/response models. Request models forbid unknown fields so clients cannot smuggle
attributes such as ``role``, ``workspace_id`` or ``user_id`` (mass assignment)."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.models import (
    ActorType,
    AssetKind,
    AuditOutcome,
    Classification,
    ControlFrequency,
    ControlNature,
    ControlStatus,
    ControlType,
    RiskStatus,
    SourceKind,
    Treatment,
    WorkspaceRole,
)

# Login identifier, not a deliverable address: synthetic accounts use the reserved .local TLD.
# Pydantic checks the pattern before to_lower, so the pattern must accept upper case.
Email = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        max_length=254,
        pattern=r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,63}$",
    ),
]


def _contains_nul(value: object) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if "\x00" in item:
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list | tuple):
            stack.extend(item)
    return False


class StrictModel(BaseModel):
    """Base for request bodies: unknown fields are rejected (mass assignment), and so is any
    NUL character anywhere in the payload (PostgreSQL text cannot store NUL; APIShield's
    fuzzing found that a NUL otherwise surfaces as a 500)."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _reject_nul(cls, data: object) -> object:
        if _contains_nul(data):
            raise ValueError("text must not contain NUL characters")
        return data


class LoginRequest(StrictModel):
    email: Email
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    display_name: str


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime


class WorkspaceOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    is_demo: bool
    timezone: str
    created_at: datetime
    my_role: WorkspaceRole
    my_permissions: list[str]


class MemberAdd(StrictModel):
    email: Email
    role: WorkspaceRole


class MemberUpdate(StrictModel):
    role: WorkspaceRole


class RemovalPreviewOut(BaseModel):
    """Dry-run result (ADR-007): exactly what would change, and how to confirm it."""

    impact: dict[str, object]
    confirm_token: str
    expires_at: datetime
    confirm_with: str = Field(description="Type this value to confirm")


class MemberRemoval(StrictModel):
    confirm_token: str = Field(max_length=128)
    confirm: str = Field(max_length=254)


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    display_name: str
    role: WorkspaceRole
    added_at: datetime


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    occurred_at: datetime
    actor_type: ActorType
    actor_id: uuid.UUID | None
    action: str
    outcome: AuditOutcome
    resource_type: str | None
    resource_id: str | None
    correlation_id: str | None
    details: dict[str, Any]


# --- The register (M2) ---------------------------------------------------------------------

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
LongText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]
OptionalText = Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)]

PG_INT_MAX = 2_147_483_647  # PostgreSQL `integer`; a larger ID must be a 422, not a DataError

# Fixed wording wherever a framework mapping appears (ADR-009); no compliance percentage.
MAPPING_DISCLAIMER = (
    "Indicative mapping for orientation. Not a certification, audit opinion or statement "
    "of compliance."
)


class _Patch(StrictModel):
    """PATCH bodies: every field optional, but at least one must be present."""

    @model_validator(mode="after")
    def _not_empty(self) -> _Patch:
        if not self.model_fields_set:
            raise ValueError("provide at least one field to change")
        for field in self.model_fields_set:
            if getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        return self


class OwnerOut(BaseModel):
    user_id: uuid.UUID
    display_name: str
    is_member: bool  # owners who later leave the workspace are shown as such


class AssetBrief(BaseModel):
    id: uuid.UUID
    ref: str
    name: str
    kind: AssetKind
    archived: bool


class RiskBrief(BaseModel):
    id: uuid.UUID
    ref: str
    title: str
    status: RiskStatus
    archived: bool


class ControlBrief(BaseModel):
    id: uuid.UUID
    ref: str
    title: str
    status: ControlStatus
    archived: bool


class AssetCreate(StrictModel):
    kind: AssetKind
    name: Name
    description: OptionalText = ""
    owner_user_id: uuid.UUID
    classification: Classification
    criticality: int = Field(ge=1, le=5)


class AssetUpdate(_Patch):
    kind: AssetKind | None = None
    name: Name | None = None
    description: OptionalText | None = None
    owner_user_id: uuid.UUID | None = None
    classification: Classification | None = None
    criticality: int | None = Field(default=None, ge=1, le=5)


class AssetOut(BaseModel):
    id: uuid.UUID
    ref: str
    kind: AssetKind
    name: str
    description: str
    classification: Classification
    criticality: int
    owner: OwnerOut
    archived_at: datetime | None
    created_at: datetime
    updated_at: datetime


class AssetDetailOut(AssetOut):
    depends_on: list[AssetBrief]
    depended_on_by: list[AssetBrief]
    risks: list[RiskBrief]


class DependencyAdd(StrictModel):
    to_asset_id: uuid.UUID


class RiskCreate(StrictModel):
    title: Title
    scenario: LongText
    threat: LongText
    vulnerability: LongText
    impact_description: LongText
    owner_user_id: uuid.UUID
    treatment: Treatment
    # `accepted` is reachable only through an approved risk acceptance (M6).
    status: Literal["draft", "open"] = "draft"
    review_date: date


class RiskUpdate(_Patch):
    title: Title | None = None
    scenario: LongText | None = None
    threat: LongText | None = None
    vulnerability: LongText | None = None
    impact_description: LongText | None = None
    owner_user_id: uuid.UUID | None = None
    treatment: Treatment | None = None
    status: Literal["draft", "open", "closed"] | None = None
    review_date: date | None = None


class RiskOut(BaseModel):
    id: uuid.UUID
    ref: str
    title: str
    scenario: str
    threat: str
    vulnerability: str
    impact_description: str
    treatment: Treatment
    status: RiskStatus
    review_date: date
    owner: OwnerOut
    archived_at: datetime | None
    created_at: datetime
    updated_at: datetime
    # Current bands (latest rating of each kind); null until rated.
    inherent_band: str | None = None
    residual_band: str | None = None


class LinkedControlOut(ControlBrief):
    note: str


class RiskDetailOut(RiskOut):
    assets: list[AssetBrief]
    controls: list[LinkedControlOut]
    ratings: RatingsSummaryOut


class RiskAssetLink(StrictModel):
    asset_id: uuid.UUID


class RiskControlLink(StrictModel):
    control_id: uuid.UUID
    note: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)] = ""


class RiskHistoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    field: str
    before: str | None
    after: str | None
    actor_user_id: uuid.UUID | None
    changed_at: datetime


class ControlCreate(StrictModel):
    title: Title
    statement: LongText
    objective: LongText
    type: ControlType
    nature: ControlNature
    frequency: ControlFrequency
    owner_user_id: uuid.UUID
    status: ControlStatus = ControlStatus.ACTIVE


class ControlUpdate(_Patch):
    title: Title | None = None
    statement: LongText | None = None
    objective: LongText | None = None
    type: ControlType | None = None
    nature: ControlNature | None = None
    frequency: ControlFrequency | None = None
    owner_user_id: uuid.UUID | None = None
    status: ControlStatus | None = None


class ControlOut(BaseModel):
    id: uuid.UUID
    ref: str
    title: str
    statement: str
    objective: str
    type: ControlType
    nature: ControlNature
    frequency: ControlFrequency
    status: ControlStatus
    owner: OwnerOut
    archived_at: datetime | None
    created_at: datetime
    updated_at: datetime


class FrameworkRefOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    framework: str
    framework_version: str
    ref_id: str
    label: str


class MappingOut(BaseModel):
    id: uuid.UUID
    framework_ref: FrameworkRefOut
    rationale: str


class ControlDetailOut(ControlOut):
    mappings: list[MappingOut]
    mapping_disclaimer: str = MAPPING_DISCLAIMER
    risks: list[RiskBrief]


class MappingAdd(StrictModel):
    framework_ref_id: int = Field(ge=1, le=PG_INT_MAX)  # an integer column: larger is a 422
    rationale: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=10, max_length=1000)
    ]


class Page[T](BaseModel):
    items: list[T]
    total: int


# --- Risk matrix and ratings (M3, ADR-006) --------------------------------------------------


class LevelIn(StrictModel):
    label: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=40)]
    description: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)
    ]


class MatrixVersionCreate(StrictModel):
    """Shape, unique labels and monotonicity are checked by the domain (422 with a reason)."""

    likelihood_levels: list[LevelIn] = Field(max_length=10)
    impact_levels: list[LevelIn] = Field(max_length=10)
    bands: list[Annotated[str, StringConstraints(strip_whitespace=True, max_length=20)]] = Field(
        max_length=10
    )
    cells: list[list[Annotated[str, StringConstraints(max_length=20)]]] = Field(max_length=10)
    activate: bool = True


class LevelOut(BaseModel):
    label: str
    description: str


class MatrixVersionOut(BaseModel):
    id: uuid.UUID
    version: int
    likelihood_levels: list[LevelOut]
    impact_levels: list[LevelOut]
    bands: list[str]
    cells: list[list[str]]
    is_active: bool
    created_at: datetime
    ordinal_note: str


class RatingCreate(StrictModel):
    kind: Literal["inherent", "residual"]
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    rationale: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=20, max_length=4000)
    ]


class RatingOut(BaseModel):
    """`Likelihood 4 (Likely) x Impact 3 (Moderate) -> High`, never a multiplied number."""

    id: uuid.UUID
    kind: Literal["inherent", "residual"]
    likelihood: int
    likelihood_label: str
    impact: int
    impact_label: str
    band: str
    rationale: str
    matrix_version: int
    on_active_matrix: bool
    actor_user_id: uuid.UUID | None
    created_at: datetime


class ReductionOut(BaseModel):
    state: Literal["no_reduction", "supported", "unsupported", "unknown"]
    reason: str


class RatingsSummaryOut(BaseModel):
    inherent: RatingOut | None
    residual: RatingOut | None
    reduction: ReductionOut
    active_matrix_version: int
    ordinal_note: str


# --- Evidence (M4, ADR-003) -----------------------------------------------------------------

INTEGRITY_NOTE = (
    "A SHA-256 match shows the stored file is unchanged since upload. It is integrity "
    "support, not proof of authenticity: it does not show who produced the file or when."
)
FreshnessState = Literal["current", "due_soon", "expired"]
IntegrityState = Literal["unverified", "verified", "integrity_failed", "no_file"]
Source = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=20, max_length=4000)]


class EvidenceCreate(StrictModel):
    title: Title
    description: OptionalText = ""
    source: Source
    source_kind: SourceKind
    owner_user_id: uuid.UUID
    collected_at: date
    review_by: date
    confidentiality: Classification


class EvidenceUpdate(_Patch):
    title: Title | None = None
    description: OptionalText | None = None
    source: Source | None = None
    source_kind: SourceKind | None = None
    owner_user_id: uuid.UUID | None = None
    collected_at: date | None = None
    review_by: date | None = None
    confidentiality: Classification | None = None


class MetadataOnlyVersionCreate(StrictModel):
    note: Note = Field(description="What was inspected and where, e.g. a physical attestation")


class VerificationOut(BaseModel):
    id: uuid.UUID
    version_id: uuid.UUID
    version_no: int
    result: Literal["match", "mismatch", "missing"]
    expected_sha256: str
    computed_sha256: str | None
    actor_user_id: uuid.UUID | None
    verified_at: datetime


class EvidenceVersionOut(BaseModel):
    id: uuid.UUID
    version_no: int
    has_file: bool
    # Hidden (null) for restricted evidence unless the caller may download restricted files.
    original_filename: str | None
    media_type: str | None
    size_bytes: int | None
    sha256: str | None
    note: str | None
    uploaded_by: uuid.UUID | None
    uploaded_at: datetime
    integrity: IntegrityState
    can_download: bool


class EvidenceOut(BaseModel):
    id: uuid.UUID
    ref: str
    title: str
    description: str
    source: str
    source_kind: SourceKind
    owner: OwnerOut
    collected_at: date
    review_by: date
    confidentiality: Classification
    freshness: FreshnessState
    days_to_review: int
    current_version_no: int | None
    integrity: IntegrityState
    created_at: datetime
    updated_at: datetime


class EvidenceDetailOut(EvidenceOut):
    versions: list[EvidenceVersionOut]
    verifications: list[VerificationOut]
    can_download_files: bool
    integrity_note: str = INTEGRITY_NOTE
    timezone: str


class DeletePreviewOut(BaseModel):
    """Dry-run result (ADR-007). A blocked deletion carries reasons and no token."""

    impact: dict[str, object]
    confirm_token: str | None
    expires_at: datetime | None
    confirm_with: str = Field(description="Type this value to confirm")


class ConfirmedDeletion(StrictModel):
    confirm_token: str = Field(max_length=128)
    confirm: str = Field(max_length=254)
