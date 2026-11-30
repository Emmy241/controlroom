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


class WorkspaceDeletionPreviewOut(BaseModel):
    """Dry run of a workspace deletion (ADR-007): row counts per table (only tables with
    rows), stored files and bytes. The audit trail is kept and is not counted."""

    impact: dict[str, object]
    confirm_token: str
    expires_at: datetime
    confirm_with: str = Field(description="Type the workspace name to confirm")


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

EFFECTIVENESS_NOTE = (
    "Effectiveness is derived from concluded assessments and their test records. It cannot be "
    "set directly. Not tested, expired or integrity-failed results never count as effective."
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
    findings: list[FindingBrief] = Field(default_factory=list)  # M8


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
    # Derived (M6): only an `active` acceptance means the risk is accepted.
    acceptance: AcceptanceSummaryOut = Field(
        default_factory=lambda: AcceptanceSummaryOut(state="none")
    )


class LinkedControlOut(ControlBrief):
    note: str
    effectiveness: EffectivenessOut


class RiskDetailOut(RiskOut):
    assets: list[AssetBrief]
    controls: list[LinkedControlOut]
    ratings: RatingsSummaryOut
    acceptances: list[AcceptanceOut] = Field(default_factory=list)
    remediation: list[RemediationOut] = Field(default_factory=list)
    acceptance_max_days: int = 365
    findings: list[FindingBrief] = Field(default_factory=list)  # M8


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
    effectiveness: EffectivenessOut  # derived (M5, ADR-005); never an input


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
    assessments: list[AssessmentBrief]
    effectiveness_note: str = EFFECTIVENESS_NOTE
    remediation: list[RemediationOut] = Field(default_factory=list)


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
    used_by: list[EvidenceUseOut] = Field(default_factory=list)  # tests relying on it (M5)


class DeletePreviewOut(BaseModel):
    """Dry-run result (ADR-007). A blocked deletion carries reasons and no token."""

    impact: dict[str, object]
    confirm_token: str | None
    expires_at: datetime | None
    confirm_with: str = Field(description="Type this value to confirm")


class ConfirmedDeletion(StrictModel):
    confirm_token: str = Field(max_length=128)
    confirm: str = Field(max_length=254)


# --- Assessments, tests and derived effectiveness (M5, ADR-005) -----------------------------

ConclusionValue = Literal["not_tested", "ineffective", "partially_effective", "effective"]
NotTestedReasonValue = Literal[
    "never_assessed", "expired", "integrity_failed", "operating_not_tested", "concluded_not_tested"
]
TestResultValue = Literal["pass", "pass_with_exceptions", "fail", "not_performed"]
Rationale = Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)]


class EvidenceUseOut(BaseModel):
    assessment_id: uuid.UUID
    assessment_ref: str
    assessment_status: Literal["planned", "in_progress", "concluded"]
    test_ref: str
    version_no: int


class EffectivenessOut(BaseModel):
    """Derived at read time, never stored (ADR-005)."""

    state: ConclusionValue
    reason: NotTestedReasonValue | None
    label: str
    design: ConclusionValue
    operating: ConclusionValue
    with_exceptions: bool
    assessment_ref: str | None
    valid_until: date | None


class AssessmentCreate(StrictModel):
    control_id: uuid.UUID
    period_start: date
    period_end: date
    assessor_user_id: uuid.UUID

    @model_validator(mode="after")
    def _period(self) -> AssessmentCreate:
        if self.period_end < self.period_start:
            raise ValueError("period_end cannot be before period_start")
        return self


class AssessmentTestCreate(StrictModel):
    """A test record. `performed_by` is always the caller; it cannot be sent."""

    kind: Literal["design", "operating"]
    procedure: LongText
    population_description: LongText
    population_size: int | None = Field(default=None, ge=1, le=PG_INT_MAX)
    sample_size: int = Field(ge=0, le=PG_INT_MAX)
    sampling_method: LongText
    expected_result: LongText
    observed_result: LongText
    exceptions_count: int = Field(default=0, ge=0, le=PG_INT_MAX)
    exceptions_detail: OptionalText = ""
    exception_rationale: OptionalText = ""
    result: TestResultValue
    performed_at: date
    evidence_version_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _consistent(self) -> AssessmentTestCreate:
        if self.population_size is not None and self.sample_size > self.population_size:
            raise ValueError("sample_size cannot exceed population_size")
        if self.result != "not_performed" and self.sample_size < 1:
            raise ValueError("a performed test needs a sample_size of at least 1")
        if self.result == "pass" and self.exceptions_count != 0:
            raise ValueError("a pass has no exceptions; use pass_with_exceptions")
        if self.result == "pass_with_exceptions" and (
            self.exceptions_count < 1 or not self.exceptions_detail
        ):
            raise ValueError("pass_with_exceptions needs exceptions_count >= 1 and the details")
        if len(set(self.evidence_version_ids)) != len(self.evidence_version_ids):
            raise ValueError("evidence_version_ids must be unique")
        return self


class ConclusionCreate(StrictModel):
    """The proposed conclusions. The server refuses any the tests do not support."""

    design_conclusion: ConclusionValue
    design_rationale: Rationale | None = None
    operating_conclusion: ConclusionValue
    operating_rationale: Rationale | None = None


class BoundEvidenceOut(BaseModel):
    evidence_id: uuid.UUID
    evidence_ref: str
    evidence_title: str
    version_id: uuid.UUID
    version_no: int
    has_file: bool
    sha256_at_binding: str | None
    freshness: FreshnessState  # today
    expired_at_performance: bool
    integrity: IntegrityState


class AssessmentTestOut(BaseModel):
    id: uuid.UUID
    ref: str
    kind: Literal["design", "operating"]
    procedure: str
    population_description: str
    population_size: int | None
    sample_size: int
    sampling_method: str
    expected_result: str
    observed_result: str
    exceptions_count: int
    exceptions_detail: str
    exception_rationale: str
    result: TestResultValue
    performed_by: OwnerOut
    performed_at: date
    created_at: datetime
    evidence: list[BoundEvidenceOut]


class AssessmentBrief(BaseModel):
    id: uuid.UUID
    ref: str
    period_start: date
    period_end: date
    status: Literal["planned", "in_progress", "concluded"]
    design_conclusion: ConclusionValue
    operating_conclusion: ConclusionValue
    with_exceptions: bool
    valid_until: date | None
    expired: bool
    integrity: Literal["ok", "integrity_failed"]


class AssessmentOut(AssessmentBrief):
    control: ControlBrief
    assessor: OwnerOut
    concluded_at: datetime | None
    concluded_by: uuid.UUID | None
    test_count: int
    created_at: datetime
    updated_at: datetime


class ViolationOut(BaseModel):
    kind: Literal["design", "operating"]
    code: str
    message: str


class AssessmentDetailOut(AssessmentOut):
    design_rationale: str | None
    operating_rationale: str | None
    control_owner: OwnerOut
    tests: list[AssessmentTestOut]
    # While open: which conclusions the recorded tests support, and why not otherwise.
    eligibility: dict[str, dict[str, list[str]]] | None
    caller_is_control_owner: bool
    effectiveness_note: str = EFFECTIVENESS_NOTE


# --- Remediation and risk acceptance (M6) ---------------------------------------------------

RemediationStatusValue = Literal[
    "open", "in_progress", "ready_for_validation", "closed", "cancelled"
]
AcceptanceStateValue = Literal[
    "requested", "active", "rejected", "revoked", "withdrawn", "superseded", "expired"
]


class FindingBrief(BaseModel):
    id: uuid.UUID
    ref: str
    title: str
    source_tool: str
    status_in_source: Literal["open", "resolved", "not_retested"]


class RemediationCreate(StrictModel):
    title: Title
    description: OptionalText = ""
    risk_id: uuid.UUID | None = None
    control_id: uuid.UUID | None = None
    owner_user_id: uuid.UUID
    due_date: date

    @model_validator(mode="after")
    def _linked(self) -> RemediationCreate:
        if self.risk_id is None and self.control_id is None:
            raise ValueError("link the action to a risk, a control or both")
        return self


class RemediationUpdate(_Patch):
    title: Title | None = None
    description: OptionalText | None = None
    owner_user_id: uuid.UUID | None = None
    due_date: date | None = None


class RemediationStatusChange(StrictModel):
    """A plain status change. `closed` is not one: closing is validation."""

    status: Literal["open", "in_progress", "ready_for_validation", "cancelled"]


class RemediationValidation(StrictModel):
    evidence_version_ids: list[uuid.UUID] = Field(min_length=1, max_length=20)
    validation_note: Note

    @model_validator(mode="after")
    def _unique(self) -> RemediationValidation:
        if len(set(self.evidence_version_ids)) != len(self.evidence_version_ids):
            raise ValueError("evidence_version_ids must be unique")
        return self


class ValidationEvidenceOut(BaseModel):
    evidence_id: uuid.UUID
    evidence_ref: str
    evidence_title: str
    version_id: uuid.UUID
    version_no: int
    has_file: bool
    sha256_at_binding: str | None
    integrity: IntegrityState


class RemediationOut(BaseModel):
    id: uuid.UUID
    ref: str
    title: str
    description: str
    risk: RiskBrief | None
    control: ControlBrief | None
    finding: FindingBrief | None = None  # M8
    owner: OwnerOut
    due_date: date
    status: RemediationStatusValue
    overdue: bool  # derived in the workspace's timezone
    days_overdue: int
    validated_by: uuid.UUID | None
    validated_at: datetime | None
    allowed_moves: list[str]
    created_at: datetime
    updated_at: datetime


class RemediationDetailOut(RemediationOut):
    validation_note: str | None
    validation_evidence: list[ValidationEvidenceOut]
    caller_is_owner: bool
    timezone: str


class AcceptanceCreate(StrictModel):
    """Every field is required: an acceptance needs an approver, a rationale and an expiry."""

    rationale: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=20, max_length=4000)
    ]
    expires_on: date
    approver_user_id: uuid.UUID


class AcceptanceDecision(StrictModel):
    decision: Literal["approve", "reject"]
    note: Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)] | None = None


class AcceptanceRevocation(StrictModel):
    note: Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=4000)]


class AcceptanceSummaryOut(BaseModel):
    state: Literal[
        "none", "requested", "active", "rejected", "revoked", "withdrawn", "superseded", "expired"
    ]
    ref: str | None = None
    expires_on: date | None = None


class AcceptanceOut(BaseModel):
    id: uuid.UUID
    ref: str
    risk: RiskBrief
    requested_by: OwnerOut
    approver: OwnerOut
    rationale: str
    expires_on: date
    status: Literal["requested", "approved", "rejected", "revoked", "withdrawn"]  # stored
    state: AcceptanceStateValue  # derived: adds `active`, `expired` and `superseded`
    bound_band: str | None  # the residual band the approval accepted
    decided_at: datetime | None
    decision_note: str | None
    revoked_at: datetime | None
    revoke_note: str | None
    requested_at: datetime
    can_decide: bool  # the caller is the eligible, nominated approver
    can_revoke: bool
    can_withdraw: bool  # an open request, and the caller is its requester or an owner


# --- Overview and reports (M7) --------------------------------------------------------------


class TileOut(BaseModel):
    """One Overview figure. `list` + `filter` name the filtered list it links to, which
    returns exactly `count` items (tested)."""

    key: str
    label: str
    count: int
    list: Literal["risks", "controls", "evidence", "remediation"]
    filter: dict[str, str]


class TopRiskOut(BaseModel):
    id: uuid.UUID
    ref: str
    title: str
    inherent_band: str | None
    residual_band: str
    residual: str  # "Likelihood 4 (Likely) x Impact 3 (Moderate) -> High", never a product
    reduction: Literal["no_reduction", "supported", "unsupported", "unknown"]
    acceptance: str


class OverviewOut(BaseModel):
    workspace: str
    is_demo: bool
    timezone: str
    generated_at: datetime
    today: date
    tiles: list[TileOut]
    top_risks: list[TopRiskOut]
    controls_effectiveness: dict[str, int]
    effectiveness_note: str = EFFECTIVENESS_NOTE


# --- Imported findings (M8, ADR-008) ---------------------------------------------------------

FindingStatusValue = Literal["open", "resolved", "not_retested"]
SeverityValue = Literal["info", "low", "medium", "high", "critical"]
TOOL_SEVERITY_NOTE = (
    "Severity is the tool's technical rating, not a business risk rating. Link the finding to "
    "a risk and rate the risk on the matrix."
)


class ImportSample(BaseModel):
    key: str
    title: str
    severity: str


class ImportPreviewOut(BaseModel):
    """Nothing has been written. Confirm with `confirm_token` and the same file."""

    tool: str
    input_format: str
    format_version: str
    run_id: str
    generated_at: str
    is_demo: bool
    file_sha256: str
    file_size: int
    findings_in_file: int
    counts: dict[str, int]
    samples: dict[str, list[ImportSample]]
    warnings: list[str]
    limitations: list[str]
    confirm_token: str
    expires_at: datetime


class FindingImportOut(BaseModel):
    id: uuid.UUID
    ref: str
    source_tool: str
    source_format: str
    format_version: str
    source_run_id: str
    source_generated_at: str
    source_is_demo: bool
    file_sha256: str
    file_size: int
    counts: dict[str, int]
    warnings: int
    evidence_id: uuid.UUID | None
    imported_by: uuid.UUID | None
    imported_at: datetime


class FindingOut(BaseModel):
    id: uuid.UUID
    ref: str
    source_tool: str
    source_key: str
    rule_id: str
    rule_version: str
    title: str
    severity: SeverityValue
    confidence: Literal["low", "medium", "high"]
    status_in_source: FindingStatusValue
    asset_type: str
    asset_identifier: str
    asset_display: str
    asset: AssetBrief | None
    risk: RiskBrief | None
    first_seen_at: datetime
    last_seen_at: datetime
    status_changed_at: datetime


class FindingDetailOut(FindingOut):
    observed: str
    inference: str
    impact: str
    remediation_hint: str
    verification: str
    framework_hints: list[str]
    remediation: list[RemediationOut]
    severity_note: str = TOOL_SEVERITY_NOTE


class FindingLink(StrictModel):
    """Set or clear (null) the linked asset and/or risk."""

    asset_id: uuid.UUID | None = None
    risk_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _something(self) -> FindingLink:
        if not self.model_fields_set:
            raise ValueError("provide asset_id and/or risk_id")
        return self


class FindingRiskCreate(StrictModel):
    owner_user_id: uuid.UUID
    review_date: date
    title: Title | None = None


class FindingRemediationCreate(StrictModel):
    owner_user_id: uuid.UUID
    due_date: date
    title: Title | None = None
