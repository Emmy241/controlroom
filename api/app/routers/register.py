"""The register (M2): assets, risks, controls, links and framework mappings.

Reads need `workspace.read`; every change needs `records.edit` (contributor and above).
Archiving is reversible and audited, so it needs no confirmation token (ADR-007).
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Response, status

from app.domain import effectiveness as rules
from app.domain.dependencies import DependencyError
from app.models import (
    Asset,
    AssetKind,
    Classification,
    Control,
    ControlStatus,
    ControlType,
    Risk,
    RiskStatus,
    Treatment,
    Workspace,
)
from app.routers import snapshot
from app.routers.assurance_views import assessment_briefs, effectiveness_out
from app.routers.briefs import control_brief as _control_brief
from app.routers.briefs import owner_out as _owner
from app.routers.briefs import risk_brief as _risk_brief
from app.routers.matrix import ratings_summary
from app.routers.remediation_views import (
    acceptance_outs,
    acceptance_summaries,
    finding_brief,
    remediation_outs,
)
from app.schemas import (
    AssetBrief,
    AssetCreate,
    AssetDetailOut,
    AssetOut,
    AssetUpdate,
    ControlCreate,
    ControlDetailOut,
    ControlOut,
    ControlUpdate,
    DependencyAdd,
    FrameworkRefOut,
    LinkedControlOut,
    MappingAdd,
    MappingOut,
    Page,
    RiskAssetLink,
    RiskControlLink,
    RiskCreate,
    RiskDetailOut,
    RiskHistoryOut,
    RiskOut,
    RiskUpdate,
)
from app.security.deps import DbDep, RecordsEditor, WorkspaceAccess, WorkspaceReader
from app.services import acceptances as acceptance_svc
from app.services import assessments as assessment_svc
from app.services import evidence as evidence_svc
from app.services import findings as findings_svc
from app.services import matrix as matrix_svc
from app.services import register as svc
from app.services import remediation as remediation_svc

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["register"])
DERIVED_SCAN = 100_000  # derived filters are applied in memory over the workspace's rows

Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=100_000)]
Search = Annotated[str | None, Query(max_length=100)]
Direction = Literal["asc", "desc"]


def _http(exc: Exception) -> HTTPException:
    if isinstance(exc, svc.NotFoundError):
        return HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    if isinstance(exc, svc.OwnerNotMemberError):
        return HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The owner must be a member of this workspace."
        )
    if isinstance(exc, svc.ArchivedError):
        return HTTPException(
            status.HTTP_409_CONFLICT, "Archived records cannot be linked. Unarchive it first."
        )
    if isinstance(exc, svc.DuplicateError):
        return HTTPException(status.HTTP_409_CONFLICT, "This link already exists.")
    if isinstance(exc, DependencyError):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc))
    raise exc


HANDLED = (
    svc.NotFoundError,
    svc.OwnerNotMemberError,
    svc.ArchivedError,
    svc.DuplicateError,
    DependencyError,
)


def _asset_brief(a: Asset) -> AssetBrief:
    return AssetBrief(
        id=a.id, ref=a.ref, name=a.name, kind=AssetKind(a.kind), archived=a.archived_at is not None
    )


def _common(entity: Asset | Risk | Control, members: set[uuid.UUID]) -> dict[str, Any]:
    return {
        "id": entity.id,
        "ref": entity.ref,
        "owner": _owner(entity.owner, members),
        "archived_at": entity.archived_at,
        "created_at": entity.created_at,
        "updated_at": entity.updated_at,
    }


def _asset_out(a: Asset, members: set[uuid.UUID]) -> AssetOut:
    return AssetOut(
        **_common(a, members),
        kind=AssetKind(a.kind),
        name=a.name,
        description=a.description,
        classification=Classification(a.classification),
        criticality=a.criticality,
    )


def _risk_out(r: Risk, members: set[uuid.UUID]) -> RiskOut:
    return RiskOut(
        **_common(r, members),
        title=r.title,
        scenario=r.scenario,
        threat=r.threat,
        vulnerability=r.vulnerability,
        impact_description=r.impact_description,
        treatment=Treatment(r.treatment),
        status=RiskStatus(r.status),
        review_date=r.review_date,
    )


def _control_out(
    c: Control, members: set[uuid.UUID], effectiveness: rules.Effectiveness
) -> ControlOut:
    return ControlOut(
        **_common(c, members),
        title=c.title,
        statement=c.statement,
        objective=c.objective,
        type=c.type,
        nature=c.nature,
        frequency=c.frequency,
        status=ControlStatus(c.status),
        effectiveness=effectiveness_out(effectiveness),
    )


# --- assets --------------------------------------------------------------------------------


def _asset_detail(db: DbDep, asset: Asset) -> AssetDetailOut:
    members = svc.member_ids(db, asset.workspace_id)
    depends_on, depended_on_by = svc.dependencies(db, asset)
    return AssetDetailOut(
        **_asset_out(asset, members).model_dump(),
        depends_on=[_asset_brief(a) for a in depends_on],
        depended_on_by=[_asset_brief(a) for a in depended_on_by],
        risks=[_risk_brief(r) for r in svc.risks_for(db, asset)],
        findings=[finding_brief(f) for f in findings_svc.for_asset(db, asset)],
    )


@router.get("/assets", response_model=Page[AssetOut])
def list_assets(
    access: WorkspaceReader,
    db: DbDep,
    q: Search = None,
    kind: AssetKind | None = None,
    classification: Classification | None = None,
    criticality: Annotated[int | None, Query(ge=1, le=5)] = None,
    include_archived: bool = False,
    sort: Literal["ref", "name", "criticality", "updated"] = "ref",
    direction: Direction = "asc",
    limit: Limit = 50,
    offset: Offset = 0,
) -> Page[AssetOut]:
    rows, total = svc.list_entities(
        db,
        Asset,
        access.workspace.id,
        filters={"kind": kind, "classification": classification, "criticality": criticality},
        q=q,
        include_archived=include_archived,
        sort=sort,
        direction=direction,
        limit=limit,
        offset=offset,
    )
    members = svc.member_ids(db, access.workspace.id)
    return Page[AssetOut](items=[_asset_out(a, members) for a in rows], total=total)


@router.post("/assets", response_model=AssetDetailOut, status_code=status.HTTP_201_CREATED)
def create_asset(body: AssetCreate, access: RecordsEditor, db: DbDep) -> AssetDetailOut:
    try:
        asset = svc.create(
            db, Asset, actor=access.user, workspace_id=access.workspace.id, data=body.model_dump()
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _asset_detail(db, asset)


@router.get("/assets/{asset_id}", response_model=AssetDetailOut)
def get_asset(asset_id: uuid.UUID, access: WorkspaceReader, db: DbDep) -> AssetDetailOut:
    try:
        return _asset_detail(db, svc.get(db, Asset, access.workspace.id, asset_id))
    except HANDLED as exc:
        raise _http(exc) from None


@router.patch("/assets/{asset_id}", response_model=AssetDetailOut)
def update_asset(
    asset_id: uuid.UUID, body: AssetUpdate, access: RecordsEditor, db: DbDep
) -> AssetDetailOut:
    try:
        asset = svc.get(db, Asset, access.workspace.id, asset_id)
        svc.update(db, asset, actor=access.user, changes=body.model_dump(exclude_unset=True))
    except HANDLED as exc:
        raise _http(exc) from None
    return _asset_detail(db, asset)


@router.post("/assets/{asset_id}/archive", response_model=AssetDetailOut)
def archive_asset(asset_id: uuid.UUID, access: RecordsEditor, db: DbDep) -> AssetDetailOut:
    try:
        asset = svc.get(db, Asset, access.workspace.id, asset_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _asset_detail(db, svc.set_archived(db, asset, actor=access.user, archived=True))


@router.post("/assets/{asset_id}/unarchive", response_model=AssetDetailOut)
def unarchive_asset(asset_id: uuid.UUID, access: RecordsEditor, db: DbDep) -> AssetDetailOut:
    try:
        asset = svc.get(db, Asset, access.workspace.id, asset_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _asset_detail(db, svc.set_archived(db, asset, actor=access.user, archived=False))


@router.post(
    "/assets/{asset_id}/dependencies",
    response_model=AssetDetailOut,
    status_code=status.HTTP_201_CREATED,
)
def add_dependency(
    asset_id: uuid.UUID, body: DependencyAdd, access: RecordsEditor, db: DbDep
) -> AssetDetailOut:
    """`asset_id` depends on `to_asset_id`. Self-edges, duplicates and cycles are refused."""
    try:
        asset = svc.get(db, Asset, access.workspace.id, asset_id)
        svc.add_dependency(db, asset, actor=access.user, to_asset_id=body.to_asset_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _asset_detail(db, asset)


@router.delete(
    "/assets/{asset_id}/dependencies/{to_asset_id}", status_code=status.HTTP_204_NO_CONTENT
)
def remove_dependency(
    asset_id: uuid.UUID, to_asset_id: uuid.UUID, access: RecordsEditor, db: DbDep
) -> Response:
    try:
        asset = svc.get(db, Asset, access.workspace.id, asset_id)
        svc.remove_dependency(db, asset, actor=access.user, to_asset_id=to_asset_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- risks ---------------------------------------------------------------------------------


def _risk_detail(db: DbDep, risk: Risk, access: WorkspaceAccess) -> RiskDetailOut:
    workspace = access.workspace
    members = svc.member_ids(db, risk.workspace_id)
    summary = ratings_summary(db, workspace, risk)
    linked = svc.risk_controls(db, risk)
    effective = assessment_svc.control_effectiveness(db, workspace, [c.id for c, _ in linked])
    out = _risk_out(risk, members)
    out.acceptance = acceptance_summaries(db, workspace, [risk.id])[risk.id]
    out.inherent_band = summary.inherent.band if summary.inherent else None
    out.residual_band = summary.residual.band if summary.residual else None
    return RiskDetailOut(
        **out.model_dump(),
        assets=[_asset_brief(a) for a in svc.risk_assets(db, risk)],
        controls=[
            LinkedControlOut(
                **_control_brief(c).model_dump(),
                note=note,
                effectiveness=effectiveness_out(effective[c.id]),
            )
            for c, note in linked
        ],
        ratings=summary,
        acceptances=acceptance_outs(
            db,
            workspace,
            acceptance_svc.for_risks(db, [risk.id])[risk.id],
            caller=access.user,
            role=access.role,
        ),
        remediation=remediation_outs(db, workspace, remediation_svc.for_risk(db, risk)),
        acceptance_max_days=workspace.acceptance_max_days,
        findings=[finding_brief(f) for f in findings_svc.for_risk(db, risk)],
    )


@router.get("/risks", response_model=Page[RiskOut])
def list_risks(
    access: WorkspaceReader,
    db: DbDep,
    q: Search = None,
    status_: Annotated[RiskStatus | None, Query(alias="status")] = None,
    treatment: Treatment | None = None,
    owner_user_id: uuid.UUID | None = None,
    include_archived: bool = False,
    sort: Literal["ref", "title", "review_date", "updated"] = "ref",
    direction: Direction = "asc",
    limit: Limit = 50,
    offset: Offset = 0,
    reduction: Literal["no_reduction", "supported", "unsupported", "unknown"] | None = None,
    acceptance: Literal[
        "requested",
        "active",
        "expiring",
        "expired",
        "superseded",
        "revoked",
        "rejected",
        "withdrawn",
    ]
    | None = None,
) -> Page[RiskOut]:
    """`reduction` and `acceptance` filter on derived state (M7): the same derivation as the
    Overview tiles that link here, so a tile's count and this list's total agree."""
    derived_filter = reduction is not None or acceptance is not None
    rows, total = svc.list_entities(
        db,
        Risk,
        access.workspace.id,
        filters={"status": status_, "treatment": treatment, "owner_user_id": owner_user_id},
        q=q,
        include_archived=include_archived,
        sort=sort,
        direction=direction,
        limit=DERIVED_SCAN if derived_filter else limit,
        offset=0 if derived_filter else offset,
    )
    if derived_filter:
        derived = snapshot.risk_derived(db, access.workspace, rows)
        today = evidence_svc.today(access.workspace)
        rows = [
            r
            for r in rows
            if (reduction is None or derived[r.id].reduction == reduction)
            and (acceptance is None or derived[r.id].matches_acceptance(acceptance, today))
        ]
        total = len(rows)
        rows = rows[offset : offset + limit]
    members = svc.member_ids(db, access.workspace.id)
    latest = matrix_svc.current(db, [r.id for r in rows])
    accepted = acceptance_summaries(db, access.workspace, [r.id for r in rows])
    items = []
    for r in rows:
        out = _risk_out(r, members)
        out.acceptance = accepted[r.id]
        inherent, residual = latest.get((r.id, "inherent")), latest.get((r.id, "residual"))
        out.inherent_band = inherent.band if inherent else None
        out.residual_band = residual.band if residual else None
        items.append(out)
    return Page[RiskOut](items=items, total=total)


@router.post("/risks", response_model=RiskDetailOut, status_code=status.HTTP_201_CREATED)
def create_risk(body: RiskCreate, access: RecordsEditor, db: DbDep) -> RiskDetailOut:
    try:
        risk = svc.create(
            db, Risk, actor=access.user, workspace_id=access.workspace.id, data=body.model_dump()
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _risk_detail(db, risk, access)


@router.get("/risks/{risk_id}", response_model=RiskDetailOut)
def get_risk(risk_id: uuid.UUID, access: WorkspaceReader, db: DbDep) -> RiskDetailOut:
    try:
        return _risk_detail(db, svc.get(db, Risk, access.workspace.id, risk_id), access)
    except HANDLED as exc:
        raise _http(exc) from None


@router.patch("/risks/{risk_id}", response_model=RiskDetailOut)
def update_risk(
    risk_id: uuid.UUID, body: RiskUpdate, access: RecordsEditor, db: DbDep
) -> RiskDetailOut:
    try:
        risk = svc.get(db, Risk, access.workspace.id, risk_id)
        if risk.status == RiskStatus.ACCEPTED and "status" in body.model_fields_set:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "An accepted risk changes status only through its acceptance.",
            )
        svc.update(db, risk, actor=access.user, changes=body.model_dump(exclude_unset=True))
    except HANDLED as exc:
        raise _http(exc) from None
    return _risk_detail(db, risk, access)


@router.post("/risks/{risk_id}/archive", response_model=RiskDetailOut)
def archive_risk(risk_id: uuid.UUID, access: RecordsEditor, db: DbDep) -> RiskDetailOut:
    try:
        risk = svc.get(db, Risk, access.workspace.id, risk_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _risk_detail(db, svc.set_archived(db, risk, actor=access.user, archived=True), access)


@router.post("/risks/{risk_id}/unarchive", response_model=RiskDetailOut)
def unarchive_risk(risk_id: uuid.UUID, access: RecordsEditor, db: DbDep) -> RiskDetailOut:
    try:
        risk = svc.get(db, Risk, access.workspace.id, risk_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _risk_detail(db, svc.set_archived(db, risk, actor=access.user, archived=False), access)


@router.get("/risks/{risk_id}/history", response_model=list[RiskHistoryOut])
def risk_history(risk_id: uuid.UUID, access: WorkspaceReader, db: DbDep) -> list[RiskHistoryOut]:
    try:
        risk = svc.get(db, Risk, access.workspace.id, risk_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return [RiskHistoryOut.model_validate(h) for h in svc.risk_history(db, risk)]


@router.post(
    "/risks/{risk_id}/assets", response_model=RiskDetailOut, status_code=status.HTTP_201_CREATED
)
def link_asset(
    risk_id: uuid.UUID, body: RiskAssetLink, access: RecordsEditor, db: DbDep
) -> RiskDetailOut:
    try:
        risk = svc.get(db, Risk, access.workspace.id, risk_id)
        svc.link_asset(db, risk, actor=access.user, asset_id=body.asset_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _risk_detail(db, risk, access)


@router.delete("/risks/{risk_id}/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def unlink_asset(
    risk_id: uuid.UUID, asset_id: uuid.UUID, access: RecordsEditor, db: DbDep
) -> Response:
    try:
        risk = svc.get(db, Risk, access.workspace.id, risk_id)
        svc.unlink_asset(db, risk, actor=access.user, asset_id=asset_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/risks/{risk_id}/controls", response_model=RiskDetailOut, status_code=status.HTTP_201_CREATED
)
def link_control(
    risk_id: uuid.UUID, body: RiskControlLink, access: RecordsEditor, db: DbDep
) -> RiskDetailOut:
    try:
        risk = svc.get(db, Risk, access.workspace.id, risk_id)
        svc.link_control(db, risk, actor=access.user, control_id=body.control_id, note=body.note)
    except HANDLED as exc:
        raise _http(exc) from None
    return _risk_detail(db, risk, access)


@router.delete("/risks/{risk_id}/controls/{control_id}", status_code=status.HTTP_204_NO_CONTENT)
def unlink_control(
    risk_id: uuid.UUID, control_id: uuid.UUID, access: RecordsEditor, db: DbDep
) -> Response:
    try:
        risk = svc.get(db, Risk, access.workspace.id, risk_id)
        svc.unlink_control(db, risk, actor=access.user, control_id=control_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- controls ------------------------------------------------------------------------------


def _control_detail(db: DbDep, control: Control) -> ControlDetailOut:
    members = svc.member_ids(db, control.workspace_id)
    workspace = db.get(Workspace, control.workspace_id)
    assert workspace is not None  # noqa: S101 - foreign key
    effective = assessment_svc.control_effectiveness(db, workspace, [control.id])[control.id]
    return ControlDetailOut(
        **_control_out(control, members, effective).model_dump(),
        mappings=[
            MappingOut(
                id=m.id,
                framework_ref=FrameworkRefOut.model_validate(m.framework_ref),
                rationale=m.rationale,
            )
            for m in svc.mappings(db, control)
        ],
        risks=[_risk_brief(r) for r in svc.risks_for(db, control)],
        assessments=assessment_briefs(db, workspace, assessment_svc.for_control(db, control)),
        remediation=remediation_outs(db, workspace, remediation_svc.for_control(db, control)),
    )


@router.get("/controls", response_model=Page[ControlOut])
def list_controls(
    access: WorkspaceReader,
    db: DbDep,
    q: Search = None,
    status_: Annotated[ControlStatus | None, Query(alias="status")] = None,
    type_: Annotated[ControlType | None, Query(alias="type")] = None,
    owner_user_id: uuid.UUID | None = None,
    include_archived: bool = False,
    sort: Literal["ref", "title", "updated"] = "ref",
    direction: Direction = "asc",
    limit: Limit = 50,
    offset: Offset = 0,
    effectiveness: Literal[
        "effective", "partially_effective", "ineffective", "not_tested", "tested"
    ]
    | None = None,
) -> Page[ControlOut]:
    """`effectiveness` filters on the derived current effectiveness (M7); `tested` means
    anything but `not_tested`."""
    rows, total = svc.list_entities(
        db,
        Control,
        access.workspace.id,
        filters={"status": status_, "type": type_, "owner_user_id": owner_user_id},
        q=q,
        include_archived=include_archived,
        sort=sort,
        direction=direction,
        limit=DERIVED_SCAN if effectiveness else limit,
        offset=0 if effectiveness else offset,
    )
    members = svc.member_ids(db, access.workspace.id)
    effective = assessment_svc.control_effectiveness(db, access.workspace, [c.id for c in rows])
    if effectiveness:
        rows = [c for c in rows if snapshot.effectiveness_matches(effective[c.id], effectiveness)]
        total = len(rows)
        rows = rows[offset : offset + limit]
    return Page[ControlOut](
        items=[_control_out(c, members, effective[c.id]) for c in rows], total=total
    )


@router.post("/controls", response_model=ControlDetailOut, status_code=status.HTTP_201_CREATED)
def create_control(body: ControlCreate, access: RecordsEditor, db: DbDep) -> ControlDetailOut:
    try:
        control = svc.create(
            db, Control, actor=access.user, workspace_id=access.workspace.id, data=body.model_dump()
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _control_detail(db, control)


@router.get("/controls/{control_id}", response_model=ControlDetailOut)
def get_control(control_id: uuid.UUID, access: WorkspaceReader, db: DbDep) -> ControlDetailOut:
    try:
        return _control_detail(db, svc.get(db, Control, access.workspace.id, control_id))
    except HANDLED as exc:
        raise _http(exc) from None


@router.patch("/controls/{control_id}", response_model=ControlDetailOut)
def update_control(
    control_id: uuid.UUID, body: ControlUpdate, access: RecordsEditor, db: DbDep
) -> ControlDetailOut:
    try:
        control = svc.get(db, Control, access.workspace.id, control_id)
        svc.update(db, control, actor=access.user, changes=body.model_dump(exclude_unset=True))
    except HANDLED as exc:
        raise _http(exc) from None
    return _control_detail(db, control)


@router.post("/controls/{control_id}/archive", response_model=ControlDetailOut)
def archive_control(control_id: uuid.UUID, access: RecordsEditor, db: DbDep) -> ControlDetailOut:
    try:
        control = svc.get(db, Control, access.workspace.id, control_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _control_detail(db, svc.set_archived(db, control, actor=access.user, archived=True))


@router.post("/controls/{control_id}/unarchive", response_model=ControlDetailOut)
def unarchive_control(control_id: uuid.UUID, access: RecordsEditor, db: DbDep) -> ControlDetailOut:
    try:
        control = svc.get(db, Control, access.workspace.id, control_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _control_detail(db, svc.set_archived(db, control, actor=access.user, archived=False))


@router.post(
    "/controls/{control_id}/mappings",
    response_model=ControlDetailOut,
    status_code=status.HTTP_201_CREATED,
)
def add_mapping(
    control_id: uuid.UUID, body: MappingAdd, access: RecordsEditor, db: DbDep
) -> ControlDetailOut:
    """An indicative mapping with a rationale. Never a statement of compliance (ADR-009)."""
    try:
        control = svc.get(db, Control, access.workspace.id, control_id)
        svc.add_mapping(
            db,
            control,
            actor=access.user,
            framework_ref_id=body.framework_ref_id,
            rationale=body.rationale,
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _control_detail(db, control)


@router.delete(
    "/controls/{control_id}/mappings/{mapping_id}", status_code=status.HTTP_204_NO_CONTENT
)
def remove_mapping(
    control_id: uuid.UUID, mapping_id: uuid.UUID, access: RecordsEditor, db: DbDep
) -> Response:
    try:
        control = svc.get(db, Control, access.workspace.id, control_id)
        svc.remove_mapping(db, control, actor=access.user, mapping_id=mapping_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/framework-refs", response_model=list[FrameworkRefOut])
def list_framework_refs(
    access: WorkspaceReader,
    db: DbDep,
    framework: Literal["NIST-CSF", "ISO27001"] | None = None,
    q: Search = None,
    limit: Annotated[int, Query(ge=1, le=300)] = 300,
) -> list[FrameworkRefOut]:
    """The read-only reference catalog. Labels for ISO 27001 are ControlRoom's own
    paraphrases; mappings are indicative only (ADR-009)."""
    return [
        FrameworkRefOut.model_validate(r)
        for r in svc.framework_refs(db, framework=framework, q=q, limit=limit)
    ]
