"""Remediation actions (M6).

* Reads need `workspace.read`. Creating, editing and moving an action need `records.edit`.
* Closing is validation: `assurance.perform` (assessor or owner), and the validator may not
  be the action owner (403, audited). It needs a note and evidence, re-verified first.
* `closed` is never a plain status change, and closed or cancelled actions never change.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.evidence.store import EvidenceStore
from app.models import RemediationAction
from app.routers.remediation_views import remediation_outs
from app.schemas import (
    Page,
    RemediationCreate,
    RemediationDetailOut,
    RemediationOut,
    RemediationStatusChange,
    RemediationUpdate,
    RemediationValidation,
    ValidationEvidenceOut,
)
from app.security.deps import (
    AssurancePerformer,
    DbDep,
    RecordsEditor,
    WorkspaceAccess,
    WorkspaceReader,
)
from app.services import evidence as evidence_svc
from app.services import remediation as svc

router = APIRouter(prefix="/workspaces/{workspace_id}/remediation", tags=["remediation"])


def _store(request: Request) -> EvidenceStore:
    store: EvidenceStore = request.app.state.evidence_store
    return store


def _http(exc: Exception) -> HTTPException:
    if isinstance(exc, svc.NotFoundError):
        return HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    if isinstance(exc, svc.InvalidError):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc))
    if isinstance(exc, svc.ConflictError):
        return HTTPException(
            status.HTTP_409_CONFLICT,
            "This action's status does not allow that. Closed and cancelled actions never "
            "change; closing needs validation from 'ready for validation'.",
        )
    if isinstance(exc, svc.ForbiddenError):
        message = (
            "The action owner cannot validate their own action."
            if exc.reason == "own action"
            else "Only an assessor or owner can validate an action."
        )
        return HTTPException(status.HTTP_403_FORBIDDEN, message)
    raise exc


HANDLED = (svc.NotFoundError, svc.InvalidError, svc.ConflictError, svc.ForbiddenError)


def _detail(access: WorkspaceAccess, db: DbDep, item: RemediationAction) -> RemediationDetailOut:
    (summary,) = remediation_outs(db, access.workspace, [item])
    bound = svc.validation_evidence(db, item)
    latest = evidence_svc.latest_verifications(db, [v.id for _, v, _ in bound])
    return RemediationDetailOut(
        **summary.model_dump(),
        validation_note=item.validation_note,
        validation_evidence=[
            ValidationEvidenceOut(
                evidence_id=e.id,
                evidence_ref=e.ref,
                evidence_title=e.title,
                version_id=v.id,
                version_no=v.version_no,
                has_file=v.storage_key is not None,
                sha256_at_binding=b.sha256_at_binding,
                integrity=evidence_svc.integrity(v, latest.get(v.id)),
            )
            for b, v, e in bound
        ],
        caller_is_owner=item.owner_user_id == access.user.id,
        timezone=access.workspace.timezone,
    )


@router.get("", response_model=Page[RemediationOut])
def list_remediation(
    access: WorkspaceReader,
    db: DbDep,
    status_: Annotated[
        Literal["open", "in_progress", "ready_for_validation", "closed", "cancelled"] | None,
        Query(alias="status"),
    ] = None,
    overdue: bool | None = None,
    risk_id: uuid.UUID | None = None,
    control_id: uuid.UUID | None = None,
    owner_user_id: uuid.UUID | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    sort: Literal["ref", "due_date", "title", "updated"] = "due_date",
    direction: Literal["asc", "desc"] = "asc",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> Page[RemediationOut]:
    rows, total = svc.list_actions(
        db,
        access.workspace,
        status=status_,
        overdue=overdue,
        risk_id=risk_id,
        control_id=control_id,
        owner_user_id=owner_user_id,
        q=q,
        sort=sort,
        direction=direction,
        limit=limit,
        offset=offset,
    )
    return Page[RemediationOut](items=remediation_outs(db, access.workspace, rows), total=total)


@router.post("", response_model=RemediationDetailOut, status_code=status.HTTP_201_CREATED)
def create_remediation(
    body: RemediationCreate, access: RecordsEditor, db: DbDep
) -> RemediationDetailOut:
    try:
        item = svc.create(db, actor=access.user, workspace=access.workspace, data=body.model_dump())
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, item)


@router.get("/{action_id}", response_model=RemediationDetailOut)
def get_remediation(
    action_id: uuid.UUID, access: WorkspaceReader, db: DbDep
) -> RemediationDetailOut:
    try:
        item = svc.get(db, access.workspace.id, action_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, item)


@router.patch("/{action_id}", response_model=RemediationDetailOut)
def update_remediation(
    action_id: uuid.UUID, body: RemediationUpdate, access: RecordsEditor, db: DbDep
) -> RemediationDetailOut:
    try:
        item = svc.get(db, access.workspace.id, action_id)
        svc.update(
            db,
            actor=access.user,
            workspace=access.workspace,
            item=item,
            changes=body.model_dump(exclude_unset=True),
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, item)


@router.post("/{action_id}/status", response_model=RemediationDetailOut)
def change_status(
    action_id: uuid.UUID, body: RemediationStatusChange, access: RecordsEditor, db: DbDep
) -> RemediationDetailOut:
    try:
        item = svc.get(db, access.workspace.id, action_id)
        svc.move(db, actor=access.user, item=item, target=body.status)
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, item)


@router.post(
    "/{action_id}/validate",
    response_model=RemediationDetailOut,
    responses={
        403: {"description": "The validator is the action owner, or cannot assess"},
        409: {"description": "The action is not ready for validation"},
        422: {"description": "No evidence, expired evidence or a failed integrity check"},
    },
)
def validate_remediation(
    action_id: uuid.UUID,
    body: RemediationValidation,
    request: Request,
    access: AssurancePerformer,
    db: DbDep,
) -> RemediationDetailOut:
    """Close the action: an independent validator, a note and verified evidence."""
    try:
        item = svc.get(db, access.workspace.id, action_id)
        svc.validate(
            db,
            actor=access.user,
            role=access.role,
            workspace=access.workspace,
            item=item,
            evidence_version_ids=body.evidence_version_ids,
            note=body.validation_note,
            store=_store(request),
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, item)
