"""Risk acceptances (M6).

* Reads need `workspace.read`. Requesting needs `records.edit`, with a rationale, an expiry
  within the workspace maximum and a nominated approver (an owner who is neither the
  requester nor the risk owner): all required, otherwise 422.
* Deciding needs `governance.decide` (owners) and is the nominated approver's alone: the
  requester, the risk owner or any other owner get 403 (audited). Revoking needs an owner.
* The state shown is derived: `active`, or `expired`/`superseded` at read time.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, status

from app.models import Risk
from app.routers.remediation_views import acceptance_outs
from app.schemas import AcceptanceCreate, AcceptanceDecision, AcceptanceOut, AcceptanceRevocation
from app.security.deps import DbDep, GovernanceDecider, RecordsEditor, WorkspaceReader
from app.services import acceptances as svc
from app.services import register as register_svc

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["acceptances"])

REASONS = {
    "self-approval": "Self-approval: the requester cannot decide their own request.",
    "risk owner": "The risk owner cannot approve the acceptance of their own risk.",
    "not an owner": "Only an owner can decide a risk acceptance.",
    "not the nominated approver": "Only the nominated approver can decide this request.",
    "not the requester or an owner": "Only the requester or an owner can withdraw a request.",
}


def _http(exc: Exception) -> HTTPException:
    if isinstance(exc, svc.NotFoundError | register_svc.NotFoundError):
        return HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    if isinstance(exc, svc.InvalidError):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc))
    if isinstance(exc, svc.ConflictError):
        return HTTPException(status.HTTP_409_CONFLICT, exc.message)
    if isinstance(exc, svc.ForbiddenError):
        return HTTPException(status.HTTP_403_FORBIDDEN, REASONS.get(exc.reason, exc.reason))
    raise exc


HANDLED = (
    svc.NotFoundError,
    register_svc.NotFoundError,
    svc.InvalidError,
    svc.ConflictError,
    svc.ForbiddenError,
)


@router.get("/acceptances", response_model=list[AcceptanceOut])
def list_workspace_acceptances(
    access: WorkspaceReader,
    db: DbDep,
    state: Annotated[
        Literal["requested", "active", "rejected", "revoked", "superseded", "expired"] | None,
        Query(),
    ] = None,
) -> list[AcceptanceOut]:
    """Every acceptance in the workspace (the approvals queue filters `state=requested`)."""
    rows = acceptance_outs(
        db,
        access.workspace,
        svc.for_workspace(db, access.workspace),
        caller=access.user,
        role=access.role,
    )
    return [a for a in rows if state is None or a.state == state]


@router.get("/risks/{risk_id}/acceptances", response_model=list[AcceptanceOut])
def list_risk_acceptances(
    risk_id: uuid.UUID, access: WorkspaceReader, db: DbDep
) -> list[AcceptanceOut]:
    try:
        risk = register_svc.get(db, Risk, access.workspace.id, risk_id)
    except HANDLED as exc:
        raise _http(exc) from None
    items = svc.for_risks(db, [risk.id])[risk.id]
    return acceptance_outs(db, access.workspace, items, caller=access.user, role=access.role)


@router.post(
    "/risks/{risk_id}/acceptances",
    response_model=AcceptanceOut,
    status_code=status.HTTP_201_CREATED,
    responses={409: {"description": "The risk already has an open request"}},
)
def request_acceptance(
    risk_id: uuid.UUID, body: AcceptanceCreate, access: RecordsEditor, db: DbDep
) -> AcceptanceOut:
    try:
        risk = register_svc.get(db, Risk, access.workspace.id, risk_id)
        item = svc.request(
            db,
            actor=access.user,
            workspace=access.workspace,
            risk=risk,
            rationale=body.rationale,
            expires_on=body.expires_on,
            approver_user_id=body.approver_user_id,
        )
    except HANDLED as exc:
        raise _http(exc) from None
    (out,) = acceptance_outs(db, access.workspace, [item], caller=access.user, role=access.role)
    return out


@router.post(
    "/risks/{risk_id}/acceptances/{acceptance_id}/decision",
    response_model=AcceptanceOut,
    responses={
        403: {"description": "Not the eligible, nominated approver"},
        409: {"description": "Already decided"},
    },
)
def decide_acceptance(
    risk_id: uuid.UUID,
    acceptance_id: uuid.UUID,
    body: AcceptanceDecision,
    access: GovernanceDecider,
    db: DbDep,
) -> AcceptanceOut:
    try:
        risk = register_svc.get(db, Risk, access.workspace.id, risk_id)
        item = svc.get(db, risk, acceptance_id)
        svc.decide(
            db,
            actor=access.user,
            role=access.role,
            workspace=access.workspace,
            risk=risk,
            item=item,
            approve=body.decision == "approve",
            note=body.note,
        )
    except HANDLED as exc:
        raise _http(exc) from None
    (out,) = acceptance_outs(db, access.workspace, [item], caller=access.user, role=access.role)
    return out


@router.post(
    "/risks/{risk_id}/acceptances/{acceptance_id}/revoke",
    response_model=AcceptanceOut,
    responses={409: {"description": "Not an approved acceptance"}},
)
def revoke_acceptance(
    risk_id: uuid.UUID,
    acceptance_id: uuid.UUID,
    body: AcceptanceRevocation,
    access: GovernanceDecider,
    db: DbDep,
) -> AcceptanceOut:
    try:
        risk = register_svc.get(db, Risk, access.workspace.id, risk_id)
        item = svc.get(db, risk, acceptance_id)
        svc.revoke(db, actor=access.user, item=item, note=body.note)
    except HANDLED as exc:
        raise _http(exc) from None
    (out,) = acceptance_outs(db, access.workspace, [item], caller=access.user, role=access.role)
    return out


@router.post(
    "/risks/{risk_id}/acceptances/{acceptance_id}/withdraw",
    response_model=AcceptanceOut,
    responses={
        403: {"description": "Not the requester or an owner"},
        409: {"description": "Not an open request"},
    },
)
def withdraw_acceptance(
    risk_id: uuid.UUID, acceptance_id: uuid.UUID, access: RecordsEditor, db: DbDep
) -> AcceptanceOut:
    """Take back an open request, e.g. when the nominated approver has left."""
    try:
        risk = register_svc.get(db, Risk, access.workspace.id, risk_id)
        item = svc.get(db, risk, acceptance_id)
        svc.withdraw(db, actor=access.user, role=access.role, item=item)
    except HANDLED as exc:
        raise _http(exc) from None
    (out,) = acceptance_outs(db, access.workspace, [item], caller=access.user, role=access.role)
    return out
