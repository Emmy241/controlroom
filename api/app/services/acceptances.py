"""Risk acceptance use cases (M6, PLAN §1.3, §1.4).

* A contributor (or above) requests acceptance of a risk with a rationale, an expiry within
  the workspace maximum and a nominated approver. The risk needs a residual rating.
* Only the nominated approver decides, and only if they are an owner who is neither the
  requester nor the risk owner, checked again at decision time (403 otherwise, audited).
* Approval binds the risk's current residual rating. A later residual rating makes the
  acceptance `superseded`; passing the expiry date makes it `expired`. Both are derived at
  read time. An owner may revoke an approved acceptance.
* Audit details carry IDs, references, states and dates, never the rationale or notes.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.domain import acceptance as rules
from app.domain.sod import approver_problem, decision_blocked
from app.models import (
    AcceptanceStatus,
    AuditOutcome,
    Risk,
    RiskAcceptance,
    User,
    Workspace,
    WorkspaceMember,
    WorkspaceRole,
)
from app.services import evidence as evidence_svc
from app.services import matrix as matrix_svc
from app.services.register import next_ref


class NotFoundError(Exception):
    pass


class InvalidError(ValueError):
    """User-safe reason (422)."""


class ConflictError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ForbiddenError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _now() -> datetime:
    return datetime.now(UTC)


def _audit(
    db: DbSession,
    actor: User,
    action: str,
    item: RiskAcceptance,
    details: dict[str, Any] | None = None,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
) -> None:
    audit.record(
        db,
        action=action,
        outcome=outcome,
        actor_id=actor.id,
        workspace_id=item.workspace_id,
        resource_type="risk_acceptance",
        resource_id=item.id,
        details={
            "ref": item.ref,
            "risk_id": str(item.risk_id),
            "status": item.status,
            **(details or {}),
        },
    )


def _role(db: DbSession, workspace_id: uuid.UUID, user_id: uuid.UUID) -> WorkspaceRole | None:
    return db.scalar(
        select(WorkspaceMember.role).where(
            WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.user_id == user_id
        )
    )


def current_residuals(db: DbSession, risk_ids: list[uuid.UUID]) -> dict[uuid.UUID, uuid.UUID]:
    latest = matrix_svc.current(db, risk_ids)
    return {rid: r.id for (rid, kind), r in latest.items() if kind == "residual"}


# --- reads ---------------------------------------------------------------------------------


def get(db: DbSession, risk: Risk, acceptance_id: uuid.UUID) -> RiskAcceptance:
    row = db.scalar(
        select(RiskAcceptance).where(
            RiskAcceptance.workspace_id == risk.workspace_id,
            RiskAcceptance.risk_id == risk.id,
            RiskAcceptance.id == acceptance_id,
        )
    )
    if row is None:
        raise NotFoundError
    return row


def for_risks(db: DbSession, risk_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[RiskAcceptance]]:
    out: dict[uuid.UUID, list[RiskAcceptance]] = {rid: [] for rid in risk_ids}
    if not risk_ids:
        return out
    for row in db.scalars(
        select(RiskAcceptance)
        .where(RiskAcceptance.risk_id.in_(risk_ids))
        .order_by(RiskAcceptance.requested_at.desc(), RiskAcceptance.ref.desc())
    ):
        out[row.risk_id].append(row)
    return out


def for_workspace(db: DbSession, workspace: Workspace) -> list[RiskAcceptance]:
    return list(
        db.scalars(
            select(RiskAcceptance)
            .where(RiskAcceptance.workspace_id == workspace.id)
            .order_by(RiskAcceptance.requested_at.desc(), RiskAcceptance.ref.desc())
        )
    )


def state_of(item: RiskAcceptance, current_residual: uuid.UUID | None, today: date) -> rules.State:
    return rules.state(
        status=item.status,
        expires_on=item.expires_on,
        bound_residual_rating_id=item.bound_residual_rating_id,
        current_residual_rating_id=current_residual,
        today=today,
    )


@dataclass(frozen=True)
class Summary:
    """What the risk register shows: the acceptance that matters now, if any."""

    state: str  # active | requested | expired | superseded | revoked | rejected | none
    ref: str | None
    expires_on: date | None

    @property
    def accepted(self) -> bool:
        return self.state == "active"


NONE = Summary("none", None, None)


def summaries(
    db: DbSession, workspace: Workspace, risk_ids: list[uuid.UUID]
) -> dict[uuid.UUID, Summary]:
    """Active first, then an open request, then the latest decision's derived state."""
    today = evidence_svc.today(workspace)
    residuals = current_residuals(db, risk_ids)
    out = {}
    for rid, items in for_risks(db, risk_ids).items():
        states = [(a, state_of(a, residuals.get(rid), today)) for a in items]
        chosen = (
            next((x for x in states if x[1] == "active"), None)
            or next((x for x in states if x[1] == "requested"), None)
            or (states[0] if states else None)
        )
        out[rid] = Summary(chosen[1], chosen[0].ref, chosen[0].expires_on) if chosen else NONE
    return out


# --- writes --------------------------------------------------------------------------------


def request(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    risk: Risk,
    rationale: str,
    expires_on: date,
    approver_user_id: uuid.UUID,
    now: datetime | None = None,
) -> RiskAcceptance:
    """`now` exists only for the demo seed (a backdated, since-expired acceptance); the API
    never passes it."""
    at = now or _now()
    if risk.archived_at is not None or risk.status == "closed":
        raise InvalidError("Archived or closed risks cannot be accepted.")
    if risk.id not in current_residuals(db, [risk.id]):
        raise InvalidError("Rate the residual risk first: an acceptance binds a residual rating.")
    problem = rules.expiry_problem(
        expires_on, evidence_svc.today(workspace, at), workspace.acceptance_max_days
    )
    if problem:
        raise InvalidError(problem)
    approver_role = _role(db, workspace.id, approver_user_id)
    reason = approver_problem(
        approver_user_id,
        requester_id=actor.id,
        risk_owner_id=risk.owner_user_id,
        approver_is_owner=approver_role == WorkspaceRole.OWNER,
    )
    if reason is not None:
        raise InvalidError(
            f"The nominated approver must be an owner who is neither the requester nor the "
            f"risk owner ({reason})."
        )
    item = RiskAcceptance(
        workspace_id=workspace.id,
        ref=next_ref(db, workspace.id, "ACC"),
        risk_id=risk.id,
        requested_by=actor.id,
        approver_user_id=approver_user_id,
        rationale=rationale,
        expires_on=expires_on,
        status=AcceptanceStatus.REQUESTED,
        requested_at=at,
    )
    db.add(item)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ConflictError("This risk already has an open acceptance request.") from None
    _audit(
        db,
        actor,
        "acceptance.request",
        item,
        {"expires_on": str(expires_on), "approver_user_id": str(approver_user_id)},
    )
    db.commit()
    db.refresh(item)
    return item


def _lock_requested(db: DbSession, item: RiskAcceptance) -> None:
    db.execute(select(RiskAcceptance.id).where(RiskAcceptance.id == item.id).with_for_update())
    db.refresh(item)


def decide(
    db: DbSession,
    *,
    actor: User,
    role: WorkspaceRole,
    workspace: Workspace,
    risk: Risk,
    item: RiskAcceptance,
    approve: bool,
    note: str | None,
    now: datetime | None = None,
) -> RiskAcceptance:
    _lock_requested(db, item)
    if item.status != AcceptanceStatus.REQUESTED:
        db.rollback()
        raise ConflictError("This acceptance has already been decided.")
    reason = decision_blocked(
        actor.id,
        nominated_id=item.approver_user_id,
        requester_id=item.requested_by,
        risk_owner_id=risk.owner_user_id,
        decider_is_owner=role == WorkspaceRole.OWNER,
    )
    if reason is not None:
        _audit(
            db,
            actor,
            "acceptance.approve" if approve else "acceptance.reject",
            item,
            {"reason": reason},
            AuditOutcome.DENIED,
        )
        db.commit()
        raise ForbiddenError(reason)
    now = now or _now()
    details: dict[str, Any] = {}
    if approve:
        residual = current_residuals(db, [risk.id]).get(risk.id)
        if residual is None:
            db.rollback()
            raise InvalidError("The risk has no residual rating to accept.")
        problem = rules.expiry_problem(
            item.expires_on, evidence_svc.today(workspace, now), workspace.acceptance_max_days
        )
        if problem:
            db.rollback()
            raise InvalidError(f"{problem} Ask for a new request.")
        item.bound_residual_rating_id = residual
        details["bound_residual_rating_id"] = str(residual)
        details["expires_on"] = str(item.expires_on)
    item.status = AcceptanceStatus.APPROVED if approve else AcceptanceStatus.REJECTED
    item.decided_by = actor.id
    item.decided_at = now
    item.decision_note = (note or "").strip() or None
    db.flush()
    _audit(db, actor, "acceptance.approve" if approve else "acceptance.reject", item, details)
    db.commit()
    db.refresh(item)
    return item


def revoke(db: DbSession, *, actor: User, item: RiskAcceptance, note: str) -> RiskAcceptance:
    _lock_requested(db, item)
    if item.status != AcceptanceStatus.APPROVED:
        db.rollback()
        raise ConflictError("Only an approved acceptance can be revoked.")
    item.status = AcceptanceStatus.REVOKED
    item.revoked_by = actor.id
    item.revoked_at = _now()
    item.revoke_note = note
    db.flush()
    _audit(db, actor, "acceptance.revoke", item)
    db.commit()
    db.refresh(item)
    return item


def withdraw(
    db: DbSession, *, actor: User, role: WorkspaceRole, item: RiskAcceptance
) -> RiskAcceptance:
    """Take back an open request: the requester, or any owner (for example when the
    nominated approver has left). A new request is possible afterwards."""
    _lock_requested(db, item)
    if item.status != AcceptanceStatus.REQUESTED:
        db.rollback()
        raise ConflictError("Only an open request can be withdrawn.")
    if actor.id != item.requested_by and role != WorkspaceRole.OWNER:
        _audit(
            db,
            actor,
            "acceptance.withdraw",
            item,
            {"reason": "not the requester or an owner"},
            AuditOutcome.DENIED,
        )
        db.commit()
        raise ForbiddenError("not the requester or an owner")
    item.status = AcceptanceStatus.WITHDRAWN
    item.withdrawn_by = actor.id
    item.withdrawn_at = _now()
    db.flush()
    _audit(db, actor, "acceptance.withdraw", item)
    db.commit()
    db.refresh(item)
    return item
