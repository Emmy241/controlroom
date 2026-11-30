"""Remediation use cases (M6, PLAN §1.3).

* Every query is scoped by the caller's workspace; a foreign ID behaves like a missing one.
* An action links to a risk and/or a control, has an owner and a due date, and moves through
  `domain/remediation.py`'s status flow. Overdue is derived at read time in the workspace's
  timezone.
* Closing is validation: an assessor or owner other than the action owner, a note, and at
  least one evidence version, re-verified against storage and not expired. The bound versions
  are recorded with their hash and can no longer be deleted.
* Audit details carry IDs, references, states, dates and hashes, never free text.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.domain import remediation as flow
from app.domain.sod import validation_blocked
from app.evidence.store import EvidenceStore
from app.models import (
    AuditOutcome,
    Control,
    Evidence,
    EvidenceVersion,
    Permission,
    RemediationAction,
    RemediationEvidence,
    RemediationStatus,
    Risk,
    User,
    VerificationResult,
    Workspace,
    WorkspaceRole,
)
from app.services import evidence as evidence_svc
from app.services import register as register_svc
from app.services.register import member_ids, next_ref


class NotFoundError(Exception):
    pass


class InvalidError(ValueError):
    """User-safe reason (422)."""


class ConflictError(Exception):
    """The action's state does not allow this (409)."""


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
    item: RemediationAction,
    details: dict[str, Any] | None = None,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
) -> None:
    audit.record(
        db,
        action=action,
        outcome=outcome,
        actor_id=actor.id,
        workspace_id=item.workspace_id,
        resource_type="remediation",
        resource_id=item.id,
        details={"ref": item.ref, "status": item.status, **(details or {})},
    )


# --- reads ---------------------------------------------------------------------------------


def get(db: DbSession, workspace_id: uuid.UUID, action_id: uuid.UUID) -> RemediationAction:
    row = db.scalar(
        select(RemediationAction).where(
            RemediationAction.workspace_id == workspace_id, RemediationAction.id == action_id
        )
    )
    if row is None:
        raise NotFoundError
    return row


def links(
    db: DbSession, items: list[RemediationAction]
) -> tuple[dict[uuid.UUID, Risk], dict[uuid.UUID, Control]]:
    risk_ids = {i.risk_id for i in items if i.risk_id}
    control_ids = {i.control_id for i in items if i.control_id}
    risks = (
        {r.id: r for r in db.scalars(select(Risk).where(Risk.id.in_(risk_ids)))} if risk_ids else {}
    )
    controls = (
        {c.id: c for c in db.scalars(select(Control).where(Control.id.in_(control_ids)))}
        if control_ids
        else {}
    )
    return risks, controls


def validation_evidence(
    db: DbSession, action: RemediationAction
) -> list[tuple[RemediationEvidence, EvidenceVersion, Evidence]]:
    rows = db.execute(
        select(RemediationEvidence, EvidenceVersion, Evidence)
        .join(EvidenceVersion, EvidenceVersion.id == RemediationEvidence.evidence_version_id)
        .join(Evidence, Evidence.id == EvidenceVersion.evidence_id)
        .where(RemediationEvidence.remediation_id == action.id)
        .order_by(Evidence.ref, EvidenceVersion.version_no)
    ).all()
    return [(b, v, e) for b, v, e in rows]


SORTABLE: dict[str, Any] = {
    "ref": RemediationAction.ref,
    "due_date": RemediationAction.due_date,
    "title": RemediationAction.title,
    "updated": RemediationAction.updated_at,
}


def list_actions(
    db: DbSession,
    workspace: Workspace,
    *,
    status: str | None,
    overdue: bool | None,
    risk_id: uuid.UUID | None,
    control_id: uuid.UUID | None,
    owner_user_id: uuid.UUID | None,
    q: str | None,
    sort: str,
    direction: str,
    limit: int,
    offset: int,
) -> tuple[list[RemediationAction], int]:
    stmt = select(RemediationAction).where(RemediationAction.workspace_id == workspace.id)
    for column, value in (
        (RemediationAction.status, status),
        (RemediationAction.risk_id, risk_id),
        (RemediationAction.control_id, control_id),
        (RemediationAction.owner_user_id, owner_user_id),
    ):
        if value is not None:
            stmt = stmt.where(column == value)
    if overdue is not None:
        open_ = RemediationAction.status.not_in(flow.TERMINAL)
        late = RemediationAction.due_date < evidence_svc.today(workspace)
        stmt = stmt.where(open_ & late) if overdue else stmt.where(~(open_ & late))
    if q:
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(
            or_(
                RemediationAction.title.ilike(pattern, escape="\\"),
                RemediationAction.ref.ilike(pattern, escape="\\"),
            )
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    column = SORTABLE[sort]
    ordered = column.desc() if direction == "desc" else column.asc()
    rows = db.scalars(stmt.order_by(ordered, RemediationAction.ref).limit(limit).offset(offset))
    return list(rows), int(total)


def for_risk(db: DbSession, risk: Risk) -> list[RemediationAction]:
    return list(
        db.scalars(
            select(RemediationAction)
            .where(RemediationAction.risk_id == risk.id)
            .order_by(RemediationAction.due_date, RemediationAction.ref)
        )
    )


def for_control(db: DbSession, control: Control) -> list[RemediationAction]:
    return list(
        db.scalars(
            select(RemediationAction)
            .where(RemediationAction.control_id == control.id)
            .order_by(RemediationAction.due_date, RemediationAction.ref)
        )
    )


def evidence_use_count(db: DbSession, evidence: Evidence) -> int:
    return int(
        db.scalar(
            select(func.count(func.distinct(RemediationEvidence.evidence_version_id)))
            .join(EvidenceVersion, EvidenceVersion.id == RemediationEvidence.evidence_version_id)
            .where(EvidenceVersion.evidence_id == evidence.id)
        )
        or 0
    )


# --- writes --------------------------------------------------------------------------------


def _linked(
    db: DbSession, workspace: Workspace, risk_id: uuid.UUID | None, control_id: uuid.UUID | None
) -> None:
    try:
        entities: list[Risk | Control] = []
        if risk_id is not None:
            entities.append(register_svc.get(db, Risk, workspace.id, risk_id))
        if control_id is not None:
            entities.append(register_svc.get(db, Control, workspace.id, control_id))
    except register_svc.NotFoundError:
        raise NotFoundError from None
    if any(e.archived_at is not None for e in entities):
        raise InvalidError("Archived records cannot be linked. Unarchive it first.")


def create(
    db: DbSession, *, actor: User, workspace: Workspace, data: dict[str, Any]
) -> RemediationAction:
    if data["owner_user_id"] not in member_ids(db, workspace.id):
        raise InvalidError("The owner must be a member of this workspace.")
    _linked(db, workspace, data.get("risk_id"), data.get("control_id"))
    item = RemediationAction(
        workspace_id=workspace.id,
        ref=next_ref(db, workspace.id, "RMD"),
        status=RemediationStatus.OPEN,
        created_by=actor.id,
        **data,
    )
    db.add(item)
    db.flush()
    _audit(
        db,
        actor,
        "remediation.create",
        item,
        {
            "risk_id": str(item.risk_id) if item.risk_id else None,
            "control_id": str(item.control_id) if item.control_id else None,
            "owner_user_id": str(item.owner_user_id),
            "due_date": str(item.due_date),
        },
    )
    db.commit()
    db.refresh(item)
    return item


def update(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    item: RemediationAction,
    changes: dict[str, Any],
) -> RemediationAction:
    if item.status in flow.TERMINAL:
        raise ConflictError
    if "owner_user_id" in changes and changes["owner_user_id"] not in member_ids(db, workspace.id):
        raise InvalidError("The owner must be a member of this workspace.")
    changed: dict[str, Any] = {}
    for field, value in changes.items():
        if getattr(item, field) != value:
            changed[field] = value
            setattr(item, field, value)
    if not changed:
        return item
    item.updated_at = _now()
    details: dict[str, Any] = {"fields": sorted(changed)}
    if "due_date" in changed:
        details["due_date"] = str(changed["due_date"])
    if "owner_user_id" in changed:
        details["owner_user_id"] = str(changed["owner_user_id"])
    _audit(db, actor, "remediation.update", item, details)
    db.commit()
    db.refresh(item)
    return item


def move(db: DbSession, *, actor: User, item: RemediationAction, target: str) -> RemediationAction:
    """A plain status change. Closing is never one: it is `validate`."""
    if not flow.can_move(item.status, target):
        raise ConflictError
    before = item.status
    item.status = target
    item.updated_at = _now()
    _audit(db, actor, "remediation.status_change", item, {"from": before, "to": target})
    db.commit()
    db.refresh(item)
    return item


def validate(
    db: DbSession,
    *,
    actor: User,
    role: WorkspaceRole,
    workspace: Workspace,
    item: RemediationAction,
    evidence_version_ids: list[uuid.UUID],
    note: str,
    store: EvidenceStore,
) -> RemediationAction:
    if not flow.can_validate(item.status):
        raise ConflictError
    reason = validation_blocked(
        actor.id,
        action_owner_id=item.owner_user_id,
        validator_can_assess=role.can(Permission.ASSURANCE_PERFORM),
    )
    if reason is not None:
        _audit(db, actor, "remediation.validate", item, {"reason": reason}, AuditOutcome.DENIED)
        db.commit()
        raise ForbiddenError(reason)
    if not evidence_version_ids:
        raise InvalidError("Closing needs at least one validation evidence version.")
    rows = db.execute(
        select(EvidenceVersion, Evidence)
        .join(Evidence, Evidence.id == EvidenceVersion.evidence_id)
        .where(
            EvidenceVersion.workspace_id == workspace.id,
            Evidence.workspace_id == workspace.id,
            EvidenceVersion.id.in_(evidence_version_ids),
        )
    ).all()
    if len(rows) != len(set(evidence_version_ids)):
        raise NotFoundError
    today = evidence_svc.today(workspace)
    expired = sorted(f"{e.ref} v{v.version_no}" for v, e in rows if e.review_by < today)
    if expired:
        raise InvalidError(f"Validation evidence has expired ({', '.join(expired)}).")
    failed = []
    for version, evidence in rows:
        if version.storage_key is None:
            continue
        check = evidence_svc.verify(
            db, actor=actor, evidence=evidence, version=version, store=store
        )
        if check.result != VerificationResult.MATCH:
            failed.append(f"{evidence.ref} v{version.version_no}")
    if failed:
        raise InvalidError(
            f"Integrity check failed for {', '.join(failed)}. Validation evidence must match "
            "its recorded hash."
        )
    db.execute(
        select(RemediationAction.id).where(RemediationAction.id == item.id).with_for_update()
    )
    db.refresh(item)
    if not flow.can_validate(item.status):
        db.rollback()
        raise ConflictError
    for version, _evidence in rows:
        db.add(
            RemediationEvidence(
                workspace_id=workspace.id,
                remediation_id=item.id,
                evidence_version_id=version.id,
                sha256_at_binding=version.sha256,
            )
        )
    db.flush()
    item.status = RemediationStatus.CLOSED
    item.validated_by = actor.id
    item.validated_at = _now()
    item.validation_note = note
    item.updated_at = item.validated_at
    db.flush()
    _audit(
        db,
        actor,
        "remediation.validate",
        item,
        {
            "from": "ready_for_validation",
            "to": "closed",
            "evidence": [
                {
                    "evidence_ref": e.ref,
                    "version_id": str(v.id),
                    "version_no": v.version_no,
                    "sha256": v.sha256,
                }
                for v, e in rows
            ],
        },
    )
    db.commit()
    db.refresh(item)
    return item
