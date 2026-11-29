"""Use cases for the register (M2): assets, risks, controls, their links and mappings.

Every query is filtered by the workspace resolved from the caller's membership; an ID from
another workspace behaves exactly like a missing one (NotFoundError -> 404). Composite foreign
keys back this up in the database. Every mutation writes an audit row in the same transaction.
Audit details hold IDs, references and field names, never free-text bodies.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.domain.dependencies import check_new_edge
from app.models import (
    Asset,
    AssetDependency,
    Control,
    ControlMapping,
    FrameworkRef,
    Risk,
    RiskAsset,
    RiskControl,
    RiskFieldHistory,
    User,
    WorkspaceMember,
)


class NotFoundError(Exception):
    pass


class OwnerNotMemberError(Exception):
    pass


class ArchivedError(Exception):
    """An archived record cannot be newly linked."""


class DuplicateError(Exception):
    pass


PREFIX: dict[type, str] = {Asset: "AST", Risk: "RSK", Control: "CTL"}
RESOURCE: dict[type, str] = {Asset: "asset", Risk: "risk", Control: "control"}
# Material non-rating risk fields whose changes are kept in risk_field_history (PLAN §1.9).
RISK_HISTORY_FIELDS = ("owner_user_id", "treatment", "status", "review_date")
SortDir = Literal["asc", "desc"]


def _now() -> datetime:
    return datetime.now(UTC)


def next_ref(db: DbSession, workspace_id: uuid.UUID, prefix: str) -> str:
    """Allocate the next per-workspace reference atomically (AST-001, RSK-014, ...)."""
    value = db.execute(
        text(
            "INSERT INTO workspace_counters (workspace_id, prefix, last_value) "
            "VALUES (:w, :p, 1) ON CONFLICT (workspace_id, prefix) "
            "DO UPDATE SET last_value = workspace_counters.last_value + 1 "
            "RETURNING last_value"
        ),
        {"w": workspace_id, "p": prefix},
    ).scalar_one()
    return f"{prefix}-{int(value):03d}"


def member_ids(db: DbSession, workspace_id: uuid.UUID) -> set[uuid.UUID]:
    return set(
        db.scalars(
            select(WorkspaceMember.user_id).where(WorkspaceMember.workspace_id == workspace_id)
        )
    )


def _require_member(db: DbSession, workspace_id: uuid.UUID, user_id: uuid.UUID) -> None:
    if user_id not in member_ids(db, workspace_id):
        raise OwnerNotMemberError


def get[Entity: (Asset, Risk, Control)](
    db: DbSession, model: type[Entity], workspace_id: uuid.UUID, entity_id: uuid.UUID
) -> Entity:
    row = db.scalar(select(model).where(model.workspace_id == workspace_id, model.id == entity_id))
    if row is None:
        raise NotFoundError
    return row


def _linkable[Entity: (Asset, Risk, Control)](
    db: DbSession, model: type[Entity], workspace_id: uuid.UUID, entity_id: uuid.UUID
) -> Entity:
    row = get(db, model, workspace_id, entity_id)
    if row.archived_at is not None:
        raise ArchivedError
    return row


def _audit(
    db: DbSession,
    actor: User,
    action: str,
    entity: Asset | Risk | Control,
    details: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        actor_id=actor.id,
        workspace_id=entity.workspace_id,
        resource_type=RESOURCE[type(entity)],
        resource_id=entity.id,
        details={"ref": entity.ref, **(details or {})},
    )


# --- listing -------------------------------------------------------------------------------

SORTABLE: dict[type, dict[str, Any]] = {
    Asset: {
        "ref": Asset.ref,
        "name": Asset.name,
        "criticality": Asset.criticality,
        "updated": Asset.updated_at,
    },
    Risk: {
        "ref": Risk.ref,
        "title": Risk.title,
        "review_date": Risk.review_date,
        "updated": Risk.updated_at,
    },
    Control: {"ref": Control.ref, "title": Control.title, "updated": Control.updated_at},
}


def list_entities[Entity: (Asset, Risk, Control)](
    db: DbSession,
    model: type[Entity],
    workspace_id: uuid.UUID,
    *,
    filters: dict[str, Any],
    q: str | None,
    include_archived: bool,
    sort: str,
    direction: SortDir,
    limit: int,
    offset: int,
) -> tuple[list[Entity], int]:
    stmt = select(model).where(model.workspace_id == workspace_id)
    if not include_archived:
        stmt = stmt.where(model.archived_at.is_(None))
    for column, value in filters.items():
        if value is not None:
            stmt = stmt.where(getattr(model, column) == value)
    if q:
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        label = getattr(model, "name" if model is Asset else "title")
        stmt = stmt.where(
            or_(label.ilike(pattern, escape="\\"), model.ref.ilike(pattern, escape="\\"))
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    column = SORTABLE[model][sort]
    ordered = column.desc() if direction == "desc" else column.asc()
    rows = db.scalars(stmt.order_by(ordered, model.ref).limit(limit).offset(offset))
    return list(rows), int(total)


# --- create / update / archive -------------------------------------------------------------


def create[Entity: (Asset, Risk, Control)](
    db: DbSession,
    model: type[Entity],
    *,
    actor: User,
    workspace_id: uuid.UUID,
    data: dict[str, Any],
) -> Entity:
    _require_member(db, workspace_id, data["owner_user_id"])
    entity = model(workspace_id=workspace_id, ref=next_ref(db, workspace_id, PREFIX[model]), **data)
    db.add(entity)
    db.flush()
    _audit(db, actor, f"{RESOURCE[model]}.create", entity)
    db.commit()
    return entity


def update[Entity: (Asset, Risk, Control)](
    db: DbSession, entity: Entity, *, actor: User, changes: dict[str, Any]
) -> Entity:
    if "owner_user_id" in changes:
        _require_member(db, entity.workspace_id, changes["owner_user_id"])
    changed = []
    for field, value in changes.items():
        before = getattr(entity, field)
        if before == value:
            continue
        changed.append(field)
        if isinstance(entity, Risk) and field in RISK_HISTORY_FIELDS:
            db.add(
                RiskFieldHistory(
                    workspace_id=entity.workspace_id,
                    risk_id=entity.id,
                    field=field,
                    before=str(before),
                    after=str(value),
                    actor_user_id=actor.id,
                )
            )
        setattr(entity, field, value)
    if changed:
        entity.updated_at = _now()
        _audit(db, actor, f"{RESOURCE[type(entity)]}.update", entity, {"fields": sorted(changed)})
        db.commit()
    return entity


def set_archived[Entity: (Asset, Risk, Control)](
    db: DbSession, entity: Entity, *, actor: User, archived: bool
) -> Entity:
    if (entity.archived_at is not None) == archived:
        return entity
    entity.archived_at = _now() if archived else None
    entity.updated_at = _now()
    action = "archive" if archived else "unarchive"
    _audit(db, actor, f"{RESOURCE[type(entity)]}.{action}", entity)
    db.commit()
    return entity


# --- assets: dependencies ------------------------------------------------------------------


def dependencies(db: DbSession, asset: Asset) -> tuple[list[Asset], list[Asset]]:
    depends_on = db.scalars(
        select(Asset)
        .join(AssetDependency, AssetDependency.to_asset_id == Asset.id)
        .where(AssetDependency.from_asset_id == asset.id)
        .order_by(Asset.ref)
    )
    depended_on_by = db.scalars(
        select(Asset)
        .join(AssetDependency, AssetDependency.from_asset_id == Asset.id)
        .where(AssetDependency.to_asset_id == asset.id)
        .order_by(Asset.ref)
    )
    return list(depends_on), list(depended_on_by)


def add_dependency(db: DbSession, asset: Asset, *, actor: User, to_asset_id: uuid.UUID) -> None:
    if asset.archived_at is not None:
        raise ArchivedError
    target = _linkable(db, Asset, asset.workspace_id, to_asset_id)
    # Serialise dependency changes per workspace so two concurrent edges cannot form a cycle.
    db.execute(
        select(func.pg_advisory_xact_lock(func.hashtext(f"asset-deps:{asset.workspace_id}")))
    )
    edges = db.execute(
        select(AssetDependency.from_asset_id, AssetDependency.to_asset_id).where(
            AssetDependency.workspace_id == asset.workspace_id
        )
    ).all()
    check_new_edge([(a, b) for a, b in edges], asset.id, target.id)
    db.add(
        AssetDependency(
            workspace_id=asset.workspace_id, from_asset_id=asset.id, to_asset_id=target.id
        )
    )
    _audit(db, actor, "asset.dependency_add", asset, {"to": target.ref})
    db.commit()


def remove_dependency(db: DbSession, asset: Asset, *, actor: User, to_asset_id: uuid.UUID) -> None:
    edge = db.scalar(
        select(AssetDependency).where(
            AssetDependency.workspace_id == asset.workspace_id,
            AssetDependency.from_asset_id == asset.id,
            AssetDependency.to_asset_id == to_asset_id,
        )
    )
    if edge is None:
        raise NotFoundError
    target = get(db, Asset, asset.workspace_id, to_asset_id)
    db.delete(edge)
    _audit(db, actor, "asset.dependency_remove", asset, {"to": target.ref})
    db.commit()


# --- risks: links and history --------------------------------------------------------------


def risk_assets(db: DbSession, risk: Risk) -> list[Asset]:
    return list(
        db.scalars(
            select(Asset)
            .join(RiskAsset, RiskAsset.asset_id == Asset.id)
            .where(RiskAsset.risk_id == risk.id)
            .order_by(Asset.ref)
        )
    )


def risk_controls(db: DbSession, risk: Risk) -> list[tuple[Control, str]]:
    rows = db.execute(
        select(Control, RiskControl.note)
        .join(RiskControl, RiskControl.control_id == Control.id)
        .where(RiskControl.risk_id == risk.id)
        .order_by(Control.ref)
    ).all()
    return [(c, n) for c, n in rows]


def risks_for(db: DbSession, entity: Asset | Control) -> list[Risk]:
    link = RiskAsset if isinstance(entity, Asset) else RiskControl
    column = RiskAsset.asset_id if isinstance(entity, Asset) else RiskControl.control_id
    return list(
        db.scalars(
            select(Risk)
            .join(link, link.risk_id == Risk.id)
            .where(column == entity.id)
            .order_by(Risk.ref)
        )
    )


def _link(db: DbSession, row: RiskAsset | RiskControl) -> None:
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise DuplicateError from None


def link_asset(db: DbSession, risk: Risk, *, actor: User, asset_id: uuid.UUID) -> None:
    if risk.archived_at is not None:
        raise ArchivedError
    asset = _linkable(db, Asset, risk.workspace_id, asset_id)
    _link(db, RiskAsset(workspace_id=risk.workspace_id, risk_id=risk.id, asset_id=asset.id))
    _audit(db, actor, "risk.asset_link", risk, {"asset": asset.ref})
    db.commit()


def unlink_asset(db: DbSession, risk: Risk, *, actor: User, asset_id: uuid.UUID) -> None:
    row = db.scalar(
        select(RiskAsset).where(RiskAsset.risk_id == risk.id, RiskAsset.asset_id == asset_id)
    )
    if row is None:
        raise NotFoundError
    asset = get(db, Asset, risk.workspace_id, asset_id)
    db.delete(row)
    _audit(db, actor, "risk.asset_unlink", risk, {"asset": asset.ref})
    db.commit()


def link_control(
    db: DbSession, risk: Risk, *, actor: User, control_id: uuid.UUID, note: str
) -> None:
    if risk.archived_at is not None:
        raise ArchivedError
    control = _linkable(db, Control, risk.workspace_id, control_id)
    _link(
        db,
        RiskControl(
            workspace_id=risk.workspace_id, risk_id=risk.id, control_id=control.id, note=note
        ),
    )
    _audit(db, actor, "risk.control_link", risk, {"control": control.ref})
    db.commit()


def unlink_control(db: DbSession, risk: Risk, *, actor: User, control_id: uuid.UUID) -> None:
    row = db.scalar(
        select(RiskControl).where(
            RiskControl.risk_id == risk.id, RiskControl.control_id == control_id
        )
    )
    if row is None:
        raise NotFoundError
    control = get(db, Control, risk.workspace_id, control_id)
    db.delete(row)
    _audit(db, actor, "risk.control_unlink", risk, {"control": control.ref})
    db.commit()


def risk_history(db: DbSession, risk: Risk) -> list[RiskFieldHistory]:
    return list(
        db.scalars(
            select(RiskFieldHistory)
            .where(RiskFieldHistory.risk_id == risk.id)
            .order_by(RiskFieldHistory.changed_at.desc(), RiskFieldHistory.id)
        )
    )


# --- controls: framework mappings ----------------------------------------------------------


def mappings(db: DbSession, control: Control) -> list[ControlMapping]:
    return list(
        db.scalars(
            select(ControlMapping)
            .join(FrameworkRef, FrameworkRef.id == ControlMapping.framework_ref_id)
            .where(ControlMapping.control_id == control.id)
            .order_by(FrameworkRef.framework, FrameworkRef.ref_id)
        )
    )


def add_mapping(
    db: DbSession, control: Control, *, actor: User, framework_ref_id: int, rationale: str
) -> ControlMapping:
    if control.archived_at is not None:
        raise ArchivedError
    ref = db.get(FrameworkRef, framework_ref_id)
    if ref is None:
        raise NotFoundError
    mapping = ControlMapping(
        workspace_id=control.workspace_id,
        control_id=control.id,
        framework_ref_id=ref.id,
        rationale=rationale,
    )
    db.add(mapping)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise DuplicateError from None
    _audit(
        db,
        actor,
        "control.mapping_add",
        control,
        {"framework": ref.framework, "ref_id": ref.ref_id},
    )
    db.commit()
    return mapping


def remove_mapping(db: DbSession, control: Control, *, actor: User, mapping_id: uuid.UUID) -> None:
    mapping = db.scalar(
        select(ControlMapping).where(
            ControlMapping.control_id == control.id, ControlMapping.id == mapping_id
        )
    )
    if mapping is None:
        raise NotFoundError
    ref = mapping.framework_ref
    db.delete(mapping)
    _audit(
        db,
        actor,
        "control.mapping_remove",
        control,
        {"framework": ref.framework, "ref_id": ref.ref_id},
    )
    db.commit()


def framework_refs(
    db: DbSession, *, framework: str | None, q: str | None, limit: int
) -> list[FrameworkRef]:
    stmt = select(FrameworkRef)
    if framework:
        stmt = stmt.where(FrameworkRef.framework == framework)
    if q:
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(
            or_(
                FrameworkRef.ref_id.ilike(pattern, escape="\\"),
                FrameworkRef.label.ilike(pattern, escape="\\"),
            )
        )
    return list(db.scalars(stmt.order_by(FrameworkRef.framework, FrameworkRef.id).limit(limit)))
