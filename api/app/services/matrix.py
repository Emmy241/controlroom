"""Risk matrix versions and ratings (M3, ADR-006).

* A version is validated by `app.domain.matrix.parse`, numbered n+1 and never edited after.
  Activation moves `workspaces.active_matrix_version_id`.
* A rating uses the active version at the moment it is made. The band comes from the matrix
  cell, never from the client, and nothing multiplies likelihood by impact.
* Ratings are append-only; "current" means the latest rating of a kind.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.domain.matrix import DEFAULT_MATRIX_V1, ControlState, Matrix, parse, reduction_support
from app.models import (
    ActorType,
    MatrixVersion,
    Risk,
    RiskControl,
    RiskRating,
    User,
    Workspace,
)
from app.services import assessments


class NoMatrixError(Exception):
    """The workspace has no active matrix version (never expected after migration 0004)."""


class ArchivedRiskError(Exception):
    pass


def as_matrix(version: MatrixVersion) -> Matrix:
    return parse(version.likelihood_levels, version.impact_levels, version.bands, version.cells)


def versions(db: DbSession, workspace_id: uuid.UUID) -> list[MatrixVersion]:
    return list(
        db.scalars(
            select(MatrixVersion)
            .where(MatrixVersion.workspace_id == workspace_id)
            .order_by(MatrixVersion.version.desc())
        )
    )


def get_version(
    db: DbSession, workspace_id: uuid.UUID, version_id: uuid.UUID
) -> MatrixVersion | None:
    return db.scalar(
        select(MatrixVersion).where(
            MatrixVersion.workspace_id == workspace_id, MatrixVersion.id == version_id
        )
    )


def active(db: DbSession, workspace: Workspace) -> MatrixVersion:
    if workspace.active_matrix_version_id is None:
        raise NoMatrixError
    version = get_version(db, workspace.id, workspace.active_matrix_version_id)
    if version is None:
        raise NoMatrixError
    return version


def create_version(
    db: DbSession,
    workspace: Workspace,
    *,
    actor: User | None,
    definition: dict[str, Any],
    activate: bool = True,
) -> MatrixVersion:
    """Validate (raises MatrixError) and store version n+1; optionally make it active."""
    matrix = parse(
        definition["likelihood_levels"],
        definition["impact_levels"],
        definition["bands"],
        definition["cells"],
    )
    # Serialise version numbering per workspace.
    db.execute(select(Workspace.id).where(Workspace.id == workspace.id).with_for_update())
    number = (
        db.scalar(
            select(func.max(MatrixVersion.version)).where(
                MatrixVersion.workspace_id == workspace.id
            )
        )
        or 0
    ) + 1
    version = MatrixVersion(
        workspace_id=workspace.id,
        version=number,
        likelihood_levels=[
            {"label": lv.label, "description": lv.description} for lv in matrix.likelihood
        ],
        impact_levels=[{"label": lv.label, "description": lv.description} for lv in matrix.impact],
        bands=list(matrix.bands),
        cells=[list(row) for row in matrix.cells],
        created_by=actor.id if actor else None,
    )
    db.add(version)
    db.flush()
    audit.record(
        db,
        action="matrix.version_create",
        actor_type=ActorType.USER if actor else ActorType.SYSTEM,
        actor_id=actor.id if actor else None,
        workspace_id=workspace.id,
        resource_type="matrix_version",
        resource_id=version.id,
        details={"version": number, "bands": list(matrix.bands)},
    )
    if activate:
        _set_active(db, workspace, version, actor)
    return version


def _set_active(
    db: DbSession, workspace: Workspace, version: MatrixVersion, actor: User | None
) -> None:
    previous = workspace.active_matrix_version_id
    workspace.active_matrix_version_id = version.id
    audit.record(
        db,
        action="matrix.activate",
        actor_type=ActorType.USER if actor else ActorType.SYSTEM,
        actor_id=actor.id if actor else None,
        workspace_id=workspace.id,
        resource_type="matrix_version",
        resource_id=version.id,
        details={"version": version.version, "previous": str(previous) if previous else None},
    )


def activate(db: DbSession, workspace: Workspace, *, actor: User, version: MatrixVersion) -> None:
    if workspace.active_matrix_version_id != version.id:
        _set_active(db, workspace, version, actor)
        db.commit()


def ensure_default(db: DbSession, workspace: Workspace) -> None:
    """New workspaces start on the default matrix (version 1)."""
    if workspace.active_matrix_version_id is None:
        create_version(db, workspace, actor=None, definition=DEFAULT_MATRIX_V1)


# --- ratings -------------------------------------------------------------------------------


def add_rating(
    db: DbSession,
    workspace: Workspace,
    risk: Risk,
    *,
    actor: User,
    kind: str,
    likelihood: int,
    impact: int,
    rationale: str,
) -> RiskRating:
    if risk.archived_at is not None:
        raise ArchivedRiskError
    version = active(db, workspace)
    band = as_matrix(version).band(likelihood, impact)
    rating = RiskRating(
        workspace_id=risk.workspace_id,
        risk_id=risk.id,
        kind=kind,
        likelihood=likelihood,
        impact=impact,
        band=band,
        rationale=rationale,
        matrix_version_id=version.id,
        actor_user_id=actor.id,
    )
    db.add(rating)
    db.flush()
    audit.record(
        db,
        action="risk.rating_add",
        actor_id=actor.id,
        workspace_id=risk.workspace_id,
        resource_type="risk",
        resource_id=risk.id,
        # The rationale is free text and stays out of the audit trail.
        details={
            "ref": risk.ref,
            "kind": kind,
            "likelihood": likelihood,
            "impact": impact,
            "band": band,
            "matrix_version": version.version,
        },
    )
    db.commit()
    return rating


def ratings(db: DbSession, risk: Risk) -> list[RiskRating]:
    return list(
        db.scalars(
            select(RiskRating)
            .where(RiskRating.risk_id == risk.id)
            .order_by(RiskRating.created_at.desc(), RiskRating.id.desc())
        )
    )


def current(db: DbSession, risk_ids: list[uuid.UUID]) -> dict[tuple[uuid.UUID, str], RiskRating]:
    """Latest rating per (risk, kind) for many risks in one query."""
    if not risk_ids:
        return {}
    latest = (
        select(RiskRating)
        .where(RiskRating.risk_id.in_(risk_ids))
        .ext(distinct_on(RiskRating.risk_id, RiskRating.kind))
        .order_by(
            RiskRating.risk_id, RiskRating.kind, RiskRating.created_at.desc(), RiskRating.id.desc()
        )
    )
    return {(r.risk_id, r.kind): r for r in db.scalars(latest)}


def version_numbers(db: DbSession, ids: set[uuid.UUID]) -> dict[uuid.UUID, int]:
    if not ids:
        return {}
    rows = db.execute(
        select(MatrixVersion.id, MatrixVersion.version).where(MatrixVersion.id.in_(ids))
    )
    return {vid: number for vid, number in rows}


def control_states(db: DbSession, workspace: Workspace, risk: Risk) -> list[ControlState]:
    """Current derived effectiveness of each linked control (M5, ADR-005). Anything but a
    current `effective` conclusion fails to support a reduction."""
    ids = list(db.scalars(select(RiskControl.control_id).where(RiskControl.risk_id == risk.id)))
    states = assessments.control_effectiveness(db, workspace, ids)
    mapping: dict[str, ControlState] = {
        "effective": "effective",
        "partially_effective": "not_effective",
        "ineffective": "not_effective",
        "not_tested": "not_tested",
    }
    return [mapping[states[i].state] for i in ids]


def reduction(
    db: DbSession,
    workspace: Workspace,
    risk: Risk,
    inherent: RiskRating | None,
    residual: RiskRating | None,
) -> tuple[str, str]:
    """Compare the stored bands by their rank in the active matrix's band order."""
    if inherent is None or residual is None:
        return reduction_support(None, None, [])
    bands = active(db, workspace).bands
    if inherent.band not in bands or residual.band not in bands:
        return "unknown", "A rating uses a band the active matrix no longer has; re-rate."
    return reduction_support(
        bands.index(inherent.band), bands.index(residual.band), control_states(db, workspace, risk)
    )
