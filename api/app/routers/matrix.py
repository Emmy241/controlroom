"""Risk matrix versions and ratings (M3, ADR-006).

Reading needs `workspace.read`. Creating or activating a matrix version needs
`governance.decide` (owners). Rating a risk needs `records.edit`.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy.orm import Session as DbSession

from app.domain.matrix import ORDINAL_NOTE, MatrixError
from app.models import MatrixVersion, Risk, RiskRating, Workspace
from app.schemas import (
    LevelOut,
    MatrixVersionCreate,
    MatrixVersionOut,
    RatingCreate,
    RatingOut,
    RatingsSummaryOut,
    ReductionOut,
)
from app.security.deps import DbDep, GovernanceDecider, RecordsEditor, WorkspaceReader
from app.services import matrix as svc
from app.services import register as register_svc

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["matrix"])


def version_out(version: MatrixVersion, workspace: Workspace) -> MatrixVersionOut:
    return MatrixVersionOut(
        id=version.id,
        version=version.version,
        likelihood_levels=[LevelOut(**lv) for lv in version.likelihood_levels],
        impact_levels=[LevelOut(**lv) for lv in version.impact_levels],
        bands=version.bands,
        cells=version.cells,
        is_active=version.id == workspace.active_matrix_version_id,
        created_at=version.created_at,
        ordinal_note=ORDINAL_NOTE,
    )


def rating_out(
    rating: RiskRating, versions: dict[uuid.UUID, MatrixVersion], workspace: Workspace
) -> RatingOut:
    version = versions[rating.matrix_version_id]
    return RatingOut(
        id=rating.id,
        kind=rating.kind,
        likelihood=rating.likelihood,
        likelihood_label=version.likelihood_levels[rating.likelihood - 1]["label"],
        impact=rating.impact,
        impact_label=version.impact_levels[rating.impact - 1]["label"],
        band=rating.band,
        rationale=rating.rationale,
        matrix_version=version.version,
        on_active_matrix=version.id == workspace.active_matrix_version_id,
        actor_user_id=rating.actor_user_id,
        created_at=rating.created_at,
    )


def _versions_by_id(db: DbSession, workspace: Workspace) -> dict[uuid.UUID, MatrixVersion]:
    return {v.id: v for v in svc.versions(db, workspace.id)}


def ratings_summary(db: DbSession, workspace: Workspace, risk: Risk) -> RatingsSummaryOut:
    """Current inherent and residual ratings, the reduction check and the ordinal note."""
    versions = _versions_by_id(db, workspace)
    latest = svc.current(db, [risk.id])
    inherent = latest.get((risk.id, "inherent"))
    residual = latest.get((risk.id, "residual"))
    state, reason = svc.reduction(db, workspace, risk, inherent, residual)
    return RatingsSummaryOut(
        inherent=rating_out(inherent, versions, workspace) if inherent else None,
        residual=rating_out(residual, versions, workspace) if residual else None,
        reduction=ReductionOut(state=state, reason=reason),
        active_matrix_version=svc.active(db, workspace).version,
        ordinal_note=ORDINAL_NOTE,
    )


@router.get("/matrix", response_model=MatrixVersionOut)
def get_active_matrix(access: WorkspaceReader, db: DbDep) -> MatrixVersionOut:
    return version_out(svc.active(db, access.workspace), access.workspace)


@router.get("/matrix/versions", response_model=list[MatrixVersionOut])
def list_matrix_versions(access: WorkspaceReader, db: DbDep) -> list[MatrixVersionOut]:
    return [version_out(v, access.workspace) for v in svc.versions(db, access.workspace.id)]


@router.post(
    "/matrix/versions", response_model=MatrixVersionOut, status_code=status.HTTP_201_CREATED
)
def create_matrix_version(
    body: MatrixVersionCreate, access: GovernanceDecider, db: DbDep
) -> MatrixVersionOut:
    """A new immutable version (n+1). Existing ratings keep the version they were made on."""
    try:
        version = svc.create_version(
            db,
            access.workspace,
            actor=access.user,
            definition=body.model_dump(exclude={"activate"}),
            activate=body.activate,
        )
    except MatrixError as exc:
        db.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    db.commit()
    return version_out(version, access.workspace)


@router.post("/matrix/versions/{version_id}/activate", response_model=MatrixVersionOut)
def activate_matrix_version(
    version_id: uuid.UUID, access: GovernanceDecider, db: DbDep
) -> MatrixVersionOut:
    version = svc.get_version(db, access.workspace.id, version_id)
    if version is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    svc.activate(db, access.workspace, actor=access.user, version=version)
    return version_out(version, access.workspace)


def _risk(db: DbSession, workspace: Workspace, risk_id: uuid.UUID) -> Risk:
    try:
        return register_svc.get(db, Risk, workspace.id, risk_id)
    except register_svc.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from None


@router.get("/risks/{risk_id}/ratings", response_model=list[RatingOut])
def list_ratings(risk_id: uuid.UUID, access: WorkspaceReader, db: DbDep) -> list[RatingOut]:
    """Every rating ever made on this risk, newest first, with its matrix version."""
    risk = _risk(db, access.workspace, risk_id)
    versions = _versions_by_id(db, access.workspace)
    return [rating_out(r, versions, access.workspace) for r in svc.ratings(db, risk)]


@router.post(
    "/risks/{risk_id}/ratings",
    response_model=RatingsSummaryOut,
    status_code=status.HTTP_201_CREATED,
)
def add_rating(
    risk_id: uuid.UUID, body: RatingCreate, access: RecordsEditor, db: DbDep
) -> RatingsSummaryOut:
    """The band comes from the active matrix; the client supplies only levels and rationale."""
    risk = _risk(db, access.workspace, risk_id)
    try:
        svc.add_rating(
            db,
            access.workspace,
            risk,
            actor=access.user,
            kind=body.kind,
            likelihood=body.likelihood,
            impact=body.impact,
            rationale=body.rationale,
        )
    except svc.ArchivedRiskError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Archived risks cannot be rated. Unarchive it first."
        ) from None
    return ratings_summary(db, access.workspace, risk)
