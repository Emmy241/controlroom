"""Finding import and imported findings (M8, PLAN §5, ADR-008).

* Reads need `workspace.read`. Preview, import, linking and creating a risk or an action from
  a finding need `records.edit` (contributors import findings, PLAN §1.3).
* Uploads are the raw file body (`application/json`), at most 2 MB, read from the stream with
  the cap enforced while reading. Preview writes nothing; import needs the preview's token and
  the same file.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from starlette.concurrency import run_in_threadpool

from app.evidence.store import EvidenceStore
from app.imports import contract
from app.models import Asset, AssetKind, ExternalFinding, FindingImport, RemediationAction, Risk
from app.routers.briefs import risk_brief
from app.routers.remediation_views import remediation_outs
from app.schemas import (
    AssetBrief,
    FindingDetailOut,
    FindingImportOut,
    FindingLink,
    FindingOut,
    FindingRemediationCreate,
    FindingRiskCreate,
    ImportPreviewOut,
    ImportSample,
    Page,
    RemediationDetailOut,
    RiskDetailOut,
)
from app.security.deps import DbDep, RecordsEditor, SettingsDep, WorkspaceAccess, WorkspaceReader
from app.services import findings as svc

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["findings"])

BODY = {
    "requestBody": {
        "required": True,
        "content": {"application/json": {"schema": {"type": "object"}}},
    }
}


def _http(exc: Exception) -> HTTPException:
    if isinstance(exc, svc.NotFoundError):
        return HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    if isinstance(exc, svc.InvalidError):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc))
    if isinstance(exc, svc.ConfirmationError):
        return HTTPException(
            status.HTTP_409_CONFLICT,
            "The confirmation is invalid or expired, or the file or the findings changed since "
            "the preview. Preview again.",
        )
    raise exc


HANDLED = (svc.NotFoundError, svc.InvalidError, svc.ConfirmationError)


async def _read(request: Request) -> bytes:
    """The raw body, refused once it passes the cap, with or without a Content-Length."""
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > contract.MAX_BYTES):
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "The file is larger than 2 MB.")
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > contract.MAX_BYTES:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "The file is larger than 2 MB.")
        chunks.append(chunk)
    return b"".join(chunks)


def _store(request: Request) -> EvidenceStore:
    store: EvidenceStore = request.app.state.evidence_store
    return store


def finding_outs(db: DbSession, rows: list[ExternalFinding]) -> list[FindingOut]:
    asset_ids = {f.asset_id for f in rows if f.asset_id}
    risk_ids = {f.risk_id for f in rows if f.risk_id}
    assets = (
        {a.id: a for a in db.scalars(select(Asset).where(Asset.id.in_(asset_ids)))}
        if asset_ids
        else {}
    )
    risks = (
        {r.id: r for r in db.scalars(select(Risk).where(Risk.id.in_(risk_ids)))} if risk_ids else {}
    )
    out = []
    for f in rows:
        asset = assets.get(f.asset_id) if f.asset_id else None
        risk = risks.get(f.risk_id) if f.risk_id else None
        out.append(
            FindingOut(
                id=f.id,
                ref=f.ref,
                source_tool=f.source_tool,
                source_key=f.source_key,
                rule_id=f.rule_id,
                rule_version=f.rule_version,
                title=f.title,
                severity=f.severity,
                confidence=f.confidence,
                status_in_source=f.status_in_source,
                asset_type=f.asset_type,
                asset_identifier=f.asset_identifier,
                asset_display=f.asset_display,
                asset=(
                    AssetBrief(
                        id=asset.id,
                        ref=asset.ref,
                        name=asset.name,
                        kind=AssetKind(asset.kind),
                        archived=asset.archived_at is not None,
                    )
                    if asset
                    else None
                ),
                risk=risk_brief(risk) if risk else None,
                first_seen_at=f.first_seen_at,
                last_seen_at=f.last_seen_at,
                status_changed_at=f.status_changed_at,
            )
        )
    return out


def _detail(access: WorkspaceAccess, db: DbDep, f: ExternalFinding) -> FindingDetailOut:
    (summary,) = finding_outs(db, [f])
    actions = list(
        db.scalars(
            select(RemediationAction)
            .where(RemediationAction.external_finding_id == f.id)
            .order_by(RemediationAction.ref)
        )
    )
    return FindingDetailOut(
        **summary.model_dump(),
        observed=f.observed,
        inference=f.inference,
        impact=f.impact,
        remediation_hint=f.remediation_hint,
        verification=f.verification,
        framework_hints=list(f.framework_hints),
        remediation=remediation_outs(db, access.workspace, actions),
    )


def _import_out(r: FindingImport) -> FindingImportOut:
    return FindingImportOut(
        id=r.id,
        ref=r.ref,
        source_tool=r.source_tool,
        source_format=r.source_format,
        format_version=r.format_version,
        source_run_id=r.source_run_id,
        source_generated_at=r.source_generated_at,
        source_is_demo=r.source_is_demo,
        file_sha256=r.file_sha256,
        file_size=r.file_size,
        counts=r.counts,
        warnings=r.warnings,
        evidence_id=r.evidence_id,
        imported_by=r.imported_by,
        imported_at=r.imported_at,
    )


# --- import --------------------------------------------------------------------------------


@router.post(
    "/imports/preview",
    response_model=ImportPreviewOut,
    openapi_extra=BODY,
    responses={413: {"description": "Larger than 2 MB"}, 422: {"description": "Rejected"}},
)
async def preview_import(
    request: Request, access: RecordsEditor, db: DbDep, settings: SettingsDep
) -> ImportPreviewOut:
    """Validate the file and show what an import would change. Writes nothing."""
    raw = await _read(request)
    try:
        p = await run_in_threadpool(svc.preview, db, access.workspace, raw)
    except HANDLED as exc:
        raise _http(exc) from None
    token, expires_at = svc.issue_token(
        settings.secret_key.get_secret_value(), access.user, access.workspace, p
    )
    source = p.doc["source"]
    return ImportPreviewOut(
        tool=p.tool,
        input_format=p.input_format,
        format_version=p.doc["format_version"],
        run_id=source["run_id"],
        generated_at=source["generated_at"],
        is_demo=source["is_demo"],
        file_sha256=p.sha256,
        file_size=p.size,
        findings_in_file=len(p.doc["findings"]),
        counts=p.plan.counts,
        samples={k: [ImportSample(**x) for x in v] for k, v in p.samples().items()},
        warnings=p.warnings,
        limitations=list(p.doc["limitations"]),
        confirm_token=token,
        expires_at=expires_at,
    )


@router.post(
    "/imports",
    response_model=FindingImportOut,
    status_code=status.HTTP_201_CREATED,
    openapi_extra=BODY,
    responses={
        409: {"description": "Token invalid or expired, or something changed since preview"},
        413: {"description": "Larger than 2 MB"},
        422: {"description": "Rejected"},
    },
)
async def commit_import(
    request: Request,
    access: RecordsEditor,
    db: DbDep,
    settings: SettingsDep,
    confirm_token: Annotated[str, Query(min_length=1, max_length=128)],
    attach_evidence: bool = False,
) -> FindingImportOut:
    """Apply a previewed import: the same file and the preview's token."""
    raw = await _read(request)
    try:
        record = await run_in_threadpool(
            lambda: svc.commit(
                db,
                actor=access.user,
                workspace=access.workspace,
                raw=raw,
                confirm_token=confirm_token,
                secret_key=settings.secret_key.get_secret_value(),
                attach_evidence=attach_evidence,
                store=_store(request),
            )
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _import_out(record)


@router.get("/imports", response_model=list[FindingImportOut])
def list_imports(access: WorkspaceReader, db: DbDep) -> list[FindingImportOut]:
    return [_import_out(r) for r in svc.imports(db, access.workspace)]


# --- findings ------------------------------------------------------------------------------


@router.get("/findings", response_model=Page[FindingOut])
def list_findings(
    access: WorkspaceReader,
    db: DbDep,
    status_: Annotated[
        Literal["open", "resolved", "not_retested"] | None, Query(alias="status")
    ] = None,
    tool: Annotated[str | None, Query(max_length=32)] = None,
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None,
    risk_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
    unlinked: bool | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> Page[FindingOut]:
    rows, total = svc.list_findings(
        db,
        access.workspace,
        status=status_,
        tool=tool,
        severity=severity,
        risk_id=risk_id,
        asset_id=asset_id,
        unlinked=unlinked,
        q=q,
        limit=limit,
        offset=offset,
    )
    return Page[FindingOut](items=finding_outs(db, rows), total=total)


@router.get("/findings/{finding_id}", response_model=FindingDetailOut)
def get_finding(finding_id: uuid.UUID, access: WorkspaceReader, db: DbDep) -> FindingDetailOut:
    try:
        f = svc.get(db, access.workspace.id, finding_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, f)


@router.patch("/findings/{finding_id}", response_model=FindingDetailOut)
def link_finding(
    finding_id: uuid.UUID, body: FindingLink, access: RecordsEditor, db: DbDep
) -> FindingDetailOut:
    try:
        f = svc.get(db, access.workspace.id, finding_id)
        svc.link(
            db,
            actor=access.user,
            workspace=access.workspace,
            finding=f,
            changes=body.model_dump(exclude_unset=True),
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, f)


@router.post(
    "/findings/{finding_id}/risk",
    response_model=RiskDetailOut,
    status_code=status.HTTP_201_CREATED,
)
def create_risk_from_finding(
    finding_id: uuid.UUID, body: FindingRiskCreate, access: RecordsEditor, db: DbDep
) -> RiskDetailOut:
    """A draft, unrated risk from the finding's text, linked to it. Rate it on the matrix."""
    from app.routers.register import _risk_detail

    try:
        f = svc.get(db, access.workspace.id, finding_id)
        risk = svc.create_risk(
            db,
            actor=access.user,
            workspace=access.workspace,
            finding=f,
            owner_user_id=body.owner_user_id,
            review_date=body.review_date,
            title=body.title,
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _risk_detail(db, risk, access)


@router.post(
    "/findings/{finding_id}/remediation",
    response_model=RemediationDetailOut,
    status_code=status.HTTP_201_CREATED,
)
def create_remediation_from_finding(
    finding_id: uuid.UUID, body: FindingRemediationCreate, access: RecordsEditor, db: DbDep
) -> RemediationDetailOut:
    """An open remediation action for the finding. Closing it still needs validation."""
    from app.routers.remediation import _detail as remediation_detail

    try:
        f = svc.get(db, access.workspace.id, finding_id)
        action = svc.create_remediation(
            db,
            actor=access.user,
            workspace=access.workspace,
            finding=f,
            owner_user_id=body.owner_user_id,
            due_date=body.due_date,
            title=body.title,
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return remediation_detail(access, db, action)
