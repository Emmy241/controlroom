"""Evidence (M4): metadata, immutable versions, private storage, download, verification and
deletion through the destructive-action protocol.

* Reads need `workspace.read`. Downloading a **restricted** file needs
  `evidence.restricted_read` (assessor and owner); viewers and contributors see its metadata
  only, without the filename.
* Creating, editing, uploading and verifying need `records.edit`. Lowering the label of
  restricted evidence also needs `evidence.restricted_read`, or a contributor could relabel a
  file and then download it.
* Deleting needs `data.delete` (owners) and the preview/confirm protocol (ADR-007).

Uploads are the raw request body (`Content-Type: application/octet-stream`) with the filename
as a query parameter. That keeps the stream under the server's control: the size cap is
enforced while reading, with or without a Content-Length, and there is no multipart parser.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from app.domain.evidence import (
    ContentInspector,
    Freshness,
    UploadRejectedError,
    media_type_for,
    safe_filename,
)
from app.evidence.store import EvidenceStore, MissingFileError, TooLargeError
from app.models import (
    Classification,
    Evidence,
    EvidenceVerification,
    EvidenceVersion,
    Permission,
    SourceKind,
    WorkspaceRole,
)
from app.routers.briefs import owner_out as _owner
from app.schemas import (
    ConfirmedDeletion,
    DeletePreviewOut,
    EvidenceCreate,
    EvidenceDetailOut,
    EvidenceOut,
    EvidenceUpdate,
    EvidenceUseOut,
    EvidenceVersionOut,
    MetadataOnlyVersionCreate,
    Page,
    VerificationOut,
)
from app.security.deps import (
    DataDeleter,
    DbDep,
    RecordsEditor,
    SettingsDep,
    WorkspaceAccess,
    WorkspaceReader,
)
from app.services import assessments as assessment_svc
from app.services import evidence as svc
from app.services.register import member_ids

router = APIRouter(prefix="/workspaces/{workspace_id}/evidence", tags=["evidence"])

NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
RESTRICTED = HTTPException(
    status.HTTP_403_FORBIDDEN, "Restricted evidence files are available to assessors and owners."
)
TEXT_TYPES = {"text/plain", "text/csv"}


def _store(request: Request) -> EvidenceStore:
    store: EvidenceStore = request.app.state.evidence_store
    return store


def _may_read_restricted(role: WorkspaceRole) -> bool:
    return role.can(Permission.EVIDENCE_RESTRICTED_READ)


def _may_download(evidence: Evidence, role: WorkspaceRole) -> bool:
    return evidence.confidentiality != Classification.RESTRICTED or _may_read_restricted(role)


def _http(exc: Exception) -> HTTPException:
    if isinstance(exc, svc.NotFoundError):
        return NOT_FOUND
    if isinstance(exc, svc.OwnerNotMemberError):
        return HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The owner must be a member of this workspace."
        )
    if isinstance(exc, svc.InvalidEvidenceError):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc))
    if isinstance(exc, svc.RestrictedError):
        return HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Only assessors and owners can lower the confidentiality of restricted evidence.",
        )
    if isinstance(exc, svc.NoFileError):
        return HTTPException(status.HTTP_409_CONFLICT, "This version has no file (metadata only).")
    raise exc


HANDLED = (
    svc.NotFoundError,
    svc.OwnerNotMemberError,
    svc.InvalidEvidenceError,
    svc.RestrictedError,
    svc.NoFileError,
)


def _evidence_out(
    access: WorkspaceAccess,
    evidence: Evidence,
    members: set[uuid.UUID],
    current: EvidenceVersion | None,
    latest: EvidenceVerification | None,
) -> EvidenceOut:
    on = svc.today(access.workspace)
    return EvidenceOut(
        id=evidence.id,
        ref=evidence.ref,
        title=evidence.title,
        description=evidence.description,
        source=evidence.source,
        source_kind=SourceKind(evidence.source_kind),
        owner=_owner(evidence.owner, members),
        collected_at=evidence.collected_at,
        review_by=evidence.review_by,
        confidentiality=Classification(evidence.confidentiality),
        freshness=svc.freshness_of(evidence, on),
        days_to_review=(evidence.review_by - on).days,
        current_version_no=current.version_no if current is not None else None,
        integrity=svc.integrity(current, latest),
        created_at=evidence.created_at,
        updated_at=evidence.updated_at,
    )


def _detail(access: WorkspaceAccess, db: DbDep, evidence: Evidence) -> EvidenceDetailOut:
    members = member_ids(db, access.workspace.id)
    rows = svc.versions(db, evidence)
    latest = svc.latest_verifications(db, [v.id for v in rows])
    current = rows[0] if rows else None
    summary = _evidence_out(
        access, evidence, members, current, latest.get(current.id) if current else None
    )
    downloadable = _may_download(evidence, access.role)
    numbers = {v.id: v for v in rows}
    return EvidenceDetailOut(
        **summary.model_dump(),
        versions=[
            EvidenceVersionOut(
                id=v.id,
                version_no=v.version_no,
                has_file=v.storage_key is not None,
                original_filename=v.original_filename if downloadable else None,
                media_type=v.media_type,
                size_bytes=v.size_bytes,
                sha256=v.sha256,
                note=v.note,
                uploaded_by=v.uploaded_by,
                uploaded_at=v.uploaded_at,
                integrity=svc.integrity(v, latest.get(v.id)),
                can_download=downloadable and v.storage_key is not None,
            )
            for v in rows
        ],
        verifications=[
            VerificationOut(
                id=r.id,
                version_id=r.evidence_version_id,
                version_no=numbers[r.evidence_version_id].version_no,
                result=r.result,
                expected_sha256=str(numbers[r.evidence_version_id].sha256),
                computed_sha256=r.computed_sha256,
                actor_user_id=r.actor_user_id,
                verified_at=r.verified_at,
            )
            for r in svc.verifications(db, evidence)
        ],
        can_download_files=downloadable,
        timezone=access.workspace.timezone,
        used_by=[
            EvidenceUseOut(
                assessment_id=u.assessment_id,
                assessment_ref=u.assessment_ref,
                assessment_status=u.assessment_status,
                test_ref=u.test_ref,
                version_no=u.version_no,
            )
            for u in assessment_svc.evidence_uses(db, evidence)
        ],
    )


# --- metadata ------------------------------------------------------------------------------


@router.get("", response_model=Page[EvidenceOut])
def list_evidence(
    access: WorkspaceReader,
    db: DbDep,
    q: Annotated[str | None, Query(max_length=100)] = None,
    freshness: Freshness | None = None,
    confidentiality: Classification | None = None,
    source_kind: SourceKind | None = None,
    owner_user_id: uuid.UUID | None = None,
    sort: Literal["ref", "title", "review_by", "collected_at", "updated"] = "ref",
    direction: Literal["asc", "desc"] = "asc",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> Page[EvidenceOut]:
    rows, total = svc.list_evidence(
        db,
        access.workspace,
        q=q,
        fresh=freshness,
        confidentiality=confidentiality,
        source_kind=source_kind,
        owner_user_id=owner_user_id,
        sort=sort,
        direction=direction,
        limit=limit,
        offset=offset,
    )
    members = member_ids(db, access.workspace.id)
    current = svc.current_versions(db, [e.id for e in rows])
    latest = svc.latest_verifications(db, [v.id for v in current.values()])
    items = []
    for e in rows:
        version = current.get(e.id)
        items.append(
            _evidence_out(access, e, members, version, latest.get(version.id) if version else None)
        )
    return Page[EvidenceOut](items=items, total=total)


@router.post("", response_model=EvidenceDetailOut, status_code=status.HTTP_201_CREATED)
def create_evidence(body: EvidenceCreate, access: RecordsEditor, db: DbDep) -> EvidenceDetailOut:
    try:
        evidence = svc.create(
            db, actor=access.user, workspace=access.workspace, data=body.model_dump()
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, evidence)


@router.get("/{evidence_id}", response_model=EvidenceDetailOut)
def get_evidence(evidence_id: uuid.UUID, access: WorkspaceReader, db: DbDep) -> EvidenceDetailOut:
    try:
        evidence = svc.get(db, access.workspace.id, evidence_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, evidence)


@router.patch("/{evidence_id}", response_model=EvidenceDetailOut)
def update_evidence(
    evidence_id: uuid.UUID, body: EvidenceUpdate, access: RecordsEditor, db: DbDep
) -> EvidenceDetailOut:
    try:
        evidence = svc.get(db, access.workspace.id, evidence_id)
        evidence = svc.update(
            db,
            actor=access.user,
            workspace=access.workspace,
            evidence=evidence,
            changes=body.model_dump(exclude_unset=True),
            may_read_restricted=_may_read_restricted(access.role),
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, evidence)


# --- versions ------------------------------------------------------------------------------


@router.post(
    "/{evidence_id}/versions",
    response_model=EvidenceDetailOut,
    status_code=status.HTTP_201_CREATED,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
            },
        }
    },
    responses={
        413: {"description": "The file is larger than the upload limit"},
        422: {"description": "The filename, type or content is not accepted"},
    },
)
async def upload_version(
    evidence_id: uuid.UUID,
    request: Request,
    access: RecordsEditor,
    db: DbDep,
    settings: SettingsDep,
    filename: Annotated[str, Query(min_length=1, max_length=255)],
) -> EvidenceDetailOut:
    """Upload a new file version. The body is the file's raw bytes. Allowed: PDF, PNG, JPEG,
    TXT, CSV and JSON up to 10 MB; the extension and content must agree."""
    cap = settings.evidence_max_bytes
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.isdigit():
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid Content-Length")
        if int(declared) > cap:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "The file is too large.")
    try:
        evidence = await run_in_threadpool(svc.get, db, access.workspace.id, evidence_id)
        display_name = safe_filename(filename)
        media_type = media_type_for(display_name)
    except svc.NotFoundError:
        raise NOT_FOUND from None
    except UploadRejectedError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None

    store = _store(request)
    inspector = ContentInspector(media_type)
    try:
        pending = await store.receive(request.stream(), cap, inspector)
    except TooLargeError:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "The file is too large.") from None
    try:
        await run_in_threadpool(inspector.finish, pending.read_text)
    except UploadRejectedError as exc:
        store.discard(pending)
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    except BaseException:
        store.discard(pending)
        raise
    await run_in_threadpool(
        lambda: svc.add_file_version(
            db,
            actor=access.user,
            evidence=evidence,
            store=store,
            pending=pending,
            filename=display_name,
            media_type=media_type,
        )
    )
    return await run_in_threadpool(_detail, access, db, evidence)


@router.post(
    "/{evidence_id}/versions/metadata-only",
    response_model=EvidenceDetailOut,
    status_code=status.HTTP_201_CREATED,
)
def add_metadata_only_version(
    evidence_id: uuid.UUID, body: MetadataOnlyVersionCreate, access: RecordsEditor, db: DbDep
) -> EvidenceDetailOut:
    """A version without a file, e.g. a physical attestation. The note says what was seen."""
    try:
        evidence = svc.get(db, access.workspace.id, evidence_id)
        svc.add_note_version(db, actor=access.user, evidence=evidence, note=body.note)
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, evidence)


def _content_type(media_type: str) -> str:
    return f"{media_type}; charset=utf-8" if media_type in TEXT_TYPES else media_type


@router.get(
    "/{evidence_id}/versions/{version_id}/download",
    response_class=StreamingResponse,
    responses={200: {"content": {"application/octet-stream": {}}}},
)
def download_version(
    evidence_id: uuid.UUID,
    version_id: uuid.UUID,
    request: Request,
    access: WorkspaceReader,
    db: DbDep,
) -> StreamingResponse:
    """Always an attachment, never rendered: nosniff, a sandbox CSP and the stored type."""
    try:
        evidence = svc.get(db, access.workspace.id, evidence_id)
        version = svc.get_version(db, evidence, version_id)
        if not _may_download(evidence, access.role):
            raise RESTRICTED
        if version.storage_key is None:
            raise svc.NoFileError
        chunks = _store(request).open_chunks(version.storage_key)
    except HANDLED as exc:
        raise _http(exc) from None
    except MissingFileError:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "The stored file is missing. Verify the checksum."
        ) from None
    svc.record_download(db, actor=access.user, evidence=evidence, version=version)
    name = str(version.original_filename)
    headers = {
        "Content-Disposition": f'attachment; filename="{name}"',
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Content-Length": str(version.size_bytes),
        "X-Evidence-SHA256": str(version.sha256),
    }
    return StreamingResponse(
        chunks, media_type=_content_type(str(version.media_type)), headers=headers
    )


@router.post("/{evidence_id}/versions/{version_id}/verify", response_model=VerificationOut)
def verify_version(
    evidence_id: uuid.UUID,
    version_id: uuid.UUID,
    request: Request,
    access: RecordsEditor,
    db: DbDep,
) -> VerificationOut:
    """Recompute the SHA-256 from storage and record the result."""
    try:
        evidence = svc.get(db, access.workspace.id, evidence_id)
        version = svc.get_version(db, evidence, version_id)
        row = svc.verify(
            db, actor=access.user, evidence=evidence, version=version, store=_store(request)
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return VerificationOut(
        id=row.id,
        version_id=version.id,
        version_no=version.version_no,
        result=row.result,
        expected_sha256=str(version.sha256),
        computed_sha256=row.computed_sha256,
        actor_user_id=row.actor_user_id,
        verified_at=row.verified_at,
    )


# --- deletion (ADR-007) --------------------------------------------------------------------


@router.post("/{evidence_id}/delete-preview", response_model=DeletePreviewOut)
def preview_evidence_deletion(
    evidence_id: uuid.UUID, access: DataDeleter, db: DbDep, settings: SettingsDep
) -> DeletePreviewOut:
    """Dry run: changes nothing. Returns the impact and, unless blocked, a confirm token."""
    try:
        evidence = svc.get(db, access.workspace.id, evidence_id)
    except HANDLED as exc:
        raise _http(exc) from None
    impact, token, expires_at = svc.preview_delete(
        db, secret_key=settings.secret_key.get_secret_value(), actor=access.user, evidence=evidence
    )
    return DeletePreviewOut(
        impact=impact, confirm_token=token, expires_at=expires_at, confirm_with=evidence.ref
    )


@router.delete(
    "/{evidence_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={409: {"description": "Preview expired, invalid, impact changed, or blocked"}},
)
def delete_evidence(
    evidence_id: uuid.UUID,
    body: ConfirmedDeletion,
    request: Request,
    access: DataDeleter,
    db: DbDep,
    settings: SettingsDep,
) -> Response:
    try:
        evidence = svc.get(db, access.workspace.id, evidence_id)
        svc.delete(
            db,
            secret_key=settings.secret_key.get_secret_value(),
            actor=access.user,
            evidence=evidence,
            store=_store(request),
            confirm_token=body.confirm_token,
            confirm=body.confirm,
        )
    except HANDLED as exc:
        raise _http(exc) from None
    except svc.BlockedError as exc:
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"This evidence cannot be deleted: {exc}"
        ) from None
    except svc.ConfirmationError:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "The confirmation is invalid, expired or the impact has changed. Preview again.",
        ) from None
    except svc.TypedConfirmationError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Type the evidence reference to confirm."
        ) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)
