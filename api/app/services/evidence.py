"""Evidence use cases (M4, ADR-003, ADR-007).

* Every query is scoped by the caller's workspace; a foreign ID behaves like a missing one.
* Versions are immutable. A new file is always a new version; the current version is the
  latest one. A metadata-only version (a note, e.g. "badge log inspected on site") has no file.
* Verification recomputes the SHA-256 from storage and appends the result. A version whose
  latest verification is not a match shows `integrity_failed`.
* Audit details carry IDs, the reference, version numbers, sha256, size, media type and the
  confidentiality label. They never carry file content, filenames or free-text notes.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import func, or_, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.domain.evidence import DUE_SOON_DAYS, Freshness, freshness, local_today
from app.evidence.store import EvidenceStore, MissingFileError, PendingFile
from app.models import (
    AuditOutcome,
    Classification,
    Evidence,
    EvidenceVerification,
    EvidenceVersion,
    RemediationEvidence,
    TestEvidence,
    User,
    VerificationResult,
    Workspace,
)
from app.security import confirm_tokens
from app.services.register import member_ids, next_ref

log = logging.getLogger("controlroom.evidence")

DELETE_EVIDENCE = "evidence.delete"
Integrity = Literal["unverified", "verified", "integrity_failed", "no_file"]


class NotFoundError(Exception):
    pass


class OwnerNotMemberError(Exception):
    pass


class InvalidEvidenceError(ValueError):
    """User-safe reason (dates, for example)."""


class RestrictedError(Exception):
    """The caller may not lower the confidentiality of restricted evidence."""


class NoFileError(Exception):
    """The version is metadata-only, so there is nothing to download or verify."""


class ConfirmationError(Exception):
    pass


class TypedConfirmationError(Exception):
    pass


class BlockedError(Exception):
    def __init__(self, reasons: list[str]) -> None:
        super().__init__("; ".join(reasons))
        self.reasons = reasons


def _now() -> datetime:
    return datetime.now(UTC)


def today(workspace: Workspace, now: datetime | None = None) -> date:
    return local_today(workspace.timezone, now or _now())


def freshness_of(evidence: Evidence, on: date) -> Freshness:
    return freshness(evidence.review_by, on)


def _audit(
    db: DbSession,
    actor: User,
    action: str,
    evidence: Evidence,
    details: dict[str, Any] | None = None,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
) -> None:
    audit.record(
        db,
        action=action,
        outcome=outcome,
        actor_id=actor.id,
        workspace_id=evidence.workspace_id,
        resource_type="evidence",
        resource_id=evidence.id,
        details={
            "ref": evidence.ref,
            "confidentiality": evidence.confidentiality,
            **(details or {}),
        },
    )


def _check_dates(workspace: Workspace, collected_at: date, review_by: date) -> None:
    if collected_at > today(workspace):
        raise InvalidEvidenceError("The collected date cannot be in the future.")
    if review_by < collected_at:
        raise InvalidEvidenceError("The review date cannot be before the collected date.")


# --- reads ---------------------------------------------------------------------------------


def get(db: DbSession, workspace_id: uuid.UUID, evidence_id: uuid.UUID) -> Evidence:
    row = db.scalar(
        select(Evidence).where(Evidence.workspace_id == workspace_id, Evidence.id == evidence_id)
    )
    if row is None:
        raise NotFoundError
    return row


def get_version(db: DbSession, evidence: Evidence, version_id: uuid.UUID) -> EvidenceVersion:
    row = db.scalar(
        select(EvidenceVersion).where(
            EvidenceVersion.workspace_id == evidence.workspace_id,
            EvidenceVersion.evidence_id == evidence.id,
            EvidenceVersion.id == version_id,
        )
    )
    if row is None:
        raise NotFoundError
    return row


def versions(db: DbSession, evidence: Evidence) -> list[EvidenceVersion]:
    return list(
        db.scalars(
            select(EvidenceVersion)
            .where(EvidenceVersion.evidence_id == evidence.id)
            .order_by(EvidenceVersion.version_no.desc())
        )
    )


def current_versions(
    db: DbSession, evidence_ids: list[uuid.UUID]
) -> dict[uuid.UUID, EvidenceVersion]:
    if not evidence_ids:
        return {}
    rows = db.scalars(
        select(EvidenceVersion)
        .where(EvidenceVersion.evidence_id.in_(evidence_ids))
        .order_by(EvidenceVersion.evidence_id, EvidenceVersion.version_no.desc())
        .ext(postgresql.distinct_on(EvidenceVersion.evidence_id))
    )
    return {v.evidence_id: v for v in rows}


def latest_verifications(
    db: DbSession, version_ids: list[uuid.UUID]
) -> dict[uuid.UUID, EvidenceVerification]:
    if not version_ids:
        return {}
    rows = db.scalars(
        select(EvidenceVerification)
        .where(EvidenceVerification.evidence_version_id.in_(version_ids))
        .order_by(
            EvidenceVerification.evidence_version_id,
            EvidenceVerification.verified_at.desc(),
            EvidenceVerification.id.desc(),
        )
        .ext(postgresql.distinct_on(EvidenceVerification.evidence_version_id))
    )
    return {v.evidence_version_id: v for v in rows}


def integrity(version: EvidenceVersion | None, latest: EvidenceVerification | None) -> Integrity:
    if version is None or version.storage_key is None:
        return "no_file"
    if latest is None:
        return "unverified"
    return "verified" if latest.result == VerificationResult.MATCH else "integrity_failed"


def verifications(db: DbSession, evidence: Evidence) -> list[EvidenceVerification]:
    return list(
        db.scalars(
            select(EvidenceVerification)
            .join(
                EvidenceVersion,
                EvidenceVersion.id == EvidenceVerification.evidence_version_id,
            )
            .where(EvidenceVersion.evidence_id == evidence.id)
            .order_by(EvidenceVerification.verified_at.desc(), EvidenceVerification.id.desc())
        )
    )


SORTABLE = {
    "ref": Evidence.ref,
    "title": Evidence.title,
    "review_by": Evidence.review_by,
    "collected_at": Evidence.collected_at,
    "updated": Evidence.updated_at,
}


def list_evidence(
    db: DbSession,
    workspace: Workspace,
    *,
    q: str | None,
    fresh: Freshness | None,
    confidentiality: str | None,
    source_kind: str | None,
    owner_user_id: uuid.UUID | None,
    sort: str,
    direction: Literal["asc", "desc"],
    limit: int,
    offset: int,
) -> tuple[list[Evidence], int]:
    stmt = select(Evidence).where(Evidence.workspace_id == workspace.id)
    for filter_column, value in (
        (Evidence.confidentiality, confidentiality),
        (Evidence.source_kind, source_kind),
        (Evidence.owner_user_id, owner_user_id),
    ):
        if value is not None:
            stmt = stmt.where(filter_column == value)
    if fresh is not None:
        on = today(workspace)
        soon = on + timedelta(days=DUE_SOON_DAYS)
        if fresh == "expired":
            stmt = stmt.where(Evidence.review_by < on)
        elif fresh == "due_soon":
            stmt = stmt.where(Evidence.review_by >= on, Evidence.review_by <= soon)
        else:
            stmt = stmt.where(Evidence.review_by > soon)
    if q:
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(
            or_(
                Evidence.title.ilike(pattern, escape="\\"),
                Evidence.ref.ilike(pattern, escape="\\"),
            )
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    column = SORTABLE[sort]
    ordered = column.desc() if direction == "desc" else column.asc()
    rows = db.scalars(stmt.order_by(ordered, Evidence.ref).limit(limit).offset(offset))
    return list(rows), int(total)


# --- metadata ------------------------------------------------------------------------------


def create(db: DbSession, *, actor: User, workspace: Workspace, data: dict[str, Any]) -> Evidence:
    if data["owner_user_id"] not in member_ids(db, workspace.id):
        raise OwnerNotMemberError
    _check_dates(workspace, data["collected_at"], data["review_by"])
    evidence = Evidence(workspace_id=workspace.id, ref=next_ref(db, workspace.id, "EVD"), **data)
    db.add(evidence)
    db.flush()
    _audit(db, actor, "evidence.create", evidence, {"review_by": str(evidence.review_by)})
    db.commit()
    db.refresh(evidence)
    return evidence


def update(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    evidence: Evidence,
    changes: dict[str, Any],
    may_read_restricted: bool,
) -> Evidence:
    new_label = changes.get("confidentiality", evidence.confidentiality)
    if (
        evidence.confidentiality == Classification.RESTRICTED
        and new_label != Classification.RESTRICTED
        and not may_read_restricted
    ):
        # Otherwise a contributor could relabel restricted evidence and then download it.
        raise RestrictedError
    if "owner_user_id" in changes and changes["owner_user_id"] not in member_ids(db, workspace.id):
        raise OwnerNotMemberError
    _check_dates(
        workspace,
        changes.get("collected_at", evidence.collected_at),
        changes.get("review_by", evidence.review_by),
    )
    changed: dict[str, Any] = {}
    for field, value in changes.items():
        if getattr(evidence, field) != value:
            changed[field] = value
            setattr(evidence, field, value)
    if not changed:
        return evidence
    evidence.updated_at = _now()
    details: dict[str, Any] = {"fields": sorted(changed)}
    if "confidentiality" in changed:
        details["confidentiality_to"] = changed["confidentiality"]
    if "review_by" in changed:
        details["review_by"] = str(changed["review_by"])
    _audit(db, actor, "evidence.update", evidence, details)
    db.commit()
    db.refresh(evidence)
    return evidence


# --- versions ------------------------------------------------------------------------------


def _next_version_no(db: DbSession, evidence: Evidence) -> int:
    # Lock the evidence row so two concurrent uploads cannot take the same number.
    db.execute(select(Evidence.id).where(Evidence.id == evidence.id).with_for_update())
    latest = db.scalar(
        select(func.max(EvidenceVersion.version_no)).where(
            EvidenceVersion.evidence_id == evidence.id
        )
    )
    return int(latest or 0) + 1


def add_file_version(
    db: DbSession,
    *,
    actor: User,
    evidence: Evidence,
    store: EvidenceStore,
    pending: PendingFile,
    filename: str,
    media_type: str,
) -> EvidenceVersion:
    """Moves the screened upload into place and records it. If the database step fails, the
    stored file is removed again, so no orphan is left behind."""
    key = store.commit(pending)
    try:
        version = EvidenceVersion(
            workspace_id=evidence.workspace_id,
            evidence_id=evidence.id,
            version_no=_next_version_no(db, evidence),
            storage_key=key,
            original_filename=filename,
            media_type=media_type,
            size_bytes=pending.size,
            sha256=pending.sha256,
            uploaded_by=actor.id,
        )
        db.add(version)
        evidence.updated_at = _now()
        db.flush()
        _audit(
            db,
            actor,
            "evidence.version_upload",
            evidence,
            {
                "version_id": str(version.id),
                "version_no": version.version_no,
                "sha256": pending.sha256,
                "size_bytes": pending.size,
                "media_type": media_type,
            },
        )
        db.commit()
    except BaseException:
        db.rollback()
        store.delete(key)
        raise
    db.refresh(version)
    return version


def add_note_version(
    db: DbSession, *, actor: User, evidence: Evidence, note: str
) -> EvidenceVersion:
    version = EvidenceVersion(
        workspace_id=evidence.workspace_id,
        evidence_id=evidence.id,
        version_no=_next_version_no(db, evidence),
        note=note,
        uploaded_by=actor.id,
    )
    db.add(version)
    evidence.updated_at = _now()
    db.flush()
    _audit(
        db,
        actor,
        "evidence.version_metadata_only",
        evidence,
        {"version_id": str(version.id), "version_no": version.version_no},
    )
    db.commit()
    db.refresh(version)
    return version


def record_download(
    db: DbSession, *, actor: User, evidence: Evidence, version: EvidenceVersion
) -> None:
    if version.storage_key is None:
        raise NoFileError
    _audit(
        db,
        actor,
        "evidence.download",
        evidence,
        {
            "version_id": str(version.id),
            "version_no": version.version_no,
            "sha256": version.sha256,
        },
    )
    db.commit()


def verify(
    db: DbSession,
    *,
    actor: User,
    evidence: Evidence,
    version: EvidenceVersion,
    store: EvidenceStore,
) -> EvidenceVerification:
    """Recompute the hash from storage and append the result (integrity, not authenticity)."""
    if version.storage_key is None or version.sha256 is None:
        raise NoFileError
    try:
        computed, _size = store.digest(version.storage_key)
    except MissingFileError:
        result, computed_hash = VerificationResult.MISSING, None
    else:
        computed_hash = computed
        result = (
            VerificationResult.MATCH if computed == version.sha256 else VerificationResult.MISMATCH
        )
    row = EvidenceVerification(
        workspace_id=evidence.workspace_id,
        evidence_version_id=version.id,
        result=result.value,
        computed_sha256=computed_hash,
        actor_user_id=actor.id,
    )
    db.add(row)
    db.flush()
    failed = result is not VerificationResult.MATCH
    if failed:
        log.warning(
            "evidence integrity check failed",
            extra={
                "evidence_id": str(evidence.id),
                "version_id": str(version.id),
                "result": result.value,
            },
        )
    _audit(
        db,
        actor,
        "evidence.verify",
        evidence,
        {
            "version_id": str(version.id),
            "version_no": version.version_no,
            "result": result.value,
            "expected_sha256": version.sha256,
            "computed_sha256": computed_hash,
        },
        outcome=AuditOutcome.FAILURE if failed else AuditOutcome.SUCCESS,
    )
    db.commit()
    db.refresh(row)
    return row


# --- deletion (ADR-007) --------------------------------------------------------------------


@dataclass(frozen=True)
class DeletionImpact:
    impact: dict[str, Any]
    storage_keys: list[str]


def _deletion_impact(db: DbSession, evidence: Evidence) -> DeletionImpact:
    rows = versions(db, evidence)
    files = [v for v in rows if v.storage_key is not None]
    verification_count = db.scalar(
        select(func.count())
        .select_from(EvidenceVerification)
        .join(EvidenceVersion, EvidenceVersion.id == EvidenceVerification.evidence_version_id)
        .where(EvidenceVersion.evidence_id == evidence.id)
    )
    blocking: list[str] = []
    bound = db.scalar(
        select(func.count(func.distinct(TestEvidence.evidence_version_id)))
        .join(EvidenceVersion, EvidenceVersion.id == TestEvidence.evidence_version_id)
        .where(EvidenceVersion.evidence_id == evidence.id)
    )
    validation = db.scalar(
        select(func.count(func.distinct(RemediationEvidence.evidence_version_id)))
        .join(EvidenceVersion, EvidenceVersion.id == RemediationEvidence.evidence_version_id)
        .where(EvidenceVersion.evidence_id == evidence.id)
    )
    if validation:
        blocking.append(
            f"{int(validation)} version(s) validate closed remediation actions. Validation "
            "evidence cannot be deleted; upload a new version to supersede it instead."
        )
    if bound:
        blocking.append(
            f"{int(bound)} version(s) are bound to test records. Evidence that an assessment "
            "relied on cannot be deleted; upload a new version to supersede it instead."
        )
    impact = {
        "evidence": str(evidence.id),
        "ref": evidence.ref,
        "versions": len(rows),
        "files": len(files),
        "bytes": sum(v.size_bytes or 0 for v in files),
        "verifications": int(verification_count or 0),
        "latest_version": rows[0].version_no if rows else 0,
        "blocking_reasons": blocking,
    }
    return DeletionImpact(impact=impact, storage_keys=[str(v.storage_key) for v in files])


def preview_delete(
    db: DbSession, *, secret_key: str, actor: User, evidence: Evidence
) -> tuple[dict[str, Any], str | None, datetime | None]:
    """Dry run: nothing changes except an audit row. A blocked deletion gets no token."""
    plan = _deletion_impact(db, evidence)
    token: str | None = None
    expires_at: datetime | None = None
    if not plan.impact["blocking_reasons"]:
        token, expires_at = confirm_tokens.issue(
            secret_key,
            user=str(actor.id),
            action=DELETE_EVIDENCE,
            resource=f"{evidence.workspace_id}/{evidence.id}",
            impact=plan.impact,
        )
    _audit(
        db,
        actor,
        "evidence.delete_previewed",
        evidence,
        {"versions": plan.impact["versions"], "files": plan.impact["files"]},
    )
    db.commit()
    return plan.impact, token, expires_at


def delete(
    db: DbSession,
    *,
    secret_key: str,
    actor: User,
    evidence: Evidence,
    store: EvidenceStore,
    confirm_token: str,
    confirm: str,
) -> None:
    """Confirm step. The database rows and the audit row commit together; the files are
    removed afterwards (a crash in between leaves unreachable files, never dangling rows)."""
    plan = _deletion_impact(db, evidence)
    if plan.impact["blocking_reasons"]:
        db.rollback()
        raise BlockedError(plan.impact["blocking_reasons"])
    if not confirm_tokens.verify(
        confirm_token,
        secret_key,
        user=str(actor.id),
        action=DELETE_EVIDENCE,
        resource=f"{evidence.workspace_id}/{evidence.id}",
        impact=plan.impact,
    ):
        db.rollback()
        raise ConfirmationError
    if confirm.strip() != evidence.ref:
        db.rollback()
        raise TypedConfirmationError
    _audit(
        db,
        actor,
        DELETE_EVIDENCE,
        evidence,
        {k: plan.impact[k] for k in ("versions", "files", "bytes", "verifications")},
    )
    db.delete(evidence)
    db.commit()
    for key in plan.storage_keys:
        try:
            store.delete(key)
        except OSError:
            log.error("could not remove evidence file", extra={"evidence_id": str(evidence.id)})
