"""Assessment use cases (M5, PLAN §1.7, ADR-005).

* Every query is scoped by the caller's workspace; a foreign ID behaves like a missing one.
* Test records are append-only and can only be added while the assessment is open. Each one
  binds immutable evidence versions together with the hash they had when bound. File versions
  are re-verified against storage at binding and again at conclusion, so a swapped file
  cannot be relied on silently.
* A conclusion is checked by the pure rules in `domain/effectiveness.py` and by the
  separation-of-duties rule in `domain/sod.py`; the database repeats what it can (CHECKs and a
  guard trigger).
* Effectiveness is never stored. `control_effectiveness` derives it at read time.
* Audit details carry IDs, references, enums, counts, dates and hashes, never the free text of
  procedures, observations or rationales.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.domain import effectiveness as rules
from app.domain.sod import conclusion_blocked
from app.evidence.store import EvidenceStore
from app.models import (
    Assessment,
    AssessmentStatus,
    AuditOutcome,
    Conclusion,
    Control,
    Evidence,
    EvidenceVersion,
    Permission,
    TestEvidence,
    TestRecord,
    User,
    VerificationResult,
    Workspace,
    WorkspaceMember,
)
from app.services import evidence as evidence_svc
from app.services.register import next_ref


class NotFoundError(Exception):
    pass


class InvalidAssessmentError(ValueError):
    """User-safe reason (dates, the assessor, an archived control)."""


class ConcludedError(Exception):
    """The assessment is concluded, so nothing about it can change."""


class SelfAssessmentError(Exception):
    pass


class IntegrityRefusedError(Exception):
    def __init__(self, failed: list[str]) -> None:
        super().__init__(", ".join(failed))
        self.failed = failed


class ConclusionRefusedError(Exception):
    def __init__(self, violations: list[rules.Violation]) -> None:
        super().__init__("; ".join(v.message for v in violations))
        self.violations = violations


def _now() -> datetime:
    return datetime.now(UTC)


def _audit(
    db: DbSession,
    actor: User,
    action: str,
    assessment: Assessment,
    details: dict[str, Any] | None = None,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
) -> None:
    audit.record(
        db,
        action=action,
        outcome=outcome,
        actor_id=actor.id,
        workspace_id=assessment.workspace_id,
        resource_type="assessment",
        resource_id=assessment.id,
        details={
            "ref": assessment.ref,
            "control_id": str(assessment.control_id),
            **(details or {}),
        },
    )


# --- reads ---------------------------------------------------------------------------------


def get(db: DbSession, workspace_id: uuid.UUID, assessment_id: uuid.UUID) -> Assessment:
    row = db.scalar(
        select(Assessment).where(
            Assessment.workspace_id == workspace_id, Assessment.id == assessment_id
        )
    )
    if row is None:
        raise NotFoundError
    return row


def control_of(db: DbSession, assessment: Assessment) -> Control:
    control = db.scalar(
        select(Control).where(
            Control.workspace_id == assessment.workspace_id, Control.id == assessment.control_id
        )
    )
    assert control is not None  # noqa: S101 - composite foreign key
    return control


def list_assessments(
    db: DbSession,
    workspace: Workspace,
    *,
    control_id: uuid.UUID | None,
    status: str | None,
    q: str | None,
    limit: int,
    offset: int,
) -> tuple[list[tuple[Assessment, Control]], int]:
    stmt = (
        select(Assessment, Control)
        .join(Control, Control.id == Assessment.control_id)
        .where(Assessment.workspace_id == workspace.id)
    )
    if control_id is not None:
        stmt = stmt.where(Assessment.control_id == control_id)
    if status is not None:
        stmt = stmt.where(Assessment.status == status)
    if q:
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(
            or_(
                Assessment.ref.ilike(pattern, escape="\\"),
                Control.ref.ilike(pattern, escape="\\"),
                Control.title.ilike(pattern, escape="\\"),
            )
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.execute(
        stmt.order_by(Assessment.period_end.desc(), Assessment.ref.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return [(a, c) for a, c in rows], int(total)


def for_control(db: DbSession, control: Control) -> list[Assessment]:
    return list(
        db.scalars(
            select(Assessment)
            .where(Assessment.workspace_id == control.workspace_id)
            .where(Assessment.control_id == control.id)
            .order_by(Assessment.period_end.desc(), Assessment.ref.desc())
        )
    )


def tests(db: DbSession, assessment: Assessment) -> list[TestRecord]:
    return list(
        db.scalars(
            select(TestRecord)
            .where(TestRecord.assessment_id == assessment.id)
            .order_by(TestRecord.created_at, TestRecord.ref)
        )
    )


@dataclass(frozen=True)
class Binding:
    binding: TestEvidence
    version: EvidenceVersion
    evidence: Evidence


def bindings(db: DbSession, test_ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, list[Binding]]:
    ids = list(test_ids)
    out: dict[uuid.UUID, list[Binding]] = defaultdict(list)
    if not ids:
        return out
    rows = db.execute(
        select(TestEvidence, EvidenceVersion, Evidence)
        .join(EvidenceVersion, EvidenceVersion.id == TestEvidence.evidence_version_id)
        .join(Evidence, Evidence.id == EvidenceVersion.evidence_id)
        .where(TestEvidence.test_record_id.in_(ids))
        .order_by(Evidence.ref, EvidenceVersion.version_no)
    ).all()
    for b, v, e in rows:
        out[b.test_record_id].append(Binding(b, v, e))
    return out


def _integrity_failed_versions(
    db: DbSession, versions: Iterable[EvidenceVersion]
) -> set[uuid.UUID]:
    files = [v for v in versions if v.storage_key is not None]
    latest = evidence_svc.latest_verifications(db, [v.id for v in files])
    return {
        v.id for v in files if v.id in latest and latest[v.id].result != VerificationResult.MATCH
    }


def facts(
    db: DbSession, records: list[TestRecord], bound: dict[uuid.UUID, list[Binding]]
) -> list[rules.TestFacts]:
    failed = _integrity_failed_versions(db, [b.version for bs in bound.values() for b in bs])
    return [
        rules.TestFacts(
            ref=t.ref,
            kind="design" if t.kind == "design" else "operating",
            result=t.result,  # type: ignore[arg-type]
            sample_size=t.sample_size,
            population_description=t.population_description,
            exception_rationale=t.exception_rationale,
            evidence=tuple(
                rules.BoundEvidence(
                    ref=b.evidence.ref,
                    version_no=b.version.version_no,
                    expired_at_performance=b.evidence.review_by < t.performed_at,
                    integrity_failed=b.version.id in failed,
                )
                for b in bound.get(t.id, [])
            ),
        )
        for t in records
    ]


def integrity_failed(test_facts: list[rules.TestFacts]) -> bool:
    return any(e.integrity_failed for t in test_facts for e in t.evidence)


def with_exceptions(assessment: Assessment, test_facts: list[rules.TestFacts]) -> bool:
    return rules.with_exceptions(
        "design",
        assessment.design_conclusion,
        test_facts,
    ) or rules.with_exceptions(
        "operating",
        assessment.operating_conclusion,
        test_facts,
    )


def control_effectiveness(
    db: DbSession, workspace: Workspace, control_ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, rules.Effectiveness]:
    """Derived at read time, for many controls at once. Controls without a concluded
    assessment are `not_tested (never_assessed)`."""
    ids = list(control_ids)
    out = {cid: rules.NEVER for cid in ids}
    if not ids:
        return out
    concluded = list(
        db.scalars(
            select(Assessment).where(
                Assessment.workspace_id == workspace.id,
                Assessment.control_id.in_(ids),
                Assessment.status == AssessmentStatus.CONCLUDED,
            )
        )
    )
    if not concluded:
        return out
    records = list(
        db.scalars(
            select(TestRecord).where(TestRecord.assessment_id.in_([a.id for a in concluded]))
        )
    )
    bound = bindings(db, [t.id for t in records])
    all_facts = facts(db, records, bound)
    by_assessment: dict[uuid.UUID, list[rules.TestFacts]] = defaultdict(list)
    for record, fact in zip(records, all_facts, strict=True):
        by_assessment[record.assessment_id].append(fact)
    per_control: dict[uuid.UUID, list[rules.ConcludedAssessment]] = defaultdict(list)
    for a in concluded:
        assert a.concluded_at is not None and a.valid_until is not None  # noqa: S101 - CHECK
        f = by_assessment.get(a.id, [])
        per_control[a.control_id].append(
            rules.ConcludedAssessment(
                ref=a.ref,
                design=a.design_conclusion,  # type: ignore[arg-type]
                operating=a.operating_conclusion,  # type: ignore[arg-type]
                concluded_at=a.concluded_at,
                valid_until=a.valid_until,
                integrity_failed=integrity_failed(f),
                with_exceptions=with_exceptions(a, f),
            )
        )
    on = evidence_svc.today(workspace)
    for cid, items in per_control.items():
        out[cid] = rules.current_effectiveness(items, on)
    return out


@dataclass(frozen=True)
class EvidenceUse:
    assessment_id: uuid.UUID
    assessment_ref: str
    assessment_status: str
    test_ref: str
    version_no: int


def evidence_uses(db: DbSession, evidence: Evidence) -> list[EvidenceUse]:
    """Which tests rely on this evidence (shown on the evidence page; blocks deletion)."""
    rows = db.execute(
        select(
            Assessment.id,
            Assessment.ref,
            Assessment.status,
            TestRecord.ref,
            EvidenceVersion.version_no,
        )
        .select_from(TestEvidence)
        .join(EvidenceVersion, EvidenceVersion.id == TestEvidence.evidence_version_id)
        .join(TestRecord, TestRecord.id == TestEvidence.test_record_id)
        .join(Assessment, Assessment.id == TestRecord.assessment_id)
        .where(EvidenceVersion.evidence_id == evidence.id)
        .order_by(Assessment.ref, TestRecord.ref, EvidenceVersion.version_no)
    ).all()
    return [EvidenceUse(*row) for row in rows]


# --- create --------------------------------------------------------------------------------


def _check_assessor(db: DbSession, workspace: Workspace, user_id: uuid.UUID) -> None:
    role = db.scalar(
        select(WorkspaceMember.role).where(
            WorkspaceMember.workspace_id == workspace.id, WorkspaceMember.user_id == user_id
        )
    )
    if role is None or not role.can(Permission.ASSURANCE_PERFORM):
        raise InvalidAssessmentError("The assessor must be an assessor or owner in this workspace.")


def create(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    control: Control,
    period_start: date,
    period_end: date,
    assessor_user_id: uuid.UUID,
) -> Assessment:
    if control.archived_at is not None:
        raise InvalidAssessmentError("Archived controls cannot be assessed. Unarchive it first.")
    if period_end < period_start:
        raise InvalidAssessmentError("The period cannot end before it starts.")
    _check_assessor(db, workspace, assessor_user_id)
    assessment = Assessment(
        workspace_id=workspace.id,
        ref=next_ref(db, workspace.id, "ASM"),
        control_id=control.id,
        period_start=period_start,
        period_end=period_end,
        assessor_user_id=assessor_user_id,
        status=AssessmentStatus.PLANNED,
        design_conclusion=Conclusion.NOT_TESTED,
        operating_conclusion=Conclusion.NOT_TESTED,
        created_by=actor.id,
    )
    db.add(assessment)
    db.flush()
    _audit(
        db,
        actor,
        "assessment.create",
        assessment,
        {
            "period_start": str(period_start),
            "period_end": str(period_end),
            "assessor_user_id": str(assessor_user_id),
        },
    )
    db.commit()
    db.refresh(assessment)
    return assessment


# --- test records --------------------------------------------------------------------------


def _resolve_versions(
    db: DbSession, workspace: Workspace, version_ids: list[uuid.UUID]
) -> list[tuple[EvidenceVersion, Evidence]]:
    rows = db.execute(
        select(EvidenceVersion, Evidence)
        .join(Evidence, Evidence.id == EvidenceVersion.evidence_id)
        .where(
            EvidenceVersion.workspace_id == workspace.id,
            Evidence.workspace_id == workspace.id,
            EvidenceVersion.id.in_(version_ids),
        )
    ).all()
    if len(rows) != len(set(version_ids)):
        raise NotFoundError
    return [(v, e) for v, e in rows]


def _reverify(
    db: DbSession, actor: User, store: EvidenceStore, pairs: list[tuple[EvidenceVersion, Evidence]]
) -> list[str]:
    """Recompute each bound file's hash from storage (each result is recorded and audited).
    Returns the versions that did not match."""
    failed: list[str] = []
    for version, evidence in pairs:
        if version.storage_key is None:
            continue
        row = evidence_svc.verify(db, actor=actor, evidence=evidence, version=version, store=store)
        if row.result != VerificationResult.MATCH:
            failed.append(f"{evidence.ref} v{version.version_no}")
    return failed


def _lock(db: DbSession, assessment: Assessment) -> None:
    db.execute(select(Assessment.id).where(Assessment.id == assessment.id).with_for_update())
    db.refresh(assessment)
    if assessment.status == AssessmentStatus.CONCLUDED:
        db.rollback()
        raise ConcludedError


def add_test(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    assessment: Assessment,
    data: dict[str, Any],
    evidence_version_ids: list[uuid.UUID],
    store: EvidenceStore,
) -> TestRecord:
    if assessment.status == AssessmentStatus.CONCLUDED:
        raise ConcludedError
    performed_at: date = data["performed_at"]
    if performed_at > evidence_svc.today(workspace):
        raise InvalidAssessmentError("A test cannot be performed in the future.")
    if performed_at < assessment.period_start:
        raise InvalidAssessmentError("A test cannot be performed before the assessment period.")
    pairs = _resolve_versions(db, workspace, evidence_version_ids) if evidence_version_ids else []
    failed = _reverify(db, actor, store, pairs)
    if failed:
        raise IntegrityRefusedError(failed)
    _lock(db, assessment)
    record = TestRecord(
        workspace_id=workspace.id,
        assessment_id=assessment.id,
        ref=next_ref(db, workspace.id, "TST"),
        performed_by=actor.id,
        **data,
    )
    db.add(record)
    db.flush()
    for version, _evidence in pairs:
        db.add(
            TestEvidence(
                workspace_id=workspace.id,
                test_record_id=record.id,
                evidence_version_id=version.id,
                sha256_at_binding=version.sha256,
            )
        )
    if assessment.status == AssessmentStatus.PLANNED:
        assessment.status = AssessmentStatus.IN_PROGRESS
    assessment.updated_at = _now()
    db.flush()
    _audit(
        db,
        actor,
        "assessment.test_record_add",
        assessment,
        {
            "test_record_id": str(record.id),
            "test_ref": record.ref,
            "kind": record.kind,
            "result": record.result,
            "sample_size": record.sample_size,
            "exceptions_count": record.exceptions_count,
            "performed_at": str(record.performed_at),
            "evidence": [
                {
                    "evidence_ref": e.ref,
                    "version_id": str(v.id),
                    "version_no": v.version_no,
                    "sha256": v.sha256,
                }
                for v, e in pairs
            ],
        },
    )
    db.commit()
    db.refresh(record)
    return record


# --- conclusion ----------------------------------------------------------------------------


def conclude(
    db: DbSession,
    *,
    actor: User,
    workspace: Workspace,
    assessment: Assessment,
    design: str,
    design_rationale: str | None,
    operating: str,
    operating_rationale: str | None,
    store: EvidenceStore,
) -> Assessment:
    if assessment.status == AssessmentStatus.CONCLUDED:
        raise ConcludedError
    control = control_of(db, assessment)
    reason = conclusion_blocked(actor.id, control.owner_user_id)
    if reason is not None:
        _audit(
            db,
            actor,
            "assessment.conclude",
            assessment,
            {"reason": reason},
            outcome=AuditOutcome.DENIED,
        )
        db.commit()
        raise SelfAssessmentError
    records = tests(db, assessment)
    bound = bindings(db, [t.id for t in records])
    # Re-hash every bound file now, so a file swapped since binding is caught (rule 4).
    _reverify(
        db,
        actor,
        store,
        list({b.version.id: (b.version, b.evidence) for bs in bound.values() for b in bs}.values()),
    )
    _lock(db, assessment)
    test_facts = facts(db, records, bound)
    violations = rules.check_conclusion(
        design=design,  # type: ignore[arg-type]
        operating=operating,  # type: ignore[arg-type]
        design_rationale=design_rationale,
        operating_rationale=operating_rationale,
        tests=test_facts,
    )
    if violations:
        db.rollback()
        raise ConclusionRefusedError(violations)
    assessment.status = AssessmentStatus.CONCLUDED
    assessment.design_conclusion = design
    assessment.design_rationale = (design_rationale or "").strip() or None
    assessment.operating_conclusion = operating
    assessment.operating_rationale = (operating_rationale or "").strip() or None
    assessment.concluded_at = _now()
    assessment.concluded_by = actor.id
    assessment.valid_until = rules.valid_until(
        assessment.period_end, workspace.assessment_validity_months
    )
    assessment.updated_at = assessment.concluded_at
    try:
        db.flush()
    except IntegrityError:  # the database backstop disagreed; never record it
        db.rollback()
        raise
    _audit(
        db,
        actor,
        "assessment.conclude",
        assessment,
        {
            "design": design,
            "operating": operating,
            "with_exceptions": with_exceptions(assessment, test_facts),
            "valid_until": str(assessment.valid_until),
            "test_records": len(records),
            "evidence_versions": sorted({str(b.version.id) for bs in bound.values() for b in bs}),
        },
    )
    db.commit()
    db.refresh(assessment)
    return assessment
