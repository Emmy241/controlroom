"""Assessments and test records (M5, PLAN §1.7, ADR-005).

* Reads need `workspace.read`.
* Creating assessments, recording tests and concluding need `assurance.perform` (assessors
  and owners). The control owner may not conclude their own control's assessment (403,
  "self-assessment").
* There is no way to send an effectiveness: conclusions are proposals that the server checks
  against the recorded tests and evidence (422 with every reason), and effectiveness is
  derived from them at read time.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.domain import effectiveness as rules
from app.evidence.store import EvidenceStore
from app.models import Assessment, AssessmentStatus, Control, TestRecord
from app.routers.assurance_views import assessment_brief
from app.routers.briefs import control_brief as _control_brief
from app.routers.briefs import owner_out as _owner
from app.schemas import (
    AssessmentCreate,
    AssessmentDetailOut,
    AssessmentOut,
    AssessmentTestCreate,
    AssessmentTestOut,
    BoundEvidenceOut,
    ConclusionCreate,
    Page,
)
from app.security.deps import AssurancePerformer, DbDep, WorkspaceAccess, WorkspaceReader
from app.services import assessments as svc
from app.services import evidence as evidence_svc
from app.services import register as register_svc

router = APIRouter(prefix="/workspaces/{workspace_id}/assessments", tags=["assessments"])

NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Not found")


def _store(request: Request) -> EvidenceStore:
    store: EvidenceStore = request.app.state.evidence_store
    return store


def _http(exc: Exception) -> HTTPException:
    if isinstance(exc, svc.NotFoundError | register_svc.NotFoundError | evidence_svc.NotFoundError):
        return NOT_FOUND
    if isinstance(exc, svc.InvalidAssessmentError):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc))
    if isinstance(exc, svc.ConcludedError):
        return HTTPException(
            status.HTTP_409_CONFLICT,
            "This assessment is concluded and cannot change. Start a new assessment instead.",
        )
    if isinstance(exc, svc.SelfAssessmentError):
        return HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Self-assessment: the control owner cannot conclude this control's assessment.",
        )
    if isinstance(exc, svc.IntegrityRefusedError):
        return HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"Integrity check failed for {exc}. Bound evidence must match its recorded hash.",
        )
    if isinstance(exc, svc.ConclusionRefusedError):
        return HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            [{"kind": v.kind, "code": v.code, "message": v.message} for v in exc.violations],
        )
    raise exc


HANDLED = (
    svc.NotFoundError,
    register_svc.NotFoundError,
    evidence_svc.NotFoundError,
    svc.InvalidAssessmentError,
    svc.ConcludedError,
    svc.SelfAssessmentError,
    svc.IntegrityRefusedError,
    svc.ConclusionRefusedError,
)


def _out(
    db: DbDep,
    access: WorkspaceAccess,
    a: Assessment,
    control: Control,
    records: list[TestRecord],
    test_facts: list[rules.TestFacts],
    members: set[uuid.UUID],
) -> AssessmentOut:
    return AssessmentOut(
        **assessment_brief(access.workspace, a, test_facts).model_dump(),
        control=_control_brief(control),
        assessor=_owner(a.assessor, members),
        concluded_at=a.concluded_at,
        concluded_by=a.concluded_by,
        test_count=len(records),
        created_at=a.created_at,
        updated_at=a.updated_at,
    )


def _detail(access: WorkspaceAccess, db: DbDep, a: Assessment) -> AssessmentDetailOut:
    control = svc.control_of(db, a)
    members = register_svc.member_ids(db, access.workspace.id)
    records = svc.tests(db, a)
    bound = svc.bindings(db, [t.id for t in records])
    test_facts = svc.facts(db, records, bound)
    today = evidence_svc.today(access.workspace)
    latest = evidence_svc.latest_verifications(
        db, [b.version.id for bs in bound.values() for b in bs]
    )
    tests_out = []
    for t in records:
        tests_out.append(
            AssessmentTestOut(
                id=t.id,
                ref=t.ref,
                kind=t.kind,
                procedure=t.procedure,
                population_description=t.population_description,
                population_size=t.population_size,
                sample_size=t.sample_size,
                sampling_method=t.sampling_method,
                expected_result=t.expected_result,
                observed_result=t.observed_result,
                exceptions_count=t.exceptions_count,
                exceptions_detail=t.exceptions_detail,
                exception_rationale=t.exception_rationale,
                result=t.result,
                performed_by=_owner(t.performer, members),
                performed_at=t.performed_at,
                created_at=t.created_at,
                evidence=[
                    BoundEvidenceOut(
                        evidence_id=b.evidence.id,
                        evidence_ref=b.evidence.ref,
                        evidence_title=b.evidence.title,
                        version_id=b.version.id,
                        version_no=b.version.version_no,
                        has_file=b.version.storage_key is not None,
                        sha256_at_binding=b.binding.sha256_at_binding,
                        freshness=evidence_svc.freshness_of(b.evidence, today),
                        expired_at_performance=b.evidence.review_by < t.performed_at,
                        integrity=evidence_svc.integrity(b.version, latest.get(b.version.id)),
                    )
                    for b in bound.get(t.id, [])
                ],
            )
        )
    is_open = a.status != AssessmentStatus.CONCLUDED
    return AssessmentDetailOut(
        **_out(db, access, a, control, records, test_facts, members).model_dump(),
        design_rationale=a.design_rationale,
        operating_rationale=a.operating_rationale,
        control_owner=_owner(control.owner, members),
        tests=tests_out,
        eligibility=(
            {k: dict(v) for k, v in rules.eligibility(test_facts).items()} if is_open else None
        ),
        caller_is_control_owner=control.owner_user_id == access.user.id,
    )


@router.get("", response_model=Page[AssessmentOut])
def list_assessments(
    access: WorkspaceReader,
    db: DbDep,
    control_id: uuid.UUID | None = None,
    status_: Annotated[
        Literal["planned", "in_progress", "concluded"] | None, Query(alias="status")
    ] = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> Page[AssessmentOut]:
    rows, total = svc.list_assessments(
        db, access.workspace, control_id=control_id, status=status_, q=q, limit=limit, offset=offset
    )
    members = register_svc.member_ids(db, access.workspace.id)
    items = []
    for a, control in rows:
        records = svc.tests(db, a)
        test_facts = svc.facts(db, records, svc.bindings(db, [t.id for t in records]))
        items.append(_out(db, access, a, control, records, test_facts, members))
    return Page[AssessmentOut](items=items, total=total)


@router.post("", response_model=AssessmentDetailOut, status_code=status.HTTP_201_CREATED)
def create_assessment(
    body: AssessmentCreate, access: AssurancePerformer, db: DbDep
) -> AssessmentDetailOut:
    try:
        control = register_svc.get(db, Control, access.workspace.id, body.control_id)
        a = svc.create(
            db,
            actor=access.user,
            workspace=access.workspace,
            control=control,
            period_start=body.period_start,
            period_end=body.period_end,
            assessor_user_id=body.assessor_user_id,
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, a)


@router.get("/{assessment_id}", response_model=AssessmentDetailOut)
def get_assessment(
    assessment_id: uuid.UUID, access: WorkspaceReader, db: DbDep
) -> AssessmentDetailOut:
    try:
        a = svc.get(db, access.workspace.id, assessment_id)
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, a)


@router.post(
    "/{assessment_id}/tests",
    response_model=AssessmentDetailOut,
    status_code=status.HTTP_201_CREATED,
    responses={409: {"description": "The assessment is concluded"}},
)
def add_test(
    assessment_id: uuid.UUID,
    body: AssessmentTestCreate,
    request: Request,
    access: AssurancePerformer,
    db: DbDep,
) -> AssessmentDetailOut:
    """Record a test. Bound file versions are re-verified against storage first."""
    try:
        a = svc.get(db, access.workspace.id, assessment_id)
        svc.add_test(
            db,
            actor=access.user,
            workspace=access.workspace,
            assessment=a,
            data=body.model_dump(exclude={"evidence_version_ids"}),
            evidence_version_ids=body.evidence_version_ids,
            store=_store(request),
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, a)


@router.post(
    "/{assessment_id}/conclude",
    response_model=AssessmentDetailOut,
    responses={
        403: {"description": "Self-assessment, or the role cannot conclude"},
        409: {"description": "Already concluded"},
        422: {"description": "The tests and evidence do not support the conclusion"},
    },
)
def conclude(
    assessment_id: uuid.UUID,
    body: ConclusionCreate,
    request: Request,
    access: AssurancePerformer,
    db: DbDep,
) -> AssessmentDetailOut:
    try:
        a = svc.get(db, access.workspace.id, assessment_id)
        svc.conclude(
            db,
            actor=access.user,
            workspace=access.workspace,
            assessment=a,
            design=body.design_conclusion,
            design_rationale=body.design_rationale,
            operating=body.operating_conclusion,
            operating_rationale=body.operating_rationale,
            store=_store(request),
        )
    except HANDLED as exc:
        raise _http(exc) from None
    return _detail(access, db, a)
