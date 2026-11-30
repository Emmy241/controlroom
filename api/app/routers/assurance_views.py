"""Response builders shared by the register and assessment routers (M5): derived
effectiveness and assessment summaries. Kept apart so neither router imports the other."""

from __future__ import annotations

from sqlalchemy.orm import Session as DbSession

from app.domain import effectiveness as rules
from app.models import Assessment, Workspace
from app.schemas import AssessmentBrief, EffectivenessOut
from app.services import assessments as svc
from app.services import evidence as evidence_svc


def effectiveness_out(e: rules.Effectiveness) -> EffectivenessOut:
    return EffectivenessOut(
        state=e.state,
        reason=e.reason,
        label=rules.label(e),
        design=e.design,
        operating=e.operating,
        with_exceptions=e.with_exceptions,
        assessment_ref=e.assessment_ref,
        valid_until=e.valid_until,
    )


def assessment_brief(
    workspace: Workspace, a: Assessment, test_facts: list[rules.TestFacts]
) -> AssessmentBrief:
    today = evidence_svc.today(workspace)
    return AssessmentBrief(
        id=a.id,
        ref=a.ref,
        period_start=a.period_start,
        period_end=a.period_end,
        status=a.status,
        design_conclusion=a.design_conclusion,
        operating_conclusion=a.operating_conclusion,
        with_exceptions=svc.with_exceptions(a, test_facts),
        valid_until=a.valid_until,
        expired=a.valid_until is not None and a.valid_until < today,
        integrity="integrity_failed" if svc.integrity_failed(test_facts) else "ok",
    )


def assessment_facts(db: DbSession, a: Assessment) -> list[rules.TestFacts]:
    records = svc.tests(db, a)
    return svc.facts(db, records, svc.bindings(db, [t.id for t in records]))


def assessment_briefs(
    db: DbSession, workspace: Workspace, rows: list[Assessment]
) -> list[AssessmentBrief]:
    return [assessment_brief(workspace, a, assessment_facts(db, a)) for a in rows]
