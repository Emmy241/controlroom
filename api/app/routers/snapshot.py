"""One read-only picture of a workspace, built on demand from its records (M7).

The Overview, the executive report and both CSV exports are all built from `build()`, and the
list filters behind every Overview tile use the same derivations (`risk_derived`,
`control_effectiveness`). So a number on the Overview, in a report and in a filtered list
cannot disagree: they are the same computation over the same rows.

Counting rules (PLAN §1.7, ADR-005):
* archived risks and controls are out of scope; everything else counts;
* a control counts as effective only if its *current* derived effectiveness is `effective`.
  Never assessed, expired and integrity-failed are `not_tested` and are counted as such;
* a risk is accepted only if its acceptance is `active`.
"""

from __future__ import annotations

import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.domain import effectiveness as rules
from app.domain import remediation as flow
from app.domain.evidence import DUE_SOON_DAYS
from app.models import (
    AcceptanceStatus,
    Control,
    Evidence,
    EvidenceVersion,
    ExternalFinding,
    RemediationAction,
    Risk,
    RiskControl,
    Workspace,
)
from app.routers.matrix import ratings_summary
from app.schemas import RatingsSummaryOut
from app.services import acceptances as acceptance_svc
from app.services import assessments as assessment_svc
from app.services import evidence as evidence_svc
from app.services import matrix as matrix_svc

EXPIRING_WITHIN_DAYS = 30
TOP_RISKS = 5
CONCLUSION_ORDER = ("effective", "partially_effective", "ineffective", "not_tested")


@dataclass(frozen=True)
class RiskDerived:
    ratings: RatingsSummaryOut
    acceptance: acceptance_svc.Summary
    open_request: bool
    residual_rank: int | None  # position of the residual band in the active matrix

    @property
    def reduction(self) -> str:
        return self.ratings.reduction.state

    def matches_acceptance(self, wanted: str, today: date) -> bool:
        if wanted == "requested":
            return self.open_request
        if wanted == "expiring":
            return (
                self.acceptance.state == "active"
                and self.acceptance.expires_on is not None
                and self.acceptance.expires_on <= today + timedelta(days=EXPIRING_WITHIN_DAYS)
            )
        return self.acceptance.state == wanted


def risk_derived(
    db: DbSession, workspace: Workspace, risks: list[Risk]
) -> dict[uuid.UUID, RiskDerived]:
    ids = [r.id for r in risks]
    summaries = acceptance_svc.summaries(db, workspace, ids)
    requests = {
        rid
        for rid, items in acceptance_svc.for_risks(db, ids).items()
        if any(a.status == AcceptanceStatus.REQUESTED for a in items)
    }
    bands = matrix_svc.active(db, workspace).bands
    out = {}
    for r in risks:
        ratings = ratings_summary(db, workspace, r)
        residual = ratings.residual
        rank = bands.index(residual.band) if residual and residual.band in bands else None
        out[r.id] = RiskDerived(ratings, summaries[r.id], r.id in requests, rank)
    return out


def control_effectiveness(
    db: DbSession, workspace: Workspace, controls: list[Control]
) -> dict[uuid.UUID, rules.Effectiveness]:
    return assessment_svc.control_effectiveness(db, workspace, [c.id for c in controls])


def effectiveness_matches(e: rules.Effectiveness, wanted: str) -> bool:
    return e.state != "not_tested" if wanted == "tested" else e.state == wanted


@dataclass
class Snapshot:
    workspace: Workspace
    generated_at: datetime
    today: date
    risks: list[Risk]
    derived: dict[uuid.UUID, RiskDerived]
    controls: list[Control]
    effectiveness: dict[uuid.UUID, rules.Effectiveness]
    links: dict[uuid.UUID, list[uuid.UUID]]  # risk -> linked control ids
    actions: list[RemediationAction]
    evidence: list[Evidence]
    current_versions: dict[uuid.UUID, EvidenceVersion]
    integrity: dict[uuid.UUID, str]
    findings: list[ExternalFinding] = field(default_factory=list)  # M8
    counts: dict[str, Any] = field(default_factory=dict)

    def freshness(self, e: Evidence) -> str:
        return evidence_svc.freshness_of(e, self.today)

    def overdue(self, a: RemediationAction) -> bool:
        return flow.is_overdue(a.due_date, a.status, self.today)

    def top_risks(self) -> list[Risk]:
        rated = [
            r
            for r in self.risks
            if r.status != "closed" and self.derived[r.id].residual_rank is not None
        ]

        def key(r: Risk) -> tuple[int, int, int, str]:
            d = self.derived[r.id]
            residual = d.ratings.residual
            assert residual is not None and d.residual_rank is not None  # noqa: S101 - filtered
            return (-d.residual_rank, -residual.impact, -residual.likelihood, r.ref)

        return sorted(rated, key=key)[:TOP_RISKS]


def build(db: DbSession, workspace: Workspace, now: datetime | None = None) -> Snapshot:
    now = now or datetime.now(UTC)
    today = evidence_svc.today(workspace, now)
    risks = list(
        db.scalars(
            select(Risk)
            .where(Risk.workspace_id == workspace.id, Risk.archived_at.is_(None))
            .order_by(Risk.ref)
        )
    )
    controls = list(
        db.scalars(
            select(Control)
            .where(Control.workspace_id == workspace.id, Control.archived_at.is_(None))
            .order_by(Control.ref)
        )
    )
    links: dict[uuid.UUID, list[uuid.UUID]] = {r.id: [] for r in risks}
    for risk_id, control_id in db.execute(
        select(RiskControl.risk_id, RiskControl.control_id).where(
            RiskControl.workspace_id == workspace.id
        )
    ):
        if risk_id in links:
            links[risk_id].append(control_id)
    actions = list(
        db.scalars(
            select(RemediationAction)
            .where(RemediationAction.workspace_id == workspace.id)
            .order_by(RemediationAction.due_date, RemediationAction.ref)
        )
    )
    evidence = list(
        db.scalars(
            select(Evidence).where(Evidence.workspace_id == workspace.id).order_by(Evidence.ref)
        )
    )
    current = evidence_svc.current_versions(db, [e.id for e in evidence])
    latest = evidence_svc.latest_verifications(db, [v.id for v in current.values()])
    integrity: dict[uuid.UUID, str] = {
        e.id: evidence_svc.integrity(
            current.get(e.id), latest.get(current[e.id].id) if e.id in current else None
        )
        for e in evidence
    }
    snap = Snapshot(
        workspace=workspace,
        generated_at=now,
        today=today,
        risks=risks,
        derived=risk_derived(db, workspace, risks),
        controls=controls,
        effectiveness=control_effectiveness(db, workspace, controls),
        links=links,
        actions=actions,
        evidence=evidence,
        current_versions=current,
        integrity=integrity,
        findings=list(
            db.scalars(
                select(ExternalFinding)
                .where(ExternalFinding.workspace_id == workspace.id)
                .order_by(ExternalFinding.ref)
            )
        ),
    )
    snap.counts = _counts(snap)
    return snap


def _counts(s: Snapshot) -> dict[str, Any]:
    dist: Counter[str] = Counter(s.effectiveness[c.id].state for c in s.controls)
    freshness = Counter(s.freshness(e) for e in s.evidence)
    reductions = Counter(s.derived[r.id].reduction for r in s.risks)
    open_actions = [a for a in s.actions if a.status not in flow.TERMINAL]
    return {
        "risks": len(s.risks),
        "risks_open": sum(1 for r in s.risks if r.status != "closed"),
        "risks_unrated": sum(1 for r in s.risks if s.derived[r.id].ratings.residual is None),
        "unsupported_reductions": reductions.get("unsupported", 0),
        "risks_accepted": sum(1 for r in s.risks if s.derived[r.id].acceptance.accepted),
        "acceptances_pending": sum(1 for r in s.risks if s.derived[r.id].open_request),
        "acceptances_expiring": sum(
            1 for r in s.risks if s.derived[r.id].matches_acceptance("expiring", s.today)
        ),
        "acceptances_expired": sum(
            1 for r in s.risks if s.derived[r.id].acceptance.state == "expired"
        ),
        "controls": len(s.controls),
        "controls_effectiveness": {k: dist.get(k, 0) for k in CONCLUSION_ORDER},
        "controls_tested": len(s.controls) - dist.get("not_tested", 0),
        "actions": len(s.actions),
        "actions_open": len(open_actions),
        "actions_overdue": sum(1 for a in open_actions if s.overdue(a)),
        "evidence": len(s.evidence),
        "evidence_freshness": {k: freshness.get(k, 0) for k in ("current", "due_soon", "expired")},
        "evidence_integrity_failed": sum(
            1 for v in s.integrity.values() if v == "integrity_failed"
        ),
        "findings": len(s.findings),
        "findings_by_status": {
            k: sum(1 for f in s.findings if f.status_in_source == k)
            for k in ("open", "resolved", "not_retested")
        },
        "findings_open_unlinked": sum(
            1 for f in s.findings if f.status_in_source == "open" and f.risk_id is None
        ),
    }


__all__ = ["DUE_SOON_DAYS", "EXPIRING_WITHIN_DAYS", "Snapshot", "build"]
