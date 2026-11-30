"""Response builders for remediation actions and risk acceptances (M6), shared by their own
routers and the risk and control detail pages."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.domain import remediation as flow
from app.domain.sod import decision_blocked
from app.models import (
    AcceptanceStatus,
    Control,
    ExternalFinding,
    RemediationAction,
    Risk,
    RiskAcceptance,
    RiskRating,
    User,
    Workspace,
    WorkspaceRole,
)
from app.routers.briefs import control_brief, owner_out, risk_brief
from app.schemas import AcceptanceOut, AcceptanceSummaryOut, FindingBrief, RemediationOut
from app.services import acceptances as acceptance_svc
from app.services import evidence as evidence_svc
from app.services import remediation as remediation_svc
from app.services.register import member_ids


def finding_brief(f: ExternalFinding) -> FindingBrief:
    return FindingBrief(
        id=f.id,
        ref=f.ref,
        title=f.title,
        source_tool=f.source_tool,
        status_in_source=f.status_in_source,
    )


def remediation_outs(
    db: DbSession, workspace: Workspace, items: list[RemediationAction]
) -> list[RemediationOut]:
    risks, controls = remediation_svc.links(db, items)
    finding_ids = {i.external_finding_id for i in items if i.external_finding_id}
    findings = (
        {
            f.id: f
            for f in db.scalars(select(ExternalFinding).where(ExternalFinding.id.in_(finding_ids)))
        }
        if finding_ids
        else {}
    )
    members = member_ids(db, workspace.id)
    today = evidence_svc.today(workspace)
    out = []
    for i in items:
        risk: Risk | None = risks.get(i.risk_id) if i.risk_id else None
        control: Control | None = controls.get(i.control_id) if i.control_id else None
        out.append(
            RemediationOut(
                id=i.id,
                ref=i.ref,
                title=i.title,
                description=i.description,
                risk=risk_brief(risk) if risk else None,
                control=control_brief(control) if control else None,
                finding=(
                    finding_brief(findings[i.external_finding_id])
                    if i.external_finding_id in findings
                    else None
                ),
                owner=owner_out(i.owner, members),
                due_date=i.due_date,
                status=i.status,
                overdue=flow.is_overdue(i.due_date, i.status, today),
                days_overdue=flow.days_overdue(i.due_date, i.status, today),
                validated_by=i.validated_by,
                validated_at=i.validated_at,
                allowed_moves=sorted(flow.TRANSITIONS.get(i.status, frozenset())),
                created_at=i.created_at,
                updated_at=i.updated_at,
            )
        )
    return out


def acceptance_outs(
    db: DbSession,
    workspace: Workspace,
    items: list[RiskAcceptance],
    *,
    caller: User,
    role: WorkspaceRole,
) -> list[AcceptanceOut]:
    if not items:
        return []
    members = member_ids(db, workspace.id)
    risk_ids = list({a.risk_id for a in items})
    risks = {r.id: r for r in db.scalars(select(Risk).where(Risk.id.in_(risk_ids)))}
    residuals = acceptance_svc.current_residuals(db, risk_ids)
    bound_ids = [a.bound_residual_rating_id for a in items if a.bound_residual_rating_id]
    bands = (
        dict(
            db.execute(
                select(RiskRating.id, RiskRating.band).where(RiskRating.id.in_(bound_ids))
            ).all()
        )
        if bound_ids
        else {}
    )
    users = {
        u.id: u
        for u in db.scalars(
            select(User).where(
                User.id.in_({a.requested_by for a in items} | {a.approver_user_id for a in items})
            )
        )
    }
    today = evidence_svc.today(workspace)
    out = []
    for a in items:
        risk = risks[a.risk_id]
        can_decide = (
            a.status == AcceptanceStatus.REQUESTED
            and decision_blocked(
                caller.id,
                nominated_id=a.approver_user_id,
                requester_id=a.requested_by,
                risk_owner_id=risk.owner_user_id,
                decider_is_owner=role == WorkspaceRole.OWNER,
            )
            is None
        )
        out.append(
            AcceptanceOut(
                id=a.id,
                ref=a.ref,
                risk=risk_brief(risk),
                requested_by=owner_out(users[a.requested_by], members),
                approver=owner_out(users[a.approver_user_id], members),
                rationale=a.rationale,
                expires_on=a.expires_on,
                status=a.status,
                state=acceptance_svc.state_of(a, residuals.get(a.risk_id), today),
                bound_band=bands.get(a.bound_residual_rating_id)
                if a.bound_residual_rating_id
                else None,
                decided_at=a.decided_at,
                decision_note=a.decision_note,
                revoked_at=a.revoked_at,
                revoke_note=a.revoke_note,
                requested_at=a.requested_at,
                can_decide=can_decide,
                can_revoke=a.status == AcceptanceStatus.APPROVED and role == WorkspaceRole.OWNER,
                can_withdraw=a.status == AcceptanceStatus.REQUESTED
                and (a.requested_by == caller.id or role == WorkspaceRole.OWNER),
            )
        )
    return out


def acceptance_summaries(
    db: DbSession, workspace: Workspace, risk_ids: list[uuid.UUID]
) -> dict[uuid.UUID, AcceptanceSummaryOut]:
    return {
        rid: AcceptanceSummaryOut(state=s.state, ref=s.ref, expires_on=s.expires_on)
        for rid, s in acceptance_svc.summaries(db, workspace, risk_ids).items()
    }
