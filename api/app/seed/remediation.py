"""Synthetic Northwind remediation actions and risk acceptances (PLAN §4), recorded through
the same audited services and separation-of-duties rules as the API.

* Remediation (owned by Sam): one open, one overdue, one closed after Dana validated it with
  evidence.
* Acceptances (requested by Sam, nominated approver Alice; the risks belong to Lee): one that
  was approved months ago and has since expired, one active, and one waiting for a decision.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.evidence.store import EvidenceStore
from app.models import (
    Control,
    Evidence,
    RemediationAction,
    Risk,
    User,
    Workspace,
    WorkspaceRole,
)
from app.services import acceptances as acceptance_svc
from app.services import evidence as evidence_svc
from app.services import remediation as svc

EXPECTED_ACCEPTANCES = {
    "Support staff export customer records in bulk": "expired",
    "Card processor outage stops payments": "active",
    "Orders database cannot be restored after corruption": "requested",
}


def seed_remediation(
    db: DbSession,
    workspace: Workspace,
    store: EvidenceStore,
    *,
    owner: User,
    validator: User,
    approver: User,
) -> bool:
    """Returns False (and does nothing) when the workspace already has remediation actions,
    or has no seeded register or evidence."""
    if db.scalar(
        select(func.count())
        .select_from(RemediationAction)
        .where(RemediationAction.workspace_id == workspace.id)
    ):
        return False
    risks = {r.title: r for r in db.scalars(select(Risk).where(Risk.workspace_id == workspace.id))}
    controls = {
        c.title: c for c in db.scalars(select(Control).where(Control.workspace_id == workspace.id))
    }
    report = db.scalar(
        select(Evidence).where(
            Evidence.workspace_id == workspace.id,
            Evidence.title == "API authorization test results",
        )
    )
    needed_risks = {
        "Customers read each other's orders through the API",
        "Compromised administrator account changes production",
        *EXPECTED_ACCEPTANCES,
    }
    needed_controls = {
        "Object-level authorization on every API handler",
        "Quarterly privileged access review",
    }
    # Check everything first, so an older or edited register is left untouched.
    if not needed_risks <= risks.keys() or not needed_controls <= controls.keys() or not report:
        return False
    today = evidence_svc.today(workspace)
    bola = risks["Customers read each other's orders through the API"]
    admin = risks["Compromised administrator account changes production"]
    authz = controls["Object-level authorization on every API handler"]
    review = controls["Quarterly privileged access review"]

    def action(title: str, risk: Risk, control: Control, due: int, description: str):  # type: ignore[no-untyped-def]
        return svc.create(
            db,
            actor=owner,
            workspace=workspace,
            data={
                "title": title,
                "description": description,
                "risk_id": risk.id,
                "control_id": control.id,
                "owner_user_id": owner.id,
                "due_date": today + timedelta(days=due),
            },
        )

    action(
        "Rate-limit order lookups per customer",
        bola,
        authz,
        45,
        "Slow down enumeration while the authorization helper is rolled out.",
    )
    late = action(
        "Extend the access review to every payment system",
        admin,
        review,
        -14,
        "Two systems were missing from the last review's scope.",
    )
    svc.move(db, actor=owner, item=late, target="in_progress")
    done = action(
        "Add object-level checks to the order export endpoint",
        bola,
        authz,
        -5,
        "The export endpoint skipped the shared authorization helper.",
    )
    svc.move(db, actor=owner, item=done, target="ready_for_validation")
    version = evidence_svc.current_versions(db, [report.id])[report.id]
    svc.validate(
        db,
        actor=validator,
        role=WorkspaceRole.ASSESSOR,
        workspace=workspace,
        item=done,
        evidence_version_ids=[version.id],
        note="Re-ran the authorization tests against the export endpoint; all cases pass.",
        store=store,
    )

    now = datetime.now(UTC)
    then = now - timedelta(days=200)
    insider = risks["Support staff export customer records in bulk"]
    old = acceptance_svc.request(
        db,
        actor=owner,
        workspace=workspace,
        risk=insider,
        rationale="Accepted while the data-loss prevention project was being scoped.",
        expires_on=evidence_svc.today(workspace, then) + timedelta(days=180),
        approver_user_id=approver.id,
        now=then,
    )
    acceptance_svc.decide(
        db,
        actor=approver,
        role=WorkspaceRole.OWNER,
        workspace=workspace,
        risk=insider,
        item=old,
        approve=True,
        note="Approved for six months.",
        now=then + timedelta(days=1),
    )
    psp = risks["Card processor outage stops payments"]
    active = acceptance_svc.request(
        db,
        actor=owner,
        workspace=workspace,
        risk=psp,
        rationale="A second processor is not justified at current volumes; the SLA covers it.",
        expires_on=today + timedelta(days=180),
        approver_user_id=approver.id,
    )
    acceptance_svc.decide(
        db,
        actor=approver,
        role=WorkspaceRole.OWNER,
        workspace=workspace,
        risk=psp,
        item=active,
        approve=True,
        note="Approved until the next contract review.",
    )
    acceptance_svc.request(
        db,
        actor=owner,
        workspace=workspace,
        risk=risks["Orders database cannot be restored after corruption"],
        rationale="Restore testing resumes next quarter; accept the gap until then.",
        expires_on=today + timedelta(days=90),
        approver_user_id=approver.id,
    )
    return True
