"""Synthetic demo register for Northwind Payments (PLAN §4), created through the same audited
services as the API. Idempotent: it only runs when the workspace has no assets yet. Later
milestones add ratings, assessments, evidence, remediation and imports to this story."""

from __future__ import annotations

import copy
from datetime import date
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.domain.matrix import DEFAULT_MATRIX_V1
from app.models import Asset, Control, FrameworkRef, Risk, User, Workspace
from app.services import matrix as matrix_svc
from app.services import register as svc

ASSETS: list[dict[str, Any]] = [
    {
        "key": "svc",
        "kind": "business_service",
        "name": "Card payments service",
        "classification": "confidential",
        "criticality": 5,
        "description": "Accepts card payments for online customers.",
    },
    {
        "key": "api",
        "kind": "application",
        "name": "Payments API",
        "classification": "confidential",
        "criticality": 5,
        "description": "Public API used by the web shop and mobile app.",
    },
    {
        "key": "db",
        "kind": "data_store",
        "name": "Orders database",
        "classification": "restricted",
        "criticality": 5,
        "description": "Orders and tokenised card references.",
    },
    {
        "key": "idp",
        "kind": "application",
        "name": "Identity provider",
        "classification": "confidential",
        "criticality": 4,
        "description": "Workforce single sign-on and MFA.",
    },
    {
        "key": "cloud",
        "kind": "infrastructure",
        "name": "Production cloud account",
        "classification": "confidential",
        "criticality": 4,
        "description": "Hosts the API and database.",
    },
    {
        "key": "psp",
        "kind": "third_party",
        "name": "Card processor",
        "classification": "confidential",
        "criticality": 4,
        "description": "External payment service provider.",
    },
]
DEPENDENCIES = [("svc", "api"), ("api", "db"), ("api", "idp"), ("api", "psp"), ("db", "cloud")]

RISKS: list[dict[str, Any]] = [
    {
        "key": "bola",
        "ratings": ((4, 4), (2, 4)),
        "title": "Customers read each other's orders through the API",
        "scenario": "An authenticated customer changes an order ID and receives another "
        "customer's order, including the last four card digits.",
        "threat": "Curious or malicious authenticated customer",
        "vulnerability": "Object-level authorization not enforced on every handler",
        "impact_description": "Personal data disclosure, regulatory notification, loss of trust",
        "treatment": "mitigate",
        "status": "open",
        "review_date": date(2027, 3, 31),
        "assets": ["api", "db"],
        "controls": ["authz", "logging"],
    },
    {
        "key": "admin",
        "ratings": ((3, 5), (2, 5)),
        "title": "Compromised administrator account changes production",
        "scenario": "A phished administrator session is used to alter cloud configuration.",
        "threat": "External attacker using phishing",
        "vulnerability": "Standing administrator access without hardware MFA",
        "impact_description": "Outage and data exposure across the payments platform",
        "treatment": "mitigate",
        "status": "open",
        "review_date": date(2027, 1, 31),
        "assets": ["cloud", "idp"],
        "controls": ["mfa", "access_review"],
    },
    {
        "key": "psp",
        "ratings": ((3, 4), (3, 3)),
        "title": "Card processor outage stops payments",
        "scenario": "The external processor is unavailable during peak trading.",
        "threat": "Third-party service failure",
        "vulnerability": "Single processor with no failover",
        "impact_description": "Lost revenue while payments are unavailable",
        "treatment": "transfer",
        "status": "open",
        "review_date": date(2027, 6, 30),
        "assets": ["psp", "svc"],
        "controls": ["supplier"],
    },
    {
        "key": "backup",
        "ratings": ((2, 5), (2, 5)),
        "title": "Orders database cannot be restored after corruption",
        "scenario": "A faulty release corrupts orders and the last good backup is untested.",
        "threat": "Change error",
        "vulnerability": "Backups taken but restores never tested",
        "impact_description": "Extended outage and permanent loss of recent orders",
        "treatment": "mitigate",
        "status": "draft",
        "review_date": date(2027, 2, 28),
        "assets": ["db"],
        "controls": ["backup"],
    },
    {
        "key": "insider",
        "title": "Support staff export customer records in bulk",
        "scenario": "A support agent with broad read access exports customer records.",
        "threat": "Malicious or coerced insider",
        "vulnerability": "Support tooling allows unrestricted bulk export",
        "impact_description": "Large personal data breach and regulatory action",
        "treatment": "mitigate",
        "status": "open",
        "review_date": date(2027, 4, 30),
        # A reduction is claimed but no control is linked: an unsupported reduction.
        "ratings": ((3, 4), (1, 4)),
        "assets": ["db"],
        "controls": [],
    },
]

CONTROLS: list[dict[str, Any]] = [
    {
        "key": "authz",
        "title": "Object-level authorization on every API handler",
        "statement": "Every handler that returns or changes an order checks that the caller "
        "owns it, using a shared authorization helper.",
        "objective": "Prevent one customer from accessing another customer's data",
        "type": "preventive",
        "nature": "automated",
        "frequency": "continuous",
        "maps": [("NIST-CSF", "PR.AA-05"), ("ISO27001", "A.8.3")],
    },
    {
        "key": "mfa",
        "title": "Phishing-resistant MFA for administrators",
        "statement": "Administrator sign-in requires a hardware security key.",
        "objective": "Prevent account takeover through phishing",
        "type": "preventive",
        "nature": "automated",
        "frequency": "continuous",
        "maps": [("NIST-CSF", "PR.AA-03"), ("ISO27001", "A.8.5")],
    },
    {
        "key": "access_review",
        "title": "Quarterly privileged access review",
        "statement": "Each quarter, system owners review and recertify privileged access.",
        "objective": "Remove access that is no longer needed",
        "type": "detective",
        "nature": "manual",
        "frequency": "quarterly",
        "maps": [("NIST-CSF", "PR.AA-05"), ("ISO27001", "A.5.18")],
    },
    {
        "key": "logging",
        "title": "API access logging and alerting",
        "statement": "API access is logged centrally and anomalous object access raises an alert.",
        "objective": "Detect enumeration of other customers' records",
        "type": "detective",
        "nature": "automated",
        "frequency": "continuous",
        "maps": [("NIST-CSF", "DE.CM-09"), ("ISO27001", "A.8.15")],
    },
    {
        "key": "supplier",
        "title": "Payment processor due diligence and SLA monitoring",
        "statement": "The processor's security attestation and SLA are reviewed annually.",
        "objective": "Understand and limit third-party risk",
        "type": "detective",
        "nature": "manual",
        "frequency": "annually",
        "maps": [("NIST-CSF", "GV.SC-07"), ("ISO27001", "A.5.22")],
    },
    {
        "key": "backup",
        "title": "Monthly restore test of the orders database",
        "statement": "A full restore of the orders database is tested monthly in isolation.",
        "objective": "Prove that backups can be restored within the recovery objective",
        "type": "corrective",
        "nature": "manual",
        "frequency": "monthly",
        "maps": [("NIST-CSF", "PR.DS-11"), ("ISO27001", "A.8.13")],
    },
]


def seed_register(
    db: DbSession, workspace: Workspace, owner: User, *, staff: dict[str, User]
) -> bool:
    """Returns False (and does nothing) when the workspace already has assets."""
    if db.scalar(select(func.count()).select_from(Asset).where(Asset.workspace_id == workspace.id)):
        return False
    risk_owner, control_owner = staff["risk"], staff["control"]
    assets = {}
    for spec in ASSETS:
        data = {k: v for k, v in spec.items() if k != "key"}
        assets[spec["key"]] = svc.create(
            db,
            Asset,
            actor=owner,
            workspace_id=workspace.id,
            data={**data, "owner_user_id": owner.id},
        )
    for a, b in DEPENDENCIES:
        svc.add_dependency(db, assets[a], actor=owner, to_asset_id=assets[b].id)
    controls = {}
    risks: dict[str, Risk] = {}
    for spec in CONTROLS:
        data = {k: v for k, v in spec.items() if k not in ("key", "maps")}
        control = svc.create(
            db,
            Control,
            actor=owner,
            workspace_id=workspace.id,
            data={**data, "owner_user_id": control_owner.id, "status": "active"},
        )
        controls[spec["key"]] = control
        for framework, ref_id in spec["maps"]:
            ref = db.scalar(
                select(FrameworkRef).where(
                    FrameworkRef.framework == framework, FrameworkRef.ref_id == ref_id
                )
            )
            assert ref is not None, ref_id  # noqa: S101 - catalog is seeded by migration 0003
            svc.add_mapping(
                db,
                control,
                actor=owner,
                framework_ref_id=ref.id,
                rationale=f"{control.title} supports this outcome (indicative only).",
            )
    for spec in RISKS:
        data = {k: v for k, v in spec.items() if k not in ("key", "assets", "controls", "ratings")}
        risk = svc.create(
            db,
            Risk,
            actor=owner,
            workspace_id=workspace.id,
            data={**data, "owner_user_id": risk_owner.id},
        )
        for key in spec["assets"]:
            svc.link_asset(db, risk, actor=owner, asset_id=assets[key].id)
        for key in spec["controls"]:
            svc.link_control(db, risk, actor=owner, control_id=controls[key].id, note="")
        risks[spec["key"]] = risk
    _rate(db, workspace, risks, staff["risk"])
    return True


def _rate(db: DbSession, workspace: Workspace, risks: dict[str, Risk], rater: User) -> None:
    """Rate every risk on v1, move to a stricter v2, then re-rate all but one: the processor
    outage risk stays "rated on matrix v1" (PLAN §4)."""

    def rate_all(keys: list[str], note: str) -> None:
        for spec in RISKS:
            if spec["key"] not in keys:
                continue
            for kind, (likelihood, impact) in zip(
                ("inherent", "residual"), spec["ratings"], strict=True
            ):
                matrix_svc.add_rating(
                    db,
                    workspace,
                    risks[spec["key"]],
                    actor=rater,
                    kind=kind,
                    likelihood=likelihood,
                    impact=impact,
                    rationale=f"{note}: {spec['title']} ({kind}).",
                )

    rate_all([spec["key"] for spec in RISKS], "Initial assessment workshop")
    stricter = copy.deepcopy(DEFAULT_MATRIX_V1)
    stricter["cells"][2][3] = "High"  # possible x major
    stricter["cells"][3][4] = "Critical"
    stricter["cells"][2][4] = "High"
    stricter["cells"][3][3] = "High"
    stricter["cells"][1][4] = "High"
    matrix_svc.create_version(db, workspace, actor=rater, definition=stricter)
    db.commit()
    db.refresh(workspace)
    rate_all([s["key"] for s in RISKS if s["key"] != "psp"], "Re-rated after the matrix review")
