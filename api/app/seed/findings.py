"""Imported findings for Northwind (PLAN §4): the bundled APIShield report of its vulnerable
target lab, imported through the same preview and confirm path as the API. The BOLA finding is
linked to the matching risk; the others are left for a person to triage."""

from __future__ import annotations

import secrets
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.evidence.store import EvidenceStore
from app.models import ExternalFinding, FindingImport, Risk, User, Workspace
from app.services import findings as svc

REPORT = Path(__file__).with_name("data") / "apishield-report-v1.0-vuln.json"
BOLA_RISK = "Customers read each other's orders through the API"


def seed_findings(
    db: DbSession, workspace: Workspace, store: EvidenceStore, *, actor: User
) -> bool:
    if db.scalar(
        select(func.count())
        .select_from(FindingImport)
        .where(FindingImport.workspace_id == workspace.id)
    ):
        return False
    raw = REPORT.read_bytes()
    # The confirm token is issued and checked within this call, under a throwaway key.
    key = secrets.token_hex(32)
    preview = svc.preview(db, workspace, raw)
    token, _ = svc.issue_token(key, actor, workspace, preview)
    svc.commit(
        db,
        actor=actor,
        workspace=workspace,
        raw=raw,
        confirm_token=token,
        secret_key=key,
        attach_evidence=True,
        store=store,
    )
    risk = db.scalar(select(Risk).where(Risk.workspace_id == workspace.id, Risk.title == BOLA_RISK))
    bola = db.scalar(
        select(ExternalFinding).where(
            ExternalFinding.workspace_id == workspace.id, ExternalFinding.rule_id == "APS-BOLA-001"
        )
    )
    if risk is not None and bola is not None:
        svc.link(db, actor=actor, workspace=workspace, finding=bola, changes={"risk_id": risk.id})
    return True
