"""`seed-demo` (PLAN §4): idempotent, labelled demo data, two owners in Northwind, and a
consistent register created through the audited services."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from app.cli import seed_demo_cmd
from app.models import (
    Asset,
    AssetDependency,
    AuditEvent,
    Control,
    ControlMapping,
    Risk,
    RiskAsset,
    RiskControl,
    Workspace,
    WorkspaceMember,
    WorkspaceRole,
)
from tests.integration.conftest import World

pytestmark = pytest.mark.integration


def _count(db: object, model: type, workspace_id: object) -> int:
    return int(
        db.scalar(  # type: ignore[attr-defined]
            select(func.count()).select_from(model).where(model.workspace_id == workspace_id)  # type: ignore[attr-defined]
        )
        or 0
    )


def test_seed_is_idempotent_and_builds_a_consistent_register(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    with world.database.session_factory() as db:
        assert seed_demo_cmd(db) == 0
        first = capsys.readouterr().out
        assert "DEMO ACCOUNTS" in first and "Seeded the Northwind register" in first
        assert seed_demo_cmd(db) == 0
        second = capsys.readouterr().out
        assert "already present" in second and "Seeded" not in second

        northwind = db.scalar(select(Workspace).where(Workspace.slug == "northwind"))
        contoso = db.scalar(select(Workspace).where(Workspace.slug == "contoso"))
        assert northwind is not None and contoso is not None
        assert northwind.is_demo and contoso.is_demo
        owners = db.scalars(
            select(WorkspaceMember).where(
                WorkspaceMember.workspace_id == northwind.id,
                WorkspaceMember.role == WorkspaceRole.OWNER,
            )
        ).all()
        assert len(owners) == 2  # separation of duties can be demonstrated (M6)

        counts = {
            model.__name__: _count(db, model, northwind.id)
            for model in (
                Asset,
                AssetDependency,
                Risk,
                Control,
                RiskAsset,
                RiskControl,
                ControlMapping,
            )
        }
        assert counts == {
            "Asset": 6,
            "AssetDependency": 5,
            "Risk": 4,
            "Control": 6,
            "RiskAsset": 7,
            "RiskControl": 6,
            "ControlMapping": 12,
        }
        assert _count(db, Asset, contoso.id) == 0  # isolation: nothing leaks to Contoso
        refs = db.scalars(
            select(Risk.ref).where(Risk.workspace_id == northwind.id).order_by(Risk.ref)
        ).all()
        assert refs == ["RSK-001", "RSK-002", "RSK-003", "RSK-004"]
        audited = db.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.workspace_id == northwind.id, AuditEvent.action == "risk.create")
        )
        assert audited == 4
