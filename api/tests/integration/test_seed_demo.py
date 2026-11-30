"""`seed-demo` (PLAN §4): idempotent, labelled demo data, two owners in Northwind, and a
consistent register created through the audited services."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from app.cli import seed_demo_cmd
from app.evidence.store import LocalFsEvidenceStore
from app.models import (
    Asset,
    AssetDependency,
    AuditEvent,
    Control,
    ControlMapping,
    Evidence,
    EvidenceVerification,
    EvidenceVersion,
    MatrixVersion,
    Risk,
    RiskAsset,
    RiskControl,
    RiskRating,
    Workspace,
    WorkspaceMember,
    WorkspaceRole,
)
from app.services import evidence as evidence_service
from app.services import matrix as matrix_service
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
    world: World, evidence_store: LocalFsEvidenceStore, capsys: pytest.CaptureFixture[str]
) -> None:
    with world.database.session_factory() as db:
        assert seed_demo_cmd(db, evidence_store) == 0
        first = capsys.readouterr().out
        assert "DEMO ACCOUNTS" in first and "Seeded the Northwind register" in first
        assert seed_demo_cmd(db, evidence_store) == 0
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
            "Risk": 5,
            "Control": 6,
            "RiskAsset": 8,
            "RiskControl": 6,
            "ControlMapping": 12,
        }
        assert _count(db, Asset, contoso.id) == 0  # isolation: nothing leaks to Contoso
        refs = db.scalars(
            select(Risk.ref).where(Risk.workspace_id == northwind.id).order_by(Risk.ref)
        ).all()
        assert refs == ["RSK-001", "RSK-002", "RSK-003", "RSK-004", "RSK-005"]
        audited = db.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.workspace_id == northwind.id, AuditEvent.action == "risk.create")
        )
        assert audited == 5

        # Ratings (PLAN §4): matrix v2 is active, one risk is still rated on v1 only, and one
        # claims a reduction with no linked control.
        versions = db.scalars(
            select(MatrixVersion).where(MatrixVersion.workspace_id == northwind.id)
        ).all()
        assert sorted(v.version for v in versions) == [1, 2]
        active = next(v for v in versions if v.id == northwind.active_matrix_version_id)
        assert active.version == 2
        assert _count(db, RiskRating, northwind.id) == 18  # 5 x 2 on v1, 4 x 2 on v2
        latest = matrix_service.current(
            db, list(db.scalars(select(Risk.id).where(Risk.workspace_id == northwind.id)))
        )
        on_old = {
            risk_id
            for (risk_id, _), rating in latest.items()
            if rating.matrix_version_id != active.id
        }
        titles = {
            r.id: r.title for r in db.scalars(select(Risk).where(Risk.workspace_id == northwind.id))
        }
        assert {titles[i] for i in on_old} == {"Card processor outage stops payments"}
        insider = next(
            r for r in db.scalars(select(Risk)) if r.title.startswith("Support staff export")
        )
        state, _ = matrix_service.reduction(
            db,
            northwind,
            insider,
            latest[(insider.id, "inherent")],
            latest[(insider.id, "residual")],
        )
        assert state == "unsupported"

        # Evidence (PLAN §4): generated files in every freshness state, restricted evidence, a
        # superseded version, a metadata-only attestation and verified checksums.
        assert northwind.timezone == "Europe/London"
        evidence = list(db.scalars(select(Evidence).where(Evidence.workspace_id == northwind.id)))
        on = evidence_service.today(northwind)
        states = {e.title: evidence_service.freshness_of(e, on) for e in evidence}
        assert sorted(set(states.values())) == ["current", "due_soon", "expired"]
        assert states["Backup restore test of the orders database"] == "expired"
        assert states["MFA enforcement setting"] == "due_soon"
        assert [e.confidentiality for e in evidence].count("restricted") == 1
        assert _count(db, EvidenceVersion, northwind.id) == 7
        files = list(
            db.scalars(
                select(EvidenceVersion).where(
                    EvidenceVersion.workspace_id == northwind.id,
                    EvidenceVersion.storage_key.is_not(None),
                )
            )
        )
        assert len(files) == 6
        for version in files:  # every generated file is really in the private store
            assert evidence_store.digest(str(version.storage_key)) == (
                version.sha256,
                version.size_bytes,
            )
        assert {v.media_type for v in files} == {
            "text/csv",
            "image/png",
            "application/pdf",
            "application/json",
        }
        assert _count(db, EvidenceVerification, northwind.id) == 3
        assert _count(db, Evidence, contoso.id) == 0
