"""`seed-demo` (PLAN §4): idempotent, labelled demo data, two owners in Northwind, and a
consistent register created through the audited services."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from app.cli import seed_demo_cmd
from app.evidence.store import LocalFsEvidenceStore
from app.models import (
    Assessment,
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
    TestRecord,
    Workspace,
    WorkspaceMember,
    WorkspaceRole,
)
from app.seed.assessments import EXPECTED, TITLES
from app.seed.remediation import EXPECTED_ACCEPTANCES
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
        # 7 from the evidence seed, plus the imported APIShield report attached as evidence (M8).
        assert _count(db, EvidenceVersion, northwind.id) == 8
        files = list(
            db.scalars(
                select(EvidenceVersion).where(
                    EvidenceVersion.workspace_id == northwind.id,
                    EvidenceVersion.storage_key.is_not(None),
                )
            )
        )
        assert len(files) == 7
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
        # 3 from the evidence seed, then the assessment seed re-verifies every bound file: once
        # per binding (9) and once per concluded assessment (5); remediation validation adds 1.
        assert _count(db, EvidenceVerification, northwind.id) == 18
        assert _count(db, Evidence, contoso.id) == 0


def test_seeded_assessments_cover_every_state_and_the_api_agrees(
    world: World, evidence_store: LocalFsEvidenceStore, capsys: pytest.CaptureFixture[str]
) -> None:
    """PLAN M5 exit test: the API, UI and seed agree on effectiveness for every scenario. The
    UI renders the API's label (web test `assessments.test.tsx` covers each one)."""
    with world.database.session_factory() as db:
        assert seed_demo_cmd(db, evidence_store) == 0
        assert "Seeded Northwind assessments" in capsys.readouterr().out
        northwind = db.scalar(select(Workspace).where(Workspace.slug == "northwind"))
        assert northwind is not None
        statuses = sorted(
            db.scalars(select(Assessment.status).where(Assessment.workspace_id == northwind.id))
        )
        assert statuses == ["concluded"] * 5 + ["in_progress"]
        assert _count(db, TestRecord, northwind.id) == 9
    auditor = world.user("seedauditor")
    world.add_member(northwind, auditor, WorkspaceRole.VIEWER)
    viewer = world.login(auditor)
    controls = viewer.get(f"/api/workspaces/{northwind.id}/controls").json()["items"]
    shown = {
        c["title"]: (
            c["effectiveness"]["state"],
            c["effectiveness"]["reason"],
            c["effectiveness"]["label"],
        )
        for c in controls
    }
    assert shown == {TITLES[key]: expected for key, expected in EXPECTED.items()}
    assert {state for state, _, _ in shown.values()} == {"effective", "ineffective", "not_tested"}
    # The insider risk still claims a reduction without controls; the BOLA risk's reduction
    # rests on an effective control and an untested one, so it stays unsupported.
    risks = viewer.get(f"/api/workspaces/{northwind.id}/risks").json()["items"]
    for risk in risks:
        detail = viewer.get(f"/api/workspaces/{northwind.id}/risks/{risk['id']}").json()
        for linked in detail["controls"]:
            assert (
                linked["effectiveness"]["label"]
                == dict((TITLES[k], v[2]) for k, v in EXPECTED.items())[linked["title"]]
            )


def test_seeded_remediation_and_acceptances(
    world: World, evidence_store: LocalFsEvidenceStore, capsys: pytest.CaptureFixture[str]
) -> None:
    """PLAN §4: remediation actions open, overdue and closed with validation; acceptances
    expired, active and requested, all decided by an owner who is neither requester nor
    risk owner."""
    with world.database.session_factory() as db:
        assert seed_demo_cmd(db, evidence_store) == 0
        assert "Seeded Northwind remediation" in capsys.readouterr().out
        northwind = db.scalar(select(Workspace).where(Workspace.slug == "northwind"))
        assert northwind is not None
    auditor = world.user("seedauditor")
    world.add_member(northwind, auditor, WorkspaceRole.VIEWER)
    viewer = world.login(auditor)
    base = f"/api/workspaces/{northwind.id}"
    actions = viewer.get(f"{base}/remediation").json()["items"]
    assert sorted((a["status"], a["overdue"]) for a in actions) == [
        ("closed", False),
        ("in_progress", True),
        ("open", False),
    ]
    closed = next(a for a in actions if a["status"] == "closed")
    detail = viewer.get(f"{base}/remediation/{closed['id']}").json()
    assert len(detail["validation_evidence"]) == 1
    assert detail["validated_by"] != detail["owner"]["user_id"]
    states = {a["risk"]["title"]: a["state"] for a in viewer.get(f"{base}/acceptances").json()}
    assert states == EXPECTED_ACCEPTANCES
    risks = viewer.get(f"{base}/risks").json()["items"]
    accepted = {r["title"] for r in risks if r["acceptance"]["state"] == "active"}
    assert accepted == {"Card processor outage stops payments"}


def test_seeded_findings_come_from_the_real_apishield_report(
    world: World, evidence_store: LocalFsEvidenceStore, capsys: pytest.CaptureFixture[str]
) -> None:
    with world.database.session_factory() as db:
        assert seed_demo_cmd(db, evidence_store) == 0
        assert "Imported the bundled APIShield report" in capsys.readouterr().out
        northwind = db.scalar(select(Workspace).where(Workspace.slug == "northwind"))
        assert northwind is not None
    auditor = world.user("findingviewer")
    world.add_member(northwind, auditor, WorkspaceRole.VIEWER)
    viewer = world.login(auditor)
    base = f"/api/workspaces/{northwind.id}"
    rows = viewer.get(f"{base}/findings").json()["items"]
    assert {f["rule_id"] for f in rows} == {"APS-BOLA-001", "APS-ROLE-001", "APS-DATA-001"}
    bola = next(f for f in rows if f["rule_id"] == "APS-BOLA-001")
    assert bola["risk"]["title"] == "Customers read each other's orders through the API"
    (record,) = viewer.get(f"{base}/imports").json()
    assert record["source_tool"] == "apishield" and record["evidence_id"] is not None
