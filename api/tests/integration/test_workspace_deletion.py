"""Workspace deletion (ADR-007, PLAN §1.8, threat T14): owner-only, a dry run that changes
nothing, a confirm token bound to the owner and the exact impact, the workspace name typed to
confirm, one audit row, and every record and stored file of that workspace gone, and only
of that workspace. Run against the seeded demo register, as the least-privilege runtime role
the containers use (ADR-004), so every cascade and guard trigger is exercised for real."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import SecretStr
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session

from app.cli import seed_demo_cmd
from app.config import Settings
from app.db import Database
from app.db_roles import provision_app_role
from app.evidence.store import LocalFsEvidenceStore
from app.main import create_app
from app.models import AuditEvent, Workspace, WorkspaceMember, WorkspaceRole
from app.services.workspace_deletion import owned_tables
from tests.integration.conftest import Actor, World
from tests.integration.test_db_roles import ROLE, ROLE_PASSWORD, role_url

pytestmark = pytest.mark.integration


@pytest.fixture
def runtime_world(
    database: Database,
    pg_settings: Settings,
    evidence_store: LocalFsEvidenceStore,
    capsys: pytest.CaptureFixture[str],
) -> Iterator[World]:
    """The app as the containers run it (runtime role), with the demo register seeded."""
    provision_app_role(database.engine, ROLE, ROLE_PASSWORD)
    settings = pg_settings.model_copy(update={"database_url": SecretStr(role_url(pg_settings))})
    runtime = Database(settings)
    with runtime.session_factory() as db:
        assert seed_demo_cmd(db, evidence_store) == 0
    capsys.readouterr()  # the seed prints throwaway passwords; keep them out of the report
    w = World(create_app(settings, database=runtime, evidence_store=evidence_store), runtime)
    yield w
    w.close()
    runtime.dispose()


def _workspace(world: World, slug: str) -> Workspace:
    with world.database.session_factory() as db:
        ws = db.scalar(select(Workspace).where(Workspace.slug == slug))
        assert ws is not None
        return ws


def _owner(world: World, ws: Workspace, name: str) -> Actor:
    user = world.user(name)
    with world.database.session_factory() as db:
        db.add(WorkspaceMember(workspace_id=ws.id, user_id=user.id, role=WorkspaceRole.OWNER))
        db.commit()
    return world.login(user)


def _counts(engine: Engine, workspace_id: uuid.UUID) -> dict[str, int]:
    with engine.connect() as conn:
        return {
            t.name: int(
                conn.execute(
                    select(func.count()).select_from(t).where(t.c.workspace_id == workspace_id)
                ).scalar_one()
            )
            for t in owned_tables()
        }


def _files(store: LocalFsEvidenceStore) -> set[Path]:
    return {p for p in store.root.rglob("*") if p.is_file()}


def _audit(engine: Engine, workspace_id: uuid.UUID, action: str) -> list[AuditEvent]:
    with Session(engine) as db:
        return list(
            db.scalars(
                select(AuditEvent).where(
                    AuditEvent.workspace_id == workspace_id, AuditEvent.action == action
                )
            )
        )


def test_every_workspace_table_is_counted_and_audit_is_kept() -> None:
    names = {t.name for t in owned_tables()}
    assert "audit_events" not in names
    assert {"assets", "risks", "evidence_versions", "risk_ratings", "workspace_members"} <= names
    assert {"external_findings", "finding_imports", "risk_acceptances"} <= names


def test_preview_changes_nothing_but_one_audit_row(
    runtime_world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    northwind = _workspace(runtime_world, "northwind")
    owner = _owner(runtime_world, northwind, "deleter")
    engine = runtime_world.database.engine
    before, files_before = _counts(engine, northwind.id), _files(evidence_store)

    resp = owner.post(f"/api/workspaces/{northwind.id}/delete-preview")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["confirm_with"] == northwind.name
    impact = body["impact"]
    assert impact["records"] == {k: v for k, v in before.items() if v}
    assert impact["files"] > 0 and impact["bytes"] > 0
    assert impact["slug"] == "northwind"

    assert _counts(engine, northwind.id) == before
    assert _files(evidence_store) == files_before
    assert len(_audit(engine, northwind.id, "workspace.delete_previewed")) == 1
    assert _audit(engine, northwind.id, "workspace.delete") == []


def test_owner_deletes_everything_of_one_workspace_and_nothing_else(
    runtime_world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    northwind, contoso = (
        _workspace(runtime_world, "northwind"),
        _workspace(runtime_world, "contoso"),
    )
    owner = _owner(runtime_world, northwind, "deleter")
    engine = runtime_world.database.engine
    contoso_before = _counts(engine, contoso.id)
    with engine.connect() as conn:
        northwind_keys = set(
            conn.execute(
                text(
                    "SELECT storage_key FROM evidence_versions "
                    "WHERE workspace_id = :w AND storage_key IS NOT NULL"
                ),
                {"w": northwind.id},
            ).scalars()
        )
    assert northwind_keys
    files_before = _files(evidence_store)
    kept_files = {p for p in files_before if p.name not in northwind_keys}

    preview = owner.post(f"/api/workspaces/{northwind.id}/delete-preview").json()
    resp = owner.delete(
        f"/api/workspaces/{northwind.id}",
        json={"confirm_token": preview["confirm_token"], "confirm": northwind.name},
    )
    assert resp.status_code == 204, resp.text

    assert all(v == 0 for v in _counts(engine, northwind.id).values())
    assert _counts(engine, contoso.id) == contoso_before
    assert _files(evidence_store) == kept_files
    assert not any(p.name in northwind_keys for p in _files(evidence_store))

    # The audit trail outlives the workspace: earlier events and the deletion itself.
    (event,) = _audit(engine, northwind.id, "workspace.delete")
    assert event.actor_id == owner.id
    assert event.details["records"] == preview["impact"]["records"]
    assert event.details["files"] == preview["impact"]["files"]
    assert set(event.details) == {"slug", "records", "files", "bytes"}
    assert _audit(engine, northwind.id, "workspace.create")

    # Gone for everyone: indistinguishable from a workspace that never existed.
    assert owner.get(f"/api/workspaces/{northwind.id}").status_code == 404
    assert all(w["id"] != str(northwind.id) for w in owner.get("/api/workspaces").json())


@pytest.mark.parametrize("refusal", ["no_token", "forged", "other_owner", "changed", "typed"])
def test_refusals_delete_nothing(
    runtime_world: World, evidence_store: LocalFsEvidenceStore, refusal: str
) -> None:
    northwind = _workspace(runtime_world, "northwind")
    owner = _owner(runtime_world, northwind, "deleter")
    other = _owner(runtime_world, northwind, "other")
    engine = runtime_world.database.engine
    url = f"/api/workspaces/{northwind.id}"

    token = owner.post(f"{url}/delete-preview").json()["confirm_token"]
    confirm = northwind.name
    if refusal == "no_token":
        token = ""
    elif refusal == "forged":
        token = "9999999999." + "0" * 64
    elif refusal == "other_owner":
        token = other.post(f"{url}/delete-preview").json()["confirm_token"]
    elif refusal == "changed":
        added = owner.post(
            f"{url}/assets",
            json={
                "kind": "application",
                "name": "Added after the preview",
                "owner_user_id": str(owner.id),
                "classification": "internal",
                "criticality": 2,
            },
        )
        assert added.status_code == 201, added.text
    elif refusal == "typed":
        confirm = northwind.name.upper()
    before, files_before = _counts(engine, northwind.id), _files(evidence_store)

    resp = owner.delete(url, json={"confirm_token": token, "confirm": confirm})
    assert resp.status_code == (422 if refusal == "typed" else 409), resp.text

    assert _counts(engine, northwind.id) == before
    assert _files(evidence_store) == files_before
    assert _audit(engine, northwind.id, "workspace.delete") == []
    assert owner.get(url).status_code == 200


@pytest.mark.parametrize("role", [WorkspaceRole.ASSESSOR, WorkspaceRole.CONTRIBUTOR])
def test_only_owners_can_preview_or_delete(runtime_world: World, role: WorkspaceRole) -> None:
    northwind = _workspace(runtime_world, "northwind")
    member = runtime_world.user(f"m-{role.value}")
    with runtime_world.database.session_factory() as db:
        db.add(WorkspaceMember(workspace_id=northwind.id, user_id=member.id, role=role))
        db.commit()
    actor = runtime_world.login(member)
    url = f"/api/workspaces/{northwind.id}"
    assert actor.post(f"{url}/delete-preview").status_code == 403
    forged = {"confirm_token": "9999999999." + "0" * 64, "confirm": northwind.name}
    assert actor.delete(url, json=forged).status_code == 403
    assert actor.get(url).status_code == 200
