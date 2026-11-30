"""Evidence deletion through the destructive-action protocol (ADR-007, threat model T14):
preview with the exact impact, a token bound to user, resource and impact, the typed
reference, owners only, and an audit row. Files leave the store with their rows."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import func, select

from app.evidence.store import LocalFsEvidenceStore
from app.models import (
    AuditEvent,
    Evidence,
    EvidenceVerification,
    EvidenceVersion,
    WorkspaceRole,
)
from tests.integration.conftest import Actor, World
from tests.integration.evidence_support import Team, make_team

pytestmark = pytest.mark.integration


def _with_files(team: Team) -> str:
    evidence = team.create()
    for content in (b"one\n", b"two\n"):
        assert team.upload(evidence["id"], content, "a.txt").status_code == 201
    versions = team.viewer.get(f"{team.base}/{evidence['id']}").json()["versions"]
    team.contributor.post(f"{team.base}/{evidence['id']}/versions/{versions[0]['id']}/verify")
    team.contributor.post(
        f"{team.base}/{evidence['id']}/versions/metadata-only",
        json={"note": "Also seen on screen during the walkthrough."},
    )
    return str(evidence["id"])


def _preview(actor: Actor, url: str) -> dict[str, Any]:
    resp = actor.post(f"{url}/delete-preview")
    assert resp.status_code == 200, resp.text
    body: dict[str, Any] = resp.json()
    return body


def _rows(world: World) -> tuple[int, int, int]:
    with world.database.session_factory() as db:
        return tuple(  # type: ignore[return-value]
            int(db.scalar(select(func.count()).select_from(m)) or 0)
            for m in (Evidence, EvidenceVersion, EvidenceVerification)
        )


def test_preview_shows_the_impact_and_changes_nothing(
    world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    team = make_team(world)
    evidence_id = _with_files(team)
    before = _rows(world)
    preview = _preview(team.owner, f"{team.base}/{evidence_id}")
    assert preview["impact"]["versions"] == 3
    assert preview["impact"]["files"] == 2
    assert preview["impact"]["bytes"] == 8
    assert preview["impact"]["verifications"] == 1
    assert preview["impact"]["blocking_reasons"] == []
    assert preview["confirm_with"] == "EVD-001" and preview["confirm_token"]
    assert _rows(world) == before


def test_confirmed_deletion_removes_rows_and_files_and_is_audited(
    world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    team = make_team(world)
    evidence_id = _with_files(team)
    url = f"{team.base}/{evidence_id}"
    preview = _preview(team.owner, url)
    resp = team.owner.delete(
        url, json={"confirm_token": preview["confirm_token"], "confirm": "EVD-001"}
    )
    assert resp.status_code == 204
    assert _rows(world) == (0, 0, 0)
    assert [p for p in evidence_store.root.rglob("*") if p.is_file()] == []
    assert team.owner.get(url).status_code == 404
    with world.database.session_factory() as db:
        event = db.scalars(
            select(AuditEvent).where(
                AuditEvent.resource_id == evidence_id, AuditEvent.action == "evidence.delete"
            )
        ).one()
    assert event.actor_id == team.owner.id
    assert event.details == {
        "ref": "EVD-001",
        "confidentiality": "internal",
        "versions": 3,
        "files": 2,
        "bytes": 8,
        "verifications": 1,
    }


def test_refusals_delete_nothing(world: World) -> None:
    team = make_team(world)
    second_owner = world.actor("secondowner")
    world.add_member(team.workspace, second_owner.user, WorkspaceRole.OWNER)
    evidence_id = _with_files(team)
    url = f"{team.base}/{evidence_id}"
    before = _rows(world)
    preview = _preview(team.owner, url)
    token = preview["confirm_token"]

    # No token, a forged token, another owner's token, a wrong typed reference.
    assert (
        team.owner.delete(url, json={"confirm_token": "", "confirm": "EVD-001"}).status_code == 409
    )
    forged = "9999999999." + "0" * 64
    assert (
        team.owner.delete(url, json={"confirm_token": forged, "confirm": "EVD-001"}).status_code
        == 409
    )
    assert (
        second_owner.delete(url, json={"confirm_token": token, "confirm": "EVD-001"}).status_code
        == 409
    )
    assert (
        team.owner.delete(url, json={"confirm_token": token, "confirm": "EVD-002"}).status_code
        == 422
    )
    # The impact changed after the preview (a new version): preview again.
    assert team.upload(evidence_id, b"three\n", "a.txt").status_code == 201
    assert (
        team.owner.delete(url, json={"confirm_token": token, "confirm": "EVD-001"}).status_code
        == 409
    )
    after = _rows(world)
    assert after == (before[0], before[1] + 1, before[2])


@pytest.mark.parametrize("role", ["viewer", "contributor", "assessor"])
def test_only_owners_can_delete(world: World, role: str) -> None:
    team = make_team(world)
    evidence_id = _with_files(team)
    actor = getattr(team, role)
    assert actor.post(f"{team.base}/{evidence_id}/delete-preview").status_code == 403
    resp = actor.delete(
        f"{team.base}/{evidence_id}", json={"confirm_token": "x", "confirm": "EVD-001"}
    )
    assert resp.status_code == 403
    assert team.outsider.post(f"{team.base}/{evidence_id}/delete-preview").status_code == 404
