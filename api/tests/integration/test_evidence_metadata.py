"""Evidence metadata (SPEC AC #7): source, owner, collected date, review date and
confidentiality are all required; freshness is derived at read time in the workspace's
timezone; restricted evidence cannot be quietly relabelled."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text

from app.domain.evidence import local_today
from app.models import AuditEvent
from tests.integration.conftest import World
from tests.integration.evidence_support import make_team, today

pytestmark = pytest.mark.integration

REQUIRED = (
    "title",
    "source",
    "source_kind",
    "owner_user_id",
    "collected_at",
    "review_by",
    "confidentiality",
)


@pytest.mark.parametrize("missing", REQUIRED)
def test_every_metadata_field_is_required(world: World, missing: str) -> None:
    team = make_team(world)
    body = team.metadata()
    del body[missing]
    resp = team.contributor.post(team.base, json=body)
    assert resp.status_code == 422
    assert any(missing in err["loc"] for err in resp.json()["detail"])


@pytest.mark.parametrize(
    "overrides",
    [
        {"source": "   "},
        {"title": ""},
        {"source_kind": "rumour"},
        {"confidentiality": "secret"},
        {"collected_at": "not-a-date"},
        {"workspace_id": "00000000-0000-0000-0000-000000000000"},
        {"freshness": "current"},  # derived, never client-supplied
        {"current_version_id": "00000000-0000-0000-0000-000000000000"},
    ],
)
def test_invalid_or_smuggled_fields_are_refused(world: World, overrides: dict[str, str]) -> None:
    team = make_team(world)
    assert team.contributor.post(team.base, json=team.metadata(**overrides)).status_code == 422


def test_dates_must_make_sense(world: World) -> None:
    team = make_team(world)
    future = team.metadata(collected_at=str(today() + timedelta(days=1)))
    resp = team.contributor.post(team.base, json=future)
    assert resp.status_code == 422 and "future" in resp.json()["detail"]
    backwards = team.metadata(
        collected_at=str(today() - timedelta(days=5)), review_by=str(today() - timedelta(days=6))
    )
    resp = team.contributor.post(team.base, json=backwards)
    assert resp.status_code == 422 and "before" in resp.json()["detail"]


def test_the_owner_must_be_a_member(world: World) -> None:
    team = make_team(world)
    resp = team.contributor.post(team.base, json=team.metadata(owner_user_id=str(team.outsider.id)))
    assert resp.status_code == 422


def test_metadata_is_stored_and_referenced(world: World) -> None:
    team = make_team(world)
    first, second = team.create(), team.create(title="Firewall rule export")
    assert (first["ref"], second["ref"]) == ("EVD-001", "EVD-002")
    assert first["source"] == "IdP admin console export"
    assert first["source_kind"] == "system_export"
    assert first["owner"]["user_id"] == str(team.contributor.id)
    assert first["confidentiality"] == "internal"
    assert first["versions"] == [] and first["current_version_no"] is None
    assert first["integrity"] == "no_file"
    assert "not proof of authenticity" in first["integrity_note"]
    # Viewers read metadata.
    got = team.viewer.get(f"{team.base}/{first['id']}")
    assert got.status_code == 200 and got.json()["title"] == "Access review export"


@pytest.mark.parametrize(
    ("days_left", "state"),
    [(-1, "expired"), (0, "due_soon"), (30, "due_soon"), (31, "current")],
)
def test_freshness_is_derived_from_the_review_date(
    world: World, days_left: int, state: str
) -> None:
    team = make_team(world)
    review_by = today() + timedelta(days=days_left)
    body = team.create(
        collected_at=str(min(today(), review_by) - timedelta(days=1)), review_by=str(review_by)
    )
    assert (body["freshness"], body["days_to_review"]) == (state, days_left)
    listed = team.viewer.get(f"{team.base}?freshness={state}").json()
    assert [e["id"] for e in listed["items"]] == [body["id"]]


def test_freshness_follows_the_workspace_timezone(world: World) -> None:
    """The same review date is judged by the date where the workspace is: UTC+14 is always at
    least as far into the calendar as UTC-11."""
    team = make_team(world)
    review_by = today() + timedelta(days=31)
    body = team.create(review_by=str(review_by))
    seen = {}
    for zone in ("Pacific/Kiritimati", "Pacific/Pago_Pago"):
        with world.database.engine.begin() as conn:
            conn.execute(
                text("UPDATE workspaces SET timezone = :z WHERE id = :w"),
                {"z": zone, "w": team.workspace_id},
            )
        expected = (review_by - local_today(zone, datetime.now(UTC))).days
        got = team.viewer.get(f"{team.base}/{body['id']}").json()
        assert (got["timezone"], got["days_to_review"]) == (zone, expected)
        seen[zone] = got["days_to_review"]
    assert seen["Pacific/Kiritimati"] < seen["Pacific/Pago_Pago"]


def test_editing_metadata_is_audited_without_free_text(world: World) -> None:
    team = make_team(world)
    body = team.create()
    resp = team.contributor.patch(
        f"{team.base}/{body['id']}",
        json={"description": "Private reviewer remarks", "review_by": str(today())},
    )
    assert resp.status_code == 200
    assert resp.json()["freshness"] == "due_soon"
    with world.database.session_factory() as db:
        event = db.scalars(
            select(AuditEvent).where(
                AuditEvent.resource_id == body["id"], AuditEvent.action == "evidence.update"
            )
        ).one()
    assert event.details["fields"] == ["description", "review_by"]
    assert "Private reviewer remarks" not in str(event.details)


def test_only_assessors_and_owners_can_lower_restricted_evidence(world: World) -> None:
    """Otherwise a contributor could relabel a restricted file and then download it."""
    team = make_team(world)
    body = team.create(confidentiality="restricted")
    url = f"{team.base}/{body['id']}"
    resp = team.contributor.patch(url, json={"confidentiality": "internal"})
    assert resp.status_code == 403
    assert team.contributor.patch(url, json={"title": "Renamed"}).status_code == 200
    assert team.assessor.patch(url, json={"confidentiality": "confidential"}).status_code == 200
    # Raising a label to restricted is always allowed.
    assert team.contributor.patch(url, json={"confidentiality": "restricted"}).status_code == 200


def test_empty_patch_is_refused(world: World) -> None:
    team = make_team(world)
    body = team.create()
    assert team.contributor.patch(f"{team.base}/{body['id']}", json={}).status_code == 422
    resp = team.contributor.patch(f"{team.base}/{body['id']}", json={"review_by": None})
    assert resp.status_code == 422


def test_evidence_of_another_workspace_is_not_found(world: World) -> None:
    team, other = make_team(world, "acme"), make_team(world, "globex")
    body = other.create()
    assert team.owner.get(f"{team.base}/{body['id']}").status_code == 404
    assert team.owner.patch(f"{team.base}/{body['id']}", json={"title": "x"}).status_code == 404
