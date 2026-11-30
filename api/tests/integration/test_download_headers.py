"""Downloads (SPEC AC #8, threat model T9/T10): always an attachment that a browser will not
sniff or render, restricted files only for assessors and owners, every download audited."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select

from app.models import AuditEvent
from tests.integration.conftest import World
from tests.integration.evidence_support import Team, make_team

pytestmark = pytest.mark.integration

PDF = b"%PDF-1.4\n%%EOF\n"


def _file(team: Team, data: bytes, name: str, **meta: Any) -> tuple[str, str]:
    evidence = team.create(**meta)
    resp = team.upload(evidence["id"], data, name)
    assert resp.status_code == 201, resp.text
    return evidence["id"], resp.json()["versions"][0]["id"]


def _url(team: Team, evidence_id: str, version_id: str) -> str:
    return f"{team.base}/{evidence_id}/versions/{version_id}/download"


@pytest.mark.parametrize(
    ("name", "data", "content_type"),
    [
        ("report.pdf", PDF, "application/pdf"),
        ("notes.txt", b"<b>looks like markup but is text</b>\n", "text/plain; charset=utf-8"),
        ("export.csv", b"=cmd|' /C calc'!A0,x\n", "text/csv; charset=utf-8"),
        ("data.json", b'{"a": 1}', "application/json"),
    ],
)
def test_download_is_an_inert_attachment(
    world: World, name: str, data: bytes, content_type: str
) -> None:
    team = make_team(world)
    evidence_id, version_id = _file(team, data, name)
    resp = team.viewer.get(_url(team, evidence_id, version_id))
    assert resp.status_code == 200
    assert resp.content == data
    assert resp.headers["content-type"] == content_type
    assert resp.headers["content-disposition"] == f'attachment; filename="{name}"'
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["content-security-policy"] == "default-src 'none'; sandbox"
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["content-length"] == str(len(data))


def test_a_hostile_filename_cannot_inject_headers(world: World) -> None:
    team = make_team(world)
    evidence_id, version_id = _file(team, b"x\n", 'a"; filename=evil.html\r\nX-Evil: 1.txt')
    resp = team.viewer.get(_url(team, evidence_id, version_id))
    assert "x-evil" not in resp.headers
    disposition = resp.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="') and disposition.count('"') == 2


@pytest.mark.parametrize(
    ("role", "status"),
    [("viewer", 403), ("contributor", 403), ("assessor", 200), ("owner", 200), ("outsider", 404)],
)
def test_restricted_files_need_assessor_or_owner(world: World, role: str, status: int) -> None:
    team = make_team(world)
    evidence_id, version_id = _file(team, PDF, "processor-letter.pdf", confidentiality="restricted")
    resp = getattr(team, role).get(_url(team, evidence_id, version_id))
    assert resp.status_code == status
    if status != 200:
        assert resp.content != PDF


def test_restricted_metadata_is_visible_but_the_filename_is_not(world: World) -> None:
    team = make_team(world)
    evidence_id, _ = _file(team, PDF, "merger-plan.pdf", confidentiality="restricted")
    for actor, visible in ((team.viewer, False), (team.contributor, False), (team.assessor, True)):
        detail = actor.get(f"{team.base}/{evidence_id}").json()
        version = detail["versions"][0]
        assert detail["title"] == "Access review export"
        assert version["sha256"] and version["size_bytes"]
        assert (version["original_filename"] == "merger-plan.pdf") is visible
        assert version["can_download"] is visible and detail["can_download_files"] is visible


def test_downloads_are_audited_without_the_filename(world: World) -> None:
    team = make_team(world)
    evidence_id, version_id = _file(team, PDF, "merger-plan.pdf", confidentiality="restricted")
    assert team.assessor.get(_url(team, evidence_id, version_id)).status_code == 200
    team.viewer.get(_url(team, evidence_id, version_id))  # denied: no download event
    with world.database.session_factory() as db:
        events = db.scalars(
            select(AuditEvent).where(
                AuditEvent.resource_id == evidence_id, AuditEvent.action == "evidence.download"
            )
        ).all()
    assert [e.actor_id for e in events] == [team.assessor.id]
    assert events[0].details["version_id"] == version_id
    assert events[0].details["confidentiality"] == "restricted"
    assert "merger" not in str(events[0].details)


def test_metadata_only_and_foreign_versions_cannot_be_downloaded(world: World) -> None:
    team, other = make_team(world, "acme"), make_team(world, "globex")
    evidence = team.create(source_kind="attestation")
    resp = team.contributor.post(
        f"{team.base}/{evidence['id']}/versions/metadata-only",
        json={"note": "Inspected the paper sign-in book on site."},
    )
    version_id = resp.json()["versions"][0]["id"]
    assert team.viewer.get(_url(team, evidence["id"], version_id)).status_code == 409
    # Another workspace's version under this workspace's evidence: indistinguishable from none.
    their_evidence, their_version = _file(other, PDF, "theirs.pdf")
    assert team.owner.get(_url(team, evidence["id"], their_version)).status_code == 404
    assert team.owner.get(_url(team, their_evidence, their_version)).status_code == 404
