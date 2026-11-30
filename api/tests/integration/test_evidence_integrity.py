"""Checksum re-verification (SPEC AC #9, threat model T7): the SHA-256 is recomputed from
storage, every result is appended, and tampering on disk is flagged and audited. This is
integrity support, not proof of authenticity (ADR-003)."""

from __future__ import annotations

import hashlib

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.evidence.store import LocalFsEvidenceStore
from app.models import AuditEvent, AuditOutcome, EvidenceVersion
from tests.integration.conftest import World
from tests.integration.evidence_support import Team, make_team

pytestmark = pytest.mark.integration

ORIGINAL = b"user,decision\nalice,keep\nbob,remove\n"


def _uploaded(team: Team) -> tuple[str, str]:
    evidence = team.create()
    resp = team.upload(evidence["id"], ORIGINAL, "review.csv")
    assert resp.status_code == 201
    return evidence["id"], resp.json()["versions"][0]["id"]


def _stored_path(world: World, store: LocalFsEvidenceStore, version_id: str):  # type: ignore[no-untyped-def]
    with world.database.session_factory() as db:
        version = db.get(EvidenceVersion, version_id)
        assert version is not None and version.storage_key
        return store.root / version.storage_key[:2] / version.storage_key


def _verify(team: Team, evidence_id: str, version_id: str) -> dict[str, object]:
    resp = team.assessor.post(f"{team.base}/{evidence_id}/versions/{version_id}/verify")
    assert resp.status_code == 200, resp.text
    body: dict[str, object] = resp.json()
    return body


def test_an_untouched_file_verifies(world: World) -> None:
    team = make_team(world)
    evidence_id, version_id = _uploaded(team)
    result = _verify(team, evidence_id, version_id)
    assert result["result"] == "match"
    assert result["computed_sha256"] == result["expected_sha256"]
    assert result["expected_sha256"] == hashlib.sha256(ORIGINAL).hexdigest()
    detail = team.viewer.get(f"{team.base}/{evidence_id}").json()
    assert detail["integrity"] == "verified"
    assert detail["versions"][0]["integrity"] == "verified"


def test_tampering_on_disk_is_detected_flagged_and_audited(
    world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    team = make_team(world)
    evidence_id, version_id = _uploaded(team)
    assert _verify(team, evidence_id, version_id)["result"] == "match"

    path = _stored_path(world, evidence_store, version_id)
    path.write_bytes(ORIGINAL.replace(b"remove", b"keep"))  # someone edits the stored file

    result = _verify(team, evidence_id, version_id)
    assert result["result"] == "mismatch"
    assert result["computed_sha256"] != result["expected_sha256"]
    detail = team.viewer.get(f"{team.base}/{evidence_id}").json()
    assert detail["integrity"] == "integrity_failed"
    # History is kept: the earlier match and the mismatch, newest first.
    assert [v["result"] for v in detail["verifications"]] == ["mismatch", "match"]
    with world.database.session_factory() as db:
        events = db.scalars(
            select(AuditEvent)
            .where(AuditEvent.resource_id == evidence_id, AuditEvent.action == "evidence.verify")
            .order_by(AuditEvent.occurred_at)
        ).all()
    assert [e.outcome for e in events] == [AuditOutcome.SUCCESS, AuditOutcome.FAILURE]
    assert events[-1].details["result"] == "mismatch"
    assert events[-1].details["expected_sha256"] == hashlib.sha256(ORIGINAL).hexdigest()


def test_a_missing_file_is_recorded_as_missing(
    world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    team = make_team(world)
    evidence_id, version_id = _uploaded(team)
    _stored_path(world, evidence_store, version_id).unlink()
    result = _verify(team, evidence_id, version_id)
    assert (result["result"], result["computed_sha256"]) == ("missing", None)
    assert team.viewer.get(f"{team.base}/{evidence_id}").json()["integrity"] == "integrity_failed"
    url = f"{team.base}/{evidence_id}/versions/{version_id}/download"
    assert team.viewer.get(url).status_code == 404


def test_a_new_version_does_not_hide_an_old_failure(
    world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    team = make_team(world)
    evidence_id, version_id = _uploaded(team)
    _stored_path(world, evidence_store, version_id).write_bytes(b"swapped\n")
    _verify(team, evidence_id, version_id)
    assert team.upload(evidence_id, b"fresh,file\n", "review.csv").status_code == 201
    detail = team.viewer.get(f"{team.base}/{evidence_id}").json()
    by_no = {v["version_no"]: v["integrity"] for v in detail["versions"]}
    assert by_no == {2: "unverified", 1: "integrity_failed"}


def test_verifying_needs_records_edit_and_a_file(world: World) -> None:
    team = make_team(world)
    evidence_id, version_id = _uploaded(team)
    url = f"{team.base}/{evidence_id}/versions/{version_id}/verify"
    assert team.viewer.post(url).status_code == 403
    assert team.outsider.post(url).status_code == 404
    assert team.contributor.post(url).status_code == 200
    note = team.contributor.post(
        f"{team.base}/{evidence_id}/versions/metadata-only",
        json={"note": "Paper record inspected on site by the assessor."},
    )
    note_id = note.json()["versions"][0]["id"]
    resp = team.contributor.post(f"{team.base}/{evidence_id}/versions/{note_id}/verify")
    assert resp.status_code == 409


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE evidence_versions SET sha256 = repeat('0', 64)",
        "UPDATE evidence_versions SET storage_key = repeat('a', 32)",
        "DELETE FROM evidence_versions",
        "UPDATE evidence_verifications SET result = 'match'",
        "DELETE FROM evidence_verifications",
    ],
)
def test_versions_and_verifications_are_immutable_even_for_the_owner(
    world: World, statement: str
) -> None:
    """The append-only triggers hold even for the schema owner bypassing the API."""
    team = make_team(world)
    evidence_id, version_id = _uploaded(team)
    _verify(team, evidence_id, version_id)
    with pytest.raises(DBAPIError, match="append-only"), world.database.engine.begin() as conn:
        conn.execute(text(statement))
