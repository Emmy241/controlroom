"""Evidence swap after sign-off (threat model T7): bound files are re-verified at binding and
at conclusion, and an integrity failure after conclusion flags the assessment and stops the
control reading as effective."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.evidence.store import LocalFsEvidenceStore
from app.models import EvidenceVersion
from tests.integration.assessment_support import Assurance, make_assurance
from tests.integration.conftest import World

pytestmark = pytest.mark.integration


@pytest.fixture
def s(world: World) -> Assurance:
    return make_assurance(world)


def _path(world: World, store: LocalFsEvidenceStore, version_id: str) -> Path:
    with world.database.session_factory() as db:
        version = db.get(EvidenceVersion, version_id)
        assert version is not None and version.storage_key
        return store.root / version.storage_key[:2] / version.storage_key


def _evidence_id(world: World, version_id: str) -> str:
    with world.database.session_factory() as db:
        version = db.get(EvidenceVersion, version_id)
        assert version is not None
        return str(version.evidence_id)


def test_a_tampered_file_cannot_be_bound(
    s: Assurance, world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    version = s.evidence_version()
    _path(world, evidence_store, version).write_bytes(b"user,decision\nmallory,keep\n")
    a = s.new_assessment()
    resp = s.add_test(a["id"], evidence_version_ids=[version])
    assert resp.status_code == 422
    assert "Integrity check failed" in resp.json()["detail"]
    detail = s.team.viewer.get(f"{s.base}/assessments/{a['id']}").json()
    assert detail["tests"] == [] and detail["status"] == "planned"
    evidence = s.team.viewer.get(f"{s.team.base}/{_evidence_id(world, version)}").json()
    assert evidence["integrity"] == "integrity_failed"  # the failed check was recorded


def test_a_file_swapped_before_conclusion_refuses_effective(
    s: Assurance, world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    version = s.evidence_version()
    a = s.new_assessment()
    assert s.add_test(a["id"], evidence_version_ids=[version]).status_code == 201
    _path(world, evidence_store, version).unlink()  # missing counts as a failure too
    resp = s.conclude(a["id"], "effective", "not_tested")
    assert resp.status_code == 422
    assert "integrity_failed" in {v["code"] for v in resp.json()["detail"]}


def test_tamper_after_conclusion_flags_the_assessment_and_drops_effectiveness(
    s: Assurance, world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    control = s.control()
    concluded, version = s.effective_assessment(control["id"])
    assert concluded["integrity"] == "ok"
    assert s.effectiveness(control["id"])["state"] == "effective"

    _path(world, evidence_store, version).write_bytes(b"user,decision\nmallory,keep\n")
    # Nothing changes until someone re-verifies: verification runs on request (ADR-001).
    assert s.effectiveness(control["id"])["state"] == "effective"
    evidence_id = _evidence_id(world, version)
    verified = s.team.contributor.post(
        f"{s.team.base}/{evidence_id}/versions/{version}/verify"
    ).json()
    assert verified["result"] == "mismatch"

    flagged = s.team.viewer.get(f"{s.base}/assessments/{concluded['id']}").json()
    assert flagged["integrity"] == "integrity_failed"
    assert flagged["design_conclusion"] == "effective"  # the record itself never changes
    bound = flagged["tests"][0]["evidence"][0]
    assert bound["integrity"] == "integrity_failed"
    e = s.effectiveness(control["id"])
    assert (e["state"], e["reason"]) == ("not_tested", "integrity_failed")
    assert e["design"] == "not_tested" and e["operating"] == "not_tested"
    assert e["label"] == "Not tested (evidence integrity failed)"
    listed = s.team.viewer.get(f"{s.base}/assessments").json()["items"][0]
    assert listed["integrity"] == "integrity_failed"


def test_evidence_shows_the_tests_that_rely_on_it(s: Assurance, world: World) -> None:
    concluded, version = s.effective_assessment()
    evidence = s.team.viewer.get(f"{s.team.base}/{_evidence_id(world, version)}").json()
    uses = {(u["assessment_ref"], u["assessment_status"]) for u in evidence["used_by"]}
    assert uses == {(concluded["ref"], "concluded")}
    assert len(evidence["used_by"]) == 2  # a design and an operating test


def test_case_study_evidence_swapped_after_sign_off(
    s: Assurance, world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    """docs/case-study.md, end to end. A contributor tries to make a concluded assessment rest
    on a different file than the one the assessor examined: through the API, through SQL and
    on disk. Each attempt is either refused or visible, and assurance never silently stands on
    a file nobody tested."""
    control = s.control()
    concluded, version = s.effective_assessment(control["id"])
    evidence_id = _evidence_id(world, version)
    bound = concluded["tests"][0]["evidence"][0]
    signed_off_sha = bound["sha256_at_binding"]
    assert s.effectiveness(control["id"])["state"] == "effective"

    # 1. Through the API: a "corrected" upload becomes v2. The assessment still names v1 and
    #    v1's hash; the new file never inherits the sign-off.
    swapped = s.team.upload(evidence_id, b"user,decision\nmallory,keep\n", "review.csv")
    assert swapped.status_code == 201, swapped.text
    assert swapped.json()["current_version_no"] == 2
    after = s.team.viewer.get(f"{s.base}/assessments/{concluded['id']}").json()
    assert {e["version_id"] for t in after["tests"] for e in t["evidence"]} == {version}
    assert {e["sha256_at_binding"] for t in after["tests"] for e in t["evidence"]} == {
        signed_off_sha
    }

    # 2. Deleting the examined evidence is refused: it is bound to test records.
    preview = s.team.owner.post(f"{s.team.base}/{evidence_id}/delete-preview").json()
    assert preview["confirm_token"] is None and preview["impact"]["blocking_reasons"]

    # 3. Rewriting v1's recorded hash or storage key is refused by the database itself.
    for statement in (
        "UPDATE evidence_versions SET sha256 = repeat('0', 64) WHERE id = :v",
        "UPDATE evidence_versions SET storage_key = repeat('a', 32) WHERE id = :v",
    ):
        with (
            pytest.raises(DBAPIError, match="append-only"),
            world.database.engine.begin() as conn,
        ):
            conn.execute(text(statement), {"v": version})

    # 4. Out of band, on disk: re-verification detects it, the assessment is flagged and the
    #    control stops reading as effective. The conclusion record itself is never rewritten.
    assert s.effectiveness(control["id"])["state"] == "effective"
    _path(world, evidence_store, version).write_bytes(b"user,decision\nmallory,keep\n")
    verified = s.team.contributor.post(f"{s.team.base}/{evidence_id}/versions/{version}/verify")
    assert verified.json()["result"] == "mismatch"
    flagged = s.team.viewer.get(f"{s.base}/assessments/{concluded['id']}").json()
    assert flagged["integrity"] == "integrity_failed"
    assert flagged["design_conclusion"] == "effective"
    e = s.effectiveness(control["id"])
    assert (e["state"], e["reason"]) == ("not_tested", "integrity_failed")
    audit = s.team.owner.get(f"/api/workspaces/{s.team.workspace_id}/audit").json()
    failure = next(
        ev for ev in audit if ev["action"] == "evidence.verify" and ev["outcome"] == "failure"
    )
    assert failure["details"]["expected_sha256"] == signed_off_sha
    assert failure["details"]["result"] == "mismatch"
