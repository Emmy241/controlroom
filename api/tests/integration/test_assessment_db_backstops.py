"""The database repeats the §1.7 rules it can express (ADR-005), so a bug in the service,
or someone writing SQL directly as the schema owner, still cannot record false assurance."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.db import Database
from tests.integration.assessment_support import Assurance, make_assurance
from tests.integration.conftest import World

pytestmark = pytest.mark.integration


@pytest.fixture
def s(world: World) -> Assurance:
    return make_assurance(world)


def _sql(database: Database, statement: str, **params: Any) -> None:
    with database.engine.begin() as conn:
        conn.execute(text(statement), params)


CONCLUDE = (
    "UPDATE assessments SET status = 'concluded', concluded_at = now(), "
    "concluded_by = :actor, valid_until = period_end + 365, "
    "design_conclusion = :design, design_rationale = :why, "
    "operating_conclusion = :operating, operating_rationale = :why WHERE id = :id"
)
WHY = "Written directly in SQL, bypassing the API."


def test_operating_effective_without_design_effective_is_a_check_violation(
    s: Assurance, database: Database
) -> None:
    version = s.evidence_version()
    a = s.new_assessment()
    s.add_test(a["id"], evidence_version_ids=[version])
    s.add_test(a["id"], kind="operating", evidence_version_ids=[version])
    with pytest.raises(IntegrityError, match="assessments_operating_needs_design"):
        _sql(
            database,
            CONCLUDE,
            id=a["id"],
            actor=str(s.team.assessor.id),
            design="partially_effective",
            operating="effective",
            why=WHY,
        )


def test_design_ineffective_with_an_operating_conclusion_is_a_check_violation(
    s: Assurance, database: Database
) -> None:
    a = s.new_assessment()
    with pytest.raises(IntegrityError, match="assessments_design_gates_operating"):
        _sql(
            database,
            CONCLUDE,
            id=a["id"],
            actor=str(s.team.assessor.id),
            design="ineffective",
            operating="partially_effective",
            why=WHY,
        )


@pytest.mark.parametrize("kind", ["design", "operating"])
def test_effective_without_a_passing_test_with_evidence_is_refused(
    s: Assurance, database: Database, kind: str
) -> None:
    version = s.evidence_version()
    a = s.new_assessment()
    # The other kind is fully supported; this kind passes but has no bound evidence.
    s.add_test(a["id"], evidence_version_ids=[version] if kind == "operating" else [])
    s.add_test(a["id"], kind="operating")
    with pytest.raises(IntegrityError, match=f"{kind} effective needs"):
        _sql(
            database,
            CONCLUDE,
            id=a["id"],
            actor=str(s.team.assessor.id),
            design="effective",
            operating="effective" if kind == "operating" else "not_tested",
            why=WHY,
        )


def test_an_open_assessment_cannot_carry_a_conclusion(s: Assurance, database: Database) -> None:
    a = s.new_assessment()
    with pytest.raises(IntegrityError, match="assessments_open_not_concluded"):
        _sql(
            database,
            "UPDATE assessments SET design_conclusion = 'ineffective', "
            "design_rationale = :why WHERE id = :id",
            id=a["id"],
            why=WHY,
        )


def test_a_conclusion_needs_a_rationale(s: Assurance, database: Database) -> None:
    a = s.new_assessment()
    s.add_test(a["id"], result="fail")
    with pytest.raises(IntegrityError, match="assessments_design_rationale"):
        _sql(
            database,
            CONCLUDE,
            id=a["id"],
            actor=str(s.team.assessor.id),
            design="ineffective",
            operating="not_tested",
            why="short",
        )


def test_concluded_assessments_and_tests_are_immutable_even_for_the_owner(
    s: Assurance, database: Database
) -> None:
    concluded, _ = s.effective_assessment()
    for statement in (
        "UPDATE assessments SET operating_conclusion = 'ineffective' WHERE id = :id",
        "UPDATE assessments SET valid_until = valid_until + 3650 WHERE id = :id",
        "DELETE FROM assessments WHERE id = :id",
        "UPDATE test_records SET result = 'fail' WHERE assessment_id = :id",
        "DELETE FROM test_records WHERE assessment_id = :id",
        "DELETE FROM test_evidence WHERE test_record_id IN "
        "(SELECT id FROM test_records WHERE assessment_id = :id)",
    ):
        with pytest.raises(DBAPIError):
            _sql(database, statement, id=concluded["id"])
    with pytest.raises(DBAPIError, match="concluded"):
        _sql(
            database,
            "INSERT INTO test_records (id, workspace_id, assessment_id, ref, kind, procedure, "
            "population_description, sample_size, sampling_method, expected_result, "
            "observed_result, exceptions_count, exceptions_detail, exception_rationale, result, "
            "performed_by, performed_at) VALUES (:tid, :w, :id, 'TST-999', 'operating', 'p', "
            "'pop', 5, 'm', 'e', 'o', 0, '', '', 'pass', :actor, current_date)",
            tid=str(uuid.uuid4()),
            w=s.team.workspace_id,
            id=concluded["id"],
            actor=str(s.team.assessor.id),
        )


def test_binding_hash_must_match_the_version(s: Assurance, database: Database) -> None:
    version = s.evidence_version()
    a = s.new_assessment()
    detail = s.add_test(a["id"]).json()
    with pytest.raises(IntegrityError, match="sha256_at_binding"):
        _sql(
            database,
            "INSERT INTO test_evidence (id, workspace_id, test_record_id, evidence_version_id, "
            "sha256_at_binding) VALUES (:id, :w, :t, :v, repeat('0', 64))",
            id=str(uuid.uuid4()),
            w=s.team.workspace_id,
            t=detail["tests"][0]["id"],
            v=version,
        )


def test_bound_evidence_cannot_be_deleted_through_the_api_or_sql(
    s: Assurance, database: Database, world: World
) -> None:
    concluded, _ = s.effective_assessment()
    evidence_id = s.team.viewer.get(f"{s.base}/assessments/{concluded['id']}").json()["tests"][0][
        "evidence"
    ][0]["evidence_id"]
    preview = s.team.owner.post(f"{s.team.base}/{evidence_id}/delete-preview").json()
    assert preview["confirm_token"] is None
    (reason,) = preview["impact"]["blocking_reasons"]
    assert "bound to test records" in reason
    refused = s.team.owner.delete(
        f"{s.team.base}/{evidence_id}",
        json={"confirm_token": "9999999999." + "0" * 64, "confirm": preview["confirm_with"]},
    )
    assert refused.status_code == 409
    with pytest.raises(DBAPIError, match="bound to a test record"):
        _sql(database, "DELETE FROM evidence WHERE id = :id", id=evidence_id)
    assert s.team.viewer.get(f"{s.team.base}/{evidence_id}").status_code == 200


def test_deleting_the_whole_workspace_still_works(s: Assurance, database: Database) -> None:
    s.effective_assessment()
    _sql(database, "DELETE FROM workspaces WHERE id = :id", id=s.team.workspace_id)
    with database.engine.connect() as conn:
        left = conn.execute(
            text("SELECT count(*) FROM assessments WHERE workspace_id = :w"),
            {"w": s.team.workspace_id},
        ).scalar()
    assert left == 0
