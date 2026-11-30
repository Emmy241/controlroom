"""The database repeats the M6 rules it can express, so a service bug or direct SQL as the
schema owner still cannot close an action without independent validation and evidence, or
record a self-approved, unbound or rewritten risk acceptance."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.db import Database
from tests.integration.conftest import World
from tests.integration.remediation_support import NOTE, Governance, make_governance

pytestmark = pytest.mark.integration


@pytest.fixture
def g(world: World) -> Governance:
    return make_governance(world)


def _sql(database: Database, statement: str, **params: Any) -> None:
    with database.engine.begin() as conn:
        conn.execute(text(statement), params)


def _bind(g: Governance, database: Database, action_id: str) -> None:
    """Bind validation evidence directly, so the next refusal is the CHECK under test."""
    _sql(
        database,
        "INSERT INTO remediation_validation_evidence (id, workspace_id, remediation_id, "
        "evidence_version_id, sha256_at_binding) SELECT gen_random_uuid(), workspace_id, :r, id, "
        "sha256 FROM evidence_versions WHERE id = :v",
        r=action_id,
        v=g.evidence_version(),
    )


CLOSE = (
    "UPDATE remediation_actions SET status = 'closed', validated_by = :v, "
    "validated_at = now(), validation_note = :note WHERE id = :id"
)


def test_closing_without_evidence_is_refused(g: Governance, database: Database) -> None:
    item = g.new_action()
    with pytest.raises(IntegrityError, match="closing needs validation evidence"):
        _sql(database, CLOSE, id=item["id"], v=str(g.team.assessor.id), note=NOTE)


def test_closing_without_a_validator_is_refused(g: Governance, database: Database) -> None:
    item = g.new_action()
    _bind(g, database, item["id"])
    with pytest.raises(IntegrityError, match="the validator must be an assessor or owner"):
        _sql(
            database,
            "UPDATE remediation_actions SET status = 'closed' WHERE id = :id",
            id=item["id"],
        )


def test_self_validation_is_a_check_violation(g: Governance, database: Database) -> None:
    item = g.new_action(owner=g.team.assessor)  # an assessor validating their own action
    _bind(g, database, item["id"])
    with pytest.raises(IntegrityError, match="remediation_independent_validator"):
        _sql(database, CLOSE, id=item["id"], v=str(g.team.assessor.id), note=NOTE)


def test_a_contributor_validator_is_refused(g: Governance, database: Database) -> None:
    item = g.new_action(owner=g.team.assessor)
    _bind(g, database, item["id"])
    with pytest.raises(IntegrityError, match="assessor or owner"):
        _sql(database, CLOSE, id=item["id"], v=str(g.team.contributor.id), note=NOTE)


def test_closed_actions_and_their_evidence_never_change(g: Governance, database: Database) -> None:
    version = g.evidence_version()
    item = g.new_action()
    g.move(item["id"], "ready_for_validation")
    assert g.validate(item["id"], [version]).status_code == 200
    for statement in (
        "UPDATE remediation_actions SET status = 'open' WHERE id = :id",
        "UPDATE remediation_actions SET due_date = due_date + 30 WHERE id = :id",
        "DELETE FROM remediation_actions WHERE id = :id",
        "DELETE FROM remediation_validation_evidence WHERE remediation_id = :id",
        "UPDATE remediation_validation_evidence SET sha256_at_binding = NULL "
        "WHERE remediation_id = :id",
    ):
        with pytest.raises(DBAPIError):
            _sql(database, statement, id=item["id"])


def _acceptance(g: Governance) -> tuple[dict[str, Any], dict[str, Any]]:
    risk = g.risk()
    return risk, g.new_request(risk["id"])


APPROVE = (
    "UPDATE risk_acceptances SET status = 'approved', decided_by = :d, decided_at = now(), "
    "bound_residual_rating_id = (SELECT r.id FROM risk_ratings r "
    "WHERE r.risk_id = risk_acceptances.risk_id AND r.kind = 'residual' "
    "ORDER BY r.created_at DESC LIMIT 1) WHERE id = :id"
)


def test_self_approval_is_a_check_violation(g: Governance, database: Database) -> None:
    risk = g.risk()
    item = g.new_request(risk["id"], actor=g.team.owner, approver=g.owner2)
    # The requesting owner decides their own request, bypassing the API.
    with pytest.raises(IntegrityError, match="risk_acceptances_decided_by_approver"):
        _sql(database, APPROVE, id=item["id"], d=str(g.team.owner.id))
    with pytest.raises(DBAPIError, match="the request itself cannot change"):
        _sql(
            database,
            "UPDATE risk_acceptances SET approver_user_id = requested_by WHERE id = :id",
            id=item["id"],
        )


def test_the_risk_owner_cannot_approve_even_through_sql(g: Governance, database: Database) -> None:
    risk, item = _acceptance(g)
    _sql(
        database,
        "UPDATE risks SET owner_user_id = :o WHERE id = :r",
        o=str(g.owner2.id),
        r=risk["id"],
    )
    with pytest.raises(IntegrityError, match="other than the risk owner"):
        _sql(database, APPROVE, id=item["id"], d=str(g.owner2.id))


def test_an_approval_must_bind_a_residual_rating(g: Governance, database: Database) -> None:
    _, item = _acceptance(g)
    with pytest.raises(IntegrityError, match="binds a residual rating"):
        _sql(
            database,
            "UPDATE risk_acceptances SET status = 'approved', decided_by = :d, "
            "decided_at = now() WHERE id = :id",
            id=item["id"],
            d=str(g.owner2.id),
        )


def test_the_request_and_decisions_cannot_be_rewritten(g: Governance, database: Database) -> None:
    risk, item = _acceptance(g)
    assert g.decide(risk["id"], item["id"]).status_code == 200
    for statement in (
        "UPDATE risk_acceptances SET expires_on = expires_on + 365 WHERE id = :id",
        "UPDATE risk_acceptances SET rationale = repeat('x', 30) WHERE id = :id",
        "UPDATE risk_acceptances SET status = 'requested', decided_by = NULL, "
        "decided_at = NULL, bound_residual_rating_id = NULL WHERE id = :id",
        "UPDATE risk_acceptances SET bound_residual_rating_id = NULL WHERE id = :id",
        "DELETE FROM risk_acceptances WHERE id = :id",
    ):
        with pytest.raises(DBAPIError):
            _sql(database, statement, id=item["id"])


def test_deleting_the_whole_workspace_still_works(g: Governance, database: Database) -> None:
    version = g.evidence_version()
    item = g.new_action()
    g.move(item["id"], "ready_for_validation")
    g.validate(item["id"], [version])
    risk, acc = _acceptance(g)
    g.decide(risk["id"], acc["id"])
    _sql(database, "DELETE FROM workspaces WHERE id = :id", id=g.team.workspace_id)
    with database.engine.connect() as conn:
        for table in ("remediation_actions", "risk_acceptances"):
            left = conn.execute(
                text(f"SELECT count(*) FROM {table} WHERE workspace_id = :w"),  # noqa: S608
                {"w": g.team.workspace_id},
            ).scalar()
            assert left == 0, table
