"""Remediation (SPEC AC #11, threat model T13): owner, due date, status flow, overdue state,
and closure only through validation evidence and an independent validator."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select

from app.db import Database
from app.models import AuditEvent
from tests.integration.conftest import World
from tests.integration.evidence_support import today
from tests.integration.remediation_support import NOTE, Governance, make_governance

pytestmark = pytest.mark.integration


@pytest.fixture
def g(world: World) -> Governance:
    return make_governance(world)


def test_an_action_needs_an_owner_a_due_date_and_a_link(g: Governance) -> None:
    risk = g.risk(rated=False)
    for missing in ("owner_user_id", "due_date", "title"):
        body = {
            "title": "Fix it",
            "risk_id": risk["id"],
            "owner_user_id": str(g.team.contributor.id),
            "due_date": str(today()),
        }
        del body[missing]
        assert g.team.contributor.post(f"{g.base}/remediation", json=body).status_code == 422
    unlinked = g.action()
    assert unlinked.status_code == 422 and "link the action" in unlinked.text
    outsider = g.action(risk_id=risk["id"], owner=g.team.outsider)
    assert outsider.status_code == 422 and "member" in outsider.text


def test_create_links_and_shows_on_risk_and_control(g: Governance) -> None:
    risk, control = g.risk(rated=False), g.control()
    item = g.new_action(risk_id=risk["id"], control_id=control["id"])
    assert item["ref"].startswith("RMD-") and item["status"] == "open"
    assert item["risk"]["id"] == risk["id"] and item["control"]["id"] == control["id"]
    assert item["overdue"] is False
    on_risk = g.team.viewer.get(f"{g.base}/risks/{risk['id']}").json()["remediation"]
    on_control = g.team.viewer.get(f"{g.base}/controls/{control['id']}").json()["remediation"]
    assert [a["ref"] for a in on_risk] == [a["ref"] for a in on_control] == [item["ref"]]


def test_status_flow_and_closed_is_never_a_plain_status(g: Governance) -> None:
    item = g.new_action()
    assert item["allowed_moves"] == ["cancelled", "in_progress", "ready_for_validation"]
    assert g.move(item["id"], "closed").status_code == 422  # not even a valid value
    assert g.move(item["id"], "in_progress").json()["status"] == "in_progress"
    assert g.move(item["id"], "ready_for_validation").status_code == 200
    assert g.move(item["id"], "in_progress").status_code == 200  # back to work
    assert g.move(item["id"], "cancelled").status_code == 200
    for target in ("open", "in_progress", "ready_for_validation"):
        assert g.move(item["id"], target).status_code == 409  # cancelled is terminal
    edit = g.team.contributor.patch(f"{g.base}/remediation/{item['id']}", json={"title": "x"})
    assert edit.status_code == 409


def test_validation_closes_with_evidence_by_an_independent_validator(g: Governance) -> None:
    version = g.evidence_version()
    item = g.new_action()
    assert g.validate(item["id"], [version]).status_code == 409  # not ready yet
    g.move(item["id"], "ready_for_validation")
    resp = g.validate(item["id"], [version])
    assert resp.status_code == 200, resp.text
    closed = resp.json()
    assert closed["status"] == "closed" and closed["validated_by"] == str(g.team.assessor.id)
    assert closed["validation_note"] == NOTE
    (bound,) = closed["validation_evidence"]
    assert bound["version_id"] == version and bound["integrity"] == "verified"
    assert len(bound["sha256_at_binding"]) == 64
    assert closed["allowed_moves"] == []
    assert g.move(item["id"], "in_progress").status_code == 409  # closed never changes


def test_closing_without_validation_evidence_is_refused(g: Governance) -> None:
    item = g.new_action()
    g.move(item["id"], "ready_for_validation")
    assert g.validate(item["id"], []).status_code == 422
    assert g.validate(item["id"], [g.evidence_version()], note="too short").status_code == 422
    resp = g.team.assessor.post(
        f"{g.base}/remediation/{item['id']}/validate", json={"validation_note": NOTE}
    )
    assert resp.status_code == 422
    assert g.team.viewer.get(f"{g.base}/remediation/{item['id']}").json()["status"] == (
        "ready_for_validation"
    )


def test_the_action_owner_cannot_validate_their_own_action(
    g: Governance, database: Database
) -> None:
    version = g.evidence_version()
    item = g.new_action(owner=g.team.assessor)
    g.move(item["id"], "ready_for_validation")
    resp = g.validate(item["id"], [version], actor=g.team.assessor)
    assert resp.status_code == 403
    assert "cannot validate their own action" in resp.json()["detail"]
    with database.session_factory() as db:
        (event,) = db.scalars(
            select(AuditEvent).where(
                AuditEvent.resource_id == item["id"], AuditEvent.action == "remediation.validate"
            )
        ).all()
    assert event.outcome.value == "denied" and event.details["reason"] == "own action"
    assert g.validate(item["id"], [version], actor=g.team.owner).status_code == 200


@pytest.mark.parametrize("who", ["contributor", "viewer"])
def test_only_assessors_and_owners_validate(g: Governance, who: str) -> None:
    item = g.new_action(owner=g.team.owner)
    g.move(item["id"], "ready_for_validation")
    actor = getattr(g.team, who)
    assert g.validate(item["id"], [g.evidence_version()], actor=actor).status_code == 403


def test_expired_or_tampered_validation_evidence_is_refused(
    g: Governance, world: World, evidence_store: object
) -> None:
    from app.models import EvidenceVersion

    stale = g.evidence_version(
        collected_at=str(today() - timedelta(days=60)), review_by=str(today() - timedelta(days=1))
    )
    item = g.new_action()
    g.move(item["id"], "ready_for_validation")
    resp = g.validate(item["id"], [stale])
    assert resp.status_code == 422 and "expired" in resp.json()["detail"]
    fresh = g.evidence_version()
    with world.database.session_factory() as db:
        version = db.get(EvidenceVersion, fresh)
        assert version is not None and version.storage_key
        key = version.storage_key
    (evidence_store.root / key[:2] / key).write_bytes(b"tampered")  # type: ignore[attr-defined]
    resp = g.validate(item["id"], [fresh])
    assert resp.status_code == 422 and "Integrity check failed" in resp.json()["detail"]


def test_overdue_is_derived_from_the_due_date(g: Governance) -> None:
    late = g.new_action(due=today() - timedelta(days=3))
    due_today = g.new_action(due=today())
    assert (late["overdue"], late["days_overdue"]) == (True, 3)
    assert due_today["overdue"] is False  # the due day itself is not overdue
    listed = g.team.viewer.get(f"{g.base}/remediation?overdue=true").json()
    assert [a["ref"] for a in listed["items"]] == [late["ref"]]
    g.move(late["id"], "cancelled")
    assert g.team.viewer.get(f"{g.base}/remediation?overdue=true").json()["total"] == 0


def test_validation_evidence_cannot_be_deleted(g: Governance, world: World) -> None:
    from app.models import EvidenceVersion

    version = g.evidence_version()
    item = g.new_action()
    g.move(item["id"], "ready_for_validation")
    g.validate(item["id"], [version])
    with world.database.session_factory() as db:
        row = db.get(EvidenceVersion, version)
        assert row is not None
        evidence_id = str(row.evidence_id)
    preview = g.team.owner.post(f"{g.team.base}/{evidence_id}/delete-preview").json()
    assert preview["confirm_token"] is None
    assert any("validate closed remediation" in r for r in preview["impact"]["blocking_reasons"])


def test_every_transition_is_audited(g: Governance, database: Database) -> None:
    version = g.evidence_version()
    item = g.new_action()
    g.team.contributor.patch(
        f"{g.base}/remediation/{item['id']}", json={"due_date": str(today() + timedelta(days=9))}
    )
    g.move(item["id"], "in_progress")
    g.move(item["id"], "ready_for_validation")
    g.validate(item["id"], [version])
    with database.session_factory() as db:
        events = db.scalars(
            select(AuditEvent)
            .where(AuditEvent.resource_id == item["id"])
            .order_by(AuditEvent.occurred_at)
        ).all()
    assert [e.action for e in events] == [
        "remediation.create",
        "remediation.update",
        "remediation.status_change",
        "remediation.status_change",
        "remediation.validate",
    ]
    assert [(e.details.get("from"), e.details.get("to")) for e in events[2:]] == [
        ("open", "in_progress"),
        ("in_progress", "ready_for_validation"),
        ("ready_for_validation", "closed"),
    ]
    assert NOTE not in repr([e.details for e in events])


def test_foreign_links_and_ids_behave_like_missing_ones(g: Governance, world: World) -> None:
    other = make_governance(world, "globex")
    foreign_risk = other.risk(rated=False)
    assert g.action(risk_id=foreign_risk["id"]).status_code == 404
    foreign = other.new_action(risk_id=foreign_risk["id"])
    assert g.team.owner.get(f"{g.base}/remediation/{foreign['id']}").status_code == 404
    mine = g.new_action()
    g.move(mine["id"], "ready_for_validation")
    assert g.validate(mine["id"], [other.evidence_version()]).status_code == 404


@pytest.mark.parametrize("field", ["status", "validated_by", "overdue", "workspace_id"])
def test_derived_and_privileged_fields_cannot_be_sent(g: Governance, field: str) -> None:
    risk = g.risk(rated=False)
    resp = g.team.contributor.post(
        f"{g.base}/remediation",
        json={
            "title": "Fix",
            "risk_id": risk["id"],
            "owner_user_id": str(g.team.contributor.id),
            "due_date": str(today()),
            field: "closed",
        },
    )
    assert resp.status_code == 422
