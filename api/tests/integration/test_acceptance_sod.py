"""Risk acceptance (SPEC AC #10, threat model T12): approver, rationale and expiry are
required; only the nominated approver decides, and never the requester or the risk owner;
approval binds the residual rating, and re-rating it supersedes the acceptance."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.db import Database
from app.models import AuditEvent
from tests.integration.conftest import World
from tests.integration.evidence_support import today
from tests.integration.remediation_support import RATIONALE, Governance, make_governance

pytestmark = pytest.mark.integration


@pytest.fixture
def g(world: World) -> Governance:
    return make_governance(world)


@pytest.mark.parametrize("missing", ["approver_user_id", "rationale", "expires_on"])
def test_acceptance_without_approver_rationale_or_expiry_is_422(
    g: Governance, missing: str
) -> None:
    risk = g.risk()
    resp = g.request(risk["id"], **{missing: None})
    assert resp.status_code == 422
    assert g.acceptances(risk["id"]) == []


@pytest.mark.parametrize("rationale", ["", "   ", "nineteen chars long"])
def test_a_real_rationale_is_required(g: Governance, rationale: str) -> None:
    assert g.request(g.risk()["id"], rationale=rationale).status_code == 422


def test_the_approver_nomination_is_checked_at_request(g: Governance) -> None:
    risk = g.risk(owner=g.owner2)
    for approver, reason in (
        (g.owner2, "risk owner"),
        (g.team.assessor, "not an owner"),
        (g.team.contributor, "self-approval"),
    ):
        resp = g.request(risk["id"], approver=approver)
        assert resp.status_code == 422, approver
        assert reason in resp.json()["detail"]
    assert g.request(risk["id"], approver=g.team.outsider).status_code == 422


def test_a_residual_rating_is_needed(g: Governance) -> None:
    resp = g.request(g.risk(rated=False)["id"])
    assert resp.status_code == 422 and "residual" in resp.json()["detail"]


def test_approval_by_the_nominated_owner_binds_the_residual(
    g: Governance, database: Database
) -> None:
    risk = g.risk()
    requested = g.new_request(risk["id"])
    assert requested["state"] == "requested" and requested["ref"].startswith("ACC-")
    assert g.risk_acceptance(risk["id"])["state"] == "requested"
    resp = g.decide(risk["id"], requested["id"])
    assert resp.status_code == 200, resp.text
    approved = resp.json()
    assert (approved["status"], approved["state"]) == ("approved", "active")
    assert (
        approved["bound_band"]
        == g.team.viewer.get(f"{g.base}/risks/{risk['id']}").json()["residual_band"]
    )
    summary = g.risk_acceptance(risk["id"])
    assert summary == {
        "state": "active",
        "ref": approved["ref"],
        "expires_on": approved["expires_on"],
    }
    listed = g.team.viewer.get(f"{g.base}/risks").json()["items"][0]["acceptance"]
    assert listed["state"] == "active"
    assert g.decide(risk["id"], requested["id"]).status_code == 409  # decided once
    with database.session_factory() as db:
        actions = [
            e.action
            for e in db.scalars(
                select(AuditEvent)
                .where(AuditEvent.resource_id == requested["id"])
                .order_by(AuditEvent.occurred_at)
            )
        ]
    assert actions == ["acceptance.request", "acceptance.approve"]


def test_self_approval_is_403(g: Governance, database: Database) -> None:
    risk = g.risk()
    # An owner requests and nominates the other owner, then tries to decide it themselves.
    requested = g.new_request(risk["id"], actor=g.team.owner, approver=g.owner2)
    resp = g.decide(risk["id"], requested["id"], actor=g.team.owner)
    assert resp.status_code == 403 and "Self-approval" in resp.json()["detail"]
    with database.session_factory() as db:
        (event,) = db.scalars(
            select(AuditEvent).where(
                AuditEvent.resource_id == requested["id"],
                AuditEvent.action == "acceptance.approve",
            )
        ).all()
    assert (event.outcome.value, event.details["reason"]) == ("denied", "self-approval")


def test_approval_by_the_risk_owner_is_403(g: Governance) -> None:
    risk = g.risk()
    requested = g.new_request(risk["id"], approver=g.owner2)
    # The nominee became the risk owner after the request: re-checked at decision time.
    changed = g.team.owner.patch(
        f"{g.base}/risks/{risk['id']}", json={"owner_user_id": str(g.owner2.id)}
    )
    assert changed.status_code == 200
    resp = g.decide(risk["id"], requested["id"])
    assert resp.status_code == 403 and "risk owner" in resp.json()["detail"]


def test_approval_by_a_non_owner_or_another_owner_is_403(g: Governance) -> None:
    risk = g.risk()
    requested = g.new_request(risk["id"], approver=g.owner2)
    for actor in (g.team.assessor, g.team.contributor, g.team.viewer):
        assert g.decide(risk["id"], requested["id"], actor=actor).status_code == 403
    other_owner = g.decide(risk["id"], requested["id"], actor=g.team.owner)
    assert other_owner.status_code == 403
    assert "nominated approver" in other_owner.json()["detail"]
    assert g.acceptances(risk["id"])[0]["state"] == "requested"


def test_only_the_nominee_sees_can_decide(g: Governance) -> None:
    risk = g.risk()
    requested = g.new_request(risk["id"])
    mine = g.owner2.get(f"{g.base}/risks/{risk['id']}/acceptances").json()[0]
    theirs = g.team.owner.get(f"{g.base}/risks/{risk['id']}/acceptances").json()[0]
    assert (mine["can_decide"], theirs["can_decide"]) == (True, False)
    queue = g.owner2.get(f"{g.base}/acceptances?state=requested").json()
    assert [a["id"] for a in queue] == [requested["id"]]


def test_rejection_leaves_the_risk_unaccepted(g: Governance) -> None:
    risk = g.risk()
    requested = g.new_request(risk["id"])
    rejected = g.decide(risk["id"], requested["id"], "reject").json()
    assert rejected["state"] == "rejected" and rejected["bound_band"] is None
    assert g.risk_acceptance(risk["id"])["state"] == "rejected"
    assert g.new_request(risk["id"])["state"] == "requested"  # a fresh request is possible


def test_one_open_request_per_risk(g: Governance) -> None:
    risk = g.risk()
    g.new_request(risk["id"])
    assert g.request(risk["id"]).status_code == 409


def test_re_rating_the_residual_supersedes_the_acceptance(g: Governance) -> None:
    risk = g.risk()
    requested = g.new_request(risk["id"])
    g.decide(risk["id"], requested["id"])
    assert g.risk_acceptance(risk["id"])["state"] == "active"
    g.rate(risk["id"], "residual", 4)
    (item,) = g.acceptances(risk["id"])
    assert (item["status"], item["state"]) == ("approved", "superseded")
    assert g.risk_acceptance(risk["id"])["state"] == "superseded"
    g.rate(risk["id"], "inherent", 5)  # an inherent re-rating does not supersede
    assert g.acceptances(risk["id"])[0]["state"] == "superseded"


def test_an_inherent_re_rating_alone_keeps_it_active(g: Governance) -> None:
    risk = g.risk()
    requested = g.new_request(risk["id"])
    g.decide(risk["id"], requested["id"])
    g.rate(risk["id"], "inherent", 5)
    assert g.acceptances(risk["id"])[0]["state"] == "active"


def test_an_owner_can_revoke_an_approval(g: Governance, database: Database) -> None:
    risk = g.risk()
    requested = g.new_request(risk["id"])
    g.decide(risk["id"], requested["id"])
    url = f"{g.base}/risks/{risk['id']}/acceptances/{requested['id']}/revoke"
    assert g.team.contributor.post(url, json={"note": "No longer valid."}).status_code == 403
    assert g.team.owner.post(url, json={"note": "short"}).status_code == 422
    resp = g.team.owner.post(url, json={"note": "The compensating control was retired."})
    assert resp.status_code == 200 and resp.json()["state"] == "revoked"
    assert g.team.owner.post(url, json={"note": "Again, just to check."}).status_code == 409
    assert g.risk_acceptance(risk["id"])["state"] == "revoked"
    with database.session_factory() as db:
        actions = {
            e.action
            for e in db.scalars(select(AuditEvent).where(AuditEvent.resource_id == requested["id"]))
        }
    assert "acceptance.revoke" in actions
    assert RATIONALE not in repr(actions)


@pytest.mark.parametrize("field", ["status", "decided_by", "bound_residual_rating_id", "state"])
def test_derived_and_privileged_fields_cannot_be_sent(g: Governance, field: str) -> None:
    risk = g.risk()
    extra: dict[str, Any] = {field: "approved"}
    assert g.request(risk["id"], **extra).status_code == 422


def test_archived_or_closed_risks_cannot_be_accepted(g: Governance) -> None:
    risk = g.risk()
    g.team.owner.patch(f"{g.base}/risks/{risk['id']}", json={"status": "closed"})
    assert g.request(risk["id"]).status_code == 422
    other = g.risk()
    g.team.owner.post(f"{g.base}/risks/{other['id']}/archive")
    assert g.request(other["id"]).status_code == 422


def test_foreign_acceptances_behave_like_missing_ones(g: Governance, world: World) -> None:
    other = make_governance(world, "globex")
    foreign_risk = other.risk()
    foreign = other.new_request(foreign_risk["id"])
    assert g.team.owner.get(f"{g.base}/risks/{foreign_risk['id']}/acceptances").status_code == 404
    mine = g.risk()
    resp = g.decide(mine["id"], foreign["id"])
    assert resp.status_code == 404


def test_a_request_expiring_before_the_decision_cannot_be_approved(
    g: Governance, database: Database
) -> None:
    from sqlalchemy import text

    risk = g.risk()
    requested = g.new_request(risk["id"], expires_on=today() + timedelta(days=1))
    # Simulate time passing: the request is from long ago and its expiry is now in the past.
    with database.engine.begin() as conn:
        conn.execute(text("ALTER TABLE risk_acceptances DISABLE TRIGGER risk_acceptances_guard"))
        conn.execute(
            text("UPDATE risk_acceptances SET expires_on = :d WHERE id = :id"),
            {"d": today() - timedelta(days=1), "id": requested["id"]},
        )
        conn.execute(text("ALTER TABLE risk_acceptances ENABLE TRIGGER risk_acceptances_guard"))
    resp = g.decide(risk["id"], requested["id"])
    assert resp.status_code == 422 and "future" in resp.json()["detail"]
