"""Withdrawing an open acceptance request (M7). Without it, a request whose nominated approver
left could never be decided, and no new request could be made for that risk."""

from __future__ import annotations

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.db import Database
from app.models import AuditEvent, WorkspaceRole
from tests.integration.conftest import Actor, World
from tests.integration.remediation_support import Governance, make_governance

pytestmark = pytest.mark.integration


@pytest.fixture
def g(world: World) -> Governance:
    return make_governance(world)


def _withdraw(g: Governance, risk_id: str, acc_id: str, actor: Actor) -> httpx.Response:
    return actor.post(f"{g.base}/risks/{risk_id}/acceptances/{acc_id}/withdraw")


def test_a_stuck_request_can_be_withdrawn_and_requested_again(
    g: Governance, database: Database
) -> None:
    risk = g.risk()
    stuck = g.new_request(risk["id"])  # nominates owner2
    member = g.team.owner.get(f"{g.base}/members").json()
    assert any(m["user_id"] == str(g.owner2.id) for m in member)
    # The nominee leaves; nobody else may decide, and a second request is refused.
    removal = g.team.owner.remove_member(f"{g.base}/members/{g.owner2.id}")
    assert removal.status_code == 204, removal.text
    assert g.decide(risk["id"], stuck["id"], actor=g.team.owner).status_code == 403
    assert g.request(risk["id"], approver=g.team.owner).status_code == 409

    resp = _withdraw(g, risk["id"], stuck["id"], g.team.owner)
    assert resp.status_code == 200, resp.text
    assert resp.json()["state"] == "withdrawn"
    assert g.risk_acceptance(risk["id"])["state"] == "withdrawn"
    assert g.new_request(risk["id"], approver=g.team.owner)["state"] == "requested"
    with database.session_factory() as db:
        actions = [
            e.action
            for e in db.scalars(select(AuditEvent).where(AuditEvent.resource_id == stuck["id"]))
        ]
    assert "acceptance.withdraw" in actions


def test_the_requester_can_withdraw_their_own_request(g: Governance) -> None:
    risk = g.risk()
    item = g.new_request(risk["id"])
    mine = g.team.contributor.get(f"{g.base}/risks/{risk['id']}/acceptances").json()[0]
    assert mine["can_withdraw"] is True
    assert _withdraw(g, risk["id"], item["id"], g.team.contributor).status_code == 200


def test_others_cannot_withdraw(g: Governance, world: World) -> None:
    risk = g.risk()
    item = g.new_request(risk["id"])
    assert _withdraw(g, risk["id"], item["id"], g.team.viewer).status_code == 403
    other = world.actor("othercontributor")
    world.add_member(g.team.workspace, other.user, WorkspaceRole.CONTRIBUTOR)
    resp = _withdraw(g, risk["id"], item["id"], other)
    assert resp.status_code == 403
    assert "requester or an owner" in resp.json()["detail"]
    assert g.acceptances(risk["id"])[0]["state"] == "requested"


def test_only_open_requests_can_be_withdrawn(g: Governance) -> None:
    risk = g.risk()
    item = g.new_request(risk["id"])
    g.decide(risk["id"], item["id"])
    assert _withdraw(g, risk["id"], item["id"], g.team.owner).status_code == 409


def test_the_database_refuses_a_withdrawal_by_a_stranger(g: Governance, database: Database) -> None:
    risk = g.risk()
    item = g.new_request(risk["id"])
    with (
        pytest.raises(IntegrityError, match="requester or an owner"),
        database.engine.begin() as conn,
    ):
        conn.execute(
            text(
                "UPDATE risk_acceptances SET status = 'withdrawn', withdrawn_by = :u, "
                "withdrawn_at = now() WHERE id = :id"
            ),
            {"u": str(g.team.viewer.id), "id": item["id"]},
        )
