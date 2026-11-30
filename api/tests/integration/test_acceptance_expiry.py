"""Acceptance expiry (SPEC AC #10, PLAN M6): the expiry is required, at most the workspace
maximum ahead, and judged at read time in the workspace's timezone. An expired acceptance
shows as expired and the risk is no longer accepted."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from app.db import Database
from app.models import Risk, RiskAcceptance, User, Workspace, WorkspaceRole
from app.services import acceptances as svc
from tests.integration.conftest import World
from tests.integration.evidence_support import today
from tests.integration.remediation_support import RATIONALE, Governance, make_governance

pytestmark = pytest.mark.integration


@pytest.fixture
def g(world: World) -> Governance:
    return make_governance(world)


def test_expiry_beyond_the_workspace_maximum_is_422(g: Governance, database: Database) -> None:
    risk = g.risk()
    resp = g.request(risk["id"], expires_on=today() + timedelta(days=366))
    assert resp.status_code == 422 and "at most 365 days" in resp.json()["detail"]
    assert g.request(risk["id"], expires_on=today() + timedelta(days=365)).status_code == 201

    with database.engine.begin() as conn:
        conn.execute(
            text("UPDATE workspaces SET acceptance_max_days = 30 WHERE id = :w"),
            {"w": g.team.workspace_id},
        )
    other = g.risk()
    assert g.request(other["id"], expires_on=today() + timedelta(days=31)).status_code == 422
    assert g.request(other["id"], expires_on=today() + timedelta(days=30)).status_code == 201


@pytest.mark.parametrize("days", [0, -1, -30])
def test_expiry_must_be_in_the_future(g: Governance, days: int) -> None:
    resp = g.request(g.risk()["id"], expires_on=today() + timedelta(days=days))
    assert resp.status_code == 422 and "future" in resp.json()["detail"]


def test_an_expired_acceptance_shows_as_expired_and_the_risk_is_not_accepted(
    g: Governance, database: Database
) -> None:
    """Approved 200 days ago for 180 days, through the service with a backdated clock (the
    same path the demo seed uses): nothing changed in the row, yet it reads as expired."""
    risk_id = g.risk()["id"]
    then = datetime.now(UTC) - timedelta(days=200)
    with database.session_factory() as db:
        workspace = db.get(Workspace, g.team.workspace.id)
        risk = db.get(Risk, risk_id)
        requester = db.get(User, g.team.contributor.id)
        approver = db.get(User, g.owner2.id)
        assert workspace and risk and requester and approver
        item = svc.request(
            db,
            actor=requester,
            workspace=workspace,
            risk=risk,
            rationale=RATIONALE,
            expires_on=then.date() + timedelta(days=180),
            approver_user_id=approver.id,
            now=then,
        )
        svc.decide(
            db,
            actor=approver,
            role=WorkspaceRole.OWNER,
            workspace=workspace,
            risk=risk,
            item=item,
            approve=True,
            note=None,
            now=then + timedelta(hours=2),
        )
        assert db.get(RiskAcceptance, item.id).status == "approved"  # type: ignore[union-attr]
    (shown,) = g.acceptances(risk_id)
    assert (shown["status"], shown["state"]) == ("approved", "expired")
    assert g.risk_acceptance(risk_id)["state"] == "expired"
    listed = g.team.viewer.get(f"{g.base}/risks").json()["items"][0]["acceptance"]
    assert listed["state"] == "expired"


def test_the_expiry_day_itself_is_still_active(g: Governance, database: Database) -> None:
    risk = g.risk()
    requested = g.new_request(risk["id"], expires_on=today() + timedelta(days=1))
    g.decide(risk["id"], requested["id"])
    assert g.acceptances(risk["id"])[0]["state"] == "active"


def test_expiry_follows_the_workspace_timezone(g: Governance, database: Database) -> None:
    """Kiritimati (UTC+14) reaches tomorrow first: an acceptance expiring today is expired
    there before it is anywhere else."""
    risk = g.risk()
    requested = g.new_request(risk["id"], expires_on=today() + timedelta(days=1))
    g.decide(risk["id"], requested["id"])
    with database.engine.begin() as conn:
        conn.execute(text("ALTER TABLE risk_acceptances DISABLE TRIGGER risk_acceptances_guard"))
        conn.execute(
            text("UPDATE risk_acceptances SET expires_on = :d WHERE id = :id"),
            {"d": datetime.now(UTC).date(), "id": requested["id"]},
        )
        conn.execute(text("ALTER TABLE risk_acceptances ENABLE TRIGGER risk_acceptances_guard"))

    def state_in(zone: str) -> str:
        with database.engine.begin() as conn:
            conn.execute(
                text("UPDATE workspaces SET timezone = :z WHERE id = :w"),
                {"z": zone, "w": g.team.workspace_id},
            )
        return str(g.acceptances(risk["id"])[0]["state"])

    utc_date = datetime.now(UTC).date()
    for zone, offset in (("Pacific/Kiritimati", 14), ("Pacific/Honolulu", -10), ("UTC", 0)):
        local = (datetime.now(UTC) + timedelta(hours=offset)).date()
        expected = "expired" if local > utc_date else "active"
        assert state_in(zone) == expected, zone
