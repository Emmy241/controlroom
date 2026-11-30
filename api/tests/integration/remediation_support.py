"""Shared set-up for the M6 tests: a team with two owners (so separation of duties can be
shown), a rated risk, a control, evidence and helpers for actions and acceptances."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

import httpx

from app.models import WorkspaceRole
from tests.integration.conftest import Actor, World
from tests.integration.evidence_support import Team, make_team, today

RATIONALE = "Compensating monitoring is in place until the fix ships next quarter."
NOTE = "Re-tested the fix in staging; every case now passes as expected."


@dataclass
class Governance:
    team: Team
    owner2: Actor

    @property
    def base(self) -> str:
        return f"/api/workspaces/{self.team.workspace_id}"

    def risk(self, owner: Actor | None = None, rated: bool = True) -> dict[str, Any]:
        resp = self.team.owner.post(
            f"{self.base}/risks",
            json={
                "title": "Stale privileged access",
                "scenario": "A leaver keeps admin access",
                "threat": "Former staff",
                "vulnerability": "Slow deprovisioning",
                "impact_description": "Unauthorised changes",
                "owner_user_id": str((owner or self.team.contributor).id),
                "treatment": "accept",
                "review_date": str(today() + timedelta(days=200)),
            },
        )
        assert resp.status_code == 201, resp.text
        risk: dict[str, Any] = resp.json()
        if rated:
            self.rate(risk["id"], "inherent", 4)
            self.rate(risk["id"], "residual", 3)
        return risk

    def rate(self, risk_id: str, kind: str, likelihood: int) -> None:
        resp = self.team.contributor.post(
            f"{self.base}/risks/{risk_id}/ratings",
            json={
                "kind": kind,
                "likelihood": likelihood,
                "impact": 4,
                "rationale": "Rated in the quarterly risk workshop.",
            },
        )
        assert resp.status_code == 201, resp.text

    def control(self) -> dict[str, Any]:
        resp = self.team.owner.post(
            f"{self.base}/controls",
            json={
                "title": "Quarterly access review",
                "statement": "Owners recertify privileged access quarterly.",
                "objective": "Remove stale access",
                "type": "detective",
                "nature": "manual",
                "frequency": "quarterly",
                "owner_user_id": str(self.team.contributor.id),
            },
        )
        assert resp.status_code == 201, resp.text
        out: dict[str, Any] = resp.json()
        return out

    def evidence_version(self, **meta: Any) -> str:
        evidence = self.team.create(**meta)
        resp = self.team.upload(evidence["id"], b"case,result\nexport,pass\n", "retest.csv")
        assert resp.status_code == 201, resp.text
        return str(resp.json()["versions"][0]["id"])

    # --- remediation ---

    def action(
        self,
        *,
        risk_id: str | None = None,
        control_id: str | None = None,
        owner: Actor | None = None,
        due: date | None = None,
        actor: Actor | None = None,
    ) -> httpx.Response:
        body: dict[str, Any] = {
            "title": "Deprovision leavers within a day",
            "description": "Automate removal from the IdP export.",
            "owner_user_id": str((owner or self.team.contributor).id),
            "due_date": str(due or today() + timedelta(days=30)),
        }
        if risk_id:
            body["risk_id"] = risk_id
        if control_id:
            body["control_id"] = control_id
        return (actor or self.team.contributor).post(f"{self.base}/remediation", json=body)

    def new_action(self, **kwargs: Any) -> dict[str, Any]:
        if "risk_id" not in kwargs and "control_id" not in kwargs:
            kwargs["risk_id"] = self.risk(rated=False)["id"]
        resp = self.action(**kwargs)
        assert resp.status_code == 201, resp.text
        out: dict[str, Any] = resp.json()
        return out

    def move(self, action_id: str, status: str, actor: Actor | None = None) -> httpx.Response:
        return (actor or self.team.contributor).post(
            f"{self.base}/remediation/{action_id}/status", json={"status": status}
        )

    def validate(
        self,
        action_id: str,
        versions: list[str],
        actor: Actor | None = None,
        note: str = NOTE,
    ) -> httpx.Response:
        return (actor or self.team.assessor).post(
            f"{self.base}/remediation/{action_id}/validate",
            json={"evidence_version_ids": versions, "validation_note": note},
        )

    # --- acceptances ---

    def request(
        self,
        risk_id: str,
        *,
        approver: Actor | None = None,
        actor: Actor | None = None,
        expires_on: date | str | None = "default",
        **overrides: Any,
    ) -> httpx.Response:
        if expires_on == "default":
            expires_on = today() + timedelta(days=90)
        body: dict[str, Any] = {
            "rationale": RATIONALE,
            "expires_on": None if expires_on is None else str(expires_on),
            "approver_user_id": str((approver or self.owner2).id),
            **overrides,
        }
        body = {k: v for k, v in body.items() if v is not None}
        return (actor or self.team.contributor).post(
            f"{self.base}/risks/{risk_id}/acceptances", json=body
        )

    def new_request(self, risk_id: str, **kwargs: Any) -> dict[str, Any]:
        resp = self.request(risk_id, **kwargs)
        assert resp.status_code == 201, resp.text
        out: dict[str, Any] = resp.json()
        return out

    def decide(
        self,
        risk_id: str,
        acceptance_id: str,
        decision: str = "approve",
        actor: Actor | None = None,
    ) -> httpx.Response:
        return (actor or self.owner2).post(
            f"{self.base}/risks/{risk_id}/acceptances/{acceptance_id}/decision",
            json={"decision": decision, "note": "Reviewed in the risk committee."},
        )

    def acceptances(self, risk_id: str) -> list[dict[str, Any]]:
        resp = self.team.viewer.get(f"{self.base}/risks/{risk_id}/acceptances")
        assert resp.status_code == 200, resp.text
        out: list[dict[str, Any]] = resp.json()
        return out

    def risk_acceptance(self, risk_id: str) -> dict[str, Any]:
        out: dict[str, Any] = self.team.viewer.get(f"{self.base}/risks/{risk_id}").json()[
            "acceptance"
        ]
        return out


def make_governance(world: World, slug: str = "acme") -> Governance:
    team = make_team(world, slug)
    owner2 = world.actor(f"{slug}owner2")
    world.add_member(team.workspace, owner2.user, WorkspaceRole.OWNER)
    return Governance(team, owner2)
