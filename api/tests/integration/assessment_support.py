"""Shared set-up for the assessment tests (M5): a team, a control owned by the contributor
(so assessors and owners may conclude it), evidence with a stored file, and helpers that
record tests and conclude."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import httpx

from tests.integration.conftest import Actor, World
from tests.integration.evidence_support import Team, make_team, today

RATIONALE = "Walkthrough and sample results support this conclusion."


@dataclass
class Assurance:
    team: Team

    @property
    def base(self) -> str:
        return f"/api/workspaces/{self.team.workspace_id}"

    def control(self, owner: Actor | None = None, **overrides: Any) -> dict[str, Any]:
        body = {
            "title": "Quarterly access review",
            "statement": "System owners recertify privileged access every quarter.",
            "objective": "Remove access that is no longer needed",
            "type": "detective",
            "nature": "manual",
            "frequency": "quarterly",
            "owner_user_id": str((owner or self.team.contributor).id),
            **overrides,
        }
        resp = self.team.owner.post(f"{self.base}/controls", json=body)
        assert resp.status_code == 201, resp.text
        out: dict[str, Any] = resp.json()
        return out

    def evidence_version(
        self, *, content: bytes = b"user,decision\nann,keep\n", **meta: Any
    ) -> str:
        """Evidence with one stored CSV version; returns the version id."""
        evidence = self.team.create(**meta)
        resp = self.team.upload(evidence["id"], content, "review.csv")
        assert resp.status_code == 201, resp.text
        return str(resp.json()["versions"][0]["id"])

    def assessment(
        self,
        control_id: str,
        *,
        actor: Actor | None = None,
        start_days: int = -90,
        end_days: int = -1,
        assessor: Actor | None = None,
    ) -> httpx.Response:
        return (actor or self.team.assessor).post(
            f"{self.base}/assessments",
            json={
                "control_id": control_id,
                "period_start": str(today() + timedelta(days=start_days)),
                "period_end": str(today() + timedelta(days=end_days)),
                "assessor_user_id": str((assessor or self.team.assessor).id),
            },
        )

    def new_assessment(self, control_id: str | None = None, **kwargs: Any) -> dict[str, Any]:
        cid = control_id or self.control()["id"]
        resp = self.assessment(cid, **kwargs)
        assert resp.status_code == 201, resp.text
        out: dict[str, Any] = resp.json()
        return out

    def test_body(
        self, kind: str = "design", result: str = "pass", **overrides: Any
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "kind": kind,
            "procedure": "Inspect the review records and re-perform two decisions.",
            "population_description": "All privileged accounts on payment systems",
            "population_size": 40,
            "sample_size": 1 if kind == "design" else 25,
            "sampling_method": "Walkthrough" if kind == "design" else "Random",
            "expected_result": "Every account has a recorded decision",
            "observed_result": "Every sampled account had a recorded decision",
            "exceptions_count": 0,
            "exceptions_detail": "",
            "exception_rationale": "",
            "result": result,
            "performed_at": str(today()),
            "evidence_version_ids": [],
        }
        if result == "pass_with_exceptions":
            body["exceptions_count"] = 1
            body["exceptions_detail"] = "One leaver was removed two days late."
        body.update(overrides)
        return body

    def add_test(
        self, assessment_id: str, actor: Actor | None = None, **body: Any
    ) -> httpx.Response:
        return (actor or self.team.assessor).post(
            f"{self.base}/assessments/{assessment_id}/tests", json=self.test_body(**body)
        )

    def conclude(
        self,
        assessment_id: str,
        design: str,
        operating: str,
        actor: Actor | None = None,
        **extra: Any,
    ) -> httpx.Response:
        body = {
            "design_conclusion": design,
            "design_rationale": RATIONALE if design != "not_tested" else None,
            "operating_conclusion": operating,
            "operating_rationale": RATIONALE if operating != "not_tested" else None,
            **extra,
        }
        return (actor or self.team.assessor).post(
            f"{self.base}/assessments/{assessment_id}/conclude", json=body
        )

    def effective_assessment(
        self, control_id: str | None = None, **kwargs: Any
    ) -> tuple[dict[str, Any], str]:
        """An assessment concluded effective/effective on one stored file version."""
        version = self.evidence_version()
        a = self.new_assessment(control_id, **kwargs)
        assert self.add_test(a["id"], evidence_version_ids=[version]).status_code == 201
        assert (
            self.add_test(a["id"], kind="operating", evidence_version_ids=[version]).status_code
            == 201
        )
        resp = self.conclude(a["id"], "effective", "effective")
        assert resp.status_code == 200, resp.text
        out: dict[str, Any] = resp.json()
        return out, version

    def effectiveness(self, control_id: str) -> dict[str, Any]:
        resp = self.team.viewer.get(f"{self.base}/controls/{control_id}")
        assert resp.status_code == 200, resp.text
        out: dict[str, Any] = resp.json()["effectiveness"]
        return out


def make_assurance(world: World, slug: str = "acme") -> Assurance:
    return Assurance(make_team(world, slug))
