"""Risk matrix and rating history end to end (M3 exit tests).

SPEC AC #2: scoring is configurable and shows rationale; a numeric score is never presented
as probability. AC #3: inherent and residual are separate, and changes keep history and actor.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any

import pytest
from sqlalchemy import select, text

from app.domain.matrix import DEFAULT_MATRIX_V1, ORDINAL_NOTE
from app.models import AuditEvent, WorkspaceRole
from tests.integration.conftest import World
from tests.integration.test_register import Org

pytestmark = pytest.mark.integration

RATIONALE = "Attackers routinely probe order IDs on public APIs."


@pytest.fixture
def org(world: World) -> Org:
    return Org(world)


def rate(
    org: Org, risk: dict[str, Any], kind: str, likelihood: int, impact: int, **extra: Any
) -> Any:
    return org.owner.post(
        f"{org.base}/risks/{risk['id']}/ratings",
        json={
            "kind": kind,
            "likelihood": likelihood,
            "impact": impact,
            "rationale": RATIONALE,
            **extra,
        },
    )


def matrix_body(**changes: Any) -> dict[str, Any]:
    body = copy.deepcopy(DEFAULT_MATRIX_V1)
    body.update(changes)
    return body


def test_every_workspace_starts_on_the_default_matrix(org: Org) -> None:
    active = org.owner.get(f"{org.base}/matrix").json()
    assert active["version"] == 1 and active["is_active"] is True
    assert active["bands"] == ["Low", "Medium", "High", "Critical"]
    assert active["ordinal_note"] == ORDINAL_NOTE


def test_inherent_and_residual_are_separate_with_band_from_the_matrix(org: Org) -> None:
    risk = org.risk()
    resp = rate(org, risk, "inherent", 4, 4)
    assert resp.status_code == 201
    summary = resp.json()
    assert summary["inherent"]["band"] == "High" and summary["residual"] is None
    assert summary["inherent"]["likelihood_label"] == "Likely"
    assert summary["inherent"]["impact_label"] == "Major"
    rate(org, risk, "residual", 2, 4)
    detail = org.owner.get(f"{org.base}/risks/{risk['id']}").json()
    ratings = detail["ratings"]
    assert (ratings["inherent"]["band"], ratings["residual"]["band"]) == ("High", "Medium")
    assert ratings["ordinal_note"] == ORDINAL_NOTE
    listed = org.owner.get(f"{org.base}/risks").json()["items"][0]
    assert (listed["inherent_band"], listed["residual_band"]) == ("High", "Medium")


def test_the_client_cannot_supply_the_band_or_a_score(org: Org) -> None:
    risk = org.risk()
    for extra in ({"band": "Low"}, {"score": 1}, {"matrix_version_id": "x"}):
        assert rate(org, risk, "inherent", 5, 5, **extra).status_code == 422


@pytest.mark.parametrize("rationale", ["", "too short", " " * 30, "x" * 19])
def test_a_rating_without_a_real_rationale_is_refused(org: Org, rationale: str) -> None:
    risk = org.risk()
    resp = org.owner.post(
        f"{org.base}/risks/{risk['id']}/ratings",
        json={"kind": "inherent", "likelihood": 3, "impact": 3, "rationale": rationale},
    )
    assert resp.status_code == 422


@pytest.mark.parametrize("levels", [(0, 3), (6, 3), (3, 0), (3, 6)])
def test_levels_outside_the_scale_are_refused(org: Org, levels: tuple[int, int]) -> None:
    assert rate(org, org.risk(), "inherent", *levels).status_code == 422


def test_every_rating_keeps_actor_time_and_matrix_version(org: Org) -> None:
    risk = org.risk()
    assessor = org.member("dana", WorkspaceRole.CONTRIBUTOR)
    rate(org, risk, "inherent", 3, 3)
    assessor.post(
        f"{org.base}/risks/{risk['id']}/ratings",
        json={"kind": "inherent", "likelihood": 4, "impact": 3, "rationale": RATIONALE},
    )
    timeline = org.owner.get(f"{org.base}/risks/{risk['id']}/ratings").json()
    assert [(r["likelihood"], r["impact"]) for r in timeline] == [(4, 3), (3, 3)]  # newest first
    assert timeline[0]["actor_user_id"] == str(assessor.user.id)
    assert timeline[1]["actor_user_id"] == str(org.owner.user.id)
    assert all(r["matrix_version"] == 1 and r["created_at"] for r in timeline)


def test_activating_v2_keeps_v1_ratings_intact_and_labelled(org: Org) -> None:
    risk = org.risk()
    rate(org, risk, "inherent", 4, 3)
    cells = copy.deepcopy(DEFAULT_MATRIX_V1["cells"])
    cells[3][2] = "Critical"
    cells[3][3] = "Critical"
    cells[4][2] = "Critical"
    created = org.owner.post(f"{org.base}/matrix/versions", json=matrix_body(cells=cells))
    assert created.status_code == 201 and created.json()["version"] == 2
    assert org.owner.get(f"{org.base}/matrix").json()["version"] == 2
    detail = org.owner.get(f"{org.base}/risks/{risk['id']}").json()["ratings"]
    assert detail["inherent"]["band"] == "High"  # unchanged: rated on v1
    assert detail["inherent"]["matrix_version"] == 1
    assert detail["inherent"]["on_active_matrix"] is False
    assert detail["active_matrix_version"] == 2
    rate(org, risk, "inherent", 4, 3)  # re-rate on v2
    detail = org.owner.get(f"{org.base}/risks/{risk['id']}").json()["ratings"]
    assert detail["inherent"]["band"] == "Critical" and detail["inherent"]["on_active_matrix"]
    versions = org.owner.get(f"{org.base}/matrix/versions").json()
    assert [(v["version"], v["is_active"]) for v in versions] == [(2, True), (1, False)]
    # Rolling back to v1 is an activation, not an edit.
    v1 = versions[1]["id"]
    assert org.owner.post(f"{org.base}/matrix/versions/{v1}/activate").status_code == 200
    assert org.owner.get(f"{org.base}/matrix").json()["version"] == 1


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"cells": [r[:4] for r in DEFAULT_MATRIX_V1["cells"]]}, "5 x 5"),
        ({"likelihood_levels": DEFAULT_MATRIX_V1["likelihood_levels"][:3]}, "exactly 5"),
        ({"bands": ["Low", "Low", "High", "Critical"]}, "unique"),
    ],
)
def test_invalid_matrices_are_refused_with_a_reason(
    org: Org, changes: dict[str, Any], reason: str
) -> None:
    resp = org.owner.post(f"{org.base}/matrix/versions", json=matrix_body(**changes))
    assert resp.status_code == 422 and reason in resp.json()["detail"]
    assert org.owner.get(f"{org.base}/matrix").json()["version"] == 1


def test_a_non_monotonic_matrix_is_refused(org: Org) -> None:
    cells = copy.deepcopy(DEFAULT_MATRIX_V1["cells"])
    cells[4][4] = "Low"
    resp = org.owner.post(f"{org.base}/matrix/versions", json=matrix_body(cells=cells))
    assert resp.status_code == 422 and "cannot decrease" in resp.json()["detail"]
    labels = copy.deepcopy(DEFAULT_MATRIX_V1["impact_levels"])
    labels[1]["label"] = labels[0]["label"]
    resp = org.owner.post(f"{org.base}/matrix/versions", json=matrix_body(impact_levels=labels))
    assert resp.status_code == 422 and "unique" in resp.json()["detail"]


def test_only_owners_change_the_matrix(org: Org) -> None:
    for role in (WorkspaceRole.CONTRIBUTOR, WorkspaceRole.ASSESSOR):
        member = org.member(f"m-{role.value}", role)
        assert member.post(f"{org.base}/matrix/versions", json=matrix_body()).status_code == 403


def test_viewers_cannot_rate(org: Org) -> None:
    viewer = org.member("erin", WorkspaceRole.VIEWER)
    risk = org.risk()
    resp = viewer.post(
        f"{org.base}/risks/{risk['id']}/ratings",
        json={"kind": "inherent", "likelihood": 3, "impact": 3, "rationale": RATIONALE},
    )
    assert resp.status_code == 403


def test_reduction_is_unsupported_without_controls_or_with_untested_ones(org: Org) -> None:
    risk = org.risk()
    rate(org, risk, "inherent", 5, 5)
    rate(org, risk, "residual", 1, 1)
    reduction = org.owner.get(f"{org.base}/risks/{risk['id']}").json()["ratings"]["reduction"]
    assert reduction["state"] == "unsupported"
    control = org.control()
    org.owner.post(f"{org.base}/risks/{risk['id']}/controls", json={"control_id": control["id"]})
    reduction = org.owner.get(f"{org.base}/risks/{risk['id']}").json()["ratings"]["reduction"]
    # A control that was never assessed is not tested, and never supports a reduction (M5).
    assert reduction["state"] == "unsupported"
    assert "no current tested effectiveness" in reduction["reason"]


def test_archived_risks_cannot_be_rated(org: Org) -> None:
    risk = org.risk()
    org.owner.post(f"{org.base}/risks/{risk['id']}/archive")
    assert rate(org, risk, "inherent", 3, 3).status_code == 409


def test_ratings_are_append_only_even_bypassing_the_api(org: Org, world: World) -> None:
    risk = org.risk()
    rate(org, risk, "inherent", 3, 3)
    with world.database.engine.begin() as conn, pytest.raises(Exception, match="append-only"):
        conn.execute(text("UPDATE risk_ratings SET band = 'Low'"))
    with world.database.engine.begin() as conn, pytest.raises(Exception, match="append-only"):
        conn.execute(text("UPDATE matrix_versions SET bands = '[]'"))


def test_rating_audit_has_levels_and_band_but_never_the_rationale(org: Org) -> None:
    risk = org.risk()
    org.owner.post(
        f"{org.base}/risks/{risk['id']}/ratings",
        json={
            "kind": "inherent",
            "likelihood": 2,
            "impact": 5,
            "rationale": "CANARY-RATIONALE-TEXT must stay out of the audit trail",
        },
    )
    with org.world.database.session_factory() as db:
        event = db.scalars(
            select(AuditEvent).where(
                AuditEvent.resource_id == risk["id"], AuditEvent.action == "risk.rating_add"
            )
        ).one()
    assert event.details == {
        "ref": "RSK-001",
        "kind": "inherent",
        "likelihood": 2,
        "impact": 5,
        "band": "High",
        "matrix_version": 1,
    }


def test_no_multiplied_score_anywhere(org: Org, world: World) -> None:
    """ADR-006: no `score` in any schema, and no response field holds likelihood x impact."""
    schema = json.dumps(world.app.openapi())
    assert not re.search(r'"(score|risk_score|rating_score)"', schema)
    risk = org.risk()
    rate(org, risk, "inherent", 4, 5)  # 4 x 5 = 20
    rate(org, risk, "residual", 3, 3)  # 3 x 3 = 9
    payloads = [
        org.owner.get(f"{org.base}/risks/{risk['id']}").json(),
        org.owner.get(f"{org.base}/risks/{risk['id']}/ratings").json(),
        org.owner.get(f"{org.base}/risks").json(),
    ]

    def numbers(value: Any) -> list[int]:
        if isinstance(value, bool):
            return []
        if isinstance(value, int):
            return [value]
        if isinstance(value, dict):
            return [n for v in value.values() for n in numbers(v)]
        if isinstance(value, list):
            return [n for v in value for n in numbers(v)]
        return []

    found = {n for p in payloads for n in numbers(p)}
    assert 20 not in found and 9 not in found
