"""The register end to end against Postgres (M2 exit tests).

SPEC AC #1: assets, risks and controls can be created and linked. AC #4: framework mapping is
indicative and never claims certification. Plus: cross-workspace links are 404 with no row
written, owners must be members, dependency self-edges and cycles are refused, archived
records cannot be newly linked, and material risk changes keep history with the actor.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from sqlalchemy import func, select, text

from app.models import (
    AssetDependency,
    AuditEvent,
    RiskAsset,
    RiskControl,
    RiskFieldHistory,
    WorkspaceRole,
)
from app.schemas import MAPPING_DISCLAIMER
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration


class Org:
    def __init__(self, world: World, slug: str = "acme") -> None:
        self.world = world
        self.owner: Actor = world.actor(f"{slug}-owner")
        self.workspace = world.workspace(slug, self.owner.user)
        self.base = f"/api/workspaces/{self.workspace.id}"

    def member(self, name: str, role: WorkspaceRole) -> Actor:
        actor = self.world.actor(name)
        self.world.add_member(self.workspace, actor.user, role)
        return actor

    def asset(
        self, name: str = "Payments API", actor: Actor | None = None, **extra: Any
    ) -> dict[str, Any]:
        body = {
            "kind": "application",
            "name": name,
            "owner_user_id": str(self.owner.user.id),
            "classification": "confidential",
            "criticality": 4,
            **extra,
        }
        resp = (actor or self.owner).post(f"{self.base}/assets", json=body)
        assert resp.status_code == 201, resp.text
        return dict(resp.json())

    def risk(self, title: str = "Card data exposed", **extra: Any) -> dict[str, Any]:
        body = {
            "title": title,
            "scenario": "An attacker reads other customers' orders through the API.",
            "threat": "External attacker with a valid account",
            "vulnerability": "Missing object-level authorization",
            "impact_description": "Disclosure of cardholder data",
            "owner_user_id": str(self.owner.user.id),
            "treatment": "mitigate",
            "review_date": "2027-03-31",
            **extra,
        }
        resp = self.owner.post(f"{self.base}/risks", json=body)
        assert resp.status_code == 201, resp.text
        return dict(resp.json())

    def control(
        self, title: str = "Object-level authorization checks", **extra: Any
    ) -> dict[str, Any]:
        body = {
            "title": title,
            "statement": "Every API handler checks the caller owns the requested object.",
            "objective": "Prevent cross-customer data access",
            "type": "preventive",
            "nature": "automated",
            "frequency": "continuous",
            "owner_user_id": str(self.owner.user.id),
            **extra,
        }
        resp = self.owner.post(f"{self.base}/controls", json=body)
        assert resp.status_code == 201, resp.text
        return dict(resp.json())

    def count(self, model: type) -> int:
        with self.world.database.session_factory() as db:
            return int(db.scalar(select(func.count()).select_from(model)) or 0)


@pytest.fixture
def org(world: World) -> Org:
    return Org(world)


def test_create_and_link_asset_risk_control(org: Org) -> None:
    asset, risk, control = org.asset(), org.risk(), org.control()
    assert (asset["ref"], risk["ref"], control["ref"]) == ("AST-001", "RSK-001", "CTL-001")
    assert risk["status"] == "draft" and risk["owner"]["is_member"] is True
    linked = org.owner.post(f"{org.base}/risks/{risk['id']}/assets", json={"asset_id": asset["id"]})
    assert linked.status_code == 201
    linked = org.owner.post(
        f"{org.base}/risks/{risk['id']}/controls",
        json={"control_id": control["id"], "note": "Primary mitigation"},
    )
    assert linked.status_code == 201
    detail = org.owner.get(f"{org.base}/risks/{risk['id']}").json()
    assert [a["ref"] for a in detail["assets"]] == ["AST-001"]
    assert [(c["ref"], c["note"]) for c in detail["controls"]] == [
        ("CTL-001", "Primary mitigation")
    ]
    assert [
        r["ref"] for r in org.owner.get(f"{org.base}/assets/{asset['id']}").json()["risks"]
    ] == ["RSK-001"]
    assert [
        r["ref"] for r in org.owner.get(f"{org.base}/controls/{control['id']}").json()["risks"]
    ] == ["RSK-001"]


def test_references_are_per_workspace_and_sequential(world: World) -> None:
    acme, globex = Org(world, "acme"), Org(world, "globex")
    assert [acme.asset(f"a{i}")["ref"] for i in range(3)] == ["AST-001", "AST-002", "AST-003"]
    assert globex.asset()["ref"] == "AST-001"


def test_cross_workspace_link_is_404_and_writes_nothing(world: World) -> None:
    acme, globex = Org(world, "acme"), Org(world, "globex")
    risk = acme.risk()
    foreign_asset, foreign_control = globex.asset(), globex.control()
    before = (acme.count(RiskAsset), acme.count(RiskControl))
    resp = acme.owner.post(
        f"{acme.base}/risks/{risk['id']}/assets", json={"asset_id": foreign_asset["id"]}
    )
    assert resp.status_code == 404
    resp = acme.owner.post(
        f"{acme.base}/risks/{risk['id']}/controls", json={"control_id": foreign_control["id"]}
    )
    assert resp.status_code == 404
    missing = acme.owner.post(
        f"{acme.base}/risks/{risk['id']}/assets", json={"asset_id": str(uuid.uuid4())}
    )
    assert missing.json() == resp.json() == {"detail": "Not found"}  # no existence oracle
    assert (acme.count(RiskAsset), acme.count(RiskControl)) == before
    # A foreign asset as a dependency target, and a foreign record read through our workspace.
    asset = acme.asset()
    dep = acme.owner.post(
        f"{acme.base}/assets/{asset['id']}/dependencies", json={"to_asset_id": foreign_asset["id"]}
    )
    assert dep.status_code == 404
    assert acme.owner.get(f"{acme.base}/assets/{foreign_asset['id']}").status_code == 404


def test_database_refuses_a_cross_workspace_link_even_if_the_service_is_bypassed(
    world: World,
) -> None:
    acme, globex = Org(world, "acme"), Org(world, "globex")
    risk, foreign = acme.risk(), globex.asset()
    with world.database.engine.begin() as conn, pytest.raises(Exception, match="fk_risk_assets"):
        conn.execute(
            text(
                "INSERT INTO risk_assets (id, workspace_id, risk_id, asset_id) "
                "VALUES (gen_random_uuid(), :w, :r, :a)"
            ),
            {"w": acme.workspace.id, "r": risk["id"], "a": foreign["id"]},
        )


def test_owner_must_be_a_member(world: World) -> None:
    acme, globex = Org(world, "acme"), Org(world, "globex")
    outsider = str(globex.owner.user.id)
    body = {
        "kind": "application",
        "name": "x",
        "owner_user_id": outsider,
        "classification": "internal",
        "criticality": 1,
    }
    resp = acme.owner.post(f"{acme.base}/assets", json=body)
    assert resp.status_code == 422
    assert resp.json()["detail"] == "The owner must be a member of this workspace."
    risk = acme.risk()
    resp = acme.owner.patch(f"{acme.base}/risks/{risk['id']}", json={"owner_user_id": outsider})
    assert resp.status_code == 422


def test_dependency_self_edges_duplicates_and_cycles_are_refused(org: Org) -> None:
    a, b, c = org.asset("A"), org.asset("B"), org.asset("C")

    def depend(x: dict[str, Any], y: dict[str, Any]) -> Any:
        return org.owner.post(
            f"{org.base}/assets/{x['id']}/dependencies", json={"to_asset_id": y["id"]}
        )

    assert depend(a, a).status_code == 422
    assert depend(a, b).status_code == 201
    assert depend(a, b).status_code == 422  # duplicate
    assert depend(b, c).status_code == 201
    cycle = depend(c, a)
    assert cycle.status_code == 422 and "cycle" in cycle.json()["detail"]
    assert org.count(AssetDependency) == 2
    detail = org.owner.get(f"{org.base}/assets/{b['id']}").json()
    assert [x["name"] for x in detail["depends_on"]] == ["C"]
    assert [x["name"] for x in detail["depended_on_by"]] == ["A"]
    assert (
        org.owner.delete(f"{org.base}/assets/{a['id']}/dependencies/{b['id']}").status_code == 204
    )
    assert depend(c, a).status_code == 201  # no longer a cycle


def test_archived_records_cannot_be_newly_linked(org: Org) -> None:
    asset, risk, control = org.asset(), org.risk(), org.control()
    assert org.owner.post(f"{org.base}/assets/{asset['id']}/archive").status_code == 200
    resp = org.owner.post(f"{org.base}/risks/{risk['id']}/assets", json={"asset_id": asset["id"]})
    assert resp.status_code == 409
    listed = org.owner.get(f"{org.base}/assets").json()
    assert listed["total"] == 0  # archived are hidden by default ...
    assert org.owner.get(f"{org.base}/assets?include_archived=true").json()["total"] == 1
    assert org.owner.post(f"{org.base}/assets/{asset['id']}/unarchive").status_code == 200
    resp = org.owner.post(f"{org.base}/risks/{risk['id']}/assets", json={"asset_id": asset["id"]})
    assert resp.status_code == 201
    # An archived risk cannot gain links either, and an archived control cannot be mapped.
    org.owner.post(f"{org.base}/risks/{risk['id']}/archive")
    resp = org.owner.post(
        f"{org.base}/risks/{risk['id']}/controls", json={"control_id": control["id"]}
    )
    assert resp.status_code == 409
    org.owner.post(f"{org.base}/controls/{control['id']}/archive")
    ref = org.owner.get(f"{org.base}/framework-refs?q=PR.AA-05").json()[0]
    resp = org.owner.post(
        f"{org.base}/controls/{control['id']}/mappings",
        json={"framework_ref_id": ref["id"], "rationale": "Access is checked on every call"},
    )
    assert resp.status_code == 409


def test_material_risk_changes_keep_history_with_actor(org: Org) -> None:
    risk = org.risk()
    second = org.member("dana", WorkspaceRole.CONTRIBUTOR)
    changes = {
        "status": "open",
        "treatment": "transfer",
        "review_date": "2027-09-30",
        "owner_user_id": str(second.user.id),
        "title": "Renamed",  # not a material field: no history row
    }
    resp = second.patch(f"{org.base}/risks/{risk['id']}", json=changes)
    assert resp.status_code == 200
    history = org.owner.get(f"{org.base}/risks/{risk['id']}/history").json()
    by_field = {h["field"]: h for h in history}
    assert set(by_field) == {"status", "treatment", "review_date", "owner_user_id"}
    assert by_field["status"]["before"] == "draft" and by_field["status"]["after"] == "open"
    assert by_field["owner_user_id"]["after"] == str(second.user.id)
    assert all(h["actor_user_id"] == str(second.user.id) for h in history)
    # A no-op change records nothing.
    second.patch(f"{org.base}/risks/{risk['id']}", json={"status": "open"})
    assert len(org.owner.get(f"{org.base}/risks/{risk['id']}/history").json()) == 4
    assert org.count(RiskFieldHistory) == 4


@pytest.mark.parametrize(
    "extra",
    [
        {"status": "accepted"},
        {"ref": "RSK-999"},
        {"workspace_id": str(uuid.uuid4())},
        {"archived_at": "2026-01-01T00:00:00Z"},
        {"effectiveness": "effective"},
    ],
    ids=lambda e: next(iter(e)),
)
def test_derived_and_privileged_risk_fields_cannot_be_set(org: Org, extra: dict[str, Any]) -> None:
    body = {
        "title": "t",
        "scenario": "s",
        "threat": "t",
        "vulnerability": "v",
        "impact_description": "i",
        "owner_user_id": str(org.owner.user.id),
        "treatment": "mitigate",
        "review_date": "2027-01-01",
        **extra,
    }
    assert org.owner.post(f"{org.base}/risks", json=body).status_code == 422
    risk = org.risk()
    assert org.owner.patch(f"{org.base}/risks/{risk['id']}", json=extra).status_code == 422


def test_mappings_are_indicative_with_rationale(org: Org) -> None:
    control = org.control()
    nist = org.owner.get(f"{org.base}/framework-refs?framework=NIST-CSF&q=PR.AA-05").json()
    iso = org.owner.get(f"{org.base}/framework-refs?framework=ISO27001&q=A.8.3").json()
    assert [r["ref_id"] for r in nist] == ["PR.AA-05"] and iso[0]["ref_id"] == "A.8.3"
    url = f"{org.base}/controls/{control['id']}/mappings"
    short = org.owner.post(url, json={"framework_ref_id": nist[0]["id"], "rationale": "too short"})
    assert short.status_code == 422
    for ref in (nist[0], iso[0]):
        resp = org.owner.post(
            url,
            json={"framework_ref_id": ref["id"], "rationale": "Checks ownership on every request"},
        )
        assert resp.status_code == 201
    dup = org.owner.post(
        url, json={"framework_ref_id": iso[0]["id"], "rationale": "Duplicate mapping"}
    )
    assert dup.status_code == 409
    missing = org.owner.post(
        url, json={"framework_ref_id": 999999, "rationale": "No such reference"}
    )
    assert missing.status_code == 404
    # Beyond the integer column: a 422, never a database error (found by Schemathesis).
    for huge in (2**31, 2**63):
        resp = org.owner.post(url, json={"framework_ref_id": huge, "rationale": "Out of range id"})
        assert resp.status_code == 422
    detail = org.owner.get(f"{org.base}/controls/{control['id']}").json()
    assert [m["framework_ref"]["ref_id"] for m in detail["mappings"]] == ["A.8.3", "PR.AA-05"]
    assert detail["mapping_disclaimer"] == MAPPING_DISCLAIMER
    assert "compliant" not in json.dumps(detail).lower()


def test_viewers_read_but_cannot_change(org: Org) -> None:
    viewer = org.member("erin", WorkspaceRole.VIEWER)
    risk = org.risk()
    assert viewer.get(f"{org.base}/risks/{risk['id']}").status_code == 200
    assert (
        viewer.patch(f"{org.base}/risks/{risk['id']}", json={"status": "open"}).status_code == 403
    )
    assert viewer.post(f"{org.base}/risks/{risk['id']}/archive").status_code == 403


def test_contributors_edit_the_register(org: Org) -> None:
    contributor = org.member("sam", WorkspaceRole.CONTRIBUTOR)
    asset = org.asset(actor=contributor)
    assert asset["ref"] == "AST-001"


def test_list_filters_search_sort_and_pagination(org: Org) -> None:
    for i, (kind, crit) in enumerate(
        [("application", 5), ("data_store", 2), ("application", 3), ("third_party", 1)]
    ):
        org.asset(f"Asset {i}", kind=kind, criticality=crit)
    page = org.owner.get(
        f"{org.base}/assets?kind=application&sort=criticality&direction=desc"
    ).json()
    assert [a["criticality"] for a in page["items"]] == [5, 3] and page["total"] == 2
    paged = org.owner.get(f"{org.base}/assets?limit=2&offset=2").json()
    assert paged["total"] == 4 and [a["ref"] for a in paged["items"]] == ["AST-003", "AST-004"]
    assert org.owner.get(f"{org.base}/assets?q=Asset%202").json()["total"] == 1
    assert org.owner.get(f"{org.base}/assets?q=%25").json()["total"] == 0  # wildcard escaped
    assert org.owner.get(f"{org.base}/assets?q=AST-004").json()["total"] == 1


def test_mutations_are_audited_without_free_text(org: Org) -> None:
    risk = org.risk(scenario="CANARY-SCENARIO-TEXT should never reach the audit trail")
    asset = org.asset()
    org.owner.post(f"{org.base}/risks/{risk['id']}/assets", json={"asset_id": asset["id"]})
    org.owner.patch(f"{org.base}/risks/{risk['id']}", json={"scenario": "CANARY-UPDATED-TEXT"})
    org.owner.post(f"{org.base}/risks/{risk['id']}/archive")
    with org.world.database.session_factory() as db:
        events = db.scalars(
            select(AuditEvent)
            .where(AuditEvent.resource_id == risk["id"])
            .order_by(AuditEvent.occurred_at)
        ).all()
    assert [e.action for e in events] == [
        "risk.create",
        "risk.asset_link",
        "risk.update",
        "risk.archive",
    ]
    assert events[2].details == {"ref": "RSK-001", "fields": ["scenario"]}
    assert "CANARY" not in json.dumps([e.details for e in events])
