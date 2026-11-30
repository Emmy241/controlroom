"""Negative-authorization matrix: every workspace-scoped route x every kind of caller.

Expected behaviour:
* anonymous                                  -> 401
* not a member (incl. owners of other workspaces) -> 404, indistinguishable from a missing ID
* member whose role lacks the route's permission -> 403
* member whose role grants it                  -> success (the guard does not over-deny)

Add every new workspace-scoped route to ROUTES. ``test_every_workspace_route_is_in_matrix`` fails
if one is missed. The matrix grows with every milestone.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.domain.matrix import DEFAULT_MATRIX_V1
from app.models import Permission, WorkspaceRole
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration

VULN = (
    Path(__file__).resolve().parents[3]
    / "contracts/finding-exchange/v1/fixtures/apishield-report-v1.0-vuln.json"
).read_bytes()


@dataclass(frozen=True)
class Route:
    method: str
    path: str  # placeholders: see PLACEHOLDERS; also filled inside string body values
    permission: Permission
    ok_status: int
    body: dict[str, Any] | None = None
    content: bytes | None = None  # a raw upload body instead of JSON


ROUTES = [
    Route("GET", "/api/workspaces/{t}", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/members", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/members",
        Permission.MEMBERS_MANAGE,
        201,
        {"email": "newcomer@test.controlroom.local", "role": "viewer"},
    ),
    Route(
        "PATCH",
        "/api/workspaces/{t}/members/{m}",
        Permission.MEMBERS_MANAGE,
        200,
        {"role": "contributor"},
    ),
    Route("POST", "/api/workspaces/{t}/members/{m}/delete-preview", Permission.MEMBERS_MANAGE, 200),
    # Authorised callers reach the confirm check with a forged token: 409 ("preview again")
    # proves the permission check passed, and nothing is removed.
    Route(
        "DELETE",
        "/api/workspaces/{t}/members/{m}",
        Permission.MEMBERS_MANAGE,
        409,
        {"confirm_token": "9999999999." + "0" * 64, "confirm": "target@test.controlroom.local"},
    ),
    Route("GET", "/api/workspaces/{t}/audit", Permission.AUDIT_READ, 200),
    # --- M9: workspace deletion (ADR-007). A forged token reaches the confirm check: 409. ---
    Route("POST", "/api/workspaces/{t}/delete-preview", Permission.DATA_DELETE, 200),
    Route(
        "DELETE",
        "/api/workspaces/{t}",
        Permission.DATA_DELETE,
        409,
        {"confirm_token": "9999999999." + "0" * 64, "confirm": "Target"},
    ),
    # --- M2: the register ---
    Route("GET", "/api/workspaces/{t}/assets", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/assets",
        Permission.RECORDS_EDIT,
        201,
        {
            "kind": "application",
            "name": "Matrix app",
            "owner_user_id": "{o}",
            "classification": "internal",
            "criticality": 3,
        },
    ),
    Route("GET", "/api/workspaces/{t}/assets/{a}", Permission.WORKSPACE_READ, 200),
    Route(
        "PATCH", "/api/workspaces/{t}/assets/{a}", Permission.RECORDS_EDIT, 200, {"criticality": 5}
    ),
    Route("POST", "/api/workspaces/{t}/assets/{a}/archive", Permission.RECORDS_EDIT, 200),
    Route("POST", "/api/workspaces/{t}/assets/{a}/unarchive", Permission.RECORDS_EDIT, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/assets/{a}/dependencies",
        Permission.RECORDS_EDIT,
        201,
        {"to_asset_id": "{a2}"},
    ),
    Route(
        "DELETE", "/api/workspaces/{t}/assets/{a}/dependencies/{a3}", Permission.RECORDS_EDIT, 204
    ),
    Route("GET", "/api/workspaces/{t}/risks", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/risks",
        Permission.RECORDS_EDIT,
        201,
        {
            "title": "Matrix risk",
            "scenario": "s",
            "threat": "t",
            "vulnerability": "v",
            "impact_description": "i",
            "owner_user_id": "{o}",
            "treatment": "mitigate",
            "review_date": "2027-06-30",
        },
    ),
    Route("GET", "/api/workspaces/{t}/risks/{r}", Permission.WORKSPACE_READ, 200),
    Route(
        "PATCH", "/api/workspaces/{t}/risks/{r}", Permission.RECORDS_EDIT, 200, {"status": "open"}
    ),
    Route("POST", "/api/workspaces/{t}/risks/{r}/archive", Permission.RECORDS_EDIT, 200),
    Route("POST", "/api/workspaces/{t}/risks/{r}/unarchive", Permission.RECORDS_EDIT, 200),
    Route("GET", "/api/workspaces/{t}/risks/{r}/history", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/risks/{r}/assets",
        Permission.RECORDS_EDIT,
        201,
        {"asset_id": "{a}"},
    ),
    Route("DELETE", "/api/workspaces/{t}/risks/{r}/assets/{a3}", Permission.RECORDS_EDIT, 204),
    Route(
        "POST",
        "/api/workspaces/{t}/risks/{r}/controls",
        Permission.RECORDS_EDIT,
        201,
        {"control_id": "{c}"},
    ),
    Route("DELETE", "/api/workspaces/{t}/risks/{r}/controls/{c3}", Permission.RECORDS_EDIT, 204),
    Route("GET", "/api/workspaces/{t}/controls", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/controls",
        Permission.RECORDS_EDIT,
        201,
        {
            "title": "Matrix control",
            "statement": "s",
            "objective": "o",
            "type": "preventive",
            "nature": "manual",
            "frequency": "monthly",
            "owner_user_id": "{o}",
        },
    ),
    Route("GET", "/api/workspaces/{t}/controls/{c}", Permission.WORKSPACE_READ, 200),
    Route(
        "PATCH",
        "/api/workspaces/{t}/controls/{c}",
        Permission.RECORDS_EDIT,
        200,
        {"status": "retired"},
    ),
    Route("POST", "/api/workspaces/{t}/controls/{c}/archive", Permission.RECORDS_EDIT, 200),
    Route("POST", "/api/workspaces/{t}/controls/{c}/unarchive", Permission.RECORDS_EDIT, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/controls/{c}/mappings",
        Permission.RECORDS_EDIT,
        201,
        {"framework_ref_id": "{fr}", "rationale": "Matrix mapping rationale"},
    ),
    Route("DELETE", "/api/workspaces/{t}/controls/{c}/mappings/{mp}", Permission.RECORDS_EDIT, 204),
    Route("GET", "/api/workspaces/{t}/framework-refs", Permission.WORKSPACE_READ, 200),
    # --- M3: risk matrix and ratings ---
    Route("GET", "/api/workspaces/{t}/matrix", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/matrix/versions", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/matrix/versions",
        Permission.GOVERNANCE_DECIDE,
        201,
        DEFAULT_MATRIX_V1,
    ),
    Route(
        "POST",
        "/api/workspaces/{t}/matrix/versions/{mv}/activate",
        Permission.GOVERNANCE_DECIDE,
        200,
    ),
    Route("GET", "/api/workspaces/{t}/risks/{r}/ratings", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/risks/{r}/ratings",
        Permission.RECORDS_EDIT,
        201,
        {
            "kind": "inherent",
            "likelihood": 3,
            "impact": 4,
            "rationale": "Matrix test rationale long enough",
        },
    ),
    # --- M4: evidence ---
    Route("GET", "/api/workspaces/{t}/evidence", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/evidence",
        Permission.RECORDS_EDIT,
        201,
        {
            "title": "Matrix evidence",
            "source": "Matrix export",
            "source_kind": "system_export",
            "owner_user_id": "{o}",
            "collected_at": "2026-01-01",
            "review_by": "2030-01-01",
            "confidentiality": "internal",
        },
    ),
    Route("GET", "/api/workspaces/{t}/evidence/{e}", Permission.WORKSPACE_READ, 200),
    Route(
        "PATCH",
        "/api/workspaces/{t}/evidence/{e}",
        Permission.RECORDS_EDIT,
        200,
        {"title": "Matrix evidence renamed"},
    ),
    Route(
        "POST",
        "/api/workspaces/{t}/evidence/{e}/versions?filename=matrix.txt",
        Permission.RECORDS_EDIT,
        201,
        content=b"matrix upload\n",
    ),
    Route(
        "POST",
        "/api/workspaces/{t}/evidence/{e}/versions/metadata-only",
        Permission.RECORDS_EDIT,
        201,
        {"note": "Matrix metadata-only note, long enough."},
    ),
    Route(
        "GET",
        "/api/workspaces/{t}/evidence/{e}/versions/{ev}/download",
        Permission.WORKSPACE_READ,
        200,
    ),
    # Restricted evidence: the file itself needs assessor or owner (PLAN §1.3).
    Route(
        "GET",
        "/api/workspaces/{t}/evidence/{er}/versions/{erv}/download",
        Permission.EVIDENCE_RESTRICTED_READ,
        200,
    ),
    Route(
        "POST",
        "/api/workspaces/{t}/evidence/{e}/versions/{ev}/verify",
        Permission.RECORDS_EDIT,
        200,
    ),
    Route("POST", "/api/workspaces/{t}/evidence/{e}/delete-preview", Permission.DATA_DELETE, 200),
    Route(
        "DELETE",
        "/api/workspaces/{t}/evidence/{e}",
        Permission.DATA_DELETE,
        409,
        {"confirm_token": "9999999999." + "0" * 64, "confirm": "EVD-001"},
    ),
    # --- M5: assessments, test records and conclusions ---
    Route("GET", "/api/workspaces/{t}/assessments", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/assessments",
        Permission.ASSURANCE_PERFORM,
        201,
        {
            "control_id": "{c}",
            "period_start": "2026-01-01",
            "period_end": "2026-03-31",
            "assessor_user_id": "{o}",
        },
    ),
    Route("GET", "/api/workspaces/{t}/assessments/{asm}", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/assessments/{asm}/tests",
        Permission.ASSURANCE_PERFORM,
        201,
        {
            "kind": "design",
            "procedure": "Walk through the control",
            "population_description": "All admin accounts",
            "sample_size": 1,
            "sampling_method": "Walkthrough",
            "expected_result": "Configured as designed",
            "observed_result": "Configured as designed",
            "result": "pass",
            "performed_at": "2026-04-01",
            "evidence_version_ids": ["{ev}"],
        },
    ),
    # The assessment's control is owned by a viewer, so concluding is never self-assessment.
    Route(
        "POST",
        "/api/workspaces/{t}/assessments/{asm}/conclude",
        Permission.ASSURANCE_PERFORM,
        200,
        {"design_conclusion": "not_tested", "operating_conclusion": "not_tested"},
    ),
    # --- M6: remediation and risk acceptance ---
    Route("GET", "/api/workspaces/{t}/remediation", Permission.WORKSPACE_READ, 200),
    Route(
        "POST",
        "/api/workspaces/{t}/remediation",
        Permission.RECORDS_EDIT,
        201,
        {
            "title": "Matrix action",
            "risk_id": "{r}",
            "owner_user_id": "{o}",
            "due_date": "2027-01-31",
        },
    ),
    Route("GET", "/api/workspaces/{t}/remediation/{rm}", Permission.WORKSPACE_READ, 200),
    Route(
        "PATCH",
        "/api/workspaces/{t}/remediation/{rm}",
        Permission.RECORDS_EDIT,
        200,
        {"title": "Matrix action renamed"},
    ),
    Route(
        "POST",
        "/api/workspaces/{t}/remediation/{rm}/status",
        Permission.RECORDS_EDIT,
        200,
        {"status": "in_progress"},
    ),
    # Owned by the viewer `target`, so no caller validates their own action.
    Route(
        "POST",
        "/api/workspaces/{t}/remediation/{rmv}/validate",
        Permission.ASSURANCE_PERFORM,
        200,
        {
            "evidence_version_ids": ["{ev}"],
            "validation_note": "Matrix validation note, long enough.",
        },
    ),
    Route("GET", "/api/workspaces/{t}/acceptances", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/risks/{ra}/acceptances", Permission.WORKSPACE_READ, 200),
    # Risk ra2 belongs to `target` and has no open request; the second owner is nominated.
    Route(
        "POST",
        "/api/workspaces/{t}/risks/{ra2}/acceptances",
        Permission.RECORDS_EDIT,
        201,
        {
            "rationale": "Matrix acceptance rationale, long enough.",
            "expires_on": "2027-03-31",
            "approver_user_id": "{ap}",
        },
    ),
    # The open request on ra nominates the owner caller (requested by the second owner).
    Route(
        "POST",
        "/api/workspaces/{t}/risks/{ra}/acceptances/{acc}/decision",
        Permission.GOVERNANCE_DECIDE,
        200,
        {"decision": "approve"},
    ),
    Route(
        "POST",
        "/api/workspaces/{t}/risks/{ra3}/acceptances/{acc3}/revoke",
        Permission.GOVERNANCE_DECIDE,
        200,
        {"note": "Matrix revocation note."},
    ),
    # --- M7: withdrawal, overview and reports ---
    # acc was requested by the second owner, so among these callers only an owner may take
    # it back (the requester-or-owner rule): contributors and assessors get 403 as well.
    Route(
        "POST",
        "/api/workspaces/{t}/risks/{ra}/acceptances/{acc}/withdraw",
        Permission.GOVERNANCE_DECIDE,
        200,
    ),
    Route("GET", "/api/workspaces/{t}/overview", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/reports/executive", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/reports/risk-register.csv", Permission.WORKSPACE_READ, 200),
    Route(
        "GET", "/api/workspaces/{t}/reports/evidence-freshness.csv", Permission.WORKSPACE_READ, 200
    ),
    # --- M8: finding import ---
    Route(
        "POST", "/api/workspaces/{t}/imports/preview", Permission.RECORDS_EDIT, 200, content=VULN
    ),
    # A forged token: authorised callers reach the confirm check (409); nothing is imported.
    Route(
        "POST",
        "/api/workspaces/{t}/imports?confirm_token=9999999999.forged",
        Permission.RECORDS_EDIT,
        409,
        content=VULN,
    ),
    Route("GET", "/api/workspaces/{t}/imports", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/findings", Permission.WORKSPACE_READ, 200),
    Route("GET", "/api/workspaces/{t}/findings/{fd}", Permission.WORKSPACE_READ, 200),
    Route(
        "PATCH",
        "/api/workspaces/{t}/findings/{fd}",
        Permission.RECORDS_EDIT,
        200,
        {"asset_id": "{a}"},
    ),
    Route(
        "POST",
        "/api/workspaces/{t}/findings/{fd}/risk",
        Permission.RECORDS_EDIT,
        201,
        {"owner_user_id": "{o}", "review_date": "2027-06-30"},
    ),
    Route(
        "POST",
        "/api/workspaces/{t}/findings/{fd}/remediation",
        Permission.RECORDS_EDIT,
        201,
        {"owner_user_id": "{o}", "due_date": "2027-06-30"},
    ),
]

# Placeholder -> OpenAPI path parameter (for the route-coverage guard).
PLACEHOLDERS = {
    "{t}": "{workspace_id}",
    "{m}": "{user_id}",
    "{a}": "{asset_id}",
    "{a3}": "{to_asset_id}",
    "{r}": "{risk_id}",
    "{c}": "{control_id}",
    "{c3}": "{control_id}",
    "{mp}": "{mapping_id}",
    "{mv}": "{version_id}",
    "{e}": "{evidence_id}",
    "{er}": "{evidence_id}",
    "{ev}": "{version_id}",
    "{erv}": "{version_id}",
    "{asm}": "{assessment_id}",
    "{rm}": "{action_id}",
    "{rmv}": "{action_id}",
    "{ra}": "{risk_id}",
    "{ra2}": "{risk_id}",
    "{ra3}": "{risk_id}",
    "{acc}": "{acceptance_id}",
    "{acc3}": "{acceptance_id}",
    "{fd}": "{finding_id}",
}
# DELETE /risks/{r}/assets/{a3} names its second parameter asset_id, not to_asset_id.
PARAM_OVERRIDES = {
    "/api/workspaces/{t}/risks/{r}/assets/{a3}": (
        "/api/workspaces/{workspace_id}/risks/{risk_id}/assets/{asset_id}"
    ),
}

SNAPSHOT_SUFFIXES = (
    "",
    "/members",
    "/assets?include_archived=true",
    "/risks?include_archived=true",
    "/controls?include_archived=true",
    "/matrix/versions",
    "/evidence",
    "/assessments",
    "/remediation",
    "/acceptances",
    "/findings",
    "/imports",
)
MEMBER_ROLES = [role.value for role in WorkspaceRole]
CALLERS = ["anonymous", "outsider", "other_workspace_owner", *MEMBER_ROLES]


@dataclass
class Scenario:
    members: dict[str, Actor]
    outsider: Actor
    other_owner: Actor
    workspace_id: str
    target_member_id: str
    world: World
    ids: dict[str, str]


@pytest.fixture
def scenario(world: World) -> Scenario:
    members = {role: world.actor(role) for role in MEMBER_ROLES}
    outsider, other_owner = world.actor("outsider"), world.actor("otherowner")
    world.user("newcomer")
    target = world.user("target")
    workspace = world.workspace("acme", members["owner"].user)
    for role in (WorkspaceRole.VIEWER, WorkspaceRole.CONTRIBUTOR, WorkspaceRole.ASSESSOR):
        world.add_member(workspace, members[role.value].user, role)
    world.add_member(workspace, target, WorkspaceRole.VIEWER)
    world.workspace("globex", other_owner.user)
    ids = _register_fixture(members["owner"], str(workspace.id))
    ids["asm"] = _assessment_fixture(members["owner"], str(workspace.id), str(target.id))
    approver = world.actor("approver")
    world.add_member(workspace, approver.user, WorkspaceRole.OWNER)
    ids.update(
        _governance_fixture(members["owner"], approver, str(workspace.id), str(target.id), ids)
    )
    ids["fd"] = _finding_fixture(members["owner"], str(workspace.id))
    return Scenario(members, outsider, other_owner, str(workspace.id), str(target.id), world, ids)


def _register_fixture(owner: Actor, workspace_id: str) -> dict[str, str]:
    """Assets a, a2, a3 (a depends on a3), risk r linked to a3 and c3, control c with a
    mapping mp, and a second catalog reference fr for adding a mapping."""
    base = f"/api/workspaces/{workspace_id}"
    owner_id = str(owner.user.id)

    def asset(name: str) -> str:
        body = {
            "kind": "application",
            "name": name,
            "owner_user_id": owner_id,
            "classification": "internal",
            "criticality": 2,
        }
        resp = owner.post(f"{base}/assets", json=body)
        assert resp.status_code == 201, resp.text
        return str(resp.json()["id"])

    def control(title: str) -> str:
        body = {
            "title": title,
            "statement": "s",
            "objective": "o",
            "type": "preventive",
            "nature": "manual",
            "frequency": "monthly",
            "owner_user_id": owner_id,
        }
        resp = owner.post(f"{base}/controls", json=body)
        assert resp.status_code == 201, resp.text
        return str(resp.json()["id"])

    a, a2, a3 = asset("A"), asset("A2"), asset("A3")
    c, c3 = control("C"), control("C3")
    assert (
        owner.post(f"{base}/assets/{a}/dependencies", json={"to_asset_id": a3}).status_code == 201
    )
    risk = owner.post(
        f"{base}/risks",
        json={
            "title": "R",
            "scenario": "s",
            "threat": "t",
            "vulnerability": "v",
            "impact_description": "i",
            "owner_user_id": owner_id,
            "treatment": "mitigate",
            "review_date": "2027-06-30",
        },
    )
    assert risk.status_code == 201, risk.text
    r = str(risk.json()["id"])
    assert owner.post(f"{base}/risks/{r}/assets", json={"asset_id": a3}).status_code == 201
    assert owner.post(f"{base}/risks/{r}/controls", json={"control_id": c3}).status_code == 201
    refs = owner.get(f"{base}/framework-refs?framework=NIST-CSF&q=PR.AA").json()
    first, second = refs[0]["id"], refs[1]["id"]
    mapped = owner.post(
        f"{base}/controls/{c}/mappings",
        json={"framework_ref_id": first, "rationale": "Fixture mapping rationale"},
    )
    assert mapped.status_code == 201, mapped.text
    mp = mapped.json()["mappings"][0]["id"]
    return {
        "o": owner_id,
        "a": a,
        "a2": a2,
        "a3": a3,
        "r": r,
        "c": c,
        "c3": c3,
        "mp": str(mp),
        "fr": str(second),
        "mv": str(owner.get(f"{base}/matrix").json()["id"]),
        **_evidence_fixture(owner, base, owner_id),
    }


def _evidence_fixture(owner: Actor, base: str, owner_id: str) -> dict[str, str]:
    """Evidence e (internal) and er (restricted), each with one stored file version."""
    ids: dict[str, str] = {}
    for key, label in (("e", "internal"), ("er", "restricted")):
        created = owner.post(
            f"{base}/evidence",
            json={
                "title": f"Fixture evidence {key}",
                "source": "Fixture export",
                "source_kind": "system_export",
                "owner_user_id": owner_id,
                "collected_at": "2026-01-01",
                "review_by": "2030-01-01",
                "confidentiality": label,
            },
        )
        assert created.status_code == 201, created.text
        evidence_id = created.json()["id"]
        uploaded = owner.client.post(
            f"{base}/evidence/{evidence_id}/versions",
            params={"filename": "fixture.txt"},
            content=b"fixture\n",
            headers={**owner.headers(), "Content-Type": "application/octet-stream"},
        )
        assert uploaded.status_code == 201, uploaded.text
        ids[key] = evidence_id
        ids[f"{key}v"] = uploaded.json()["versions"][0]["id"]
    return ids


def _assessment_fixture(owner: Actor, workspace_id: str, control_owner_id: str) -> str:
    """Assessment asm on a control owned by the viewer `target` (not by any caller)."""
    base = f"/api/workspaces/{workspace_id}"
    control = owner.post(
        f"{base}/controls",
        json={
            "title": "Assessed control",
            "statement": "s",
            "objective": "o",
            "type": "preventive",
            "nature": "manual",
            "frequency": "monthly",
            "owner_user_id": control_owner_id,
        },
    )
    assert control.status_code == 201, control.text
    created = owner.post(
        f"{base}/assessments",
        json={
            "control_id": control.json()["id"],
            "period_start": "2026-01-01",
            "period_end": "2026-03-31",
            "assessor_user_id": str(owner.user.id),
        },
    )
    assert created.status_code == 201, created.text
    return str(created.json()["id"])


def _governance_fixture(
    owner: Actor, approver: Actor, workspace_id: str, target_id: str, ids: dict[str, str]
) -> dict[str, str]:
    """Actions rm (open) and rmv (ready for validation, owned by `target`); rated risks ra,
    ra2 and ra3 owned by `target`; an open request acc on ra by the second owner nominating
    the owner caller; an approved acceptance acc3 on ra3."""
    base = f"/api/workspaces/{workspace_id}"

    def ok(resp: httpx.Response) -> dict[str, Any]:
        assert resp.status_code in (200, 201), resp.text
        body: dict[str, Any] = resp.json()
        return body

    def action(owner_id: str) -> str:
        return str(
            ok(
                owner.post(
                    f"{base}/remediation",
                    json={
                        "title": "Fixture action",
                        "risk_id": ids["r"],
                        "owner_user_id": owner_id,
                        "due_date": "2027-01-31",
                    },
                )
            )["id"]
        )

    def risk() -> str:
        rid = str(
            ok(
                owner.post(
                    f"{base}/risks",
                    json={
                        "title": "Accepted risk",
                        "scenario": "s",
                        "threat": "t",
                        "vulnerability": "v",
                        "impact_description": "i",
                        "owner_user_id": target_id,
                        "treatment": "accept",
                        "review_date": "2027-06-30",
                    },
                )
            )["id"]
        )
        for kind in ("inherent", "residual"):
            ok(
                owner.post(
                    f"{base}/risks/{rid}/ratings",
                    json={
                        "kind": kind,
                        "likelihood": 3,
                        "impact": 3,
                        "rationale": "Fixture rating rationale.",
                    },
                )
            )
        return rid

    def request(risk_id: str, by: Actor, nominee: Actor) -> str:
        return str(
            ok(
                by.post(
                    f"{base}/risks/{risk_id}/acceptances",
                    json={
                        "rationale": "Fixture acceptance rationale, long enough.",
                        "expires_on": "2027-03-31",
                        "approver_user_id": str(nominee.user.id),
                    },
                )
            )["id"]
        )

    rm, rmv = action(ids["o"]), action(target_id)
    ok(owner.post(f"{base}/remediation/{rmv}/status", json={"status": "ready_for_validation"}))
    ra, ra2, ra3 = risk(), risk(), risk()
    acc = request(ra, approver, owner)
    acc3 = request(ra3, owner, approver)
    ok(
        approver.post(
            f"{base}/risks/{ra3}/acceptances/{acc3}/decision", json={"decision": "approve"}
        )
    )
    return {
        "rm": rm,
        "rmv": rmv,
        "ra": ra,
        "ra2": ra2,
        "ra3": ra3,
        "acc": acc,
        "acc3": acc3,
        "ap": str(approver.user.id),
    }


def _finding_fixture(owner: Actor, workspace_id: str) -> str:
    """Imports the real APIShield vuln report and returns one finding's id."""
    base = f"/api/workspaces/{workspace_id}"
    headers = {**owner.headers(), "Content-Type": "application/json"}
    preview = owner.client.post(f"{base}/imports/preview", content=VULN, headers=headers)
    assert preview.status_code == 200, preview.text
    done = owner.client.post(
        f"{base}/imports",
        params={"confirm_token": preview.json()["confirm_token"]},
        content=VULN,
        headers=headers,
    )
    assert done.status_code == 201, done.text
    return str(owner.get(f"{base}/findings").json()["items"][0]["id"])


def _fill(value: Any, ids: dict[str, str]) -> Any:
    if isinstance(value, str) and value.startswith("{") and value.endswith("}"):
        key = value[1:-1]
        if key in ids:
            return int(ids[key]) if key == "fr" else ids[key]
    if isinstance(value, dict):
        return {k: _fill(v, ids) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, ids) for v in value]
    return value


def _call(
    s: Scenario, caller: str, route: Route, workspace_id: str | None = None
) -> httpx.Response:
    path = route.path.format(t=workspace_id or s.workspace_id, m=s.target_member_id, **s.ids)
    kwargs: dict[str, Any] = {"json": _fill(route.body, s.ids), "headers": {}}
    if route.content is not None:
        kwargs = {"content": route.content, "headers": {"Content-Type": "application/octet-stream"}}
    if caller == "anonymous":
        resp: httpx.Response = s.world.client().request(route.method, path, **kwargs)
        return resp
    actor = {"outsider": s.outsider, "other_workspace_owner": s.other_owner, **s.members}[caller]
    kwargs["headers"] = {**kwargs["headers"], **actor.headers()}
    resp = actor.client.request(route.method, path, **kwargs)
    return resp


def _expected(caller: str, route: Route) -> int:
    if caller == "anonymous":
        return 401
    if caller in ("outsider", "other_workspace_owner"):
        return 404
    return route.ok_status if WorkspaceRole(caller).can(route.permission) else 403


@pytest.mark.parametrize("caller", CALLERS)
@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_authorization_matrix(scenario: Scenario, route: Route, caller: str) -> None:
    resp = _call(scenario, caller, route)
    assert resp.status_code == _expected(caller, route), resp.text


@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_non_member_cannot_distinguish_existing_from_missing(
    scenario: Scenario, route: Route
) -> None:
    real = _call(scenario, "outsider", route)
    missing = _call(scenario, "outsider", route, workspace_id=str(uuid.uuid4()))
    assert real.status_code == missing.status_code == 404
    assert real.json() == missing.json()


@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_denied_requests_do_not_mutate(scenario: Scenario, route: Route) -> None:
    owner = scenario.members["owner"]
    base = f"/api/workspaces/{scenario.workspace_id}"
    snapshot = [owner.get(base + suffix).json() for suffix in SNAPSHOT_SUFFIXES]
    for caller in CALLERS:
        if _expected(caller, route) >= 400:
            _call(scenario, caller, route)
    assert [owner.get(base + suffix).json() for suffix in SNAPSHOT_SUFFIXES] == snapshot


def test_list_shows_only_member_workspaces(scenario: Scenario) -> None:
    assert scenario.outsider.get("/api/workspaces").json() == []
    other_view = {t["slug"] for t in scenario.other_owner.get("/api/workspaces").json()}
    assert other_view == {"globex"}
    viewer_view = scenario.members["viewer"].get("/api/workspaces").json()
    assert [(t["slug"], t["my_role"]) for t in viewer_view] == [("acme", "viewer")]


def test_removed_member_loses_access_immediately(scenario: Scenario) -> None:
    viewer = scenario.members["viewer"]
    path = f"/api/workspaces/{scenario.workspace_id}"
    assert viewer.get(path).status_code == 200
    resp = scenario.members["owner"].remove_member(f"{path}/members/{viewer.id}")
    assert resp.status_code == 204
    assert viewer.get(path).status_code == 404


def test_every_workspace_route_is_in_matrix(scenario: Scenario) -> None:
    def to_openapi(path: str) -> str:
        path = path.split("?", 1)[0]
        if path in PARAM_OVERRIDES:
            return PARAM_OVERRIDES[path]
        for placeholder, param in PLACEHOLDERS.items():
            path = path.replace(placeholder, param)
        return path

    covered = {(r.method, to_openapi(r.path)) for r in ROUTES}
    # The OpenAPI schema lists every mounted operation regardless of router nesting.
    actual = {
        (method.upper(), path)
        for path, operations in scenario.world.app.openapi()["paths"].items()
        if "{workspace_id}" in path
        for method in operations
    }
    assert actual, "no workspace-scoped routes discovered; route discovery is broken"
    assert actual == covered, (
        f"missing from matrix: {actual - covered}; stale in matrix: {covered - actual}"
    )


def test_every_route_requires_authentication(scenario: Scenario) -> None:
    """Outside the workspace matrix: only the probes and login may be called anonymously."""
    public = {
        ("GET", "/api/healthz"),
        ("GET", "/api/readyz"),
        ("POST", "/api/auth/login"),
    }
    anon = scenario.world.client()
    for path, operations in scenario.world.app.openapi()["paths"].items():
        for method in operations:
            if (method.upper(), path) in public:
                continue
            concrete = re.sub(r"\{[a-z_]+\}", lambda _: str(uuid.uuid4()), path)
            resp = anon.request(method.upper(), concrete, json={})
            assert resp.status_code == 401, f"{method.upper()} {path} -> {resp.status_code}"
