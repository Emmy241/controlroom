"""Finding import (M8, PLAN §5): preview then confirm, honest re-import, the never-rules, and
safe handling of untrusted files. Fixtures are real APIShield, AgentGuard and CloudScope
output (contracts/finding-exchange/v1/fixtures)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select, text

from app.db import Database
from app.models import AuditEvent, WorkspaceRole
from tests.integration.conftest import Actor, World
from tests.integration.evidence_support import Team, make_team, today

pytestmark = pytest.mark.integration

FIXTURES = (
    Path(__file__).resolve().parents[3] / "contracts" / "finding-exchange" / "v1" / "fixtures"
)
VULN = (FIXTURES / "apishield-report-v1.0-vuln.json").read_bytes()
FIXED = (FIXTURES / "apishield-report-v1.0-fixed.json").read_bytes()
JSON = {"Content-Type": "application/json"}
TABLES = (
    "external_findings",
    "finding_imports",
    "evidence",
    "evidence_versions",
    "risks",
    "risk_ratings",
    "remediation_actions",
    "audit_events",
)


@pytest.fixture
def team(world: World) -> Team:
    return make_team(world)


def _base(team: Team) -> str:
    return f"/api/workspaces/{team.workspace_id}"


def preview(team: Team, raw: bytes, actor: Actor | None = None) -> httpx.Response:
    who = actor or team.contributor
    resp: httpx.Response = who.client.post(
        f"{_base(team)}/imports/preview", content=raw, headers={**who.headers(), **JSON}
    )
    return resp


def commit(
    team: Team, raw: bytes, token: str, actor: Actor | None = None, attach: bool = False
) -> httpx.Response:
    who = actor or team.contributor
    resp: httpx.Response = who.client.post(
        f"{_base(team)}/imports",
        params={"confirm_token": token, "attach_evidence": str(attach).lower()},
        content=raw,
        headers={**who.headers(), **JSON},
    )
    return resp


def do_import(team: Team, raw: bytes, attach: bool = False) -> dict[str, Any]:
    p = preview(team, raw)
    assert p.status_code == 200, p.text
    c = commit(team, raw, p.json()["confirm_token"], attach=attach)
    assert c.status_code == 201, c.text
    out: dict[str, Any] = c.json()
    return out


def findings(team: Team, **params: str) -> list[dict[str, Any]]:
    query = "&".join(f"{k}={v}" for k, v in params.items())
    resp = team.viewer.get(f"{_base(team)}/findings?limit=200&{query}")
    assert resp.status_code == 200, resp.text
    out: list[dict[str, Any]] = resp.json()["items"]
    return out


COUNT_SQL = {t: f"SELECT count(*) FROM {t}" for t in TABLES}  # noqa: S608 - fixed table names


def counts(database: Database) -> dict[str, int]:
    with database.engine.connect() as conn:
        return {t: int(conn.execute(text(sql)).scalar() or 0) for t, sql in COUNT_SQL.items()}


def test_the_preview_writes_nothing(team: Team, database: Database) -> None:
    before = counts(database)
    resp = preview(team, VULN)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["tool"] == "apishield" and body["input_format"] == "apishield-report-1.0"
    assert body["counts"]["new"] == 3 and body["is_demo"] is True
    assert body["file_sha256"] == hashlib.sha256(VULN).hexdigest()
    assert {s["severity"] for s in body["samples"]["new"]} == {"high"}
    assert counts(database) == before


def test_import_creates_findings_and_reimport_is_unchanged(team: Team) -> None:
    record = do_import(team, VULN)
    assert record["ref"].startswith("IMP-") and record["counts"]["new"] == 3
    rows = findings(team)
    assert {f["rule_id"] for f in rows} == {"APS-BOLA-001", "APS-ROLE-001", "APS-DATA-001"}
    assert all(f["status_in_source"] == "open" and f["ref"].startswith("FND-") for f in rows)
    again = preview(team, VULN).json()
    assert again["counts"]["unchanged"] == 3 and again["counts"]["new"] == 0


def test_vuln_then_fixed_resolves_bola_and_absent_stays_not_retested(team: Team) -> None:
    do_import(team, VULN)
    fixed = json.loads(FIXED)
    # Drop the role check's re-test: that finding is absent from this file.
    fixed["results"] = [r for r in fixed["results"] if r["check_id"] != "APS-ROLE-001"]
    raw = json.dumps(fixed).encode()
    p = preview(team, raw).json()
    assert p["counts"]["resolved"] == 2 and p["counts"]["not_retested"] == 1
    assert commit(team, raw, p["confirm_token"]).status_code == 201
    by_rule = {f["rule_id"]: f["status_in_source"] for f in findings(team)}
    assert by_rule == {
        "APS-BOLA-001": "resolved",
        "APS-DATA-001": "resolved",
        "APS-ROLE-001": "not_retested",  # never assumed fixed
    }
    # Re-opened when the vulnerable run is imported again.
    do_import(team, VULN)
    assert {f["status_in_source"] for f in findings(team)} == {"open"}


@pytest.mark.parametrize(
    "name",
    [
        "apishield-report-v1.0-vuln.json",
        "apishield-report-v1.0-fixed.json",
        "agentguard-export-v1.json",
        "cloudscope-export-v1.json",
        "hostile/urls-and-markup-in-text.json",
    ],
)
def test_every_valid_fixture_imports(team: Team, name: str) -> None:
    raw = (FIXTURES / name).read_bytes()
    record = do_import(team, raw)
    assert sum(record["counts"].values()) >= 1
    listed = {i["id"] for i in team.viewer.get(f"{_base(team)}/imports").json()}
    assert record["id"] in listed


def test_cloudscope_export_creates_its_open_findings(team: Team) -> None:
    do_import(team, (FIXTURES / "cloudscope-export-v1.json").read_bytes())
    rows = findings(team, tool="cloudscope")
    assert {f["rule_id"] for f in rows} == {"CS-IAM-001", "CS-IAM-002"}
    assert {f["asset_type"] for f in rows} == {"iam_principal"}


def test_agentguard_lab_with_nothing_open_creates_nothing(team: Team) -> None:
    record = do_import(team, (FIXTURES / "agentguard-export-v1.json").read_bytes())
    assert record["counts"]["new"] == 0 and record["counts"]["ignored"] == 15
    assert findings(team, tool="agentguard") == []


@pytest.mark.parametrize(
    "path", sorted((FIXTURES / "invalid").glob("*.json")), ids=lambda p: p.name
)
def test_every_invalid_fixture_is_422_with_a_safe_message(
    team: Team, path: Path, database: Database
) -> None:
    before = counts(database)
    resp = preview(team, path.read_bytes())
    assert resp.status_code == 422, resp.text
    detail = json.dumps(resp.json())
    for leaked in ("onerror", "smuggled", "exploit_payload", "<img"):
        assert leaked not in detail
    assert counts(database) == before


def test_oversize_is_413_with_or_without_a_length(team: Team) -> None:
    big = b" " * (2 * 1024 * 1024 + 1)
    assert preview(team, big).status_code == 413

    def chunks() -> Any:
        for _ in range(3):
            yield b" " * (1024 * 1024)

    who = team.contributor
    resp = who.client.post(
        f"{_base(team)}/imports/preview", content=chunks(), headers={**who.headers(), **JSON}
    )
    assert resp.status_code == 413


def test_the_token_binds_the_file_the_user_and_the_state(team: Team) -> None:
    p = preview(team, VULN).json()
    other = json.loads(VULN)
    other["findings"] = other["findings"][:1]
    assert commit(team, json.dumps(other).encode(), p["confirm_token"]).status_code == 409
    assert commit(team, VULN, p["confirm_token"], actor=team.owner).status_code == 409
    assert commit(team, VULN, "9999999999." + "0" * 64).status_code == 409
    # The state changes in between: the old token is refused, a new preview is needed.
    stale = preview(team, VULN).json()["confirm_token"]
    do_import(team, VULN)
    assert commit(team, VULN, stale).status_code == 409
    assert len(findings(team)) == 3  # imported once


def _seed_risk_with_finding(team: Team) -> tuple[dict[str, Any], dict[str, Any]]:
    base = _base(team)
    do_import(team, VULN)
    bola = next(f for f in findings(team) if f["rule_id"] == "APS-BOLA-001")
    resp = team.contributor.post(
        f"{base}/findings/{bola['id']}/risk",
        json={"owner_user_id": str(team.contributor.id), "review_date": str(today())},
    )
    assert resp.status_code == 201, resp.text
    return bola, resp.json()


def test_create_risk_from_finding_is_draft_and_unrated(team: Team) -> None:
    bola, risk = _seed_risk_with_finding(team)
    assert risk["status"] == "draft"
    assert risk["ratings"]["inherent"] is None and risk["ratings"]["residual"] is None
    assert risk["title"] == bola["title"]
    assert [f["ref"] for f in risk["findings"]] == [bola["ref"]]
    detail = team.viewer.get(f"{_base(team)}/findings/{bola['id']}").json()
    assert detail["risk"]["id"] == risk["id"]
    assert "not a business risk rating" in detail["severity_note"]


def test_import_never_rates_risk(team: Team, database: Database) -> None:
    _, risk = _seed_risk_with_finding(team)
    rated = team.contributor.post(
        f"{_base(team)}/risks/{risk['id']}/ratings",
        json={"kind": "residual", "likelihood": 2, "impact": 3, "rationale": "x" * 25},
    )
    assert rated.status_code == 201
    with database.engine.connect() as conn:
        before = conn.execute(text("SELECT id, band FROM risk_ratings ORDER BY id")).all()
        status_before = conn.execute(text("SELECT status FROM risks")).all()
    do_import(team, FIXED)
    do_import(team, VULN)
    with database.engine.connect() as conn:
        assert conn.execute(text("SELECT id, band FROM risk_ratings ORDER BY id")).all() == before
        assert conn.execute(text("SELECT status FROM risks")).all() == status_before


def test_import_never_closes_remediation(team: Team) -> None:
    bola, _ = _seed_risk_with_finding(team)
    resp = team.contributor.post(
        f"{_base(team)}/findings/{bola['id']}/remediation",
        json={"owner_user_id": str(team.contributor.id), "due_date": str(today())},
    )
    assert resp.status_code == 201, resp.text
    action = resp.json()
    assert action["finding"]["id"] == bola["id"] and action["status"] == "open"
    do_import(team, FIXED)  # the tool now says it is resolved
    after = team.viewer.get(f"{_base(team)}/remediation/{action['id']}").json()
    assert after["status"] == "open" and after["validated_by"] is None
    assert (
        next(f for f in findings(team) if f["id"] == bola["id"])["status_in_source"] == "resolved"
    )


def test_link_to_asset_and_risk_in_this_workspace_only(team: Team, world: World) -> None:
    do_import(team, VULN)
    f = findings(team)[0]
    asset = team.owner.post(
        f"{_base(team)}/assets",
        json={
            "kind": "application",
            "name": "Orders API",
            "owner_user_id": str(team.owner.id),
            "classification": "internal",
            "criticality": 4,
        },
    ).json()
    linked = team.contributor.patch(
        f"{_base(team)}/findings/{f['id']}", json={"asset_id": asset["id"]}
    )
    assert linked.status_code == 200 and linked.json()["asset"]["id"] == asset["id"]
    on_asset = team.viewer.get(f"{_base(team)}/assets/{asset['id']}").json()["findings"]
    assert [x["id"] for x in on_asset] == [f["id"]]
    other = make_team(world, "globex")
    foreign = other.owner.post(
        f"/api/workspaces/{other.workspace_id}/assets",
        json={
            "kind": "application",
            "name": "Other",
            "owner_user_id": str(other.owner.id),
            "classification": "internal",
            "criticality": 1,
        },
    ).json()
    resp = team.contributor.patch(
        f"{_base(team)}/findings/{f['id']}", json={"asset_id": foreign["id"]}
    )
    assert resp.status_code == 404
    unlinked = team.contributor.patch(f"{_base(team)}/findings/{f['id']}", json={"asset_id": None})
    assert unlinked.json()["asset"] is None
    assert (
        team.owner.get(f"/api/workspaces/{other.workspace_id}/findings/{f['id']}").status_code
        == 404
    )


def test_attaching_the_file_as_evidence(team: Team) -> None:
    record = do_import(team, VULN, attach=True)
    evidence = team.owner.get(f"{_base(team)}/evidence/{record['evidence_id']}").json()
    assert evidence["source_kind"] == "tool_report"
    assert evidence["versions"][0]["sha256"] == record["file_sha256"]


def test_import_is_audited_with_hash_and_counts_only(team: Team, database: Database) -> None:
    record = do_import(team, VULN)
    with database.session_factory() as db:
        (event,) = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "findings.import",
                AuditEvent.workspace_id == team.workspace.id,
            )
        ).all()
    assert event.details["file_sha256"] == hashlib.sha256(VULN).hexdigest()
    assert event.details["counts"] == record["counts"]
    blob = json.dumps(event.details)
    for content in ("Object-level authorization", "/orders", "Alice", "Bearer"):
        assert content not in blob


def test_unknown_framework_hints_are_dropped_with_a_warning(team: Team) -> None:
    raw = (FIXTURES / "hostile" / "urls-and-markup-in-text.json").read_bytes()
    p = preview(team, raw).json()
    assert any("framework hint" in w for w in p["warnings"])
    do_import(team, raw)
    f = next(x for x in findings(team) if x["rule_id"] == "CS-IAM-001")
    detail = team.viewer.get(f"{_base(team)}/findings/{f['id']}").json()
    assert detail["framework_hints"] == ["NIST-CSF:PR.AA-05"]
    assert "javascript:alert" in detail["observed"]  # kept as plain text, never linked


def test_viewers_read_but_cannot_import(team: Team) -> None:
    assert preview(team, VULN, actor=team.viewer).status_code == 403
    assert preview(team, VULN, actor=team.outsider).status_code == 404
    assert team.viewer.get(f"{_base(team)}/findings").status_code == 200


def test_report_lists_unresolved_imported_findings(team: Team) -> None:
    do_import(team, VULN)
    report = json.loads(team.viewer.get(f"{_base(team)}/reports/executive").content)
    assert report["counts"]["findings_by_status"]["open"] == 3
    assert report["counts"]["findings_open_unlinked"] == 3
    assert {f["tool_severity"] for f in report["external_findings"]} == {"high"}
    md = team.viewer.get(f"{_base(team)}/reports/executive?format=markdown").text
    assert "## Imported findings not resolved in source" in md
    assert "not a business risk rating" in md


def test_workspace_deletion_path_cascades(team: Team, database: Database) -> None:
    bola, _ = _seed_risk_with_finding(team)
    team.contributor.post(
        f"{_base(team)}/findings/{bola['id']}/remediation",
        json={"owner_user_id": str(team.contributor.id), "due_date": str(today())},
    )
    with database.engine.begin() as conn:
        conn.execute(text("DELETE FROM workspaces WHERE id = :w"), {"w": team.workspace_id})
        left = conn.execute(
            text("SELECT count(*) FROM external_findings WHERE workspace_id = :w"),
            {"w": team.workspace_id},
        ).scalar()
    assert left == 0


def test_role_matrix_uses_records_edit(world: World) -> None:
    t = make_team(world, "roles")
    world.add_member(t.workspace, world.user("assessor2"), WorkspaceRole.ASSESSOR)
    assert preview(t, VULN, actor=t.assessor).status_code == 200
    assert preview(t, VULN, actor=t.contributor).status_code == 200
