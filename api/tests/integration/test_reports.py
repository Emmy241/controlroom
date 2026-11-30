"""Overview and exports (M7, SPEC AC #13 and #14; threat model T5, T11, T17, T18).

Reports are built from records only: every number equals a database count, never-assessed and
expired controls are never counted as effective, record text cannot inject spreadsheet
formulas or Markdown, evidence content and filenames never appear, and every export is
audited. Viewers can export; non-members get 404."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import func, select, text

from app.cli import seed_demo_cmd
from app.db import Database
from app.evidence.store import LocalFsEvidenceStore
from app.models import AuditEvent, Workspace, WorkspaceRole
from app.seed.assessments import EXPECTED, TITLES
from tests.integration.conftest import Actor, World
from tests.integration.evidence_support import make_team
from tests.unit.test_no_compliance_claims import BANNED

pytestmark = pytest.mark.integration

LISTS = {
    "risks": "risks",
    "controls": "controls",
    "evidence": "evidence",
    "remediation": "remediation",
}


@pytest.fixture
def demo(world: World, evidence_store: LocalFsEvidenceStore) -> tuple[Actor, Workspace]:
    with world.database.session_factory() as db:
        assert seed_demo_cmd(db, evidence_store) == 0
        northwind = db.scalar(select(Workspace).where(Workspace.slug == "northwind"))
        assert northwind is not None
    viewer = world.user("reportviewer")
    world.add_member(northwind, viewer, WorkspaceRole.VIEWER)
    return world.login(viewer), northwind


def _base(ws: Workspace) -> str:
    return f"/api/workspaces/{ws.id}"


def _executive(viewer: Actor, ws: Workspace) -> dict[str, Any]:
    resp = viewer.get(f"{_base(ws)}/reports/executive")
    assert resp.status_code == 200, resp.text
    out: dict[str, Any] = json.loads(resp.content)
    return out


def _csv(viewer: Actor, ws: Workspace, name: str) -> list[dict[str, str]]:
    resp = viewer.get(f"{_base(ws)}/reports/{name}.csv")
    assert resp.status_code == 200, resp.text
    return list(csv.DictReader(io.StringIO(resp.content.decode("utf-8"))))


def _scalar(database: Database, sql: str, **params: Any) -> int:
    with database.engine.connect() as conn:
        return int(conn.execute(text(sql), params).scalar() or 0)


def test_report_numbers_equal_database_counts(
    demo: tuple[Actor, Workspace], database: Database
) -> None:
    viewer, ws = demo
    counts = _executive(viewer, ws)["counts"]
    w = {"w": str(ws.id)}
    today = "(now() AT TIME ZONE 'Europe/London')::date"
    assert counts["risks"] == _scalar(
        database, "SELECT count(*) FROM risks WHERE workspace_id = :w AND archived_at IS NULL", **w
    )
    assert counts["controls"] == _scalar(
        database,
        "SELECT count(*) FROM controls WHERE workspace_id = :w AND archived_at IS NULL",
        **w,
    )
    assert counts["evidence"] == _scalar(
        database, "SELECT count(*) FROM evidence WHERE workspace_id = :w", **w
    )
    assert counts["evidence_freshness"]["expired"] == _scalar(
        database,
        f"SELECT count(*) FROM evidence WHERE workspace_id = :w AND review_by < {today}",  # noqa: S608
        **w,
    )
    assert counts["actions"] == _scalar(
        database, "SELECT count(*) FROM remediation_actions WHERE workspace_id = :w", **w
    )
    assert counts["actions_overdue"] == _scalar(
        database,
        "SELECT count(*) FROM remediation_actions WHERE workspace_id = :w "  # noqa: S608
        f"AND status NOT IN ('closed', 'cancelled') AND due_date < {today}",
        **w,
    )
    assert counts["acceptances_pending"] == _scalar(
        database,
        "SELECT count(DISTINCT risk_id) FROM risk_acceptances "
        "WHERE workspace_id = :w AND status = 'requested'",
        **w,
    )
    dist = counts["controls_effectiveness"]
    assert sum(dist.values()) == counts["controls"]
    expected = [state for state, _, _ in EXPECTED.values()]
    assert dist["effective"] == expected.count("effective")
    assert dist["not_tested"] == expected.count("not_tested")
    assert counts["controls_tested"] == counts["controls"] - dist["not_tested"]
    # The CSVs have one row per record in scope.
    assert len(_csv(viewer, ws, "risk-register")) == counts["risks"]
    assert len(_csv(viewer, ws, "evidence-freshness")) == counts["evidence"]


def test_report_never_counts_untested(demo: tuple[Actor, Workspace]) -> None:
    """Seeded never-assessed (logging) and expired (backup) controls never appear as
    effective, in JSON, Markdown or CSV."""
    viewer, ws = demo
    report = _executive(viewer, ws)
    by_title = {c["title"]: c for c in report["control_effectiveness"]["controls"]}
    for key in ("logging", "backup"):
        c = by_title[TITLES[key]]
        assert c["state"] == "not_tested", key
        assert c["label"].startswith("Not tested"), key
    effective = {t for t, c in by_title.items() if c["state"] == "effective"}
    assert effective == {TITLES[k] for k, v in EXPECTED.items() if v[0] == "effective"}
    md = viewer.get(f"{_base(ws)}/reports/executive?format=markdown").text
    for key in ("logging", "backup"):
        line = next(line for line in md.splitlines() if TITLES[key] in line)
        assert "Not tested" in line and "| Effective" not in line
    register = _csv(viewer, ws, "risk-register")
    for row in register:
        for part in filter(None, row["controls"].split("; ")):
            _ref, label = part.split(": ", 1)
            assert label in {v[2] for v in EXPECTED.values()}, part


def test_overview_tiles_equal_list_counts(demo: tuple[Actor, Workspace]) -> None:
    viewer, ws = demo
    resp = viewer.get(f"{_base(ws)}/overview")
    assert resp.status_code == 200, resp.text
    overview = resp.json()
    assert overview["is_demo"] is True and overview["timezone"] == "Europe/London"
    assert len(overview["tiles"]) >= 9
    nonzero = 0
    for tile in overview["tiles"]:
        query = "&".join(f"{k}={v}" for k, v in tile["filter"].items())
        listed = viewer.get(f"{_base(ws)}/{LISTS[tile['list']]}?{query}&limit=1")
        assert listed.status_code == 200, (tile, listed.text)
        assert listed.json()["total"] == tile["count"], tile
        nonzero += tile["count"] > 0
    assert nonzero >= 6  # the seed exercises most tiles
    top = overview["top_risks"]
    assert top and all(chr(0xD7) in t["residual"] and "score" not in t for t in top)
    assert (
        overview["controls_effectiveness"]
        == _executive(viewer, ws)["counts"]["controls_effectiveness"]
    )


def test_exports_are_inert_attachments_and_audited(
    demo: tuple[Actor, Workspace], database: Database
) -> None:
    viewer, ws = demo
    started = datetime.now(UTC)
    for path, kind in (
        ("reports/executive", "application/json"),
        ("reports/executive?format=markdown", "text/markdown"),
        ("reports/risk-register.csv", "text/csv"),
        ("reports/evidence-freshness.csv", "text/csv"),
    ):
        resp = viewer.get(f"{_base(ws)}/{path}")
        assert resp.status_code == 200, path
        assert resp.headers["content-type"].startswith(kind)
        assert resp.headers["content-disposition"].startswith('attachment; filename="controlroom-')
        assert resp.headers["content-security-policy"] == "default-src 'none'; sandbox"
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["cache-control"] == "no-store"
    with database.session_factory() as db:
        events = db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "report.export", AuditEvent.occurred_at >= started
            )
        ).all()
    assert sorted((e.details["report"], e.details["format"]) for e in events) == [
        ("evidence_freshness", "csv"),
        ("executive", "json"),
        ("executive", "markdown"),
        ("risk_register", "csv"),
    ]
    assert all(e.actor_id == viewer.id for e in events)


def test_reports_carry_no_compliance_claim_and_no_score(demo: tuple[Actor, Workspace]) -> None:
    viewer, ws = demo
    outputs = [
        viewer.get(f"{_base(ws)}/reports/executive").text,
        viewer.get(f"{_base(ws)}/reports/executive?format=markdown").text,
        viewer.get(f"{_base(ws)}/reports/risk-register.csv").text,
        viewer.get(f"{_base(ws)}/overview").text,
    ]
    for out in outputs:
        for line in out.splitlines():
            if "not a certification" in line.lower():
                continue  # the disclaimer denies rather than claims
            assert not BANNED.search(line), line
        assert '"score"' not in out
    md = outputs[1]
    assert "not probabilities" in md and "not proof of authenticity" in md
    assert "Demo data" in md


def _hostile_workspace(world: World) -> tuple[Actor, str, Any]:
    team = make_team(world, "hostile")
    base = f"/api/workspaces/{team.workspace_id}"
    owner = team.owner
    risk = owner.post(
        f"{base}/risks",
        json={
            "title": '=HYPERLINK("http://evil.example","x") [click](http://evil.example) '
            "<script>alert(1)</script> | ![i](x)",
            "scenario": "# not a heading\n- not a list",
            "threat": "t",
            "vulnerability": "v",
            "impact_description": "i",
            "owner_user_id": str(owner.id),
            "treatment": "mitigate",
            "review_date": "2027-06-30",
        },
    ).json()
    for kind, likelihood in (("inherent", 5), ("residual", 1)):
        owner.post(
            f"{base}/risks/{risk['id']}/ratings",
            json={"kind": kind, "likelihood": likelihood, "impact": 5, "rationale": "x" * 25},
        )
    team.create(title="+cmd|' /C calc'!A0", source="@SUM(A1:A9)")
    return owner, base, team


def test_csv_formula_injection_is_neutralised(world: World) -> None:
    owner, base, _ = _hostile_workspace(world)
    risk_rows = list(
        csv.reader(io.StringIO(owner.get(f"{base}/reports/risk-register.csv").content.decode()))
    )
    evidence_rows = list(
        csv.reader(
            io.StringIO(owner.get(f"{base}/reports/evidence-freshness.csv").content.decode())
        )
    )
    cells = [c for row in risk_rows[1:] + evidence_rows[1:] for c in row]
    assert any(c.startswith("'=HYPERLINK") for c in cells)
    assert "'+cmd|' /C calc'!A0" in cells and "'@SUM(A1:A9)" in cells
    assert not any(c[:1] in ("=", "+", "@") for c in cells)


def test_markdown_injection_is_escaped(world: World) -> None:
    owner, base, _ = _hostile_workspace(world)
    md = owner.get(f"{base}/reports/executive?format=markdown").text
    assert "<script>" not in md and "&lt;script&gt;" in md
    assert "[click](" not in md and "\\[click\\](" in md
    assert "![i](x)" not in md
    assert "\\|" in md  # a pipe in a title cannot split the table
    headings = [line for line in md.splitlines() if line.startswith("#")]
    assert all(not h.startswith("# not a heading") for h in headings)


CANARY = "CANARY-7f3c9a1e-report-content"


def test_no_evidence_content_or_restricted_filename_in_any_export(world: World) -> None:
    team = make_team(world, "canary")
    base = f"/api/workspaces/{team.workspace_id}"
    plain = team.create()
    assert (
        team.upload(plain["id"], f"user,note\nann,{CANARY}\n".encode(), "plain.csv").status_code
        == 201
    )
    secret = team.create(confidentiality="restricted", owner_user_id=str(team.owner.id))
    up = team.upload(
        secret["id"], b"user,note\nbob,ok\n", f"{CANARY}-restricted.csv", actor=team.owner
    )
    assert up.status_code == 201
    for path in (
        "reports/executive",
        "reports/executive?format=markdown",
        "reports/risk-register.csv",
        "reports/evidence-freshness.csv",
        "overview",
    ):
        for actor in (team.viewer, team.owner):
            body = actor.get(f"{base}/{path}").text
            assert CANARY not in body, (path, actor.user.email)


def test_viewers_export_and_non_members_get_404(world: World) -> None:
    team = make_team(world, "access")
    base = f"/api/workspaces/{team.workspace_id}"
    for path in ("overview", "reports/executive", "reports/risk-register.csv"):
        assert team.viewer.get(f"{base}/{path}").status_code == 200
        assert team.outsider.get(f"{base}/{path}").status_code == 404
    assert world.client().get(f"{base}/overview").status_code == 401


def test_an_empty_workspace_reports_zeros(world: World, database: Database) -> None:
    team = make_team(world, "empty")
    base = f"/api/workspaces/{team.workspace_id}"
    counts = json.loads(team.viewer.get(f"{base}/reports/executive").content)["counts"]
    assert counts["risks"] == counts["controls"] == counts["evidence"] == 0
    assert counts["controls_effectiveness"] == {
        "effective": 0,
        "partially_effective": 0,
        "ineffective": 0,
        "not_tested": 0,
    }
    with database.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) is not None
