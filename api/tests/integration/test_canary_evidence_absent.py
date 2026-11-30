"""Evidence content never leaks (threat model T11): a unique canary inside uploaded files, both
accepted and rejected ones, must not appear in logs, the audit trail, API responses other than
the download itself, or anywhere in the database. The file store is the only place it lives."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

from app.config import Settings
from app.db import Database
from app.evidence.store import LocalFsEvidenceStore
from app.main import create_app
from tests.integration.conftest import World
from tests.integration.evidence_support import make_team

pytestmark = pytest.mark.integration


def test_canary_evidence_absent(
    pg_settings: Settings,
    database: Database,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    canary = f"CANARY-{uuid.uuid4().hex}"
    store = LocalFsEvidenceStore(tmp_path / "evidence")
    app = create_app(
        pg_settings.model_copy(update={"log_level": "DEBUG"}),
        database=database,
        evidence_store=store,
    )
    world = World(app, database)
    try:
        team = make_team(world)
        evidence = team.create(confidentiality="restricted")
        accepted = f"user,note\nalice,{canary}\n".encode()
        resp = team.upload(evidence["id"], accepted, "review.csv")
        assert resp.status_code == 201
        version_id = resp.json()["versions"][0]["id"]
        responses = [resp.text]
        # Rejected uploads: markup, a type mismatch and invalid JSON, all carrying the canary.
        for name, body in (
            ("page.txt", f"<html>{canary}</html>"),
            ("fake.pdf", canary),
            ("bad.json", "{" + canary),
        ):
            rejected = team.upload(evidence["id"], body.encode(), name)
            assert rejected.status_code == 422
            responses.append(rejected.text)
        url = f"{team.base}/{evidence['id']}"
        responses.append(team.assessor.post(f"{url}/versions/{version_id}/verify").text)
        responses.append(team.viewer.get(url).text)
        responses.append(team.viewer.get(f"{team.base}").text)
        responses.append(team.owner.get(f"/api/workspaces/{team.workspace_id}/audit").text)
        download = team.assessor.get(f"{url}/versions/{version_id}/download")
        assert canary in download.text  # the control: the content really is stored

        assert not any(canary in r for r in responses), "canary in an API response"
        logs = capsys.readouterr()
        assert logs.err.strip(), "no logs captured; the log check would be vacuous"
        assert canary not in logs.err and canary not in logs.out, "canary in the logs"

        with database.engine.connect() as conn:
            tables = conn.execute(
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
            ).scalars()
            for table in tables:
                hits = conn.execute(
                    text(
                        f'SELECT count(*) FROM "{table}" t WHERE t::text LIKE :p'  # noqa: S608
                    ),
                    {"p": f"%{canary}%"},
                ).scalar()
                assert hits == 0, f"canary found in table {table}"

        files = [p for p in store.root.rglob("*") if p.is_file()]
        assert len(files) == 1 and canary.encode() in files[0].read_bytes()
    finally:
        world.close()
