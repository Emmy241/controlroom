from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import FakeDatabase, make_settings


def test_healthz_ok(client: TestClient) -> None:
    resp = client.get("/api/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_readyz_ready_when_db_healthy(client: TestClient) -> None:
    resp = client.get("/api/readyz")
    assert resp.status_code == 200
    assert resp.json() == {
        "status": "ready",
        "checks": {"database": "ok", "evidence_store": "ok"},
    }


def test_readyz_503_when_db_down_without_leaking(client: TestClient, fake_db: FakeDatabase) -> None:
    fake_db.healthy = False
    resp = client.get("/api/readyz")
    assert resp.status_code == 503
    assert resp.json() == {
        "status": "unavailable",
        "checks": {"database": "fail", "evidence_store": "ok"},
    }
    assert "hunter2" not in resp.text
    assert "postgresql" not in resp.text


def test_healthz_does_not_depend_on_the_database(client: TestClient, fake_db: FakeDatabase) -> None:
    fake_db.healthy = False
    assert client.get("/api/healthz").status_code == 200


def test_readyz_503_when_the_evidence_store_is_unusable(tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x")
    app = create_app(make_settings(evidence_dir=blocker), database=FakeDatabase())
    with TestClient(app, raise_server_exceptions=False) as c:
        resp = c.get("/api/readyz")
    assert resp.status_code == 503
    assert resp.json()["checks"] == {"database": "ok", "evidence_store": "fail"}
    assert str(tmp_path) not in resp.text
