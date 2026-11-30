"""Uploads (SPEC AC #8, threat model T9): the size cap is enforced while streaming, with or
without a Content-Length; only allowlisted types whose content matches their extension are
accepted; client filenames never choose a storage path; rejected uploads leave nothing behind.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.evidence.store import LocalFsEvidenceStore
from app.models import EvidenceVersion
from tests.integration.conftest import World
from tests.integration.evidence_support import OCTET, make_team

pytestmark = pytest.mark.integration

LIMIT = 10 * 1024 * 1024
PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def stored_files(store: LocalFsEvidenceStore) -> list[Path]:
    if not store.root.exists():
        return []
    return [p for p in store.root.rglob("*") if p.is_file()]


def version_count(world: World) -> int:
    with world.database.session_factory() as db:
        return int(db.scalar(select(func.count()).select_from(EvidenceVersion)) or 0)


def chunks(total: int, size: int = 256 * 1024) -> Iterator[bytes]:
    sent = 0
    while sent < total:
        n = min(size, total - sent)
        sent += n
        yield b"a" * n


def test_a_file_at_the_limit_is_accepted(
    world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    team = make_team(world)
    evidence = team.create()
    resp = team.upload(evidence["id"], b"a" * LIMIT, "big.txt")
    assert resp.status_code == 201, resp.text
    assert resp.json()["versions"][0]["size_bytes"] == LIMIT


def test_one_byte_over_with_content_length_is_413(
    world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    team = make_team(world)
    evidence = team.create()
    resp = team.upload(evidence["id"], b"a" * (LIMIT + 1), "big.txt")
    assert resp.status_code == 413
    assert stored_files(evidence_store) == [] and version_count(world) == 0


def test_one_byte_over_without_content_length_is_413(
    world: World, evidence_store: LocalFsEvidenceStore
) -> None:
    """A chunked body declares no size, so the cap must hold while streaming."""
    team = make_team(world)
    evidence = team.create()
    resp = team.upload(evidence["id"], chunks(LIMIT + 1), "big.txt")
    assert resp.status_code == 413
    assert stored_files(evidence_store) == [] and version_count(world) == 0


def test_a_lying_content_length_is_refused_before_reading(world: World) -> None:
    team = make_team(world)
    evidence = team.create()
    url = f"{team.base}/{evidence['id']}/versions"
    resp = team.contributor.client.post(
        url,
        params={"filename": "a.txt"},
        content=b"small",
        headers={**team.contributor.headers(), **OCTET, "Content-Length": str(LIMIT + 1)},
    )
    assert resp.status_code in (400, 413)


REJECTED = [
    ("index.pdf", b"<html><body><script>alert(document.cookie)</script></body></html>"),
    ("index.txt", b"<!doctype html><html><script>alert(1)</script></html>"),
    ("image.svg", b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>"),
    ("image.png", b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>"),
    ("archive.zip", b"PK\x03\x04" + b"\x00" * 64),
    ("archive.pdf", b"PK\x03\x04" + b"\x00" * 64),
    ("polyglot.pdf", PDF + b"PK\x03\x04payload" + b"PK\x05\x06" + b"\x00" * 18),
    ("polyglot.png", PNG + b"PK\x05\x06" + b"\x00" * 18),
    ("macro.docm", b"PK\x03\x04" + b"\x00" * 64),
    ("payload.html", b"<html></html>"),
    ("script.js", b"alert(1)"),
    ("binary.txt", b"\x00\x01\x02\xff"),
    ("broken.json", b"{"),
    ("empty.csv", b""),
    ("../../etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n"),
    ("evil\x00.pdf", PDF),
    ("", PDF),
]


@pytest.mark.parametrize(("filename", "data"), REJECTED, ids=[repr(r[0]) for r in REJECTED])
def test_dangerous_or_mismatched_files_are_rejected(
    world: World, evidence_store: LocalFsEvidenceStore, filename: str, data: bytes
) -> None:
    team = make_team(world)
    evidence = team.create()
    resp = team.upload(evidence["id"], data, filename)
    assert resp.status_code == 422, resp.text
    assert stored_files(evidence_store) == [] and version_count(world) == 0
    assert "alert" not in resp.text and "root:" not in resp.text  # content is never echoed


def test_path_traversal_in_the_filename_is_neutralised(
    world: World, evidence_store: LocalFsEvidenceStore, tmp_path: Path
) -> None:
    team = make_team(world)
    evidence = team.create()
    resp = team.upload(evidence["id"], PDF, "../../../../outside.pdf")
    assert resp.status_code == 201, resp.text
    version = resp.json()["versions"][0]
    assert version["original_filename"] == "outside.pdf"
    files = stored_files(evidence_store)
    assert len(files) == 1
    # Stored under a random 32-hex key inside the store, never under the client's name.
    assert files[0].is_relative_to(evidence_store.root)
    assert len(files[0].name) == 32 and "outside" not in str(files[0])
    assert not (tmp_path / "outside.pdf").exists()


@pytest.mark.parametrize(
    ("filename", "data", "media_type"),
    [
        ("report.pdf", PDF, "application/pdf"),
        ("shot.PNG", PNG, "image/png"),
        ("photo.jpeg", b"\xff\xd8\xff\xe0" + b"\x00" * 16, "image/jpeg"),
        ("notes.txt", "café ✓\n".encode(), "text/plain"),
        ("export.csv", b"user,decision\nalice,keep\n", "text/csv"),
        ("report.json", b'{"ok": true}', "application/json"),
    ],
)
def test_allowlisted_types_are_stored_with_their_checksum(
    world: World, filename: str, data: bytes, media_type: str
) -> None:
    import hashlib

    team = make_team(world)
    evidence = team.create()
    resp = team.upload(evidence["id"], data, filename)
    assert resp.status_code == 201, resp.text
    version = resp.json()["versions"][0]
    assert version["media_type"] == media_type
    assert version["sha256"] == hashlib.sha256(data).hexdigest()
    assert version["size_bytes"] == len(data)
    assert version["integrity"] == "unverified"


def test_a_new_file_always_creates_a_new_version(world: World) -> None:
    team = make_team(world)
    evidence = team.create()
    for content in (b"v1\n", b"v2\n", b"v3\n"):
        assert team.upload(evidence["id"], content, "notes.txt").status_code == 201
    detail = team.viewer.get(f"{team.base}/{evidence['id']}").json()
    assert [v["version_no"] for v in detail["versions"]] == [3, 2, 1]
    assert detail["current_version_no"] == 3
    assert len({v["sha256"] for v in detail["versions"]}) == 3


def test_metadata_only_versions_need_a_real_note(world: World) -> None:
    team = make_team(world)
    evidence = team.create(source_kind="attestation")
    url = f"{team.base}/{evidence['id']}/versions/metadata-only"
    assert team.contributor.post(url, json={"note": "too short"}).status_code == 422
    resp = team.contributor.post(
        url, json={"note": "Badge log inspected on site for one month; no copy kept."}
    )
    assert resp.status_code == 201
    version = resp.json()["versions"][0]
    assert (version["has_file"], version["sha256"], version["integrity"]) == (
        False,
        None,
        "no_file",
    )
    assert version["can_download"] is False


def test_viewers_cannot_upload_and_outsiders_get_404(world: World) -> None:
    team = make_team(world)
    evidence = team.create()
    assert team.upload(evidence["id"], b"x\n", "a.txt", actor=team.viewer).status_code == 403
    assert team.upload(evidence["id"], b"x\n", "a.txt", actor=team.outsider).status_code == 404
    assert version_count(world) == 0


def test_upload_needs_csrf(world: World) -> None:
    team = make_team(world)
    evidence = team.create()
    resp = team.contributor.client.post(
        f"{team.base}/{evidence['id']}/versions",
        params={"filename": "a.txt"},
        content=b"x\n",
        headers=OCTET,
    )
    assert resp.status_code == 403
