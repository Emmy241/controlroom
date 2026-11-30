"""Evidence rules without a database: freshness boundaries, filenames and upload screening."""

from __future__ import annotations

import json
import zlib
from datetime import UTC, date, datetime

import pytest

from app.domain.evidence import (
    ContentInspector,
    UploadRejectedError,
    freshness,
    local_today,
    media_type_for,
    safe_filename,
    valid_timezone,
)

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 32


def screen(filename: str, data: bytes, chunk: int = 7) -> None:
    inspector = ContentInspector(media_type_for(filename))
    for start in range(0, len(data), chunk):
        inspector.feed(data[start : start + chunk])
    inspector.finish(lambda: data.decode("utf-8"))


# --- freshness -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("review_by", "today", "expected"),
    [
        (date(2027, 1, 31), date(2026, 12, 1), "current"),  # 61 days left
        (date(2026, 12, 31), date(2026, 12, 1), "due_soon"),  # exactly 30 days left
        (date(2027, 1, 1), date(2026, 12, 1), "current"),  # 31 days left
        (date(2026, 12, 1), date(2026, 12, 1), "due_soon"),  # the review day itself is valid
        (date(2026, 11, 30), date(2026, 12, 1), "expired"),  # the day after
    ],
)
def test_freshness_boundaries(review_by: date, today: date, expected: str) -> None:
    assert freshness(review_by, today) == expected


def test_freshness_uses_the_workspace_date_not_utc() -> None:
    # 23:30 UTC on the review day: still that day in UTC and Honolulu, already the next day in
    # Kiritimati (UTC+14), where the evidence has therefore expired.
    now = datetime(2026, 12, 1, 23, 30, tzinfo=UTC)
    review_by = date(2026, 12, 1)
    assert freshness(review_by, local_today("UTC", now)) == "due_soon"
    assert freshness(review_by, local_today("Pacific/Honolulu", now)) == "due_soon"
    assert freshness(review_by, local_today("Pacific/Kiritimati", now)) == "expired"
    # 05:00 UTC the day after: expired in UTC, still the review day in Honolulu (UTC-10).
    later = datetime(2026, 12, 2, 5, 0, tzinfo=UTC)
    assert freshness(review_by, local_today("UTC", later)) == "expired"
    assert freshness(review_by, local_today("Pacific/Honolulu", later)) == "due_soon"


def test_local_today_needs_an_aware_time() -> None:
    with pytest.raises(ValueError):
        local_today("UTC", datetime(2026, 12, 1, 12, 0))


@pytest.mark.parametrize("name", ["UTC", "Europe/London", "Pacific/Kiritimati"])
def test_valid_timezones(name: str) -> None:
    assert valid_timezone(name)


@pytest.mark.parametrize("name", ["", "Mars/Olympus", "../../etc/passwd", "Europe/London\x00"])
def test_invalid_timezones(name: str) -> None:
    assert not valid_timezone(name)


# --- filenames -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("report.pdf", "report.pdf"),
        ("../../secret/report.pdf", "report.pdf"),
        ("..\\..\\windows\\report.PDF", "report.pdf"),
        ("<b>alert(1)<b>.txt", "_b_alert(1)_b_.txt"),
        ("<script>alert(1)</script>.txt", "script_.txt"),  # "/" ends a path segment
        ("access review\r\nX-Injected: 1.csv", "access reviewX-Injected_ 1.csv"),
        ('quote".json', "quote_.json"),
        ("ﬁle.txt", "file.txt"),  # NFKC folds the ligature
        ("..hidden.txt", "hidden.txt"),
        ("x" * 300 + ".pdf", "x" * 116 + ".pdf"),
    ],
)
def test_safe_filename(raw: str, expected: str) -> None:
    assert safe_filename(raw) == expected


@pytest.mark.parametrize(
    "raw", ["../../etc/passwd", "noextension", "", "...", "dir/", "evil\x00.pdf", " . "]
)
def test_unusable_filenames_are_rejected(raw: str) -> None:
    with pytest.raises(UploadRejectedError) as excinfo:
        media_type_for(safe_filename(raw))
    assert raw not in str(excinfo.value) or raw == ""


@pytest.mark.parametrize(
    "name", ["a.svg", "a.html", "a.htm", "a.zip", "a.docx", "a.xlsm", "a.exe", "a.js"]
)
def test_only_allowlisted_extensions(name: str) -> None:
    with pytest.raises(UploadRejectedError):
        media_type_for(name)


# --- content screening ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("a.pdf", PDF),
        ("a.png", PNG),
        ("a.jpg", JPEG),
        ("a.jpeg", JPEG),
        ("a.txt", "Plain text, with UTF-8: café ✓\n".encode()),
        ("a.csv", b"user,decision\nalice,keep\n"),
        ("a.json", json.dumps({"ok": True, "items": [1, 2]}).encode()),
        ("a.txt", b"\xef\xbb\xbfText with a byte-order mark\n"),
        ("a.txt", "A ✓ split across chunks".encode()),  # multi-byte char across a chunk edge
    ],
)
def test_accepted_content(name: str, data: bytes) -> None:
    screen(name, data)


@pytest.mark.parametrize(
    ("name", "data", "reason"),
    [
        ("a.pdf", b"<html><script>alert(1)</script></html>", "does not match"),
        ("a.png", b"<svg xmlns='http://www.w3.org/2000/svg'/>", "does not match"),
        ("a.jpg", PNG, "does not match"),
        ("a.txt", b"<!DOCTYPE html><html></html>", "HTML"),
        ("a.txt", b"  \n <svg onload=alert(1)>", "HTML"),
        ("a.csv", b"\xef\xbb\xbf<script>alert(1)</script>", "HTML"),
        ("a.json", b"<?xml version='1.0'?><a/>", "HTML"),
        ("a.txt", b"bad \xff\xfe bytes", "UTF-8"),
        ("a.txt", b"nul\x00inside", "UTF-8"),
        ("a.txt", b"truncated \xe2\x9c", "UTF-8"),
        ("a.json", b"{not json", "not valid JSON"),
        ("a.json", b"[" * 100 + b"]" * 100, "nested too deeply"),
        ("a.txt", b"", "empty"),
        ("a.pdf", b"PK\x03\x04" + b"\x00" * 40, "does not match"),
    ],
)
def test_rejected_content(name: str, data: bytes, reason: str) -> None:
    with pytest.raises(UploadRejectedError, match=reason):
        screen(name, data)


def _zip_tail() -> bytes:
    """A stored ZIP entry plus its central directory: what a polyglot appends."""
    payload = b"<html><script>alert(1)</script></html>"
    crc = zlib.crc32(payload).to_bytes(4, "little")
    size = len(payload).to_bytes(4, "little")
    local = b"PK\x03\x04" + b"\x14\x00" + b"\x00" * 8 + crc + size + size + b"\x05\x00\x00\x00"
    local += b"x.htm" + payload
    central = b"PK\x01\x02" + b"\x14\x00" * 2 + b"\x00" * 8 + crc + size + size
    central += b"\x05\x00" + b"\x00" * 12 + b"\x00\x00\x00\x00" + b"x.htm"
    eocd = b"PK\x05\x06" + b"\x00" * 4 + b"\x01\x00\x01\x00"
    eocd += len(central).to_bytes(4, "little") + len(local).to_bytes(4, "little") + b"\x00\x00"
    return local + central + eocd


@pytest.mark.parametrize("name, head", [("a.pdf", PDF), ("a.png", PNG), ("a.jpg", JPEG)])
def test_zip_polyglots_are_rejected(name: str, head: bytes) -> None:
    with pytest.raises(UploadRejectedError, match="Archives"):
        screen(name, head + _zip_tail())


def test_rejection_reasons_never_echo_content() -> None:
    secret = b"CANARY-in-the-body"
    for name in ("a.pdf", "a.txt"):
        with pytest.raises(UploadRejectedError) as excinfo:
            screen(name, b"<html>" + secret)
        assert "CANARY" not in str(excinfo.value)
