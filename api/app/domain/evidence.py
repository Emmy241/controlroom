"""Evidence rules that need no database (M4, PLAN §1.4, ADR-003).

* **Freshness** is computed at read time from `review_by` and *today in the workspace's
  timezone*: `current`, `due_soon` (30 days or fewer left) or `expired` (the review date has
  passed). Evidence is still current on its review date itself.
* **Upload screening** accepts only PDF, PNG, JPEG, plain text, CSV and JSON. The extension
  and the content must agree: binary types by their magic bytes, text types by being valid
  UTF-8 without NUL bytes. Markup (HTML, SVG, XML) and archives (anything carrying a ZIP
  end-of-central-directory record, which is how ZIP polyglots work) are rejected. Nothing is
  parsed or rendered beyond these checks: files are stored and served as opaque bytes.
* **Filenames** from the client are metadata only. They are reduced to a safe display name;
  storage keys are random UUIDs, so a filename can never choose a path.
"""

from __future__ import annotations

import codecs
import json
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

Freshness = Literal["current", "due_soon", "expired"]
DUE_SOON_DAYS = 30


# --- freshness -----------------------------------------------------------------------------


def valid_timezone(name: str) -> bool:
    if name not in available_timezones():
        return False
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return False
    return True


def local_today(timezone: str, now: datetime) -> date:
    """Today's date where the workspace is. `now` must be timezone-aware."""
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    return now.astimezone(ZoneInfo(timezone)).date()


def freshness(review_by: date, today: date) -> Freshness:
    if today > review_by:
        return "expired"
    if (review_by - today).days <= DUE_SOON_DAYS:
        return "due_soon"
    return "current"


# --- filenames -----------------------------------------------------------------------------

_UNSAFE = re.compile(r"[^A-Za-z0-9 ._()\-]+")
MAX_FILENAME = 120


class UploadRejectedError(ValueError):
    """A user-safe reason. Never contains the file's content or the submitted filename."""


def safe_filename(raw: str) -> str:
    """The display name kept as metadata: the last path segment only, NFC-normalised, with
    control and unusual characters replaced. Raises UploadRejectedError when nothing usable is
    left. NUL anywhere is rejected outright rather than silently dropped."""
    if "\x00" in raw:
        raise UploadRejectedError("The filename contains a NUL character.")
    name = unicodedata.normalize("NFKC", raw)
    name = re.split(r"[\\/]", name)[-1]
    name = "".join(ch for ch in name if unicodedata.category(ch)[0] != "C")
    name = _UNSAFE.sub("_", name).strip(" .")
    if not name or "." not in name:
        raise UploadRejectedError("The filename needs a name and an allowed extension.")
    stem, _, ext = name.rpartition(".")
    stem = stem.strip(" .") or "file"
    ext = ext.lower()
    keep = MAX_FILENAME - len(ext) - 1
    return f"{stem[:keep]}.{ext}"


# --- types ---------------------------------------------------------------------------------

MEDIA_TYPES: dict[str, str] = {
    "pdf": "application/pdf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "txt": "text/plain",
    "csv": "text/csv",
    "json": "application/json",
}
TEXT_TYPES = frozenset({"text/plain", "text/csv", "application/json"})
MAGIC: dict[str, tuple[bytes, ...]] = {
    "application/pdf": (b"%PDF-",),
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/jpeg": (b"\xff\xd8\xff",),
}
ALLOWED_DESCRIPTION = "PDF, PNG, JPEG, TXT, CSV or JSON"

# A ZIP end-of-central-directory record sits within the last 65,557 bytes of an archive.
_ZIP_EOCD = b"PK\x05\x06"
TAIL_BYTES = 22 + 65_535
HEAD_BYTES = 1024
_MARKUP = (
    b"<!doctype",
    b"<html",
    b"<head",
    b"<body",
    b"<svg",
    b"<?xml",
    b"<script",
    b"<iframe",
    b"<object",
    b"<embed",
)
_BOMS = (codecs.BOM_UTF8,)
MAX_JSON_DEPTH = 64


def media_type_for(filename: str) -> str:
    ext = filename.rpartition(".")[2].lower()
    media_type = MEDIA_TYPES.get(ext)
    if media_type is None:
        raise UploadRejectedError(f"Only {ALLOWED_DESCRIPTION} files are accepted.")
    return media_type


def _json_depth_ok(value: object) -> bool:
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            return False
        if isinstance(item, dict):
            stack.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, list):
            stack.extend((v, depth + 1) for v in item)
    return True


@dataclass
class ContentInspector:
    """Screens an upload incrementally while it streams, so it never needs the whole file in
    memory (JSON is the exception: it is parsed once from the stored temporary file)."""

    media_type: str
    head: bytearray = field(default_factory=bytearray)
    tail: bytearray = field(default_factory=bytearray)
    size: int = 0
    _decoder: codecs.IncrementalDecoder = field(
        default_factory=lambda: codecs.getincrementaldecoder("utf-8")("strict")
    )
    _text_ok: bool = True
    _nul: bool = False

    def feed(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if len(self.head) < HEAD_BYTES:
            self.head += chunk[: HEAD_BYTES - len(self.head)]
        self.tail += chunk
        if len(self.tail) > TAIL_BYTES:
            del self.tail[: len(self.tail) - TAIL_BYTES]
        if self.media_type in TEXT_TYPES and self._text_ok:
            if b"\x00" in chunk:
                self._nul = True
            try:
                self._decoder.decode(chunk)
            except UnicodeDecodeError:
                self._text_ok = False

    def finish(self, read_text: Callable[[], str] | None = None) -> None:
        """Raises UploadRejectedError with a reason; returns normally when the file is accepted.
        `read_text` returns the whole stored file as text (used for JSON only)."""
        if self.size == 0:
            raise UploadRejectedError("The file is empty.")
        if _ZIP_EOCD in self.tail:
            raise UploadRejectedError("Archives and archive polyglots are not accepted.")
        if self.media_type in MAGIC:
            if not any(bytes(self.head).startswith(m) for m in MAGIC[self.media_type]):
                raise UploadRejectedError("The file's content does not match its extension.")
            return
        # Text types.
        if self._nul or not self._text_ok:
            raise UploadRejectedError("Text files must be UTF-8 without NUL bytes.")
        try:
            self._decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            raise UploadRejectedError("Text files must be UTF-8 without NUL bytes.") from None
        start = bytes(self.head)
        for bom in _BOMS:
            if start.startswith(bom):
                start = start[len(bom) :]
        if start.lstrip().lower().startswith(_MARKUP):
            raise UploadRejectedError("HTML, SVG and XML content is not accepted.")
        if self.media_type == "application/json":
            if read_text is None:  # pragma: no cover - programming error
                raise RuntimeError("JSON needs read_text")
            try:
                parsed = json.loads(read_text())
            except (ValueError, RecursionError):
                raise UploadRejectedError("The JSON file is not valid JSON.") from None
            if not _json_depth_ok(parsed):
                raise UploadRejectedError("The JSON file is nested too deeply.")
