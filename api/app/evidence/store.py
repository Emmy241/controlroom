"""Private evidence store (ADR-003).

Files live in a directory that only the api container mounts; nginx has no access to it, so
evidence is reachable only through the authorised, audited download route. Keys are random
UUIDs chosen by the server, and every path is built from a validated key, never from a
client filename.

Writing is two-phase so a rejected or failed upload leaves nothing behind:
1. ``receive`` streams the body into a private temporary file, hashing it, enforcing the size
   cap and feeding the content inspector as it goes;
2. the caller validates, then ``commit`` moves the file to its final key (an atomic rename on
   the same filesystem), or ``discard`` removes it.

The SHA-256 taken here is integrity support, not proof of authenticity: it shows that the
stored bytes have not changed since upload, not who produced them or when.
"""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import anyio
from anyio import to_thread

from app.domain.evidence import ContentInspector

CHUNK = 64 * 1024
_KEY = re.compile(r"^[0-9a-f]{32}$")
_INCOMING = ".incoming"


class TooLargeError(Exception):
    pass


class MissingFileError(Exception):
    pass


@dataclass
class PendingFile:
    temp_path: Path
    sha256: str
    size: int

    def read_text(self) -> str:
        return self.temp_path.read_text(encoding="utf-8")


class EvidenceStore(Protocol):
    def check(self) -> None: ...

    async def receive(
        self, chunks: AsyncIterator[bytes], max_bytes: int, inspector: ContentInspector
    ) -> PendingFile: ...

    def receive_bytes(
        self, data: bytes, max_bytes: int, inspector: ContentInspector
    ) -> PendingFile: ...

    def commit(self, pending: PendingFile) -> str: ...

    def discard(self, pending: PendingFile) -> None: ...

    def open_chunks(self, key: str) -> Iterator[bytes]: ...

    def digest(self, key: str) -> tuple[str, int]: ...

    def delete(self, key: str) -> None: ...


class LocalFsEvidenceStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    # --- paths ---

    def _path(self, key: str) -> Path:
        if not _KEY.fullmatch(key):
            raise ValueError("invalid storage key")
        return self.root / key[:2] / key

    def check(self) -> None:
        """Readiness: the store exists and is writable by this process."""
        incoming = self.root / _INCOMING
        incoming.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not os.access(incoming, os.W_OK):
            raise PermissionError("evidence store is not writable")

    # --- writing ---

    async def receive(
        self, chunks: AsyncIterator[bytes], max_bytes: int, inspector: ContentInspector
    ) -> PendingFile:
        incoming = self.root / _INCOMING
        await to_thread.run_sync(lambda: incoming.mkdir(mode=0o700, parents=True, exist_ok=True))
        temp = incoming / uuid.uuid4().hex
        # O_EXCL: never follow or reuse an existing path. 0600: only this user can read it.
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        digest = hashlib.sha256()
        size = 0
        try:
            with os.fdopen(fd, "wb") as out:
                async for chunk in chunks:
                    if not chunk:
                        continue
                    size += len(chunk)
                    if size > max_bytes:
                        raise TooLargeError
                    digest.update(chunk)
                    inspector.feed(chunk)
                    await to_thread.run_sync(out.write, chunk)
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
        return PendingFile(temp_path=temp, sha256=digest.hexdigest(), size=size)

    def receive_bytes(
        self, data: bytes, max_bytes: int, inspector: ContentInspector
    ) -> PendingFile:
        """Synchronous variant for the CLI seed: same checks, same temporary file."""

        async def one() -> AsyncIterator[bytes]:
            for start in range(0, len(data), CHUNK):
                yield data[start : start + CHUNK]

        return anyio.run(self.receive, one(), max_bytes, inspector)

    def commit(self, pending: PendingFile) -> str:
        key = uuid.uuid4().hex
        final = self._path(key)
        final.parent.mkdir(mode=0o700, exist_ok=True)
        os.replace(pending.temp_path, final)
        return key

    def discard(self, pending: PendingFile) -> None:
        pending.temp_path.unlink(missing_ok=True)

    # --- reading ---

    def open_chunks(self, key: str) -> Iterator[bytes]:
        path = self._path(key)
        try:
            handle = path.open("rb")
        except FileNotFoundError:
            raise MissingFileError from None

        def iterate() -> Iterator[bytes]:
            with handle:
                while chunk := handle.read(CHUNK):
                    yield chunk

        return iterate()

    def digest(self, key: str) -> tuple[str, int]:
        """Recompute (sha256, size) from storage. Raises MissingFileError."""
        digest = hashlib.sha256()
        size = 0
        for chunk in self.open_chunks(key):
            digest.update(chunk)
            size += len(chunk)
        return digest.hexdigest(), size

    def delete(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)
