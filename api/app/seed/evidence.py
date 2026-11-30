"""Synthetic Northwind evidence (PLAN §4). Files are generated here at seed time; no binary is
committed to the repository. Everything goes through the same audited services as the API.

The set shows every state the UI must explain:
* current, due soon and expired freshness (dates are relative to the seed day);
* a superseded version (v1 then v2) and a metadata-only attestation;
* restricted evidence, which viewers and contributors see as metadata only;
* verified checksums.
Idempotent: it only runs while the workspace has no evidence.
"""

from __future__ import annotations

import json
import struct
import zlib
from datetime import date, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.domain.evidence import ContentInspector, media_type_for
from app.evidence.store import EvidenceStore
from app.models import Evidence, User, Workspace
from app.services import evidence as svc

LIMIT = 10 * 1024 * 1024
DEMO_LABEL = "SYNTHETIC DEMO EVIDENCE - Northwind Payments (fictional)"


def _pdf(lines: list[str]) -> bytes:
    """A minimal one-page PDF with plain text (no fonts embedded, no scripts)."""

    def esc(text: str) -> str:
        return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    stream = "BT /F1 11 Tf 56 780 Td 14 TL " + " ".join(f"({esc(t)}) '" for t in lines) + " ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        "/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n{body}\nendobj\n".encode("latin-1")
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return bytes(out)


def _png(width: int = 160, height: int = 90) -> bytes:
    """A small synthetic 'screenshot': a grey frame with a green status bar."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    rows = bytearray()
    for y in range(height):
        rows.append(0)  # filter: none
        for x in range(width):
            edge = x < 3 or y < 3 or x >= width - 3 or y >= height - 3
            bar = 30 <= y < 45 and 10 <= x < width - 10
            rows += bytes((40, 160, 90) if bar else (90, 90, 90) if edge else (240, 240, 240))
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(bytes(rows), 9))
        + chunk(b"IEND", b"")
    )


def _csv(quarter: str, rows: int) -> bytes:
    lines = [f"# {DEMO_LABEL}", "user,role,last_login,decision,reviewer"]
    for n in range(1, rows + 1):
        decision = "remove" if n % 7 == 0 else "keep"
        lines.append(f"user{n:03d}@northwind.example,payments-{n % 3},{quarter},{decision},Lee")
    return ("\n".join(lines) + "\n").encode()


def _report() -> bytes:
    return json.dumps(
        {
            "label": DEMO_LABEL,
            "tool": "synthetic-api-test-harness",
            "summary": {"tests": 42, "passed": 41, "failed": 1},
            "failed": [{"id": "orders-object-level-authz", "status": "fixed-and-retested"}],
        },
        indent=2,
    ).encode()


def _upload(
    db: DbSession, store: EvidenceStore, actor: User, evidence: Evidence, name: str, data: bytes
) -> None:
    media_type = media_type_for(name)
    inspector = ContentInspector(media_type)
    pending = store.receive_bytes(data, LIMIT, inspector)
    try:
        inspector.finish(pending.read_text)
    except BaseException:
        store.discard(pending)
        raise
    svc.add_file_version(
        db,
        actor=actor,
        evidence=evidence,
        store=store,
        pending=pending,
        filename=name,
        media_type=media_type,
    )


def seed_evidence(
    db: DbSession,
    workspace: Workspace,
    store: EvidenceStore,
    *,
    owner: User,
    restricted_owner: User,
) -> bool:
    existing = db.scalar(
        select(func.count()).select_from(Evidence).where(Evidence.workspace_id == workspace.id)
    )
    if existing:
        return False
    today = svc.today(workspace)

    def create(title: str, owner_user: User, **fields: object) -> Evidence:
        data = {
            "title": title,
            "description": fields.pop("description", ""),
            "owner_user_id": owner_user.id,
            **fields,
        }
        return svc.create(db, actor=owner_user, workspace=workspace, data=data)

    def days(n: int) -> date:
        return today + timedelta(days=n)

    access = create(
        "Quarterly access review of payment systems",
        owner,
        source="Identity provider admin export",
        source_kind="system_export",
        collected_at=days(-20),
        review_by=days(70),
        confidentiality="confidential",
        description="Reviewer decisions for every account with payments roles.",
    )
    _upload(db, store, owner, access, "access-review-q2.csv", _csv("Q2", 18))
    _upload(db, store, owner, access, "access-review-q3.csv", _csv("Q3", 21))

    mfa = create(
        "MFA enforcement setting",
        owner,
        source="Identity provider policy page",
        source_kind="screenshot",
        collected_at=days(-300),
        review_by=days(20),
        confidentiality="internal",
    )
    _upload(db, store, owner, mfa, "mfa-policy.png", _png())

    restore = create(
        "Backup restore test of the orders database",
        owner,
        source="Restore runbook record",
        source_kind="document",
        collected_at=days(-400),
        review_by=days(-35),
        confidentiality="internal",
        description="Last full restore rehearsal. Overdue for repetition.",
    )
    _upload(
        db,
        store,
        owner,
        restore,
        "restore-test.pdf",
        _pdf([DEMO_LABEL, "Orders database restore rehearsal", "Result: restored in 47 minutes"]),
    )

    letter = create(
        "Card processor security letter",
        restricted_owner,
        source="Card processor (received under NDA)",
        source_kind="document",
        collected_at=days(-60),
        review_by=days(300),
        confidentiality="restricted",
        description="Restricted: assessors and owners can download the file.",
    )
    _upload(
        db,
        store,
        restricted_owner,
        letter,
        "processor-letter.pdf",
        _pdf([DEMO_LABEL, "Processor security letter (fictional)", "Not a real attestation"]),
    )

    badge = create(
        "Data centre badge log inspection",
        owner,
        source="On-site inspection by the assessor",
        source_kind="attestation",
        collected_at=days(-10),
        review_by=days(170),
        confidentiality="internal",
    )
    svc.add_note_version(
        db,
        actor=owner,
        evidence=badge,
        note="Badge log for the cage reviewed on site for one month; no file was kept.",
    )

    report = create(
        "API authorization test results",
        owner,
        source="API test harness report",
        source_kind="tool_report",
        collected_at=days(-5),
        review_by=days(85),
        confidentiality="confidential",
    )
    _upload(db, store, owner, report, "api-authz-report.json", _report())

    for item in (access, report, letter):
        version = svc.versions(db, item)[0]
        svc.verify(db, actor=restricted_owner, evidence=item, version=version, store=store)
    return True
