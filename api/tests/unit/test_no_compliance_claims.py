"""T18 / ADR-009: ControlRoom never claims certification or compliance. This scans the API's
own source and the web UI's copy for claim words. The mapping disclaimer itself ("Not a
certification, audit opinion or statement of compliance") is the allowed exception: it
contains "certification" and "compliance" as nouns in a denial, never "certified",
"compliant" or a compliance score."""

from __future__ import annotations

import re
from pathlib import Path

from app.schemas import MAPPING_DISCLAIMER

ROOT = Path(__file__).parents[3]
BANNED = re.compile(
    r"\b(compliant|certified|guaranteed?|audit[- ]ready|compliance score|% ?compliance)\b",
    re.IGNORECASE,
)


def _sources() -> list[Path]:
    api = [p for p in (ROOT / "api" / "app").rglob("*.py")]
    web = [
        p
        for p in (ROOT / "web" / "src").rglob("*.ts*")
        if ".test." not in p.name and "node_modules" not in p.parts
    ]
    return api + web


def test_no_source_or_ui_copy_makes_a_compliance_claim() -> None:
    offenders = []
    for path in _sources():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if BANNED.search(line):
                offenders.append(f"{path.relative_to(ROOT)}:{number}: {line.strip()}")
    assert offenders == []


def test_the_disclaimer_denies_rather_than_claims() -> None:
    assert MAPPING_DISCLAIMER.startswith("Indicative mapping")
    assert "Not a certification" in MAPPING_DISCLAIMER
    assert not BANNED.search(MAPPING_DISCLAIMER)


def test_the_banned_word_check_works() -> None:
    for sample in ("Fully compliant", "ISO certified", "Compliance score: 87%", "audit-ready"):
        assert BANNED.search(sample), sample
    for sample in ("Not a certification", "statement of compliance", "certificate of origin"):
        assert not BANNED.search(sample), sample
