"""The seeded effectiveness scenarios are stated once (app/seed/assessments.py EXPECTED). The
web test renders the same scenarios, so this guard keeps the two lists in step (PLAN M5 exit
test: the API, UI and seed agree on effectiveness for every seeded scenario)."""

from __future__ import annotations

from pathlib import Path

from app.seed.assessments import EXPECTED, TITLES

ROOT = Path(__file__).resolve().parents[3]
WEB_TEST = ROOT / "web" / "src" / "features" / "assessments" / "assessments.test.tsx"


def test_every_state_is_seeded() -> None:
    states = {state for state, _, _ in EXPECTED.values()}
    reasons = {reason for _, reason, _ in EXPECTED.values()}
    assert states == {"effective", "ineffective", "not_tested"}
    assert {"never_assessed", "expired", "operating_not_tested"} <= reasons
    assert any("exceptions" in label for _, _, label in EXPECTED.values())


def test_web_fixture_matches_the_seed() -> None:
    source = WEB_TEST.read_text(encoding="utf-8")
    for key, (state, reason, label) in EXPECTED.items():
        assert f'"{TITLES[key]}"' in source, key
        assert f'"{label}"' in source, key
        assert f'"{state}"' in source and (reason is None or f'"{reason}"' in source), key
