"""Contract check for finding-exchange v1, independent of the ControlRoom API (PLAN §10).

Every exchange-format fixture (top level and ``hostile/``) must validate against
``schema.json``; every exchange-format fixture in ``invalid/`` must fail it, and the rest of
``invalid/`` must not even be an exchange document. Tool-native reports (APIShield
``report.json``) are not exchange documents: the API's adapter tests cover them.

    python check_fixtures.py        # exit 1 on any mismatch

Needs only ``jsonschema`` (the API's locked version: ``uv run --project api``).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"


def is_exchange(doc: object) -> bool:
    return isinstance(doc, dict) and doc.get("format") == "finding-exchange"


def load(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def main() -> int:
    schema = json.loads((HERE / "schema.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    failures: list[str] = []
    checked = 0

    for path in sorted([*FIXTURES.glob("*.json"), *FIXTURES.glob("hostile/*.json")]):
        doc = load(path)
        if not is_exchange(doc):
            continue  # a tool-native report, converted by an adapter
        checked += 1
        errors = list(validator.iter_errors(doc))
        if errors:
            failures.append(f"{path.relative_to(HERE)}: should be valid: {errors[0].message}")

    for path in sorted(FIXTURES.glob("invalid/*.json")):
        checked += 1
        doc = load(path)
        if is_exchange(doc) and validator.is_valid(doc):
            failures.append(f"{path.relative_to(HERE)}: should be refused but validates")

    for line in failures:
        print(f"FAIL {line}")
    print(f"{checked} fixtures checked, {len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
