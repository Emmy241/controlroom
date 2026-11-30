"""Reading an untrusted findings file (M8, PLAN §5.2, ADR-008). Pure: bytes in, a validated
finding-exchange v1 document out, or a `ContractError` with a safe message.

Checks, in order, each before any work that depends on it:
1. size (at most 2 MB, also enforced while the upload streams);
2. UTF-8 JSON whose nesting is at most 20 deep, checked by scanning the bytes *before*
   parsing so a deeply nested file cannot exhaust the parser;
3. the format: `finding-exchange` 1.x, or APIShield `report.json` 1.0 (converted by its
   adapter); any other major version is refused by name;
4. the v1 JSON Schema (closed at every level: unknown fields, NUL, oversize strings, more than
   2,000 findings and markup in titles are all refused).

Error messages name the problem, never the file's content.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

import jsonschema

MAX_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 20
SCHEMA_PATH = Path(__file__).with_name("finding-exchange-v1.schema.json")


class ContractError(ValueError):
    """Safe to show: describes the problem without echoing the file."""


@cache
def _validator() -> jsonschema.Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())


def nesting_depth(raw: bytes) -> int:
    """Maximum depth of `[` / `{` outside strings. Linear, no recursion."""
    depth = deepest = 0
    in_string = escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # quote
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            deepest = max(deepest, depth)
        elif byte in (0x5D, 0x7D):
            depth -= 1
    return deepest


def parse(raw: bytes) -> Any:
    if not raw:
        raise ContractError("The file is empty.")
    if len(raw) > MAX_BYTES:
        raise ContractError("The file is larger than 2 MB.")
    if nesting_depth(raw) > MAX_DEPTH:
        raise ContractError(f"The file is nested more than {MAX_DEPTH} levels deep.")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ContractError("The file is not UTF-8 text.") from None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        raise ContractError("The file is not valid JSON.") from None


def _schema_errors(doc: Any) -> list[str]:
    """Where the document breaks the schema: JSON paths and the rule, never values."""
    out = []
    for error in sorted(_validator().iter_errors(doc), key=lambda e: list(e.path))[:5]:
        where = "/".join(str(p) for p in error.path) or "(document)"
        out.append(f"{where}: breaks the '{error.validator}' rule")
    return out


def validate_exchange(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ContractError("The file must be a JSON object.")
    version = doc.get("format_version")
    if not isinstance(version, str) or not version.startswith("1."):
        raise ContractError(
            "Unsupported finding-exchange version: only 1.x is accepted (a new major version "
            "is a breaking change)."
        )
    errors = _schema_errors(doc)
    if errors:
        raise ContractError("The file does not match finding-exchange v1: " + "; ".join(errors))
    return doc


def detect(doc: Any) -> str:
    """`finding-exchange` or `apishield-report`; anything else is refused."""
    if isinstance(doc, dict) and doc.get("format") == "finding-exchange":
        return "finding-exchange"
    if isinstance(doc, dict) and "report_version" in doc and "findings" in doc:
        return "apishield-report"
    raise ContractError(
        "Unrecognised file: expected finding-exchange 1.x or an APIShield report.json 1.0."
    )


def load(raw: bytes) -> tuple[dict[str, Any], str, list[str]]:
    """Returns the validated exchange document, the input format and adapter warnings."""
    from app.imports.adapters import apishield_v1

    doc = parse(raw)
    kind = detect(doc)
    warnings: list[str] = []
    if kind == "apishield-report":
        doc, warnings = apishield_v1.convert(doc)
        kind = "apishield-report-1.0"
    return validate_exchange(doc), kind, warnings
