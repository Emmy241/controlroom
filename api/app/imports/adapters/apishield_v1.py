"""APIShield `report.json` (report_version 1.0) to finding-exchange v1 (PLAN §5.2). Pure.

Mapping:
* `fingerprint` → `key` (APIShield's sha256 of `check_id|method|path`);
* `check_id` / `check_version` → `rule_id` / `rule_version`;
* `method` + `path` → `asset_hint` (`api_operation`);
* `summary` + `observed`, `inference`, `impact`, `remediation`, `verification` → the matching
  fields; evidence, reproduction steps and the target URL are *not* carried over;
* each finding in the report → `open`;
* each `passed` result → `resolved` under the same key (the same fingerprint), because the
  tool re-tested it and it now passes. Skipped, inconclusive and errored tests produce
  nothing, so a finding they cover stays `not_retested` (APIShield's T32 honesty rule).

Overlong text is cut to the contract's limits, with a warning; anything else the contract
refuses is refused.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from app.imports.contract import ContractError

TEXT_MAX = 4000
TITLE_MAX = 300
SHORT_MAX = 200
_TITLE_FORBIDDEN = re.compile(r"[\x00-\x1f<>]")


def fingerprint(check_id: str, method: str, path: str) -> str:
    """APIShield's own fingerprint rule (`app/scanner/checks.py`)."""
    return hashlib.sha256(f"{check_id}|{method}|{path}".encode()).hexdigest()


def _text(value: Any, limit: int, name: str, warnings: list[str]) -> str:
    text = "" if value is None else str(value).replace("\x00", "")
    if len(text) > limit:
        warnings.append(f"{name} was longer than {limit} characters and was shortened.")
        text = text[: limit - 1] + "…"
    return text


def _title(value: Any, warnings: list[str]) -> str:
    text = _TITLE_FORBIDDEN.sub(" ", "" if value is None else str(value)).strip()
    return _text(text or "Untitled finding", TITLE_MAX, "A title", warnings)


def _str(doc: dict[str, Any], key: str) -> str:
    value = doc.get(key)
    if not isinstance(value, str) or not value:
        raise ContractError(f"The APIShield report is missing '{key}'.")
    return value


def convert(report: Any) -> tuple[dict[str, Any], list[str]]:
    if not isinstance(report, dict):
        raise ContractError("The APIShield report must be a JSON object.")
    version = report.get("report_version")
    if version != "1.0":
        raise ContractError(
            "Unsupported APIShield report version: only report_version 1.0 is accepted."
        )
    run = report.get("run")
    project = report.get("project")
    if not isinstance(run, dict) or not isinstance(project, dict):
        raise ContractError("The APIShield report is missing 'run' or 'project'.")
    findings = report.get("findings")
    results = report.get("results", [])
    if not isinstance(findings, list) or not isinstance(results, list):
        raise ContractError("The APIShield report's findings and results must be lists.")
    warnings: list[str] = []
    out: list[dict[str, Any]] = []
    open_keys = set()
    for f in findings:
        if not isinstance(f, dict):
            raise ContractError("Each APIShield finding must be an object.")
        method, path = _str(f, "method"), _str(f, "path")
        key = f.get("fingerprint") or fingerprint(_str(f, "check_id"), method, path)
        open_keys.add(key)
        summary = _text(f.get("summary"), TEXT_MAX, "A summary", warnings)
        observed = _text(f.get("observed"), TEXT_MAX, "An observation", warnings)
        out.append(
            {
                "key": _text(key, SHORT_MAX, "A fingerprint", warnings),
                "rule_id": _str(f, "check_id"),
                "rule_version": str(f.get("check_version") or "1.0"),
                "title": _title(f.get("title"), warnings),
                "severity": f.get("severity"),
                "confidence": f.get("confidence"),
                "status": "open",
                "asset_hint": {
                    "type": "api_operation",
                    "identifier": _text(f"{method} {path}", SHORT_MAX, "An operation", warnings),
                    "display": _title(f"{method} {path}", warnings),
                },
                "observed": _text(
                    f"{summary}\n\n{observed}".strip(), TEXT_MAX, "An observation", warnings
                ),
                "inference": _text(f.get("inference"), TEXT_MAX, "An inference", warnings),
                "impact": _text(f.get("impact"), TEXT_MAX, "An impact", warnings),
                "remediation": _text(f.get("remediation"), TEXT_MAX, "A remediation", warnings),
                "verification": _text(f.get("verification"), TEXT_MAX, "A verification", warnings),
            }
        )
    by_outcome: dict[str, int] = {"finding": 0, "passed": 0, "skipped": 0, "error": 0}
    for r in results:
        if not isinstance(r, dict):
            raise ContractError("Each APIShield result must be an object.")
        outcome = r.get("outcome")
        if outcome in by_outcome:
            by_outcome[str(outcome)] += 1
        elif outcome == "inconclusive":
            by_outcome["skipped"] += 1
        if outcome != "passed":
            continue
        check, method, path = _str(r, "check_id"), _str(r, "method"), _str(r, "path")
        key = fingerprint(check, method, path)
        if key in open_keys:
            continue
        out.append(
            {
                "key": key,
                "rule_id": check,
                "rule_version": "1.0",
                "title": _title(f"{check} passed on {method} {path}", warnings),
                "severity": "info",
                "confidence": "high",
                "status": "resolved",
                "asset_hint": {
                    "type": "api_operation",
                    "identifier": _text(f"{method} {path}", SHORT_MAX, "An operation", warnings),
                },
                "observed": _text(r.get("reason"), TEXT_MAX, "A reason", warnings),
                "inference": "",
                "impact": "",
                "remediation": "",
                "verification": "",
            }
        )
    environment = run.get("environment") if isinstance(run.get("environment"), dict) else {}
    limitations = report.get("limitations")
    doc = {
        "format": "finding-exchange",
        "format_version": "1.0",
        "source": {
            "tool": "apishield",
            "tool_version": _text(report.get("generator") or "APIShield", SHORT_MAX, "", warnings),
            "run_id": _text(run.get("id") or "unknown", SHORT_MAX, "", warnings),
            "generated_at": str(report.get("generated_at") or ""),
            "scope": {
                "label": _title(
                    (environment or {}).get("label") or project.get("name") or "APIShield scan",
                    warnings,
                ),
                "details": {
                    "profile": _text(run.get("profile") or "unknown", SHORT_MAX, "", warnings),
                    "status": _text(run.get("status") or "unknown", SHORT_MAX, "", warnings),
                },
            },
            "is_demo": bool(project.get("is_demo")),
        },
        "coverage": {"tests_total": len(results), "by_outcome": by_outcome},
        "findings": out,
        "limitations": [
            _text(x, TEXT_MAX, "A limitation", warnings)
            for x in (limitations if isinstance(limitations, list) else [])
        ][:50],
    }
    return doc, warnings
