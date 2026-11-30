"""The finding-exchange v1 contract, the APIShield v1.0 adapter and re-import planning (M8,
PLAN §5). Pure: no database. Fixtures are real tool output (see the fixtures README)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from app.imports import contract
from app.imports.adapters import apishield_v1
from app.imports.plan import Known, classify, content_hash

ROOT = Path(__file__).resolve().parents[3]
CONTRACT = ROOT / "contracts" / "finding-exchange" / "v1"
FIXTURES = CONTRACT / "fixtures"
VALID = sorted(FIXTURES.glob("*.json")) + sorted((FIXTURES / "hostile").glob("*.json"))
INVALID = sorted((FIXTURES / "invalid").glob("*.json"))
SCHEMA = json.loads((CONTRACT / "schema.json").read_text(encoding="utf-8"))
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA, format_checker=jsonschema.FormatChecker())
BOLA = "0a6ec5173562c924e68db68c407aa74a7d7ec2701d6bbf4ce536df580494dbcd"


def _raw(path: Path) -> bytes:
    return path.read_bytes()


def test_the_packaged_schema_is_the_contract() -> None:
    """The API ships a copy (its build context is `api/`); it must equal the contract."""
    assert contract.SCHEMA_PATH.read_bytes() == (CONTRACT / "schema.json").read_bytes(), (
        "copy contracts/finding-exchange/v1/schema.json to app/imports/"
    )
    jsonschema.Draft202012Validator.check_schema(SCHEMA)


def test_the_seed_report_is_the_fixture() -> None:
    seed = ROOT / "api" / "app" / "seed" / "data" / "apishield-report-v1.0-vuln.json"
    assert seed.read_bytes() == (FIXTURES / "apishield-report-v1.0-vuln.json").read_bytes()


def test_there_are_fixtures_for_every_tool() -> None:
    names = {p.name for p in VALID}
    assert {
        "apishield-report-v1.0-vuln.json",
        "apishield-report-v1.0-fixed.json",
        "agentguard-export-v1.json",
        "cloudscope-export-v1.json",
    } <= names
    assert len(INVALID) >= 7


@pytest.mark.parametrize("path", VALID, ids=lambda p: p.name)
def test_every_valid_fixture_validates_and_loads(path: Path) -> None:
    doc, kind, _ = contract.load(_raw(path))
    assert not list(VALIDATOR.iter_errors(doc))  # the document handed on is schema-valid
    if path.name.startswith("apishield"):
        assert kind == "apishield-report-1.0"
    else:
        assert kind == "finding-exchange"
        assert not list(VALIDATOR.iter_errors(json.loads(path.read_text(encoding="utf-8"))))


@pytest.mark.parametrize("path", INVALID, ids=lambda p: p.name)
def test_every_invalid_fixture_is_refused_with_a_safe_message(path: Path) -> None:
    with pytest.raises(contract.ContractError) as excinfo:
        contract.load(_raw(path))
    message = str(excinfo.value)
    for leaked in ("onerror", "smuggled", "\x00", "<img", "exploit_payload", "ops-automation"):
        assert leaked not in message, message


def test_specific_refusals_name_the_problem() -> None:
    def msg(name: str) -> str:
        with pytest.raises(contract.ContractError) as excinfo:
            contract.load(_raw(FIXTURES / "invalid" / name))
        return str(excinfo.value)

    assert "only 1.x" in msg("wrong-major-version.json")
    assert "report_version 1.0" in msg("apishield-report-v2.0.json")
    assert "nested more than 20" in msg("deep-nesting.json")
    assert "not valid JSON" in msg("not-json.json")
    assert "additionalProperties" in msg("unknown-field.json")


def test_oversize_and_too_many_findings_are_refused() -> None:
    base = json.loads((FIXTURES / "cloudscope-export-v1.json").read_text(encoding="utf-8"))
    with pytest.raises(contract.ContractError, match="larger than 2 MB"):
        contract.load(b" " * (contract.MAX_BYTES + 1))
    many = copy.deepcopy(base)
    template = {
        **many["findings"][0],
        **dict.fromkeys(("observed", "inference", "impact", "remediation", "verification"), ""),
    }
    template.pop("framework_hints", None)
    many["findings"] = [{**template, "key": f"k{i}"} for i in range(2001)]
    raw = json.dumps(many).encode()
    assert len(raw) < contract.MAX_BYTES
    with pytest.raises(contract.ContractError, match="maxItems"):
        contract.load(raw)


@pytest.mark.parametrize(
    ("raw", "depth"),
    [
        (b"{}", 1),
        (b'{"a": [1, {"b": []}]}', 4),
        (b'{"a": "[[[[{{{{"}', 1),  # brackets inside strings do not count
        (b'{"a": "\\"[[["}', 1),
        (b"[" * 30 + b"]" * 30, 30),
    ],
)
def test_nesting_depth(raw: bytes, depth: int) -> None:
    assert contract.nesting_depth(raw) == depth


def test_apishield_adapter_golden() -> None:
    vuln = json.loads((FIXTURES / "apishield-report-v1.0-vuln.json").read_text(encoding="utf-8"))
    doc, warnings = apishield_v1.convert(vuln)
    assert warnings == []
    assert doc["source"]["tool"] == "apishield" and doc["source"]["is_demo"] is True
    open_ = {f["rule_id"]: f for f in doc["findings"] if f["status"] == "open"}
    assert set(open_) == {"APS-BOLA-001", "APS-ROLE-001", "APS-DATA-001"}
    bola = open_["APS-BOLA-001"]
    assert (
        bola["key"] == BOLA == apishield_v1.fingerprint("APS-BOLA-001", "GET", "/orders/{order_id}")
    )
    assert bola["asset_hint"] == {
        "type": "api_operation",
        "identifier": "GET /orders/{order_id}",
        "display": "GET /orders/{order_id}",
    }
    assert bola["severity"] == "high" and bola["confidence"] == "high"
    # Evidence, reproduction steps and the target URL are not carried over.
    text = json.dumps(doc)
    assert "Bearer" not in text and "target-lab:8000" not in text and "reproduction" not in text
    assert doc["coverage"]["tests_total"] == len(vuln["results"])


def test_apishield_fixed_run_resolves_by_the_same_fingerprint() -> None:
    fixed = json.loads((FIXTURES / "apishield-report-v1.0-fixed.json").read_text(encoding="utf-8"))
    doc, _ = apishield_v1.convert(fixed)
    resolved = {f["key"] for f in doc["findings"] if f["status"] == "resolved"}
    assert BOLA in resolved
    assert not [f for f in doc["findings"] if f["status"] == "open"]
    # An inconclusive result produces nothing: that operation stays not re-tested.
    inconclusive = [r for r in fixed["results"] if r["outcome"] == "inconclusive"]
    for r in inconclusive:
        assert apishield_v1.fingerprint(r["check_id"], r["method"], r["path"]) not in resolved


def _f(key: str, status: str = "open", title: str = "T") -> dict[str, Any]:
    return {
        "key": key,
        "status": status,
        "rule_id": "R-1",
        "rule_version": "1.0",
        "title": title,
        "severity": "high",
        "confidence": "high",
        "asset_hint": {"type": "other", "identifier": "x"},
        "observed": "",
        "inference": "",
        "impact": "",
        "remediation": "",
        "verification": "",
    }


def test_re_import_plan() -> None:
    same = _f("same")
    known = {
        "same": Known("open", content_hash(same)),
        "changed": Known("open", content_hash(_f("changed"))),
        "fixed": Known("open", content_hash(_f("fixed"))),
        "absent": Known("open", content_hash(_f("absent"))),
        "gone-already": Known("resolved", content_hash(_f("gone-already"))),
        "reopened": Known("resolved", content_hash(_f("reopened"))),
        "skipped": Known("open", content_hash(_f("skipped"))),
    }
    plan = classify(
        [
            same,
            _f("changed", title="New title"),
            _f("fixed", "resolved"),
            _f("reopened"),
            _f("skipped", "not_retested"),
            _f("brand-new"),
            _f("never-seen", "resolved"),
            _f("never-seen-2", "not_retested"),
        ],
        known,
    )
    assert plan.by_key == {
        "same": "unchanged",
        "changed": "updated",
        "fixed": "resolved",
        "reopened": "updated",
        "skipped": "not_retested",
        "brand-new": "new",
        "never-seen": "ignored",
        "never-seen-2": "ignored",
    }
    assert plan.absent == ["absent"]  # open, not in the file: not re-tested, never fixed
    assert plan.counts == {
        "new": 1,
        "updated": 2,
        "unchanged": 1,
        "resolved": 1,
        "not_retested": 2,
        "ignored": 2,
    }
