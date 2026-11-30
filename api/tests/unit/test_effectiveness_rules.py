"""The §1.7 rule table (ADR-005): every rule, positive and negative, plus derivation of current
effectiveness, validity, labels and the separation-of-duties rule. Pure domain, no database."""

from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import UTC, date, datetime

import pytest

from app.domain.effectiveness import (
    NEVER,
    BoundEvidence,
    ConcludedAssessment,
    Conclusion,
    Effectiveness,
    TestFacts,
    add_months,
    check_conclusion,
    current_effectiveness,
    eligibility,
    label,
    valid_until,
    with_exceptions,
)
from app.domain.sod import SELF_ASSESSMENT, conclusion_blocked

WHY = "Sample results support this conclusion."
EV = BoundEvidence("EVD-001", 1, expired_at_performance=False, integrity_failed=False)


def t(kind: str = "design", result: str = "pass", **kw: object) -> TestFacts:
    base = TestFacts(
        ref="TST-001",
        kind=kind,  # type: ignore[arg-type]
        result=result,  # type: ignore[arg-type]
        sample_size=1 if kind == "design" else 25,
        population_description="All admin accounts",
        exception_rationale="",
        evidence=(EV,),
    )
    return replace(base, **kw)  # type: ignore[arg-type]


def codes(design: str, operating: str, tests: list[TestFacts], **kw: str | None) -> set[str]:
    return {
        v.code
        for v in check_conclusion(
            design=design,  # type: ignore[arg-type]
            operating=operating,  # type: ignore[arg-type]
            design_rationale=kw.get("design_rationale", WHY),
            operating_rationale=kw.get("operating_rationale", WHY),
            tests=tests,
        )
    }


GOOD = [t(), t("operating")]


@pytest.mark.parametrize(
    ("design", "operating", "tests", "refused"),
    [
        # Rule 1: design effective needs a passing design test with bound evidence.
        ("effective", "not_tested", [t()], set()),
        (
            "effective",
            "not_tested",
            [t(result="pass_with_exceptions", exception_rationale="ok")],
            set(),
        ),
        ("effective", "not_tested", [t(evidence=())], {"no_bound_evidence"}),
        ("effective", "not_tested", [t(result="fail")], {"no_passing_test", "failed_test"}),
        ("effective", "not_tested", [t("operating")], {"no_performed_test"}),
        ("effective", "not_tested", [t(result="not_performed")], {"no_performed_test"}),
        ("effective", "not_tested", [], {"no_performed_test"}),
        # Rule 2: operating effective needs design effective and a sampled passing test.
        ("effective", "effective", GOOD, set()),
        ("partially_effective", "effective", GOOD, {"operating_needs_design_effective"}),
        ("effective", "effective", [t(), t("operating", sample_size=0)], {"no_passing_test"}),
        (
            "effective",
            "effective",
            [t(), t("operating", population_description="  ")],
            {"no_passing_test"},
        ),
        ("effective", "effective", [t(), t("operating", evidence=())], {"no_bound_evidence"}),
        ("effective", "effective", [t()], {"no_performed_test"}),
        # Rule 3: exceptions need a rationale for effective.
        (
            "effective",
            "effective",
            [t(), t("operating", result="pass_with_exceptions")],
            {"exception_rationale_missing"},
        ),
        (
            "effective",
            "effective",
            [t(), t("operating", result="pass_with_exceptions", exception_rationale="Isolated.")],
            set(),
        ),
        (
            "effective",
            "partially_effective",
            [t(), t("operating", result="pass_with_exceptions")],
            set(),
        ),
        # Rule 4: evidence expired at performance or failing integrity refuses effective.
        (
            "effective",
            "not_tested",
            [t(evidence=(replace(EV, expired_at_performance=True),))],
            {"expired_evidence"},
        ),
        (
            "effective",
            "effective",
            [t(), t("operating", evidence=(replace(EV, integrity_failed=True),))],
            {"integrity_failed"},
        ),
        (
            "partially_effective",
            "not_tested",
            [t(evidence=(replace(EV, expired_at_performance=True),))],
            set(),
        ),
        # An additional, failed test of the same kind also refuses effective.
        ("effective", "not_tested", [t(), t(result="fail")], {"failed_test"}),
        ("partially_effective", "not_tested", [t(), t(result="fail")], set()),
        # Rule 5: a design that is ineffective (or not tested) forces operating not tested.
        ("ineffective", "not_tested", [t(result="fail")], set()),
        (
            "ineffective",
            "ineffective",
            [t(result="fail"), t("operating", result="fail")],
            {"design_gates_operating"},
        ),
        ("not_tested", "partially_effective", [t("operating")], {"design_gates_operating"}),
        (
            "not_tested",
            "effective",
            GOOD,
            {"design_gates_operating", "operating_needs_design_effective"},
        ),
        # Nothing tested is always a possible (honest) conclusion.
        ("not_tested", "not_tested", [], set()),
        # Any real conclusion needs a performed test of its kind.
        ("ineffective", "not_tested", [], {"no_performed_test"}),
        ("partially_effective", "not_tested", [t(result="not_performed")], {"no_performed_test"}),
    ],
)
def test_conclusion_rule_table(
    design: str, operating: str, tests: list[TestFacts], refused: set[str]
) -> None:
    assert codes(design, operating, tests) == refused


@pytest.mark.parametrize("rationale", [None, "", "   ", "x" * 19])
def test_a_real_conclusion_needs_a_rationale(rationale: str | None) -> None:
    assert "rationale_required" in codes(
        "effective", "not_tested", [t()], design_rationale=rationale
    )
    assert "rationale_required" not in codes(
        "not_tested", "not_tested", [], design_rationale=rationale, operating_rationale=rationale
    )


def test_violations_name_the_evidence_and_tests() -> None:
    (v,) = check_conclusion(
        design="effective",
        operating="not_tested",
        design_rationale=WHY,
        operating_rationale=None,
        tests=[t(evidence=(BoundEvidence("EVD-004", 2, True, False),))],
    )
    assert "EVD-004 v2" in v.message and v.kind == "design"


def test_with_exceptions_only_for_effective() -> None:
    tests = [t(result="pass_with_exceptions", exception_rationale="ok")]
    assert with_exceptions("design", "effective", tests)
    assert not with_exceptions("design", "partially_effective", tests)
    assert not with_exceptions("operating", "effective", tests)


def test_eligibility_explains_what_is_missing() -> None:
    nothing = eligibility([])
    assert nothing["design"]["not_tested"] == []
    assert nothing["design"]["effective"] == ["No performed design test is recorded."]
    ready = eligibility(GOOD)
    assert ready["design"]["effective"] == [] and ready["operating"]["effective"] == []
    stale = eligibility([t(evidence=(replace(EV, expired_at_performance=True),))])
    assert "expired" in stale["design"]["effective"][0]
    assert stale["design"]["partially_effective"] == []


@pytest.mark.parametrize(
    ("day", "months", "expected"),
    [
        (date(2026, 3, 31), 12, date(2027, 3, 31)),
        (date(2026, 1, 31), 1, date(2026, 2, 28)),
        (date(2027, 1, 31), 13, date(2028, 2, 29)),  # leap year
        (date(2026, 12, 15), 1, date(2027, 1, 15)),
        (date(2026, 6, 30), 36, date(2029, 6, 30)),
    ],
)
def test_add_months(day: date, months: int, expected: date) -> None:
    assert add_months(day, months) == expected
    assert valid_until(day, months) == expected


def concluded(
    design: Conclusion = "effective",
    operating: Conclusion = "effective",
    *,
    ref: str = "ASM-001",
    at: int = 1,
    until: date = date(2027, 6, 30),
    integrity_failed: bool = False,
    exceptions: bool = False,
) -> ConcludedAssessment:
    return ConcludedAssessment(
        ref=ref,
        design=design,
        operating=operating,
        concluded_at=datetime(2026, 1, at, tzinfo=UTC),
        valid_until=until,
        integrity_failed=integrity_failed,
        with_exceptions=exceptions,
    )


TODAY = date(2026, 11, 30)


@pytest.mark.parametrize(
    ("items", "state", "reason", "text"),
    [
        ([], "not_tested", "never_assessed", "Not tested (never assessed)"),
        ([concluded()], "effective", None, "Effective"),
        ([concluded(exceptions=True)], "effective", None, "Effective, with exceptions"),
        (
            [concluded(until=date(2026, 11, 29))],
            "not_tested",
            "expired",
            "Not tested (assessment expired)",
        ),
        ([concluded(until=TODAY)], "effective", None, "Effective"),  # valid on its last day
        (
            [concluded(integrity_failed=True)],
            "not_tested",
            "integrity_failed",
            "Not tested (evidence integrity failed)",
        ),
        (
            [concluded("effective", "not_tested")],
            "not_tested",
            "operating_not_tested",
            "Not tested (operating effectiveness not tested)",
        ),
        ([concluded("ineffective", "not_tested")], "ineffective", None, "Ineffective"),
        (
            [concluded("ineffective", "not_tested", integrity_failed=True)],
            "ineffective",
            None,
            "Ineffective",
        ),
        (
            [concluded("effective", "partially_effective")],
            "partially_effective",
            None,
            "Partially effective",
        ),
        (
            [concluded("not_tested", "not_tested")],
            "not_tested",
            "concluded_not_tested",
            "Not tested",
        ),
        # The latest current assessment decides; an expired newer one does not count.
        (
            [
                concluded(ref="ASM-001", at=1),
                concluded("ineffective", "not_tested", ref="ASM-002", at=2),
            ],
            "ineffective",
            None,
            "Ineffective",
        ),
        (
            [
                concluded(ref="ASM-001", at=1),
                concluded("ineffective", "not_tested", ref="ASM-002", at=2, until=date(2026, 1, 1)),
            ],
            "effective",
            None,
            "Effective",
        ),
    ],
)
def test_current_effectiveness(
    items: list[ConcludedAssessment], state: str, reason: str | None, text: str
) -> None:
    e = current_effectiveness(items, TODAY)
    assert (e.state, e.reason, label(e)) == (state, reason, text)


def test_expired_and_integrity_failed_never_show_effective_parts() -> None:
    expired = current_effectiveness([concluded(until=date(2025, 1, 1))], TODAY)
    failed = current_effectiveness([concluded(integrity_failed=True)], TODAY)
    for e in (expired, failed, NEVER):
        assert "effective" not in (e.design, e.operating, e.state)
        assert "partially_effective" not in (e.design, e.operating, e.state)


@pytest.mark.parametrize("state", ["not_tested"])
@pytest.mark.parametrize(
    "reason",
    [
        "never_assessed",
        "expired",
        "integrity_failed",
        "operating_not_tested",
        "concluded_not_tested",
    ],
)
def test_not_tested_never_reads_as_effective(state: str, reason: str) -> None:
    e = Effectiveness(state, reason, "not_tested", "not_tested", True, None, None)  # type: ignore[arg-type]
    words = label(e).lower()
    assert words.startswith("not tested")
    assert "effective" not in words.replace("operating effectiveness", "")


def test_self_assessment_is_blocked() -> None:
    owner, other = uuid.uuid4(), uuid.uuid4()
    assert conclusion_blocked(owner, owner) == SELF_ASSESSMENT == "self-assessment"
    assert conclusion_blocked(other, owner) is None
