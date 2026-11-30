"""Effectiveness rules (PLAN §1.7, ADR-005). Pure functions, no I/O.

Effectiveness is never typed in. An assessor proposes a design and an operating conclusion;
`check_conclusion` refuses any proposal that the recorded tests and their evidence do not
support. A control's current effectiveness is then derived at read time by
`current_effectiveness` from its concluded assessments.

The rules, numbered as in the PLAN:
1. Design `effective` needs at least one design test that passed (with or without exceptions)
   and has at least one bound evidence version.
2. Operating `effective` needs design `effective`, and an operating test that passed, with a
   sample of at least 1, a population description and at least one bound evidence version.
3. A test that passed with exceptions allows `effective` only with an exception rationale.
   The result then reads "Effective, with exceptions".
4. Evidence that had expired when the test was performed, or whose integrity check failed,
   means `effective` is refused, with the reason.
5. A design that is `ineffective` forces operating `not_tested`. (Extension: so does a design
   that is `not_tested`; operating effectiveness cannot be judged without a design conclusion.)
Also, conservatively:
* any conclusion other than `not_tested` needs a rationale and at least one performed test of
  that kind (a `not_performed` record does not count);
* a failed test of a kind refuses `effective` for that kind (use `partially_effective` or
  `ineffective`, or run a new assessment).
"""

from __future__ import annotations

import calendar
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime
from typing import Literal

Conclusion = Literal["not_tested", "ineffective", "partially_effective", "effective"]
Kind = Literal["design", "operating"]
Result = Literal["pass", "pass_with_exceptions", "fail", "not_performed"]
NotTestedReason = Literal[
    "never_assessed", "expired", "integrity_failed", "operating_not_tested", "concluded_not_tested"
]

CONCLUSIONS: tuple[Conclusion, ...] = (
    "not_tested",
    "ineffective",
    "partially_effective",
    "effective",
)
PASSING: frozenset[str] = frozenset({"pass", "pass_with_exceptions"})
MIN_RATIONALE = 20


@dataclass(frozen=True)
class BoundEvidence:
    ref: str
    version_no: int
    expired_at_performance: bool  # review date before the day the test was performed
    integrity_failed: bool  # latest checksum verification is not a match


@dataclass(frozen=True)
class TestFacts:
    __test__ = False  # not a pytest class

    ref: str
    kind: Kind
    result: Result
    sample_size: int
    population_description: str
    exception_rationale: str
    evidence: tuple[BoundEvidence, ...]


@dataclass(frozen=True)
class Violation:
    """`kind` is the conclusion it concerns; `code` is stable for clients and tests."""

    kind: Kind
    code: str
    message: str


def _performed(tests: Sequence[TestFacts], kind: Kind) -> list[TestFacts]:
    return [t for t in tests if t.kind == kind and t.result != "not_performed"]


def _effective_violations(kind: Kind, tests: Sequence[TestFacts]) -> list[Violation]:
    """Why `effective` is not supported for this kind (empty when it is)."""
    out: list[Violation] = []
    performed = _performed(tests, kind)
    label = "design" if kind == "design" else "operating"
    qualifying = [t for t in performed if t.result in PASSING]
    if kind == "operating":
        qualifying = [
            t for t in qualifying if t.sample_size >= 1 and t.population_description.strip()
        ]
    if not qualifying:
        detail = (
            "a passing operating test with a sample of at least 1 and a population description"
            if kind == "operating"
            else "a passing design test"
        )
        out.append(Violation(kind, "no_passing_test", f"Effective needs {detail}."))
    elif not any(t.evidence for t in qualifying):
        out.append(
            Violation(
                kind,
                "no_bound_evidence",
                f"Effective needs at least one bound evidence version on a passing {label} test.",
            )
        )
    failed = [t.ref for t in performed if t.result == "fail"]
    if failed:
        out.append(
            Violation(
                kind,
                "failed_test",
                f"A {label} test failed ({', '.join(failed)}), so the {label} cannot be "
                "concluded effective.",
            )
        )
    unexplained = [
        t.ref
        for t in performed
        if t.result == "pass_with_exceptions" and not t.exception_rationale.strip()
    ]
    if unexplained:
        out.append(
            Violation(
                kind,
                "exception_rationale_missing",
                f"Exceptions without a rationale ({', '.join(unexplained)}): effective needs "
                "an exception rationale.",
            )
        )
    evidence = [e for t in performed for e in t.evidence]
    expired = sorted({f"{e.ref} v{e.version_no}" for e in evidence if e.expired_at_performance})
    if expired:
        out.append(
            Violation(
                kind,
                "expired_evidence",
                f"Evidence had expired when the test was performed ({', '.join(expired)}).",
            )
        )
    tampered = sorted({f"{e.ref} v{e.version_no}" for e in evidence if e.integrity_failed})
    if tampered:
        out.append(
            Violation(
                kind,
                "integrity_failed",
                f"Evidence failed its integrity check ({', '.join(tampered)}).",
            )
        )
    return out


def check_conclusion(
    *,
    design: Conclusion,
    operating: Conclusion,
    design_rationale: str | None,
    operating_rationale: str | None,
    tests: Sequence[TestFacts],
) -> list[Violation]:
    """Every reason the proposed conclusion is refused. Empty means it may be recorded."""
    out: list[Violation] = []
    for kind, conclusion, rationale in (
        ("design", design, design_rationale),
        ("operating", operating, operating_rationale),
    ):
        k: Kind = "design" if kind == "design" else "operating"
        if conclusion == "not_tested":
            continue
        if len((rationale or "").strip()) < MIN_RATIONALE:
            out.append(
                Violation(
                    k,
                    "rationale_required",
                    f"A {kind} conclusion needs a rationale of at least {MIN_RATIONALE} "
                    "characters.",
                )
            )
        if not _performed(tests, k):
            out.append(
                Violation(
                    k,
                    "no_performed_test",
                    f"A {kind} conclusion needs at least one performed {kind} test.",
                )
            )
        elif conclusion == "effective":
            out.extend(_effective_violations(k, tests))
    if operating == "effective" and design != "effective":
        out.append(
            Violation(
                "operating",
                "operating_needs_design_effective",
                "Operating effective needs design effective in the same assessment.",
            )
        )
    if design in ("ineffective", "not_tested") and operating != "not_tested":
        out.append(
            Violation(
                "operating",
                "design_gates_operating",
                "With a design that is ineffective or not tested, operating must be not tested.",
            )
        )
    return out


def with_exceptions(kind: Kind, conclusion: str, tests: Sequence[TestFacts]) -> bool:
    """ "Effective, with exceptions": effective, and a test of that kind had exceptions."""
    return conclusion == "effective" and any(
        t.result == "pass_with_exceptions" for t in _performed(tests, kind)
    )


def eligibility(tests: Sequence[TestFacts]) -> dict[Kind, dict[Conclusion, list[str]]]:
    """For the UI: per kind, which conclusions the recorded tests support (empty list) and
    why not otherwise. Rationale and the design/operating pairing are left to the form."""
    out: dict[Kind, dict[Conclusion, list[str]]] = {}
    for kind in ("design", "operating"):
        k: Kind = "design" if kind == "design" else "operating"
        per: dict[Conclusion, list[str]] = {"not_tested": []}
        performed = bool(_performed(tests, k))
        none = [f"No performed {kind} test is recorded."]
        for c in ("ineffective", "partially_effective"):
            per[c] = [] if performed else none
        per["effective"] = (
            [v.message for v in _effective_violations(k, tests)] if performed else none
        )
        out[k] = per
    return out


# --- validity and current effectiveness ----------------------------------------------------


def add_months(day: date, months: int) -> date:
    """Calendar months, clamped to the month's last day (31 Jan + 1 month = 28/29 Feb)."""
    index = day.month - 1 + months
    year, month = day.year + index // 12, index % 12 + 1
    return date(year, month, min(day.day, calendar.monthrange(year, month)[1]))


def valid_until(period_end: date, validity_months: int) -> date:
    return add_months(period_end, validity_months)


@dataclass(frozen=True)
class ConcludedAssessment:
    ref: str
    design: Conclusion
    operating: Conclusion
    concluded_at: datetime
    valid_until: date
    integrity_failed: bool
    with_exceptions: bool


@dataclass(frozen=True)
class Effectiveness:
    """`state` is what may be relied on today. `design` and `operating` are shown
    separately; neither ever reads `effective` when the assessment is expired or its evidence
    failed an integrity check."""

    state: Conclusion
    reason: NotTestedReason | None
    design: Conclusion
    operating: Conclusion
    with_exceptions: bool
    assessment_ref: str | None
    valid_until: date | None


NEVER = Effectiveness("not_tested", "never_assessed", "not_tested", "not_tested", False, None, None)


def _downgrade(c: Conclusion) -> Conclusion:
    return "not_tested" if c in ("effective", "partially_effective") else c


def current_effectiveness(concluded: Sequence[ConcludedAssessment], today: date) -> Effectiveness:
    """The latest concluded assessment that is still valid today decides. Otherwise the
    control is `not_tested`, with reason `never_assessed` or `expired`."""
    if not concluded:
        return NEVER
    valid = [a for a in concluded if a.valid_until >= today]
    if not valid:
        latest = max(concluded, key=lambda a: a.concluded_at)
        return Effectiveness(
            "not_tested",
            "expired",
            "not_tested",
            "not_tested",
            False,
            latest.ref,
            latest.valid_until,
        )
    a = max(valid, key=lambda x: x.concluded_at)
    if a.integrity_failed:
        design, operating = _downgrade(a.design), _downgrade(a.operating)
        state: Conclusion = "ineffective" if design == "ineffective" else operating
        reason: NotTestedReason | None = "integrity_failed" if state == "not_tested" else None
        return Effectiveness(state, reason, design, operating, False, a.ref, a.valid_until)
    if a.design == "ineffective":
        return Effectiveness(
            "ineffective", None, a.design, a.operating, False, a.ref, a.valid_until
        )
    reason = None
    if a.operating == "not_tested":
        reason = "concluded_not_tested" if a.design == "not_tested" else "operating_not_tested"
    return Effectiveness(
        a.operating, reason, a.design, a.operating, a.with_exceptions, a.ref, a.valid_until
    )


_NOT_TESTED_LABELS: dict[str, str] = {
    "never_assessed": "Not tested (never assessed)",
    "expired": "Not tested (assessment expired)",
    "integrity_failed": "Not tested (evidence integrity failed)",
    "operating_not_tested": "Not tested (operating effectiveness not tested)",
    "concluded_not_tested": "Not tested",
}


def label(e: Effectiveness) -> str:
    """The words shown everywhere. `not_tested` never reads as anything effective."""
    if e.state == "effective":
        return "Effective, with exceptions" if e.with_exceptions else "Effective"
    if e.state == "partially_effective":
        return "Partially effective"
    if e.state == "ineffective":
        return "Ineffective"
    return _NOT_TESTED_LABELS.get(e.reason or "", "Not tested")
