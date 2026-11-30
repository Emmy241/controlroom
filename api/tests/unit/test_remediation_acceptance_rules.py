"""M6 domain rules: the remediation status flow, overdue across timezones, acceptance state
derivation and expiry, and the separation-of-duties rules. Pure domain, no database."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime

import pytest

from app.domain import acceptance, remediation, sod
from app.domain.evidence import local_today

A, B, C = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()


@pytest.mark.parametrize(
    ("current", "target", "allowed"),
    [
        ("open", "in_progress", True),
        ("open", "ready_for_validation", True),
        ("open", "cancelled", True),
        ("in_progress", "open", True),
        ("ready_for_validation", "in_progress", True),
        ("ready_for_validation", "cancelled", True),
        ("open", "closed", False),  # closing is validation, never a plain move
        ("ready_for_validation", "closed", False),
        ("ready_for_validation", "open", False),
        ("closed", "in_progress", False),
        ("cancelled", "open", False),
        ("open", "open", False),
    ],
)
def test_status_flow(current: str, target: str, allowed: bool) -> None:
    assert remediation.can_move(current, target) is allowed


def test_only_ready_actions_can_be_validated() -> None:
    assert [s for s in remediation.TRANSITIONS if remediation.can_validate(s)] == [
        "ready_for_validation"
    ]


@pytest.mark.parametrize(
    ("due", "status", "overdue", "days"),
    [
        (date(2026, 11, 29), "open", True, 1),
        (date(2026, 11, 30), "in_progress", False, 0),  # due today: not overdue yet
        (date(2026, 12, 1), "open", False, 0),
        (date(2026, 11, 1), "closed", False, 0),
        (date(2026, 11, 1), "cancelled", False, 0),
        (date(2026, 11, 1), "ready_for_validation", True, 29),
    ],
)
def test_overdue(due: date, status: str, overdue: bool, days: int) -> None:
    today = date(2026, 11, 30)
    assert remediation.is_overdue(due, status, today) is overdue
    assert remediation.days_overdue(due, status, today) == days


@pytest.mark.parametrize(
    ("zone", "expected"),
    [
        ("Pacific/Kiritimati", True),  # UTC+14: already 1 Dec, so a 30 Nov due date has passed
        ("UTC", False),
        ("Europe/London", False),
        ("Pacific/Honolulu", False),  # UTC-10: still 30 Nov
    ],
)
def test_overdue_across_timezones(zone: str, expected: bool) -> None:
    """At 12:00 UTC on 30 Nov, an action due 30 Nov is overdue only where it is already
    1 Dec. The same instant, a different verdict per workspace timezone."""
    instant = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
    today = local_today(zone, instant)
    assert remediation.is_overdue(date(2026, 11, 30), "open", today) is expected


def test_overdue_late_evening_in_honolulu() -> None:
    instant = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)  # 30 Nov 22:00 in Honolulu
    assert not remediation.is_overdue(
        date(2026, 11, 30), "open", local_today("Pacific/Honolulu", instant)
    )
    assert remediation.is_overdue(date(2026, 11, 30), "open", local_today("UTC", instant))


R1, R2 = uuid.uuid4(), uuid.uuid4()


@pytest.mark.parametrize(
    ("status", "expires", "bound", "current", "state"),
    [
        ("requested", date(2027, 1, 1), None, R1, "requested"),
        ("rejected", date(2027, 1, 1), None, R1, "rejected"),
        ("revoked", date(2027, 1, 1), R1, R1, "revoked"),
        ("approved", date(2027, 1, 1), R1, R1, "active"),
        ("approved", date(2026, 11, 30), R1, R1, "active"),  # the expiry day still counts
        ("approved", date(2026, 11, 29), R1, R1, "expired"),
        ("approved", date(2027, 1, 1), R1, R2, "superseded"),  # residual re-rated
        ("approved", date(2026, 1, 1), R1, R2, "superseded"),
        ("approved", date(2027, 1, 1), R1, None, "superseded"),
    ],
)
def test_acceptance_state(
    status: str, expires: date, bound: uuid.UUID | None, current: uuid.UUID | None, state: str
) -> None:
    assert (
        acceptance.state(
            status=status,
            expires_on=expires,
            bound_residual_rating_id=bound,
            current_residual_rating_id=current,
            today=date(2026, 11, 30),
        )
        == state
    )


@pytest.mark.parametrize(
    ("expires", "problem"),
    [
        (date(2026, 11, 30), "future"),
        (date(2026, 11, 29), "future"),
        (date(2026, 12, 1), None),
        (date(2027, 11, 30), None),  # exactly 365 days
        (date(2027, 12, 1), "at most 365 days"),
    ],
)
def test_expiry_window(expires: date, problem: str | None) -> None:
    found = acceptance.expiry_problem(expires, date(2026, 11, 30), 365)
    assert (found is None) if problem is None else (problem in (found or ""))


@pytest.mark.parametrize(
    ("approver", "is_owner", "reason"),
    [
        (A, True, sod.ACCEPTANCE_SELF),  # A requested
        (B, True, sod.ACCEPTANCE_RISK_OWNER),  # B owns the risk
        (C, False, sod.ACCEPTANCE_NOT_OWNER),
        (C, True, None),
    ],
)
def test_approver_rules(approver: uuid.UUID, is_owner: bool, reason: str | None) -> None:
    assert (
        sod.approver_problem(approver, requester_id=A, risk_owner_id=B, approver_is_owner=is_owner)
        == reason
    )


def test_only_the_nominated_approver_decides() -> None:
    other = uuid.uuid4()
    kwargs = {"requester_id": A, "risk_owner_id": B, "decider_is_owner": True}
    assert sod.decision_blocked(C, nominated_id=C, **kwargs) is None  # type: ignore[arg-type]
    assert sod.decision_blocked(other, nominated_id=C, **kwargs) == sod.ACCEPTANCE_NOT_NOMINATED  # type: ignore[arg-type]
    assert sod.decision_blocked(A, nominated_id=C, **kwargs) == sod.ACCEPTANCE_SELF  # type: ignore[arg-type]


def test_one_owner_alone_can_never_approve() -> None:
    """With a single owner who is the requester or the risk owner, nobody qualifies: that is
    intentional (PLAN §1.3), and the demo seed has two owners."""
    for approver in (A, B):
        assert sod.approver_problem(
            approver, requester_id=A, risk_owner_id=B, approver_is_owner=True
        )


@pytest.mark.parametrize(
    ("validator", "can_assess", "reason"),
    [(A, True, sod.VALIDATION_SELF), (B, False, sod.VALIDATION_ROLE), (B, True, None)],
)
def test_validation_rules(validator: uuid.UUID, can_assess: bool, reason: str | None) -> None:
    assert (
        sod.validation_blocked(validator, action_owner_id=A, validator_can_assess=can_assess)
        == reason
    )
