"""Remediation status flow and overdue state (M6). Pure functions, no I/O.

    open ─→ in_progress ─→ ready_for_validation ─(validate)→ closed
      │          ↑                  │
      │          └──────────────────┘  (validation not ready: back to work)
      └──────────┴────── cancelled  (from any open state)

`closed` is reachable only through validation by someone other than the action owner, with
evidence; it is never a plain status change. Closed and cancelled are terminal.
"""

from __future__ import annotations

from datetime import date
from typing import Literal

Status = Literal["open", "in_progress", "ready_for_validation", "closed", "cancelled"]
TERMINAL: frozenset[str] = frozenset({"closed", "cancelled"})

# Plain status changes a contributor may make (closing is separate: validation).
TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"in_progress", "ready_for_validation", "cancelled"}),
    "in_progress": frozenset({"open", "ready_for_validation", "cancelled"}),
    "ready_for_validation": frozenset({"in_progress", "cancelled"}),
    "closed": frozenset(),
    "cancelled": frozenset(),
}


def can_move(current: str, target: str) -> bool:
    return target in TRANSITIONS.get(current, frozenset())


def can_validate(current: str) -> bool:
    return current == "ready_for_validation"


def is_overdue(due_date: date, status: str, today: date) -> bool:
    """Overdue once the due date has passed in the workspace's timezone (the due day itself
    is not overdue), and only while the action is still open."""
    return status not in TERMINAL and due_date < today


def days_overdue(due_date: date, status: str, today: date) -> int:
    return (today - due_date).days if is_overdue(due_date, status, today) else 0
