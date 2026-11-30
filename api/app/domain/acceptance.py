"""Risk acceptance state (M6, PLAN §1.4). Pure functions, no I/O.

Stored states are `requested`, `approved`, `rejected`, `revoked` and `withdrawn` (M7).
Two more are derived at read time, because nothing runs in the background (ADR-001):
* `superseded`: approved, but the risk's residual rating has changed since the approval bound
  it (the accepted risk is no longer the risk being accepted);
* `expired`: approved, and the expiry date has passed in the workspace's timezone (the
  expiry day itself still counts).
Only an approved acceptance that is neither is `active`, and only then is the risk accepted.
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import Literal

State = Literal["requested", "active", "rejected", "revoked", "withdrawn", "superseded", "expired"]


def state(
    *,
    status: str,
    expires_on: date,
    bound_residual_rating_id: uuid.UUID | None,
    current_residual_rating_id: uuid.UUID | None,
    today: date,
) -> State:
    if status == "requested":
        return "requested"
    if status == "rejected":
        return "rejected"
    if status == "revoked":
        return "revoked"
    if status == "withdrawn":
        return "withdrawn"
    if bound_residual_rating_id != current_residual_rating_id:
        return "superseded"
    if expires_on < today:
        return "expired"
    return "active"


def expiry_problem(expires_on: date, today: date, max_days: int) -> str | None:
    """Why an expiry date is not allowed, or None. It must be in the future and no further
    away than the workspace maximum."""
    if expires_on <= today:
        return "The expiry date must be in the future."
    if expires_on > today + timedelta(days=max_days):
        return f"The expiry date can be at most {max_days} days ahead."
    return None
