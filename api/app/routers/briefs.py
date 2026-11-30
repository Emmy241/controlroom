"""Small response builders shared by several routers (kept apart to avoid import cycles)."""

from __future__ import annotations

import uuid

from app.models import Control, ControlStatus, Risk, RiskStatus, User
from app.schemas import ControlBrief, OwnerOut, RiskBrief


def owner_out(user: User, members: set[uuid.UUID]) -> OwnerOut:
    return OwnerOut(user_id=user.id, display_name=user.display_name, is_member=user.id in members)


def risk_brief(r: Risk) -> RiskBrief:
    return RiskBrief(
        id=r.id,
        ref=r.ref,
        title=r.title,
        status=RiskStatus(r.status),
        archived=r.archived_at is not None,
    )


def control_brief(c: Control) -> ControlBrief:
    return ControlBrief(
        id=c.id,
        ref=c.ref,
        title=c.title,
        status=ControlStatus(c.status),
        archived=c.archived_at is not None,
    )
