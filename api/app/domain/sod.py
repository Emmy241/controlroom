"""Separation-of-duties rules (PLAN §1.3). Pure functions; enforced server-side.

M5 adds the assessment rule. Risk acceptance and remediation validation arrive in M6.
"""

from __future__ import annotations

import uuid

SELF_ASSESSMENT = "self-assessment"


def conclusion_blocked(concluder_id: uuid.UUID, control_owner_id: uuid.UUID) -> str | None:
    """The control owner may not conclude an assessment of their own control (PLAN Q4: block,
    rather than allow with a label). Returns the reason, or None when allowed."""
    if concluder_id == control_owner_id:
        return SELF_ASSESSMENT
    return None
