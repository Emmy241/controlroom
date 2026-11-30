"""Separation-of-duties rules (PLAN §1.3). Pure functions; enforced server-side.

M5 adds the assessment rule; M6 adds risk acceptance and remediation validation.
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


ACCEPTANCE_SELF = "self-approval"
ACCEPTANCE_RISK_OWNER = "risk owner"
ACCEPTANCE_NOT_OWNER = "not an owner"
ACCEPTANCE_NOT_NOMINATED = "not the nominated approver"
VALIDATION_SELF = "own action"
VALIDATION_ROLE = "not an assessor or owner"


def approver_problem(
    approver_id: uuid.UUID,
    *,
    requester_id: uuid.UUID,
    risk_owner_id: uuid.UUID,
    approver_is_owner: bool,
) -> str | None:
    """Who may approve or reject a risk acceptance (PLAN §1.3): an owner who is neither the
    requester nor the risk owner. With a single owner, nobody can approve (intentional)."""
    if approver_id == requester_id:
        return ACCEPTANCE_SELF
    if approver_id == risk_owner_id:
        return ACCEPTANCE_RISK_OWNER
    if not approver_is_owner:
        return ACCEPTANCE_NOT_OWNER
    return None


def decision_blocked(
    decider_id: uuid.UUID,
    *,
    nominated_id: uuid.UUID,
    requester_id: uuid.UUID,
    risk_owner_id: uuid.UUID,
    decider_is_owner: bool,
) -> str | None:
    """The decision is made by the nominated approver, re-checked now (the risk owner or a
    role may have changed since the request)."""
    problem = approver_problem(
        decider_id,
        requester_id=requester_id,
        risk_owner_id=risk_owner_id,
        approver_is_owner=decider_is_owner,
    )
    if problem is not None:
        return problem
    if decider_id != nominated_id:
        return ACCEPTANCE_NOT_NOMINATED
    return None


def validation_blocked(
    validator_id: uuid.UUID, *, action_owner_id: uuid.UUID, validator_can_assess: bool
) -> str | None:
    """Remediation closure (PLAN §1.3): an assessor or owner other than the action owner."""
    if validator_id == action_owner_id:
        return VALIDATION_SELF
    if not validator_can_assess:
        return VALIDATION_ROLE
    return None
