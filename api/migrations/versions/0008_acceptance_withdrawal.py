"""Withdrawing an open acceptance request (M7).

M6 allowed one open request per risk and only its nominated approver could decide it. If that
approver left or lost the owner role, the request could never be decided, and no new request
could be made. `requested → withdrawn` closes that gap: the requester or any owner may
withdraw an open request (audited), after which a new request is possible.

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-30
"""

import importlib.util
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

WITHDRAW = """
    IF OLD.status = 'requested' AND NEW.status = 'withdrawn'
       AND NEW.decided_by IS NULL AND NEW.bound_residual_rating_id IS NULL THEN
        IF NEW.withdrawn_by IS DISTINCT FROM NEW.requested_by AND NOT EXISTS (
            SELECT 1 FROM workspace_members
            WHERE workspace_id = NEW.workspace_id AND user_id = NEW.withdrawn_by
              AND role = 'owner'
        ) THEN
            RAISE EXCEPTION 'only the requester or an owner can withdraw'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
"""


def _m6_guard() -> str:
    path = Path(__file__).with_name("0007_remediation_acceptance.py")
    spec = importlib.util.spec_from_file_location("m0007", path)
    assert spec is not None and spec.loader is not None  # noqa: S101
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    body: str = module.ACCEPTANCE_GUARD
    return body


def _replace_guard(body: str) -> None:
    op.execute(
        "CREATE OR REPLACE FUNCTION risk_acceptances_guard() RETURNS trigger "
        f"LANGUAGE plpgsql AS $$\nBEGIN\n{body}\nEND;\n$$;"
    )


def upgrade() -> None:
    op.add_column("risk_acceptances", sa.Column("withdrawn_by", sa.Uuid(), nullable=True))
    op.add_column(
        "risk_acceptances",
        sa.Column("withdrawn_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.drop_constraint("risk_acceptances_status", "risk_acceptances", type_="check")
    op.create_check_constraint(
        "risk_acceptances_status",
        "risk_acceptances",
        "status IN ('requested', 'approved', 'rejected', 'revoked', 'withdrawn')",
    )
    op.drop_constraint("risk_acceptances_decided_fields", "risk_acceptances", type_="check")
    op.create_check_constraint(
        "risk_acceptances_decided_fields",
        "risk_acceptances",
        "(status IN ('approved', 'rejected', 'revoked')) "
        "= (decided_by IS NOT NULL AND decided_at IS NOT NULL)",
    )
    op.create_check_constraint(
        "risk_acceptances_withdrawn_fields",
        "risk_acceptances",
        "(status = 'withdrawn') = (withdrawn_by IS NOT NULL AND withdrawn_at IS NOT NULL)",
    )
    guard = _m6_guard()
    marker = "    IF OLD.status = 'approved' AND NEW.status = 'revoked'"
    assert guard.count(marker) == 1  # noqa: S101
    _replace_guard(guard.replace(marker, WITHDRAW + marker))


def downgrade() -> None:
    # Withdrawn rows cannot be represented before 0008; the guard would refuse the delete.
    op.execute("ALTER TABLE risk_acceptances DISABLE TRIGGER risk_acceptances_guard")
    op.execute("DELETE FROM risk_acceptances WHERE status = 'withdrawn'")
    op.execute("ALTER TABLE risk_acceptances ENABLE TRIGGER risk_acceptances_guard")
    _replace_guard(_m6_guard())
    op.drop_constraint("risk_acceptances_withdrawn_fields", "risk_acceptances", type_="check")
    op.drop_constraint("risk_acceptances_decided_fields", "risk_acceptances", type_="check")
    op.create_check_constraint(
        "risk_acceptances_decided_fields",
        "risk_acceptances",
        "(status = 'requested') = (decided_by IS NULL AND decided_at IS NULL)",
    )
    op.drop_constraint("risk_acceptances_status", "risk_acceptances", type_="check")
    op.create_check_constraint(
        "risk_acceptances_status",
        "risk_acceptances",
        "status IN ('requested', 'approved', 'rejected', 'revoked')",
    )
    op.drop_column("risk_acceptances", "withdrawn_at")
    op.drop_column("risk_acceptances", "withdrawn_by")
