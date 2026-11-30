"""Remediation actions and risk acceptances (M6, PLAN §1.3, §1.4).

* `remediation_actions` link to a risk and/or a control, with an owner, a due date and the
  status flow `open → in_progress → ready_for_validation → closed`, or `cancelled`. Closing
  needs a validator who is an assessor or owner and not the action owner, a validation note
  and at least one bound evidence version (CHECKs + guard trigger). Closed and cancelled
  actions never change. Overdue is derived at read time.
* `remediation_validation_evidence` binds evidence versions with their hash; append-only.
* `risk_acceptances`: requested with a rationale, an expiry and a nominated approver; decided
  (approve/reject) only by that approver, who must be an owner and neither the requester nor
  the risk owner; approval binds the current residual rating. `approved → revoked` is the
  only later change. `expired` and `superseded` are derived at read time (ADR-001).
* `workspaces.acceptance_max_days` (default 365) caps an acceptance's expiry.

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ts(name: str, nullable: bool = False) -> sa.Column[object]:
    if nullable:
        return sa.Column(name, sa.DateTime(timezone=True), nullable=True)
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())


def _trigger(table: str, body: str) -> None:
    op.execute(
        f"CREATE FUNCTION {table}_guard() RETURNS trigger LANGUAGE plpgsql AS $$\n"
        f"BEGIN\n{body}\nEND;\n$$;"
    )
    op.execute(
        f"CREATE TRIGGER {table}_guard BEFORE INSERT OR UPDATE OR DELETE ON {table} "
        f"FOR EACH ROW EXECUTE FUNCTION {table}_guard();"
    )
    op.execute(
        f"CREATE FUNCTION {table}_no_truncate() RETURNS trigger LANGUAGE plpgsql AS $$\n"
        f"BEGIN RAISE EXCEPTION '{table} cannot be truncated' "
        "USING ERRCODE = 'insufficient_privilege'; END;\n$$;"
    )
    op.execute(
        f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
        f"FOR EACH STATEMENT EXECUTE FUNCTION {table}_no_truncate();"
    )


REMEDIATION_GUARD = """
    IF TG_OP = 'DELETE' THEN
        IF NOT EXISTS (SELECT 1 FROM workspaces WHERE id = OLD.workspace_id)
           OR (OLD.risk_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM risks WHERE id = OLD.risk_id))
           OR (OLD.control_id IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM controls WHERE id = OLD.control_id)) THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'remediation actions are never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.status IN ('closed', 'cancelled') THEN
        RAISE EXCEPTION 'a closed or cancelled remediation action cannot change'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.status = 'closed' THEN
        IF TG_OP = 'INSERT' OR NOT EXISTS (
            SELECT 1 FROM remediation_validation_evidence WHERE remediation_id = NEW.id
        ) THEN
            RAISE EXCEPTION 'closing needs validation evidence'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM workspace_members
            WHERE workspace_id = NEW.workspace_id AND user_id = NEW.validated_by
              AND role IN ('assessor', 'owner')
        ) THEN
            RAISE EXCEPTION 'the validator must be an assessor or owner'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
"""

REMEDIATION_EVIDENCE_GUARD = """
    IF TG_OP = 'DELETE' THEN
        IF NOT EXISTS (SELECT 1 FROM remediation_actions WHERE id = OLD.remediation_id)
           OR NOT EXISTS (SELECT 1 FROM workspaces WHERE id = OLD.workspace_id) THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'validation evidence cannot be deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'remediation_validation_evidence is append-only (UPDATE rejected)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF EXISTS (
        SELECT 1 FROM remediation_actions
        WHERE id = NEW.remediation_id AND status IN ('closed', 'cancelled')
    ) THEN
        RAISE EXCEPTION 'the remediation action is closed or cancelled'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.sha256_at_binding IS DISTINCT FROM (
        SELECT sha256 FROM evidence_versions WHERE id = NEW.evidence_version_id
    ) THEN
        RAISE EXCEPTION 'sha256_at_binding must equal the version hash'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
"""

ACCEPTANCE_GUARD = """
    IF TG_OP = 'DELETE' THEN
        IF NOT EXISTS (SELECT 1 FROM risks WHERE id = OLD.risk_id) THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'risk acceptances are never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'requested' THEN
            RAISE EXCEPTION 'an acceptance starts as requested' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.risk_id IS DISTINCT FROM OLD.risk_id
       OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
       OR NEW.ref IS DISTINCT FROM OLD.ref
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by
       OR NEW.approver_user_id IS DISTINCT FROM OLD.approver_user_id
       OR NEW.rationale IS DISTINCT FROM OLD.rationale
       OR NEW.expires_on IS DISTINCT FROM OLD.expires_on
       OR NEW.requested_at IS DISTINCT FROM OLD.requested_at THEN
        RAISE EXCEPTION 'the request itself cannot change' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.status = 'requested' AND NEW.status IN ('approved', 'rejected') THEN
        -- Separation of duties (PLAN §1.3): the decider is the nominated approver, an owner,
        -- and neither the requester (CHECK) nor the risk owner.
        IF NOT EXISTS (
            SELECT 1 FROM workspace_members
            WHERE workspace_id = NEW.workspace_id AND user_id = NEW.decided_by AND role = 'owner'
        ) OR EXISTS (
            SELECT 1 FROM risks WHERE id = NEW.risk_id AND owner_user_id = NEW.decided_by
        ) THEN
            RAISE EXCEPTION 'the decider must be an owner other than the risk owner'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.status = 'approved' AND NOT EXISTS (
            SELECT 1 FROM risk_ratings
            WHERE id = NEW.bound_residual_rating_id AND risk_id = NEW.risk_id
              AND kind = 'residual'
        ) THEN
            RAISE EXCEPTION 'an approval binds a residual rating of this risk'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.status = 'approved' AND (
            NEW.expires_on < (NEW.decided_at::date - 1)
            OR NEW.expires_on > NEW.decided_at::date + 1 + (
                SELECT acceptance_max_days FROM workspaces WHERE id = NEW.workspace_id
            )
        ) THEN
            RAISE EXCEPTION 'the expiry is outside the allowed window'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.status = 'approved' AND NEW.status = 'revoked'
       AND NEW.decided_by IS NOT DISTINCT FROM OLD.decided_by
       AND NEW.decided_at IS NOT DISTINCT FROM OLD.decided_at
       AND NEW.bound_residual_rating_id IS NOT DISTINCT FROM OLD.bound_residual_rating_id THEN
        IF NOT EXISTS (
            SELECT 1 FROM workspace_members
            WHERE workspace_id = NEW.workspace_id AND user_id = NEW.revoked_by AND role = 'owner'
        ) THEN
            RAISE EXCEPTION 'only an owner can revoke' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'acceptance transition % -> % is not allowed', OLD.status, NEW.status
        USING ERRCODE = 'insufficient_privilege';
"""


def upgrade() -> None:
    op.add_column(
        "workspaces",
        sa.Column(
            "acceptance_max_days", sa.SmallInteger(), nullable=False, server_default=sa.text("365")
        ),
    )
    op.create_check_constraint(
        "workspaces_acceptance_max_days", "workspaces", "acceptance_max_days BETWEEN 1 AND 1095"
    )

    op.create_table(
        "remediation_actions",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("ref", sa.String(12), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("risk_id", sa.Uuid(), nullable=True),
        sa.Column("control_id", sa.Uuid(), nullable=True),
        sa.Column("owner_user_id", sa.Uuid(), nullable=False),
        sa.Column("due_date", sa.Date(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("validated_by", sa.Uuid(), nullable=True),
        _ts("validated_at", nullable=True),
        sa.Column("validation_note", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        _ts("created_at"),
        _ts("updated_at"),
        sa.PrimaryKeyConstraint("id", name="pk_remediation_actions"),
        sa.ForeignKeyConstraint(
            ["workspace_id", "risk_id"],
            ["risks.workspace_id", "risks.id"],
            name="fk_remediation_actions_risk_id_risks",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["workspace_id", "control_id"],
            ["controls.workspace_id", "controls.id"],
            name="fk_remediation_actions_control_id_controls",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"], ["users.id"], name="fk_remediation_actions_owner_user_id_users"
        ),
        sa.UniqueConstraint("workspace_id", "id", name="uq_remediation_actions_workspace_id_id"),
        sa.UniqueConstraint("workspace_id", "ref", name="uq_remediation_actions_ref"),
        sa.CheckConstraint(
            "risk_id IS NOT NULL OR control_id IS NOT NULL", name="remediation_actions_linked"
        ),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'ready_for_validation', 'closed', 'cancelled')",
            name="remediation_actions_status",
        ),
        sa.CheckConstraint(
            "(status = 'closed') = (validated_by IS NOT NULL AND validated_at IS NOT NULL "
            "AND validation_note IS NOT NULL)",
            name="remediation_actions_closed_validated",
        ),
        # Separation of duties: the action owner never validates their own action.
        sa.CheckConstraint(
            "validated_by IS NULL OR validated_by <> owner_user_id",
            name="remediation_independent_validator",
        ),
        sa.CheckConstraint(
            "validation_note IS NULL OR char_length(btrim(validation_note)) >= 20",
            name="remediation_actions_validation_note",
        ),
    )
    op.create_index("ix_remediation_actions_workspace_id", "remediation_actions", ["workspace_id"])
    op.create_index("ix_remediation_actions_risk_id", "remediation_actions", ["risk_id"])
    op.create_index("ix_remediation_actions_control_id", "remediation_actions", ["control_id"])

    op.create_table(
        "remediation_validation_evidence",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("remediation_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_version_id", sa.Uuid(), nullable=False),
        sa.Column("sha256_at_binding", sa.String(64), nullable=True),
        _ts("bound_at"),
        sa.PrimaryKeyConstraint("id", name="pk_remediation_validation_evidence"),
        sa.ForeignKeyConstraint(
            ["workspace_id", "remediation_id"],
            ["remediation_actions.workspace_id", "remediation_actions.id"],
            name="fk_remediation_evidence_remediation_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["workspace_id", "evidence_version_id"],
            ["evidence_versions.workspace_id", "evidence_versions.id"],
            name="fk_remediation_evidence_version_id",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "remediation_id", "evidence_version_id", name="uq_remediation_evidence"
        ),
    )
    op.create_index(
        "ix_remediation_validation_evidence_remediation_id",
        "remediation_validation_evidence",
        ["remediation_id"],
    )
    op.create_index(
        "ix_remediation_validation_evidence_evidence_version_id",
        "remediation_validation_evidence",
        ["evidence_version_id"],
    )

    op.create_table(
        "risk_acceptances",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("ref", sa.String(12), nullable=False),
        sa.Column("risk_id", sa.Uuid(), nullable=False),
        sa.Column("requested_by", sa.Uuid(), nullable=False),
        sa.Column("approver_user_id", sa.Uuid(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("expires_on", sa.Date(), nullable=False),
        sa.Column("status", sa.String(10), nullable=False),
        sa.Column("bound_residual_rating_id", sa.Uuid(), nullable=True),
        sa.Column("decided_by", sa.Uuid(), nullable=True),
        _ts("decided_at", nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("revoked_by", sa.Uuid(), nullable=True),
        _ts("revoked_at", nullable=True),
        sa.Column("revoke_note", sa.Text(), nullable=True),
        _ts("requested_at"),
        sa.PrimaryKeyConstraint("id", name="pk_risk_acceptances"),
        sa.ForeignKeyConstraint(
            ["workspace_id", "risk_id"],
            ["risks.workspace_id", "risks.id"],
            name="fk_risk_acceptances_risk_id_risks",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name="fk_risk_acceptances_requested_by_users"
        ),
        sa.ForeignKeyConstraint(
            ["approver_user_id"], ["users.id"], name="fk_risk_acceptances_approver_users"
        ),
        sa.ForeignKeyConstraint(
            ["bound_residual_rating_id"],
            ["risk_ratings.id"],
            name="fk_risk_acceptances_bound_rating",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("workspace_id", "ref", name="uq_risk_acceptances_ref"),
        sa.CheckConstraint(
            "status IN ('requested', 'approved', 'rejected', 'revoked')",
            name="risk_acceptances_status",
        ),
        sa.CheckConstraint(
            "char_length(btrim(rationale)) >= 20", name="risk_acceptances_rationale"
        ),
        # Separation of duties: nobody approves their own request.
        sa.CheckConstraint(
            "approver_user_id <> requested_by", name="risk_acceptances_approver_not_requester"
        ),
        sa.CheckConstraint(
            "decided_by IS NULL OR decided_by = approver_user_id",
            name="risk_acceptances_decided_by_approver",
        ),
        sa.CheckConstraint(
            "(status = 'requested') = (decided_by IS NULL AND decided_at IS NULL)",
            name="risk_acceptances_decided_fields",
        ),
        sa.CheckConstraint(
            "status NOT IN ('approved', 'revoked') OR bound_residual_rating_id IS NOT NULL",
            name="risk_acceptances_bound_rating",
        ),
        sa.CheckConstraint(
            "status = 'approved' OR status = 'revoked' OR bound_residual_rating_id IS NULL",
            name="risk_acceptances_binding_only_when_approved",
        ),
        sa.CheckConstraint(
            "(status = 'revoked') = (revoked_by IS NOT NULL AND revoked_at IS NOT NULL)",
            name="risk_acceptances_revoked_fields",
        ),
    )
    op.create_index("ix_risk_acceptances_workspace_id", "risk_acceptances", ["workspace_id"])
    op.create_index("ix_risk_acceptances_risk_id", "risk_acceptances", ["risk_id"])
    # At most one open request per risk.
    op.create_index(
        "uq_risk_acceptances_one_request",
        "risk_acceptances",
        ["risk_id"],
        unique=True,
        postgresql_where=sa.text("status = 'requested'"),
    )

    _trigger("remediation_actions", REMEDIATION_GUARD)
    _trigger("remediation_validation_evidence", REMEDIATION_EVIDENCE_GUARD)
    _trigger("risk_acceptances", ACCEPTANCE_GUARD)


def downgrade() -> None:
    for table in ("risk_acceptances", "remediation_validation_evidence", "remediation_actions"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_guard ON {table}")
        op.drop_table(table)
        op.execute(f"DROP FUNCTION IF EXISTS {table}_no_truncate()")
        op.execute(f"DROP FUNCTION IF EXISTS {table}_guard()")
    op.drop_constraint("workspaces_acceptance_max_days", "workspaces", type_="check")
    op.drop_column("workspaces", "acceptance_max_days")
