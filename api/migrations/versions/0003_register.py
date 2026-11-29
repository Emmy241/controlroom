"""The register (M2): assets with dependencies, risks, controls, links, the framework catalog,
control mappings, per-workspace references and append-only risk field history.

Same-workspace links are enforced by composite foreign keys on (workspace_id, id), so even a
query that bypassed the service could not link records from two workspaces.

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.seed.frameworks import CATALOG_V1

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ts(name: str, *, nullable: bool = False, default: bool = False) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=nullable,
        server_default=sa.func.now() if default else None,
    )


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _workspace_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["workspace_id"],
        ["workspaces.id"],
        name=f"fk_{table}_workspace_id_workspaces",
        ondelete="CASCADE",
    )


def _same_workspace_fk(table: str, column: str, target: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["workspace_id", column],
        [f"{target}.workspace_id", f"{target}.id"],
        name=f"fk_{table}_{column}_{target}",
        ondelete="CASCADE",
    )


def _owner_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["owner_user_id"], ["users.id"], name=f"fk_{table}_owner_user_id_users"
    )


def _entity(table: str, *columns: sa.Column, checks: tuple[sa.CheckConstraint, ...] = ()) -> None:  # type: ignore[type-arg]
    op.create_table(
        table,
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("ref", sa.String(12), nullable=False),
        *columns,
        sa.Column("owner_user_id", sa.Uuid(), nullable=False),
        _ts("archived_at", nullable=True),
        _ts("created_at", default=True),
        _ts("updated_at", default=True),
        sa.PrimaryKeyConstraint("id", name=f"pk_{table}"),
        _workspace_fk(table),
        _owner_fk(table),
        sa.UniqueConstraint("workspace_id", "id", name=f"uq_{table}_workspace_id_id"),
        sa.UniqueConstraint("workspace_id", "ref", name=f"uq_{table}_ref"),
        *checks,
    )
    op.create_index(f"ix_{table}_workspace_id", table, ["workspace_id"])


ASSET_KINDS = ("business_service", "application", "data_store", "infrastructure", "third_party")
CLASSIFICATIONS = ("public", "internal", "confidential", "restricted")
TREATMENTS = ("mitigate", "accept", "transfer", "avoid")
RISK_STATUSES = ("draft", "open", "accepted", "closed")
CONTROL_TYPES = ("preventive", "detective", "corrective")
CONTROL_NATURES = ("manual", "automated", "hybrid")
CONTROL_FREQUENCIES = (
    "continuous",
    "per_event",
    "daily",
    "weekly",
    "monthly",
    "quarterly",
    "annually",
)
CONTROL_STATUSES = ("active", "retired")


def upgrade() -> None:
    op.create_table(
        "workspace_counters",
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("prefix", sa.String(8), nullable=False),
        sa.Column("last_value", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("workspace_id", "prefix", name="pk_workspace_counters"),
        _workspace_fk("workspace_counters"),
    )

    _entity(
        "assets",
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("classification", sa.String(16), nullable=False),
        sa.Column("criticality", sa.SmallInteger(), nullable=False),
        checks=(
            sa.CheckConstraint(_in("kind", ASSET_KINDS), name="assets_kind"),
            sa.CheckConstraint(
                _in("classification", CLASSIFICATIONS), name="assets_classification"
            ),
            sa.CheckConstraint("criticality BETWEEN 1 AND 5", name="assets_criticality"),
        ),
    )
    op.create_table(
        "asset_dependencies",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("from_asset_id", sa.Uuid(), nullable=False),
        sa.Column("to_asset_id", sa.Uuid(), nullable=False),
        _ts("created_at", default=True),
        sa.PrimaryKeyConstraint("id", name="pk_asset_dependencies"),
        _same_workspace_fk("asset_dependencies", "from_asset_id", "assets"),
        _same_workspace_fk("asset_dependencies", "to_asset_id", "assets"),
        sa.UniqueConstraint(
            "workspace_id", "from_asset_id", "to_asset_id", name="uq_asset_dependencies_pair"
        ),
        sa.CheckConstraint("from_asset_id <> to_asset_id", name="asset_dependencies_no_self"),
    )

    _entity(
        "risks",
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("scenario", sa.Text(), nullable=False),
        sa.Column("threat", sa.Text(), nullable=False),
        sa.Column("vulnerability", sa.Text(), nullable=False),
        sa.Column("impact_description", sa.Text(), nullable=False),
        sa.Column("treatment", sa.String(12), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("review_date", sa.Date(), nullable=False),
        checks=(
            sa.CheckConstraint(_in("treatment", TREATMENTS), name="risks_treatment"),
            sa.CheckConstraint(_in("status", RISK_STATUSES), name="risks_status"),
        ),
    )

    _entity(
        "controls",
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("statement", sa.Text(), nullable=False),
        sa.Column("objective", sa.Text(), nullable=False),
        sa.Column("type", sa.String(12), nullable=False),
        sa.Column("nature", sa.String(12), nullable=False),
        sa.Column("frequency", sa.String(12), nullable=False),
        sa.Column("status", sa.String(8), nullable=False),
        checks=(
            sa.CheckConstraint(_in("type", CONTROL_TYPES), name="controls_type"),
            sa.CheckConstraint(_in("nature", CONTROL_NATURES), name="controls_nature"),
            sa.CheckConstraint(_in("frequency", CONTROL_FREQUENCIES), name="controls_frequency"),
            sa.CheckConstraint(_in("status", CONTROL_STATUSES), name="controls_status"),
        ),
    )

    op.create_table(
        "risk_assets",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("risk_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        _ts("created_at", default=True),
        sa.PrimaryKeyConstraint("id", name="pk_risk_assets"),
        _same_workspace_fk("risk_assets", "risk_id", "risks"),
        _same_workspace_fk("risk_assets", "asset_id", "assets"),
        sa.UniqueConstraint("risk_id", "asset_id", name="uq_risk_assets_pair"),
    )
    op.create_table(
        "risk_controls",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("risk_id", sa.Uuid(), nullable=False),
        sa.Column("control_id", sa.Uuid(), nullable=False),
        sa.Column("note", sa.String(500), nullable=False, server_default=""),
        _ts("created_at", default=True),
        sa.PrimaryKeyConstraint("id", name="pk_risk_controls"),
        _same_workspace_fk("risk_controls", "risk_id", "risks"),
        _same_workspace_fk("risk_controls", "control_id", "controls"),
        sa.UniqueConstraint("risk_id", "control_id", name="uq_risk_controls_pair"),
    )

    catalog = op.create_table(
        "framework_refs",
        sa.Column("id", sa.Integer(), sa.Identity(), nullable=False),
        sa.Column("framework", sa.String(16), nullable=False),
        sa.Column("framework_version", sa.String(8), nullable=False),
        sa.Column("ref_id", sa.String(16), nullable=False),
        sa.Column("label", sa.String(80), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_framework_refs"),
        sa.UniqueConstraint("framework", "ref_id", name="uq_framework_refs_ref"),
        sa.CheckConstraint(
            _in("framework", ("NIST-CSF", "ISO27001")), name="framework_refs_framework"
        ),
    )
    op.bulk_insert(
        catalog,
        [
            {"framework": f, "framework_version": v, "ref_id": r, "label": label}
            for f, v, r, label in CATALOG_V1
        ],
    )
    op.create_table(
        "control_mappings",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("control_id", sa.Uuid(), nullable=False),
        sa.Column("framework_ref_id", sa.Integer(), nullable=False),
        sa.Column("rationale", sa.String(1000), nullable=False),
        _ts("created_at", default=True),
        sa.PrimaryKeyConstraint("id", name="pk_control_mappings"),
        _same_workspace_fk("control_mappings", "control_id", "controls"),
        sa.ForeignKeyConstraint(
            ["framework_ref_id"],
            ["framework_refs.id"],
            name="fk_control_mappings_framework_ref_id_framework_refs",
        ),
        sa.UniqueConstraint("control_id", "framework_ref_id", name="uq_control_mappings_pair"),
    )

    # Append-only history of material non-rating risk fields (owner, treatment, status,
    # review date). Ratings get their own append-only table in M3.
    op.create_table(
        "risk_field_history",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("risk_id", sa.Uuid(), nullable=False),
        sa.Column("field", sa.String(32), nullable=False),
        sa.Column("before", sa.String(200), nullable=True),
        sa.Column("after", sa.String(200), nullable=True),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        _ts("changed_at", default=True),
        sa.PrimaryKeyConstraint("id", name="pk_risk_field_history"),
        _same_workspace_fk("risk_field_history", "risk_id", "risks"),
    )
    op.create_index("ix_risk_field_history_risk_id", "risk_field_history", ["risk_id"])
    op.execute(
        """
        CREATE FUNCTION risk_field_history_append_only() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            -- Deleting the whole risk (ON DELETE CASCADE from a workspace deletion) is the only
            -- way rows leave; a direct UPDATE or DELETE is always refused.
            IF TG_OP = 'DELETE' AND NOT EXISTS (
                SELECT 1 FROM risks WHERE id = OLD.risk_id
            ) THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION 'risk_field_history is append-only (% rejected)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER risk_field_history_no_update_delete
        BEFORE UPDATE OR DELETE ON risk_field_history
        FOR EACH ROW EXECUTE FUNCTION risk_field_history_append_only();
        """
    )
    op.execute(
        """
        CREATE TRIGGER risk_field_history_no_truncate
        BEFORE TRUNCATE ON risk_field_history
        FOR EACH STATEMENT EXECUTE FUNCTION risk_field_history_append_only();
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS risk_field_history_no_truncate ON risk_field_history")
    op.execute("DROP TRIGGER IF EXISTS risk_field_history_no_update_delete ON risk_field_history")
    op.execute("DROP FUNCTION IF EXISTS risk_field_history_append_only()")
    for table in (
        "risk_field_history",
        "control_mappings",
        "framework_refs",
        "risk_controls",
        "risk_assets",
        "controls",
        "risks",
        "asset_dependencies",
        "assets",
        "workspace_counters",
    ):
        op.drop_table(table)
