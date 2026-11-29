"""Risk matrix versions and append-only ratings (M3, ADR-006).

* `matrix_versions` are immutable once created (trigger; the runtime role may only SELECT and
  INSERT). The active version is a pointer on the workspace, so activating a version never
  edits one.
* `risk_ratings` are append-only. A risk's current inherent or residual rating is its latest
  rating of that kind; there is no mutable "current" column to disagree with history.
* Every existing workspace gets the default matrix as version 1.

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-30
"""

import json
import uuid
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.domain.matrix import DEFAULT_MATRIX_V1

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _append_only(table: str, gone: str) -> None:
    """Rows may never be updated; they leave only when `gone` holds, i.e. their parent is
    already deleted (the ON DELETE CASCADE from a workspace or risk deletion)."""
    op.execute(
        f"""
        CREATE FUNCTION {table}_append_only() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' AND ({gone}) THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION '{table} is append-only (% rejected)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$;
        """
    )
    op.execute(
        f"""
        CREATE TRIGGER {table}_no_update_delete BEFORE UPDATE OR DELETE ON {table}
        FOR EACH ROW EXECUTE FUNCTION {table}_append_only();
        """
    )
    op.execute(
        f"""
        CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table}
        FOR EACH STATEMENT EXECUTE FUNCTION {table}_append_only();
        """
    )


def upgrade() -> None:
    op.create_table(
        "matrix_versions",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("likelihood_levels", sa.JSON(), nullable=False),
        sa.Column("impact_levels", sa.JSON(), nullable=False),
        sa.Column("bands", sa.JSON(), nullable=False),
        sa.Column("cells", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id", name="pk_matrix_versions"),
        sa.ForeignKeyConstraint(
            ["workspace_id"],
            ["workspaces.id"],
            name="fk_matrix_versions_workspace_id_workspaces",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("workspace_id", "version", name="uq_matrix_versions_version"),
        sa.UniqueConstraint("workspace_id", "id", name="uq_matrix_versions_workspace_id_id"),
        sa.CheckConstraint("version >= 1", name="matrix_versions_version"),
    )
    _append_only(
        "matrix_versions", "NOT EXISTS (SELECT 1 FROM workspaces WHERE id = OLD.workspace_id)"
    )

    op.add_column("workspaces", sa.Column("active_matrix_version_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_workspaces_active_matrix_version_id_matrix_versions",
        "workspaces",
        "matrix_versions",
        ["active_matrix_version_id"],
        ["id"],
        ondelete="SET NULL",
    )

    op.create_table(
        "risk_ratings",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("risk_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(10), nullable=False),
        sa.Column("likelihood", sa.SmallInteger(), nullable=False),
        sa.Column("impact", sa.SmallInteger(), nullable=False),
        sa.Column("band", sa.String(20), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("matrix_version_id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id", name="pk_risk_ratings"),
        sa.ForeignKeyConstraint(
            ["workspace_id", "risk_id"],
            ["risks.workspace_id", "risks.id"],
            name="fk_risk_ratings_risk_id_risks",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["workspace_id", "matrix_version_id"],
            ["matrix_versions.workspace_id", "matrix_versions.id"],
            name="fk_risk_ratings_matrix_version_id_matrix_versions",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint("kind IN ('inherent', 'residual')", name="risk_ratings_kind"),
        sa.CheckConstraint("likelihood BETWEEN 1 AND 5", name="risk_ratings_likelihood"),
        sa.CheckConstraint("impact BETWEEN 1 AND 5", name="risk_ratings_impact"),
        sa.CheckConstraint(
            "char_length(btrim(rationale)) >= 20", name="risk_ratings_rationale_required"
        ),
    )
    op.create_index("ix_risk_ratings_risk_kind", "risk_ratings", ["risk_id", "kind", "created_at"])
    # A workspace deletion reaches ratings through both their risk and their matrix version,
    # in no fixed order, so either parent being gone is enough.
    _append_only(
        "risk_ratings",
        "NOT EXISTS (SELECT 1 FROM risks WHERE id = OLD.risk_id) "
        "OR NOT EXISTS (SELECT 1 FROM workspaces WHERE id = OLD.workspace_id)",
    )

    # Every existing workspace starts on the default matrix (version 1).
    conn = op.get_bind()
    for (workspace_id,) in conn.execute(sa.text("SELECT id FROM workspaces")).all():
        version_id = uuid.uuid4()
        conn.execute(
            sa.text(
                "INSERT INTO matrix_versions (id, workspace_id, version, likelihood_levels, "
                "impact_levels, bands, cells) VALUES (:id, :w, 1, :l, :i, :b, :c)"
            ),
            {
                "id": version_id,
                "w": workspace_id,
                "l": json.dumps(DEFAULT_MATRIX_V1["likelihood_levels"]),
                "i": json.dumps(DEFAULT_MATRIX_V1["impact_levels"]),
                "b": json.dumps(DEFAULT_MATRIX_V1["bands"]),
                "c": json.dumps(DEFAULT_MATRIX_V1["cells"]),
            },
        )
        conn.execute(
            sa.text("UPDATE workspaces SET active_matrix_version_id = :v WHERE id = :w"),
            {"v": version_id, "w": workspace_id},
        )


def downgrade() -> None:
    op.drop_constraint(
        "fk_workspaces_active_matrix_version_id_matrix_versions", "workspaces", type_="foreignkey"
    )
    op.drop_column("workspaces", "active_matrix_version_id")
    for table in ("risk_ratings", "matrix_versions"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update_delete ON {table}")
        op.drop_table(table)
        op.execute(f"DROP FUNCTION IF EXISTS {table}_append_only()")
