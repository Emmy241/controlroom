"""Imported findings (M8, PLAN §5, ADR-008).

* `finding_imports`: one row per committed import, holding the file's SHA-256, size, the
  source's identifiers and the counts. Append-only. File content is never stored here (it may
  be attached as evidence, which has its own controls).
* `external_findings`: a tool's finding, unique per (workspace, tool, key). Imports update what
  the tool said (`status_in_source`, texts, `last_import_id`); people link it to an asset and
  a risk. The tool's severity is kept as the tool's, never as a risk rating.
* `remediation_actions.external_finding_id`: an action may now be linked to a finding as well
  as (or instead of) a risk or a control.

Revision ID: 0009
Revises: 0008
Create Date: 2026-11-30
"""

import importlib.util
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SEVERITIES = "('info', 'low', 'medium', 'high', 'critical')"
ASSET_TYPES = "('api_operation', 'agent', 'tool', 'iam_principal', 'cloud_resource', 'other')"


def _ts(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())


def _remediation_guard(with_findings: bool) -> str:
    path = Path(__file__).with_name("0007_remediation_acceptance.py")
    spec = importlib.util.spec_from_file_location("m0007", path)
    assert spec is not None and spec.loader is not None  # noqa: S101
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    body: str = module.REMEDIATION_GUARD
    if with_findings:
        marker = (
            "               AND NOT EXISTS (SELECT 1 FROM controls WHERE id = OLD.control_id)) THEN"
        )
        assert body.count(marker) == 1  # noqa: S101
        body = body.replace(
            marker,
            "               AND NOT EXISTS (SELECT 1 FROM controls WHERE id = OLD.control_id))\n"
            "           OR (OLD.external_finding_id IS NOT NULL AND NOT EXISTS (\n"
            "               SELECT 1 FROM external_findings\n"
            "               WHERE id = OLD.external_finding_id)) THEN",
        )
    return body


def _replace_remediation_guard(body: str) -> None:
    op.execute(
        "CREATE OR REPLACE FUNCTION remediation_actions_guard() RETURNS trigger "
        f"LANGUAGE plpgsql AS $$\nBEGIN\n{body}\nEND;\n$$;"
    )


def upgrade() -> None:
    op.create_table(
        "finding_imports",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("ref", sa.String(12), nullable=False),
        sa.Column("source_tool", sa.String(32), nullable=False),
        sa.Column("source_format", sa.String(32), nullable=False),
        sa.Column("format_version", sa.String(16), nullable=False),
        sa.Column("source_run_id", sa.String(200), nullable=False),
        sa.Column("source_generated_at", sa.String(40), nullable=False),
        sa.Column("source_is_demo", sa.Boolean(), nullable=False),
        sa.Column("file_sha256", sa.String(64), nullable=False),
        sa.Column("file_size", sa.Integer(), nullable=False),
        sa.Column("counts", sa.JSON(), nullable=False),
        sa.Column("warnings", sa.Integer(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=True),
        sa.Column("imported_by", sa.Uuid(), nullable=True),
        _ts("imported_at"),
        sa.PrimaryKeyConstraint("id", name="pk_finding_imports"),
        sa.ForeignKeyConstraint(
            ["workspace_id"],
            ["workspaces.id"],
            name="fk_finding_imports_workspace_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence.id"],
            name="fk_finding_imports_evidence_id",
            ondelete="SET NULL",
        ),
        sa.UniqueConstraint("workspace_id", "ref", name="uq_finding_imports_ref"),
        sa.CheckConstraint("file_sha256 ~ '^[0-9a-f]{64}$'", name="finding_imports_sha256"),
        sa.CheckConstraint(
            "file_size > 0 AND file_size <= 2097152", name="finding_imports_file_size"
        ),
    )
    op.create_index("ix_finding_imports_workspace_id", "finding_imports", ["workspace_id"])

    op.create_table(
        "external_findings",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("ref", sa.String(12), nullable=False),
        sa.Column("source_tool", sa.String(32), nullable=False),
        sa.Column("source_key", sa.String(200), nullable=False),
        sa.Column("rule_id", sa.String(64), nullable=False),
        sa.Column("rule_version", sa.String(16), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("severity", sa.String(8), nullable=False),
        sa.Column("confidence", sa.String(8), nullable=False),
        sa.Column("status_in_source", sa.String(16), nullable=False),
        sa.Column("asset_type", sa.String(16), nullable=False),
        sa.Column("asset_identifier", sa.String(200), nullable=False),
        sa.Column("asset_display", sa.String(300), nullable=False, server_default=""),
        sa.Column("observed", sa.Text(), nullable=False),
        sa.Column("inference", sa.Text(), nullable=False),
        sa.Column("impact", sa.Text(), nullable=False),
        sa.Column("remediation_hint", sa.Text(), nullable=False),
        sa.Column("verification", sa.Text(), nullable=False),
        sa.Column("framework_hints", sa.JSON(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("risk_id", sa.Uuid(), nullable=True),
        sa.Column("first_import_id", sa.Uuid(), nullable=False),
        sa.Column("last_import_id", sa.Uuid(), nullable=False),
        _ts("first_seen_at"),
        _ts("last_seen_at"),
        _ts("status_changed_at"),
        sa.PrimaryKeyConstraint("id", name="pk_external_findings"),
        sa.ForeignKeyConstraint(
            ["workspace_id"],
            ["workspaces.id"],
            name="fk_external_findings_workspace_id",
            ondelete="CASCADE",
        ),
        # Same-workspace links. Assets and risks are archived, not deleted; should one go,
        # only the link is cleared (PostgreSQL 15+ column-list SET NULL).
        sa.ForeignKeyConstraint(
            ["workspace_id", "asset_id"],
            ["assets.workspace_id", "assets.id"],
            name="fk_external_findings_asset",
            ondelete="SET NULL (asset_id)",
        ),
        sa.ForeignKeyConstraint(
            ["workspace_id", "risk_id"],
            ["risks.workspace_id", "risks.id"],
            name="fk_external_findings_risk",
            ondelete="SET NULL (risk_id)",
        ),
        sa.UniqueConstraint("workspace_id", "id", name="uq_external_findings_workspace_id_id"),
        sa.UniqueConstraint("workspace_id", "ref", name="uq_external_findings_ref"),
        sa.UniqueConstraint(
            "workspace_id", "source_tool", "source_key", name="uq_external_findings_source_key"
        ),
        sa.CheckConstraint(f"severity IN {SEVERITIES}", name="external_findings_severity"),
        sa.CheckConstraint(
            "confidence IN ('low', 'medium', 'high')", name="external_findings_confidence"
        ),
        sa.CheckConstraint(
            "status_in_source IN ('open', 'resolved', 'not_retested')",
            name="external_findings_status",
        ),
        sa.CheckConstraint(f"asset_type IN {ASSET_TYPES}", name="external_findings_asset_type"),
    )
    op.create_index("ix_external_findings_workspace_id", "external_findings", ["workspace_id"])
    op.create_index("ix_external_findings_risk_id", "external_findings", ["risk_id"])

    op.execute(
        """
        CREATE FUNCTION finding_imports_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE'
               AND NOT EXISTS (SELECT 1 FROM workspaces WHERE id = OLD.workspace_id) THEN
                RETURN OLD;
            END IF;
            IF TG_OP = 'UPDATE' AND NEW.evidence_id IS NULL AND OLD.evidence_id IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM evidence WHERE id = OLD.evidence_id) THEN
                RETURN NEW;  -- the attached evidence was deleted (ON DELETE SET NULL)
            END IF;
            RAISE EXCEPTION 'finding_imports is append-only (% rejected)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER finding_imports_no_update_delete BEFORE UPDATE OR DELETE ON "
        "finding_imports FOR EACH ROW EXECUTE FUNCTION finding_imports_append_only();"
    )
    op.execute(
        "CREATE TRIGGER finding_imports_no_truncate BEFORE TRUNCATE ON finding_imports "
        "FOR EACH STATEMENT EXECUTE FUNCTION finding_imports_append_only();"
    )

    op.add_column("remediation_actions", sa.Column("external_finding_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_remediation_actions_external_finding",
        "remediation_actions",
        "external_findings",
        ["workspace_id", "external_finding_id"],
        ["workspace_id", "id"],
        ondelete="CASCADE",
    )
    op.create_index(
        "ix_remediation_actions_external_finding_id", "remediation_actions", ["external_finding_id"]
    )
    op.drop_constraint("remediation_actions_linked", "remediation_actions", type_="check")
    op.create_check_constraint(
        "remediation_actions_linked",
        "remediation_actions",
        "risk_id IS NOT NULL OR control_id IS NOT NULL OR external_finding_id IS NOT NULL",
    )
    _replace_remediation_guard(_remediation_guard(with_findings=True))


def downgrade() -> None:
    _replace_remediation_guard(_remediation_guard(with_findings=False))
    op.execute("ALTER TABLE remediation_actions DISABLE TRIGGER remediation_actions_guard")
    op.execute("DELETE FROM remediation_actions WHERE risk_id IS NULL AND control_id IS NULL")
    op.execute("ALTER TABLE remediation_actions ENABLE TRIGGER remediation_actions_guard")
    op.drop_constraint("remediation_actions_linked", "remediation_actions", type_="check")
    op.create_check_constraint(
        "remediation_actions_linked",
        "remediation_actions",
        "risk_id IS NOT NULL OR control_id IS NOT NULL",
    )
    op.drop_index("ix_remediation_actions_external_finding_id", "remediation_actions")
    op.drop_constraint(
        "fk_remediation_actions_external_finding", "remediation_actions", type_="foreignkey"
    )
    op.drop_column("remediation_actions", "external_finding_id")
    op.drop_table("external_findings")
    op.execute("DROP TRIGGER IF EXISTS finding_imports_no_truncate ON finding_imports")
    op.execute("DROP TRIGGER IF EXISTS finding_imports_no_update_delete ON finding_imports")
    op.drop_table("finding_imports")
    op.execute("DROP FUNCTION IF EXISTS finding_imports_append_only()")
