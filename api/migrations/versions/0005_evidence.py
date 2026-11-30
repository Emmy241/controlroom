"""Evidence: metadata, immutable versions and append-only verifications (M4, ADR-003).

* `evidence` holds the required metadata (source, owner, collected date, review date,
  confidentiality). Freshness is derived from `review_by` at read time.
* `evidence_versions` are immutable: a new file is always a new version. A version is either
  a stored file (UUID storage key, sanitised filename, validated type, size, sha256) or
  metadata-only with a note. Rows leave only when their evidence is deleted through the
  destructive-action protocol (ADR-007).
* `evidence_verifications` are append-only: each checksum re-verification is recorded.
* `workspaces.timezone` (IANA, default UTC) decides which day it is for freshness.

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _append_only(table: str, gone: str) -> None:
    """Rows may never be updated; they leave only when `gone` holds, i.e. their parent is
    already deleted (the ON DELETE CASCADE from an evidence or workspace deletion)."""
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
    op.add_column(
        "workspaces",
        sa.Column("timezone", sa.String(64), nullable=False, server_default="UTC"),
    )

    op.create_table(
        "evidence",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("ref", sa.String(12), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("source", sa.String(200), nullable=False),
        sa.Column("source_kind", sa.String(16), nullable=False),
        sa.Column("owner_user_id", sa.Uuid(), nullable=False),
        sa.Column("collected_at", sa.Date(), nullable=False),
        sa.Column("review_by", sa.Date(), nullable=False),
        sa.Column("confidentiality", sa.String(16), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id", name="pk_evidence"),
        sa.ForeignKeyConstraint(
            ["workspace_id"],
            ["workspaces.id"],
            name="fk_evidence_workspace_id_workspaces",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"], ["users.id"], name="fk_evidence_owner_user_id_users"
        ),
        sa.UniqueConstraint("workspace_id", "id", name="uq_evidence_workspace_id_id"),
        sa.UniqueConstraint("workspace_id", "ref", name="uq_evidence_ref"),
        sa.CheckConstraint(
            "source_kind IN ('system_export', 'screenshot', 'document', 'attestation', "
            "'tool_report')",
            name="evidence_source_kind",
        ),
        sa.CheckConstraint(
            "confidentiality IN ('public', 'internal', 'confidential', 'restricted')",
            name="evidence_confidentiality",
        ),
        sa.CheckConstraint("review_by >= collected_at", name="evidence_review_after_collection"),
        sa.CheckConstraint("char_length(btrim(source)) >= 1", name="evidence_source_required"),
    )
    op.create_index("ix_evidence_workspace_id", "evidence", ["workspace_id"])

    op.create_table(
        "evidence_versions",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("version_no", sa.Integer(), nullable=False),
        sa.Column("storage_key", sa.String(32), nullable=True),
        sa.Column("original_filename", sa.String(120), nullable=True),
        sa.Column("media_type", sa.String(40), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("sha256", sa.String(64), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("uploaded_by", sa.Uuid(), nullable=True),
        sa.Column(
            "uploaded_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id", name="pk_evidence_versions"),
        sa.ForeignKeyConstraint(
            ["workspace_id", "evidence_id"],
            ["evidence.workspace_id", "evidence.id"],
            name="fk_evidence_versions_evidence_id_evidence",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("evidence_id", "version_no", name="uq_evidence_versions_no"),
        sa.UniqueConstraint("workspace_id", "id", name="uq_evidence_versions_workspace_id_id"),
        sa.UniqueConstraint("storage_key", name="uq_evidence_versions_storage_key"),
        sa.CheckConstraint("version_no >= 1", name="evidence_versions_version_no"),
        # A file version has every file column; a metadata-only version has none, plus a note.
        sa.CheckConstraint(
            "(storage_key IS NOT NULL AND original_filename IS NOT NULL "
            " AND media_type IS NOT NULL AND size_bytes IS NOT NULL AND sha256 IS NOT NULL "
            " AND storage_key ~ '^[0-9a-f]{32}$' AND sha256 ~ '^[0-9a-f]{64}$' "
            " AND size_bytes > 0)"
            " OR (storage_key IS NULL AND original_filename IS NULL AND media_type IS NULL "
            " AND size_bytes IS NULL AND sha256 IS NULL "
            " AND note IS NOT NULL AND char_length(btrim(note)) >= 20)",
            name="evidence_versions_file_or_note",
        ),
        sa.CheckConstraint(
            "media_type IS NULL OR media_type IN ('application/pdf', 'image/png', "
            "'image/jpeg', 'text/plain', 'text/csv', 'application/json')",
            name="evidence_versions_media_type",
        ),
    )
    _append_only(
        "evidence_versions", "NOT EXISTS (SELECT 1 FROM evidence WHERE id = OLD.evidence_id)"
    )

    op.create_table(
        "evidence_verifications",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_version_id", sa.Uuid(), nullable=False),
        sa.Column("result", sa.String(10), nullable=False),
        sa.Column("computed_sha256", sa.String(64), nullable=True),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "verified_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id", name="pk_evidence_verifications"),
        sa.ForeignKeyConstraint(
            ["workspace_id", "evidence_version_id"],
            ["evidence_versions.workspace_id", "evidence_versions.id"],
            name="fk_evidence_verifications_version_id_evidence_versions",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "result IN ('match', 'mismatch', 'missing')", name="evidence_verifications_result"
        ),
        sa.CheckConstraint(
            "(result = 'missing') = (computed_sha256 IS NULL)",
            name="evidence_verifications_hash_unless_missing",
        ),
    )
    op.create_index(
        "ix_evidence_verifications_evidence_version_id",
        "evidence_verifications",
        ["evidence_version_id"],
    )
    _append_only(
        "evidence_verifications",
        "NOT EXISTS (SELECT 1 FROM evidence_versions WHERE id = OLD.evidence_version_id)",
    )


def downgrade() -> None:
    for table in ("evidence_verifications", "evidence_versions"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update_delete ON {table}")
        op.drop_table(table)
        op.execute(f"DROP FUNCTION IF EXISTS {table}_append_only()")
    op.drop_table("evidence")
    op.drop_column("workspaces", "timezone")
