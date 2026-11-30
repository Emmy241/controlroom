"""Assessments, test records and evidence bindings; derived effectiveness (M5, ADR-005).

* `assessments`: one control, one period. Conclusions are written once, at conclusion. CHECKs
  mirror the PLAN §1.7 rules that fit in one row (operating `effective` needs design
  `effective`; a design that is `ineffective` or `not_tested` forces operating `not_tested`;
  a conclusion other than `not_tested` needs a rationale; an open assessment has no
  conclusion). A guard trigger adds the cross-table rules: `effective` needs a passing test of
  that kind with bound evidence (operating: with a sample and a population description), and a
  concluded assessment can never change.
* `test_records` are append-only and can only be added while their assessment is open.
* `test_evidence` binds a test to an immutable evidence version and its hash at binding. A
  bound version cannot be deleted: the guard trigger refuses to drop a binding unless its
  test record or its whole workspace is going, and the service reports a blocking reason.
* There is **no effectiveness column**. A control's current effectiveness is computed at read
  time from its latest current concluded assessment.

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CONCLUSIONS = "('not_tested', 'ineffective', 'partially_effective', 'effective')"


def _ts(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())


def _no_truncate(table: str) -> None:
    op.execute(
        f"""
        CREATE FUNCTION {table}_no_truncate() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION '{table} cannot be truncated' USING ERRCODE = 'insufficient_privilege';
        END;
        $$;
        """
    )
    op.execute(
        f"""
        CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table}
        FOR EACH STATEMENT EXECUTE FUNCTION {table}_no_truncate();
        """
    )


def upgrade() -> None:
    op.add_column(
        "workspaces",
        sa.Column(
            "assessment_validity_months",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("12"),
        ),
    )
    op.create_check_constraint(
        "workspaces_assessment_validity_months",
        "workspaces",
        "assessment_validity_months BETWEEN 1 AND 36",
    )

    op.create_table(
        "assessments",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("ref", sa.String(12), nullable=False),
        sa.Column("control_id", sa.Uuid(), nullable=False),
        sa.Column("period_start", sa.Date(), nullable=False),
        sa.Column("period_end", sa.Date(), nullable=False),
        sa.Column("assessor_user_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("design_conclusion", sa.String(20), nullable=False),
        sa.Column("design_rationale", sa.Text(), nullable=True),
        sa.Column("operating_conclusion", sa.String(20), nullable=False),
        sa.Column("operating_rationale", sa.Text(), nullable=True),
        sa.Column("concluded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("concluded_by", sa.Uuid(), nullable=True),
        sa.Column("valid_until", sa.Date(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        _ts("created_at"),
        _ts("updated_at"),
        sa.PrimaryKeyConstraint("id", name="pk_assessments"),
        sa.ForeignKeyConstraint(
            ["workspace_id", "control_id"],
            ["controls.workspace_id", "controls.id"],
            name="fk_assessments_control_id_controls",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["assessor_user_id"], ["users.id"], name="fk_assessments_assessor_user_id_users"
        ),
        sa.UniqueConstraint("workspace_id", "id", name="uq_assessments_workspace_id_id"),
        sa.UniqueConstraint("workspace_id", "ref", name="uq_assessments_ref"),
        sa.CheckConstraint(
            "status IN ('planned', 'in_progress', 'concluded')", name="assessments_status"
        ),
        sa.CheckConstraint(f"design_conclusion IN {CONCLUSIONS}", name="assessments_design"),
        sa.CheckConstraint(f"operating_conclusion IN {CONCLUSIONS}", name="assessments_operating"),
        sa.CheckConstraint("period_end >= period_start", name="assessments_period"),
        sa.CheckConstraint(
            "(status = 'concluded') = (concluded_at IS NOT NULL AND concluded_by IS NOT NULL "
            "AND valid_until IS NOT NULL)",
            name="assessments_concluded_fields",
        ),
        # Until it is concluded, an assessment has no conclusion at all.
        sa.CheckConstraint(
            "status = 'concluded' OR (design_conclusion = 'not_tested' "
            "AND operating_conclusion = 'not_tested' AND design_rationale IS NULL "
            "AND operating_rationale IS NULL)",
            name="assessments_open_not_concluded",
        ),
        # Rule 2: operating effective needs design effective in the same assessment.
        sa.CheckConstraint(
            "operating_conclusion <> 'effective' OR design_conclusion = 'effective'",
            name="assessments_operating_needs_design",
        ),
        # Rule 5 (and its extension): no operating conclusion without a sound design conclusion.
        sa.CheckConstraint(
            "design_conclusion NOT IN ('ineffective', 'not_tested') "
            "OR operating_conclusion = 'not_tested'",
            name="assessments_design_gates_operating",
        ),
        sa.CheckConstraint(
            "design_conclusion = 'not_tested' OR char_length(btrim(design_rationale)) >= 20",
            name="assessments_design_rationale",
        ),
        sa.CheckConstraint(
            "operating_conclusion = 'not_tested' OR char_length(btrim(operating_rationale)) >= 20",
            name="assessments_operating_rationale",
        ),
        sa.CheckConstraint(
            "valid_until IS NULL OR valid_until >= period_end", name="assessments_valid_until"
        ),
    )
    op.create_index("ix_assessments_workspace_id", "assessments", ["workspace_id"])
    op.create_index("ix_assessments_control_id", "assessments", ["control_id"])

    op.create_table(
        "test_records",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("assessment_id", sa.Uuid(), nullable=False),
        sa.Column("ref", sa.String(12), nullable=False),
        sa.Column("kind", sa.String(10), nullable=False),
        sa.Column("procedure", sa.Text(), nullable=False),
        sa.Column("population_description", sa.Text(), nullable=False),
        sa.Column("population_size", sa.Integer(), nullable=True),
        sa.Column("sample_size", sa.Integer(), nullable=False),
        sa.Column("sampling_method", sa.Text(), nullable=False),
        sa.Column("expected_result", sa.Text(), nullable=False),
        sa.Column("observed_result", sa.Text(), nullable=False),
        sa.Column("exceptions_count", sa.Integer(), nullable=False),
        sa.Column("exceptions_detail", sa.Text(), nullable=False),
        sa.Column("exception_rationale", sa.Text(), nullable=False),
        sa.Column("result", sa.String(24), nullable=False),
        sa.Column("performed_by", sa.Uuid(), nullable=False),
        sa.Column("performed_at", sa.Date(), nullable=False),
        _ts("created_at"),
        sa.PrimaryKeyConstraint("id", name="pk_test_records"),
        sa.ForeignKeyConstraint(
            ["workspace_id", "assessment_id"],
            ["assessments.workspace_id", "assessments.id"],
            name="fk_test_records_assessment_id_assessments",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["performed_by"], ["users.id"], name="fk_test_records_performed_by_users"
        ),
        sa.UniqueConstraint("workspace_id", "id", name="uq_test_records_workspace_id_id"),
        sa.UniqueConstraint("workspace_id", "ref", name="uq_test_records_ref"),
        sa.CheckConstraint("kind IN ('design', 'operating')", name="test_records_kind"),
        sa.CheckConstraint(
            "result IN ('pass', 'pass_with_exceptions', 'fail', 'not_performed')",
            name="test_records_result",
        ),
        sa.CheckConstraint("sample_size >= 0", name="test_records_sample_size"),
        sa.CheckConstraint(
            "population_size IS NULL OR (population_size >= 1 AND sample_size <= population_size)",
            name="test_records_population_size",
        ),
        sa.CheckConstraint(
            "result = 'not_performed' OR sample_size >= 1", name="test_records_performed_sample"
        ),
        sa.CheckConstraint("exceptions_count >= 0", name="test_records_exceptions_count"),
        sa.CheckConstraint(
            "result <> 'pass' OR exceptions_count = 0", name="test_records_pass_no_exceptions"
        ),
        sa.CheckConstraint(
            "result <> 'pass_with_exceptions' OR (exceptions_count >= 1 "
            "AND char_length(btrim(exceptions_detail)) >= 1)",
            name="test_records_exceptions_described",
        ),
    )
    op.create_index("ix_test_records_assessment_id", "test_records", ["assessment_id"])

    op.create_table(
        "test_evidence",
        sa.Column("id", sa.Uuid()),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("test_record_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_version_id", sa.Uuid(), nullable=False),
        sa.Column("sha256_at_binding", sa.String(64), nullable=True),
        _ts("bound_at"),
        sa.PrimaryKeyConstraint("id", name="pk_test_evidence"),
        sa.ForeignKeyConstraint(
            ["workspace_id", "test_record_id"],
            ["test_records.workspace_id", "test_records.id"],
            name="fk_test_evidence_test_record_id_test_records",
            ondelete="CASCADE",
        ),
        # CASCADE only so that a whole-workspace deletion can proceed in any order. Deleting a
        # bound evidence version on its own is refused by the guard trigger below (and by a
        # blocking reason in the service): its binding may leave only with its test record or
        # its workspace.
        sa.ForeignKeyConstraint(
            ["workspace_id", "evidence_version_id"],
            ["evidence_versions.workspace_id", "evidence_versions.id"],
            name="fk_test_evidence_version_id_evidence_versions",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("test_record_id", "evidence_version_id", name="uq_test_evidence_pair"),
    )
    op.create_index("ix_test_evidence_test_record_id", "test_evidence", ["test_record_id"])
    op.create_index(
        "ix_test_evidence_evidence_version_id", "test_evidence", ["evidence_version_id"]
    )

    op.execute(
        """
        CREATE FUNCTION assessments_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF NOT EXISTS (SELECT 1 FROM controls WHERE id = OLD.control_id) THEN
                    RETURN OLD;
                END IF;
                RAISE EXCEPTION 'assessments leave only with their control or workspace'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF TG_OP = 'UPDATE' AND OLD.status = 'concluded' THEN
                RAISE EXCEPTION 'a concluded assessment is immutable'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF TG_OP = 'UPDATE' AND NEW.status = 'planned' AND OLD.status <> 'planned' THEN
                RAISE EXCEPTION 'an assessment cannot return to planned'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.design_conclusion = 'effective' AND NOT EXISTS (
                SELECT 1 FROM test_records t
                JOIN test_evidence b ON b.test_record_id = t.id
                WHERE t.assessment_id = NEW.id AND t.kind = 'design'
                  AND t.result IN ('pass', 'pass_with_exceptions')
            ) THEN
                RAISE EXCEPTION 'design effective needs a passing design test with bound evidence'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.operating_conclusion = 'effective' AND NOT EXISTS (
                SELECT 1 FROM test_records t
                JOIN test_evidence b ON b.test_record_id = t.id
                WHERE t.assessment_id = NEW.id AND t.kind = 'operating'
                  AND t.result IN ('pass', 'pass_with_exceptions') AND t.sample_size >= 1
                  AND char_length(btrim(t.population_description)) >= 1
            ) THEN
                RAISE EXCEPTION 'operating effective needs a sampled passing test with evidence'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER assessments_guard BEFORE INSERT OR UPDATE OR DELETE ON assessments
        FOR EACH ROW EXECUTE FUNCTION assessments_guard();
        """
    )
    _no_truncate("assessments")

    op.execute(
        """
        CREATE FUNCTION test_records_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF NOT EXISTS (SELECT 1 FROM assessments WHERE id = OLD.assessment_id) THEN
                    RETURN OLD;
                END IF;
                RAISE EXCEPTION 'test_records are append-only (DELETE rejected)'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF TG_OP = 'UPDATE' THEN
                RAISE EXCEPTION 'test_records are append-only (UPDATE rejected)'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF EXISTS (
                SELECT 1 FROM assessments WHERE id = NEW.assessment_id AND status = 'concluded'
            ) THEN
                RAISE EXCEPTION 'the assessment is concluded; its test records are immutable'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER test_records_guard BEFORE INSERT OR UPDATE OR DELETE ON test_records
        FOR EACH ROW EXECUTE FUNCTION test_records_guard();
        """
    )
    _no_truncate("test_records")

    op.execute(
        """
        CREATE FUNCTION test_evidence_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF NOT EXISTS (SELECT 1 FROM test_records WHERE id = OLD.test_record_id)
                   OR NOT EXISTS (SELECT 1 FROM workspaces WHERE id = OLD.workspace_id) THEN
                    RETURN OLD;
                END IF;
                RAISE EXCEPTION 'evidence bound to a test record cannot be deleted'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF TG_OP = 'UPDATE' THEN
                RAISE EXCEPTION 'test_evidence is append-only (UPDATE rejected)'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF EXISTS (
                SELECT 1 FROM test_records t JOIN assessments a ON a.id = t.assessment_id
                WHERE t.id = NEW.test_record_id AND a.status = 'concluded'
            ) THEN
                RAISE EXCEPTION 'the assessment is concluded; its evidence bindings are immutable'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NEW.sha256_at_binding IS DISTINCT FROM (
                SELECT sha256 FROM evidence_versions WHERE id = NEW.evidence_version_id
            ) THEN
                RAISE EXCEPTION 'sha256_at_binding must equal the version hash'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER test_evidence_guard BEFORE INSERT OR UPDATE OR DELETE ON test_evidence
        FOR EACH ROW EXECUTE FUNCTION test_evidence_guard();
        """
    )
    _no_truncate("test_evidence")


def downgrade() -> None:
    for table in ("test_evidence", "test_records", "assessments"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_guard ON {table}")
        op.drop_table(table)
        op.execute(f"DROP FUNCTION IF EXISTS {table}_no_truncate()")
        op.execute(f"DROP FUNCTION IF EXISTS {table}_guard()")
    op.drop_constraint("workspaces_assessment_validity_months", "workspaces", type_="check")
    op.drop_column("workspaces", "assessment_validity_months")
