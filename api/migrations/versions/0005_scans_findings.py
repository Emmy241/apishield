"""Scan runs, per-test results, findings; environment login settings.

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

scan_status = postgresql.ENUM(
    "queued", "running", "completed", "failed", "cancelled", name="scan_status", create_type=False
)


def _fk(table: str, col: str, ref: str, ondelete: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [col], [f"{ref}.id"], name=f"fk_{table}_{col}_{ref}", ondelete=ondelete
    )


def _created() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
    )


def upgrade() -> None:
    op.add_column("environments", sa.Column("login_path", sa.String(200), nullable=True))
    op.add_column(
        "environments",
        sa.Column("token_field", sa.String(100), nullable=False, server_default="access_token"),
    )
    # Demo environments point at the bundled lab, whose login endpoint is known.
    op.execute("UPDATE environments SET login_path = '/auth/login' WHERE is_demo")

    scan_status.create(op.get_bind(), checkfirst=False)
    op.create_table(
        "scan_runs",
        sa.Column("id", sa.Uuid()),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("environment_id", sa.Uuid(), nullable=False),
        sa.Column("definition_id", sa.Uuid(), nullable=False),
        sa.Column("profile", sa.String(30), nullable=False),
        sa.Column("status", scan_status, nullable=False),
        sa.Column("target_base_url", sa.String(2000), nullable=False),
        sa.Column("confirmed_host", sa.String(253), nullable=False),
        sa.Column("request_budget", sa.Integer(), nullable=False),
        sa.Column("requests_used", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("concurrency", sa.Integer(), nullable=False),
        sa.Column(
            "cancel_requested", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("coverage", sa.JSON(), nullable=False),
        sa.Column("failure_reason", sa.String(200), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        _created(),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_scan_runs"),
        _fk("scan_runs", "project_id", "projects", "CASCADE"),
        _fk("scan_runs", "environment_id", "environments", "CASCADE"),
        _fk("scan_runs", "definition_id", "api_definitions", "CASCADE"),
        _fk("scan_runs", "created_by", "users", "SET NULL"),
        sa.CheckConstraint("request_budget > 0", name="ck_scan_runs_budget"),
        sa.CheckConstraint("requests_used <= request_budget", name="ck_scan_runs_within_budget"),
    )
    op.create_index("ix_scan_runs_project_id", "scan_runs", ["project_id"])
    op.create_index("ix_scan_runs_status", "scan_runs", ["status"])

    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid()),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("check_id", sa.String(30), nullable=False),
        sa.Column("check_version", sa.String(20), nullable=False),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("confidence", sa.String(10), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("path", sa.String(2000), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("observed", sa.Text(), nullable=False),
        sa.Column("inference", sa.Text(), nullable=False),
        sa.Column("impact", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("verification", sa.Text(), nullable=False),
        sa.Column("reproduction", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_findings"),
        _fk("findings", "project_id", "projects", "CASCADE"),
        _fk("findings", "run_id", "scan_runs", "CASCADE"),
        sa.CheckConstraint(
            "severity IN ('critical','high','medium','low','info')", name="ck_findings_severity"
        ),
        sa.CheckConstraint("confidence IN ('high','medium','low')", name="ck_findings_confidence"),
    )
    op.create_index("ix_findings_project_id", "findings", ["project_id"])
    op.create_index("ix_findings_run_id", "findings", ["run_id"])
    op.create_index("ix_findings_fingerprint", "findings", ["fingerprint"])

    op.create_table(
        "scan_results",
        sa.Column("id", sa.Uuid()),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("check_id", sa.String(30), nullable=False),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("path", sa.String(2000), nullable=False),
        sa.Column("outcome", sa.String(20), nullable=False),
        sa.Column("reason", sa.String(300), nullable=True),
        sa.Column("finding_id", sa.Uuid(), nullable=True),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_scan_results"),
        _fk("scan_results", "run_id", "scan_runs", "CASCADE"),
        _fk("scan_results", "project_id", "projects", "CASCADE"),
        sa.CheckConstraint(
            "outcome IN ('finding','passed','inconclusive','skipped','error')",
            name="ck_scan_results_outcome",
        ),
    )
    op.create_index("ix_scan_results_run_id", "scan_results", ["run_id"])
    op.create_index("ix_scan_results_project_id", "scan_results", ["project_id"])


def downgrade() -> None:
    op.drop_table("scan_results")
    op.drop_table("findings")
    op.drop_table("scan_runs")
    scan_status.drop(op.get_bind(), checkfirst=False)
    op.drop_column("environments", "token_field")
    op.drop_column("environments", "login_path")
