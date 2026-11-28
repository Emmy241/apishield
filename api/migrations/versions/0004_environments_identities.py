"""Registered scan environments and encrypted test identities.

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _fk(table: str, col: str, ref: str, ondelete: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [col], [f"{ref}.id"], name=f"fk_{table}_{col}_{ref}", ondelete=ondelete
    )


def upgrade() -> None:
    op.create_table(
        "environments",
        sa.Column("id", sa.Uuid()),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("label", sa.String(120), nullable=False),
        sa.Column("base_url", sa.String(2000), nullable=False),
        sa.Column("host", sa.String(253), nullable=False),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("authorised_by", sa.Uuid(), nullable=True),
        sa.Column("authorised_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("authorisation_statement", sa.String(500), nullable=False),
        sa.Column("last_check_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_check_result", sa.String(20), nullable=True),
        sa.Column("last_check_reason", sa.String(40), nullable=True),
        sa.Column("last_check_http_status", sa.Integer(), nullable=True),
        sa.Column("last_check_latency_ms", sa.Integer(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id", name="pk_environments"),
        sa.UniqueConstraint("project_id", "base_url", name="uq_environments_url"),
        _fk("environments", "project_id", "projects", "CASCADE"),
        _fk("environments", "authorised_by", "users", "SET NULL"),
    )
    op.create_index("ix_environments_project_id", "environments", ["project_id"])

    op.create_table(
        "test_identities",
        sa.Column("id", sa.Uuid()),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("environment_id", sa.Uuid(), nullable=False),
        sa.Column("label", sa.String(100), nullable=False),
        sa.Column("role_label", sa.String(50), nullable=False),
        sa.Column("username", sa.String(200), nullable=False),
        sa.Column("secret_ciphertext", sa.Text(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id", name="pk_test_identities"),
        sa.UniqueConstraint("environment_id", "label", name="uq_test_identities_label"),
        _fk("test_identities", "project_id", "projects", "CASCADE"),
        _fk("test_identities", "environment_id", "environments", "CASCADE"),
        _fk("test_identities", "created_by", "users", "SET NULL"),
    )
    op.create_index("ix_test_identities_project_id", "test_identities", ["project_id"])
    op.create_index("ix_test_identities_environment_id", "test_identities", ["environment_id"])


def downgrade() -> None:
    op.drop_table("test_identities")
    op.drop_table("environments")
