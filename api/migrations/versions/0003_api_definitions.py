"""Imported OpenAPI definitions and their endpoint inventory.

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "api_definitions",
        sa.Column("id", sa.Uuid()),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("version", sa.String(100), nullable=False),
        sa.Column("openapi_version", sa.String(20), nullable=False),
        sa.Column("source_format", sa.String(10), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("declared_servers", sa.JSON(), nullable=False),
        sa.Column("security_schemes", sa.JSON(), nullable=False),
        sa.Column("warnings", sa.JSON(), nullable=False),
        sa.Column("document", sa.JSON(), nullable=False),
        sa.Column("endpoint_count", sa.Integer(), nullable=False),
        sa.Column("uploaded_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id", name="pk_api_definitions"),
        sa.UniqueConstraint("project_id", "sha256", name="uq_api_definitions_project_sha256"),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name="fk_api_definitions_project_id_projects",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["uploaded_by"],
            ["users.id"],
            name="fk_api_definitions_uploaded_by_users",
            ondelete="SET NULL",
        ),
        sa.CheckConstraint("source_format IN ('json', 'yaml')", name="ck_api_definitions_format"),
        sa.CheckConstraint("size_bytes > 0", name="ck_api_definitions_size"),
    )
    op.create_index("ix_api_definitions_project_id", "api_definitions", ["project_id"])

    op.create_table(
        "api_endpoints",
        sa.Column("id", sa.Uuid()),
        sa.Column("definition_id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("path", sa.String(2000), nullable=False),
        sa.Column("operation_id", sa.String(200), nullable=True),
        sa.Column("summary", sa.String(300), nullable=True),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("request_content_types", sa.JSON(), nullable=False),
        sa.Column("security", sa.JSON(), nullable=False),
        sa.Column("auth", sa.String(10), nullable=False),
        sa.Column("deprecated", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.PrimaryKeyConstraint("id", name="pk_api_endpoints"),
        sa.UniqueConstraint("definition_id", "method", "path", name="uq_api_endpoints_operation"),
        sa.ForeignKeyConstraint(
            ["definition_id"],
            ["api_definitions.id"],
            name="fk_api_endpoints_definition_id_api_definitions",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name="fk_api_endpoints_project_id_projects",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "method IN ('GET','PUT','POST','DELETE','PATCH','HEAD','OPTIONS','TRACE')",
            name="ck_api_endpoints_method",
        ),
        sa.CheckConstraint("auth IN ('required','optional','none')", name="ck_api_endpoints_auth"),
    )
    op.create_index("ix_api_endpoints_definition_id", "api_endpoints", ["definition_id"])
    op.create_index("ix_api_endpoints_project_id", "api_endpoints", ["project_id"])


def downgrade() -> None:
    op.drop_table("api_endpoints")
    op.drop_table("api_definitions")
