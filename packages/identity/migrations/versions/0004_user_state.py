"""Add token-version and deletion-state columns used by the identity lifecycle.

Revision ID: 0004_user_state
Revises: 0003_api_key_prefix
Create Date: 2026-12-10
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_user_state"
down_revision: str | None = "0003_api_key_prefix"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def _columns() -> set[str]:
    return {column["name"] for column in sa.inspect(op.get_bind()).get_columns("users")}


def upgrade() -> None:
    columns = _columns()
    if "updated_at" not in columns:
        op.add_column("users", sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True))
    if "token_version" not in columns:
        op.add_column(
            "users",
            sa.Column("token_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        )
    if "deletion_requested_at" not in columns:
        op.add_column(
            "users", sa.Column("deletion_requested_at", sa.DateTime(timezone=True), nullable=True)
        )


def downgrade() -> None:
    columns = _columns()
    if "deletion_requested_at" in columns:
        op.drop_column("users", "deletion_requested_at")
    if "token_version" in columns:
        op.drop_column("users", "token_version")
    if "updated_at" in columns:
        op.drop_column("users", "updated_at")
