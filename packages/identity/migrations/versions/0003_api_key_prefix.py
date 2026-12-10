"""Add the indexed API-key prefix used by the hybrid validation path.

Revision ID: 0003_api_key_prefix
Revises: 0002_oauth_genericize
Create Date: 2026-12-10
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_api_key_prefix"
down_revision: str | None = "0002_oauth_genericize"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def _columns() -> set[str]:
    return {column["name"] for column in sa.inspect(op.get_bind()).get_columns("api_keys")}


def _indexes() -> set[str]:
    return {index["name"] for index in sa.inspect(op.get_bind()).get_indexes("api_keys")}


def upgrade() -> None:
    if "key_prefix" not in _columns():
        op.add_column("api_keys", sa.Column("key_prefix", sa.String(length=16), nullable=True))
    if "ix_api_keys_key_prefix" not in _indexes():
        op.create_index("ix_api_keys_key_prefix", "api_keys", ["key_prefix"])


def downgrade() -> None:
    if "ix_api_keys_key_prefix" in _indexes():
        op.drop_index("ix_api_keys_key_prefix", table_name="api_keys")
    if "key_prefix" in _columns():
        op.drop_column("api_keys", "key_prefix")
