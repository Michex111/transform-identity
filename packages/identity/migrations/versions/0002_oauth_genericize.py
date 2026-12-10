"""Rename the MCP-specific OAuth tables to their generic identity names.

Revision ID: 0002_oauth_genericize
Revises: 0001_identity_baseline
Create Date: 2026-12-10
"""

from __future__ import annotations

from typing import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_oauth_genericize"
down_revision: str | None = "0001_identity_baseline"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None

_RENAMES = (
    ("mcp_oauth_clients", "oauth_clients"),
    ("mcp_agent_grants", "oauth_grants"),
    ("mcp_oauth_codes", "oauth_authorization_codes"),
    ("mcp_oauth_tokens", "oauth_tokens"),
)


def _inspector():
    return sa.inspect(op.get_bind())


def _has(table: str) -> bool:
    return _inspector().has_table(table)


def _columns(table: str) -> set[str]:
    return {column["name"] for column in _inspector().get_columns(table)}


def _add(table: str, column: sa.Column) -> None:
    if _has(table) and column.name not in _columns(table):
        op.add_column(table, column)


def upgrade() -> None:
    for old, new in _RENAMES:
        if _has(old) and not _has(new):
            op.rename_table(old, new)

    _add(
        "oauth_clients",
        sa.Column("is_first_party", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    _add("oauth_grants", sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True))
    _add(
        "oauth_authorization_codes",
        sa.Column(
            "code_challenge_method", sa.String(length=16), nullable=False, server_default="S256"
        ),
    )
    _add(
        "oauth_authorization_codes", sa.Column("nonce", sa.String(length=255), nullable=True)
    )
    _add("oauth_tokens", sa.Column("family_id", sa.String(length=64), nullable=True))
    _add("oauth_tokens", sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    for old, new in reversed(_RENAMES):
        if _has(new) and not _has(old):
            op.rename_table(new, old)
