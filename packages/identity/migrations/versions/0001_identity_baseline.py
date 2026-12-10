"""Adopt the shared Transform schema and create identity-owned tables.

Revision ID: 0001_identity_baseline
Revises: None
Create Date: 2026-12-10
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_identity_baseline"
down_revision: str | None = None
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def _inspector():
    return sa.inspect(op.get_bind())


def _has_table(table: str) -> bool:
    return _inspector().has_table(table)


def _columns(table: str) -> set[str]:
    return {column["name"] for column in _inspector().get_columns(table)}


def _indexes(table: str) -> set[str]:
    return {index["name"] for index in _inspector().get_indexes(table)}


def _add_column(table: str, column: sa.Column) -> None:
    if column.name not in _columns(table):
        op.add_column(table, column)


def _add_index(table: str, name: str, columns: list[str], *, unique: bool = False) -> None:
    if name not in _indexes(table):
        op.create_index(name, table, columns, unique=unique)


def _create_users() -> None:
    if _has_table("users"):
        return
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=50), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("hashed_password", sa.String(length=255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("email_verified", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("email_verification_token_hash", sa.String(length=64), nullable=True),
        sa.Column("email_verification_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("email_verification_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("password_reset_token_hash", sa.String(length=64), nullable=True),
        sa.Column("password_reset_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("password_reset_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_name", sa.String(length=50), nullable=True),
        sa.Column("last_name", sa.String(length=50), nullable=True),
        sa.Column("avatar_data", sa.LargeBinary(), nullable=True),
        sa.Column("avatar_content_type", sa.String(length=50), nullable=True),
        sa.Column("avatar_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("phone_number", sa.String(length=20), nullable=True),
        sa.Column("phone_verified", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("phone_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("phone_verification_code_hash", sa.String(length=64), nullable=True),
        sa.Column("phone_verification_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("phone_verification_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "phone_verification_attempts", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("default_save_folder_id", sa.String(length=64), nullable=True),
        sa.Column("token_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("deletion_requested_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)
    op.create_index("ix_users_email", "users", ["email"], unique=True)


def _adopt_users() -> None:
    _add_column("users", sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True))
    _add_column(
        "users",
        sa.Column(
            "email_verified", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
    )
    _add_column("users", sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True))
    _add_column(
        "users", sa.Column("email_verification_token_hash", sa.String(length=64), nullable=True)
    )
    _add_column(
        "users", sa.Column("email_verification_sent_at", sa.DateTime(timezone=True), nullable=True)
    )
    _add_column(
        "users",
        sa.Column("email_verification_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    _add_column(
        "users", sa.Column("password_reset_token_hash", sa.String(length=64), nullable=True)
    )
    _add_column(
        "users", sa.Column("password_reset_sent_at", sa.DateTime(timezone=True), nullable=True)
    )
    _add_column(
        "users", sa.Column("password_reset_expires_at", sa.DateTime(timezone=True), nullable=True)
    )
    _add_column("users", sa.Column("first_name", sa.String(length=50), nullable=True))
    _add_column("users", sa.Column("last_name", sa.String(length=50), nullable=True))
    _add_column("users", sa.Column("avatar_data", sa.LargeBinary(), nullable=True))
    _add_column("users", sa.Column("avatar_content_type", sa.String(length=50), nullable=True))
    _add_column("users", sa.Column("avatar_updated_at", sa.DateTime(timezone=True), nullable=True))
    _add_column("users", sa.Column("phone_number", sa.String(length=20), nullable=True))
    _add_column(
        "users",
        sa.Column("phone_verified", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    _add_column("users", sa.Column("phone_verified_at", sa.DateTime(timezone=True), nullable=True))
    _add_column(
        "users", sa.Column("phone_verification_code_hash", sa.String(length=64), nullable=True)
    )
    _add_column(
        "users", sa.Column("phone_verification_sent_at", sa.DateTime(timezone=True), nullable=True)
    )
    _add_column(
        "users",
        sa.Column("phone_verification_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    _add_column(
        "users",
        sa.Column(
            "phone_verification_attempts", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
    )
    _add_column("users", sa.Column("default_save_folder_id", sa.String(length=64), nullable=True))
    _add_column(
        "users",
        sa.Column("token_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
    )
    _add_column(
        "users", sa.Column("deletion_requested_at", sa.DateTime(timezone=True), nullable=True)
    )
    _add_index("users", "ix_users_email_verification_token_hash", ["email_verification_token_hash"])
    _add_index("users", "ix_users_password_reset_token_hash", ["password_reset_token_hash"])
    _add_index("users", "ix_users_phone_verification_code_hash", ["phone_verification_code_hash"])


def _create_api_keys() -> None:
    if _has_table("api_keys"):
        return
    op.create_table(
        "api_keys",
        sa.Column("id", sa.String(length=64), primary_key=True, nullable=False),
        sa.Column("key", sa.String(length=255), nullable=False),
        sa.Column("key_prefix", sa.String(length=16), nullable=True),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "rate_limit_per_usage", sa.Integer(), nullable=False, server_default=sa.text("100")
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_api_keys_key", "api_keys", ["key"], unique=True)
    op.create_index("ix_api_keys_user_id", "api_keys", ["user_id"])
    op.create_index("ix_api_keys_key_prefix", "api_keys", ["key_prefix"])


def _adopt_api_keys() -> None:
    _add_column("api_keys", sa.Column("key_prefix", sa.String(length=16), nullable=True))
    _add_column("api_keys", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
    _add_index("api_keys", "ix_api_keys_key_prefix", ["key_prefix"])


def _create_oauth() -> None:
    if not _has_table("oauth_clients") and not _has_table("mcp_oauth_clients"):
        op.create_table(
            "oauth_clients",
            sa.Column("client_id", sa.String(length=255), primary_key=True, nullable=False),
            sa.Column("client_secret_hash", sa.String(length=128), nullable=True),
            sa.Column("client_name", sa.String(length=200), nullable=False),
            sa.Column("redirect_uris", sa.JSON(), nullable=False),
            sa.Column("grant_types", sa.JSON(), nullable=False),
            sa.Column("response_types", sa.JSON(), nullable=False),
            sa.Column("scope", sa.Text(), nullable=True),
            sa.Column("token_endpoint_auth_method", sa.String(length=50), nullable=True),
            sa.Column(
                "is_first_party", sa.Boolean(), nullable=False, server_default=sa.text("false")
            ),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )

    if not _has_table("oauth_grants") and not _has_table("mcp_agent_grants"):
        op.create_table(
            "oauth_grants",
            sa.Column("id", sa.String(length=64), primary_key=True, nullable=False),
            sa.Column("user_id", sa.Integer(), nullable=False),
            sa.Column("client_id", sa.String(length=255), nullable=False),
            sa.Column("client_name", sa.String(length=200), nullable=False),
            sa.Column("scopes", sa.Text(), nullable=False),
            sa.Column("status", sa.String(length=16), nullable=False),
            sa.Column("resource", sa.String(length=500), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("paused_at", sa.DateTime(timezone=True), nullable=True),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("user_id", "client_id", name="uq_oauth_grant_user_client"),
        )
        op.create_index("ix_oauth_grants_user_id", "oauth_grants", ["user_id"])
        op.create_index("ix_oauth_grants_client_id", "oauth_grants", ["client_id"])

    if not _has_table("oauth_authorization_codes") and not _has_table("mcp_oauth_codes"):
        op.create_table(
            "oauth_authorization_codes",
            sa.Column("code_hash", sa.String(length=64), primary_key=True, nullable=False),
            sa.Column("grant_id", sa.String(length=64), nullable=False),
            sa.Column("client_id", sa.String(length=255), nullable=False),
            sa.Column("subject", sa.String(length=64), nullable=False),
            sa.Column("scopes", sa.Text(), nullable=False),
            sa.Column("code_challenge", sa.Text(), nullable=False),
            sa.Column(
                "code_challenge_method", sa.String(length=16), nullable=False, server_default="S256"
            ),
            sa.Column("redirect_uri", sa.Text(), nullable=False),
            sa.Column("resource", sa.String(length=500), nullable=True),
            sa.Column("nonce", sa.String(length=255), nullable=True),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index(
            "ix_oauth_authorization_codes_grant_id", "oauth_authorization_codes", ["grant_id"]
        )

    if not _has_table("oauth_tokens") and not _has_table("mcp_oauth_tokens"):
        op.create_table(
            "oauth_tokens",
            sa.Column("token_hash", sa.String(length=64), primary_key=True, nullable=False),
            sa.Column("grant_id", sa.String(length=64), nullable=False),
            sa.Column("client_id", sa.String(length=255), nullable=False),
            sa.Column("subject", sa.String(length=64), nullable=False),
            sa.Column("kind", sa.String(length=16), nullable=False),
            sa.Column("scopes", sa.Text(), nullable=False),
            sa.Column("resource", sa.String(length=500), nullable=True),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("family_id", sa.String(length=64), nullable=True),
            sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_oauth_tokens_grant_id", "oauth_tokens", ["grant_id"])
        op.create_index("ix_oauth_tokens_family_id", "oauth_tokens", ["family_id"])


def upgrade() -> None:
    _create_users()
    _adopt_users()
    _create_api_keys()
    _adopt_api_keys()
    _create_oauth()


def downgrade() -> None:
    # Adoption is intentionally non-destructive: the shared database may contain rows that
    # predate this repository. Dropping identity-owned tables is a separate, explicit decision.
    pass
