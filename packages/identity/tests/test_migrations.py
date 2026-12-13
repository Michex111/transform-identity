"""Alembic migration tests for the fresh-install and shared-database adoption paths.

These run the real Alembic environment (not ``Base.metadata.create_all``) against a temporary
SQLite file so that the behaviour that matters in production is covered:

* a brand-new database gets the full identity schema;
* a database that already holds the pre-split Transform auth tables is adopted in place --
  the ``mcp_*`` OAuth tables are renamed, rows are preserved, and the resulting schema matches
  what a fresh install produces;
* re-running ``upgrade head`` is a no-op.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect
from transform_identity.migrations_runner import build_alembic_config

IDENTITY_TABLES = (
    "users",
    "api_keys",
    "oauth_clients",
    "oauth_grants",
    "oauth_authorization_codes",
    "oauth_tokens",
)

LEGACY_MCP_TABLES = (
    "mcp_oauth_clients",
    "mcp_agent_grants",
    "mcp_oauth_codes",
    "mcp_oauth_tokens",
)

HEAD_REVISION = "0004_user_state"

# The users table exactly as Transform migration ``0018_user_default_save_folder`` leaves it:
# older email/phone/profile/password-reset columns plus the ``default_save_folder_id``
# preference, and no identity-owned lifecycle columns yet.
_LEGACY_USERS_DDL = """
CREATE TABLE users (
    id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    username VARCHAR(50) NOT NULL,
    email VARCHAR(255) NOT NULL,
    hashed_password VARCHAR(255) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL,
    email_verified BOOLEAN NOT NULL DEFAULT 0,
    email_verified_at DATETIME,
    email_verification_token_hash VARCHAR(64),
    email_verification_sent_at DATETIME,
    email_verification_expires_at DATETIME,
    password_reset_token_hash VARCHAR(64),
    password_reset_sent_at DATETIME,
    password_reset_expires_at DATETIME,
    first_name VARCHAR(50),
    last_name VARCHAR(50),
    avatar_data BLOB,
    avatar_content_type VARCHAR(50),
    avatar_updated_at DATETIME,
    phone_number VARCHAR(20),
    phone_verified BOOLEAN NOT NULL DEFAULT 0,
    phone_verified_at DATETIME,
    phone_verification_code_hash VARCHAR(64),
    phone_verification_sent_at DATETIME,
    phone_verification_expires_at DATETIME,
    phone_verification_attempts INTEGER NOT NULL DEFAULT 0,
    default_save_folder_id VARCHAR(64)
);
CREATE UNIQUE INDEX ix_users_username ON users (username);
CREATE UNIQUE INDEX ix_users_email ON users (email);
CREATE UNIQUE INDEX uq_users_phone_number ON users (phone_number);
CREATE INDEX ix_users_email_verification_token_hash
    ON users (email_verification_token_hash);
CREATE INDEX ix_users_password_reset_token_hash ON users (password_reset_token_hash);
CREATE INDEX ix_users_phone_verification_code_hash ON users (phone_verification_code_hash);
"""

# Transform's api_keys (``a23fe025bb21``). ``status`` is the PostgreSQL ``apikeystatus`` enum
# there; SQLite stores it as TEXT. Identity adds ``key_prefix``/``revoked_at`` on adoption.
_LEGACY_API_KEYS_DDL = """
CREATE TABLE api_keys (
    id VARCHAR NOT NULL PRIMARY KEY,
    key VARCHAR(255) NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    status VARCHAR NOT NULL,
    created_at DATETIME NOT NULL,
    expires_at DATETIME,
    last_used_at DATETIME,
    rate_limit_per_usage INTEGER NOT NULL
);
CREATE UNIQUE INDEX ix_api_keys_key ON api_keys (key);
CREATE INDEX ix_api_keys_user_id ON api_keys (user_id);
"""

# Transform migration ``0024_mcp_oauth`` plus the folder-scope columns from ``0027``.
_LEGACY_MCP_DDL = """
CREATE TABLE mcp_oauth_clients (
    client_id VARCHAR(255) NOT NULL PRIMARY KEY,
    client_secret VARCHAR(255),
    client_name VARCHAR(200),
    redirect_uris JSON NOT NULL,
    grant_types JSON NOT NULL,
    response_types JSON NOT NULL,
    scope TEXT,
    token_endpoint_auth_method VARCHAR(50),
    created_at DATETIME NOT NULL
);
CREATE TABLE mcp_agent_grants (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id VARCHAR(255) NOT NULL,
    client_name VARCHAR(200) NOT NULL,
    scopes TEXT NOT NULL,
    status VARCHAR(16) NOT NULL,
    resource VARCHAR(500),
    created_at DATETIME NOT NULL,
    last_used_at DATETIME,
    revoked_at DATETIME,
    folder_access VARCHAR(16) NOT NULL DEFAULT 'ALL',
    folder_id VARCHAR(64),
    history_scope VARCHAR(16) NOT NULL DEFAULT 'AGENT',
    UNIQUE (user_id, client_id)
);
CREATE INDEX ix_mcp_agent_grants_user_id ON mcp_agent_grants (user_id);
CREATE INDEX ix_mcp_agent_grants_client_id ON mcp_agent_grants (client_id);
CREATE TABLE mcp_oauth_codes (
    code_hash VARCHAR(64) NOT NULL PRIMARY KEY,
    grant_id VARCHAR(64) NOT NULL,
    client_id VARCHAR(255) NOT NULL,
    subject VARCHAR(64) NOT NULL,
    scopes TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    resource VARCHAR(500),
    expires_at DATETIME NOT NULL,
    used_at DATETIME
);
CREATE INDEX ix_mcp_oauth_codes_grant_id ON mcp_oauth_codes (grant_id);
CREATE TABLE mcp_oauth_tokens (
    token_hash VARCHAR(64) NOT NULL PRIMARY KEY,
    grant_id VARCHAR(64) NOT NULL,
    client_id VARCHAR(255) NOT NULL,
    subject VARCHAR(64) NOT NULL,
    kind VARCHAR(16) NOT NULL,
    scopes TEXT NOT NULL,
    resource VARCHAR(500),
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    revoked_at DATETIME
);
CREATE INDEX ix_mcp_oauth_tokens_grant_id ON mcp_oauth_tokens (grant_id);
"""

_LEGACY_SEED = """
INSERT INTO users (id, username, email, hashed_password, is_active, created_at)
    VALUES (1, 'legacy', 'legacy@example.com', 'argon2-hash', 1, '2026-01-01 00:00:00');
INSERT INTO api_keys (id, key, user_id, name, status, created_at, rate_limit_per_usage)
    VALUES ('key-legacy', 'sha256-digest', 1, 'Legacy key', 'ACTIVE', '2026-01-01 00:00:00', 10);
INSERT INTO mcp_oauth_clients
    (client_id, client_secret, client_name, redirect_uris, grant_types, response_types, created_at)
    VALUES ('client-legacy', 'plaintext-secret', 'Legacy App', '["https://app.example.com/cb"]',
            '["authorization_code"]', '["code"]', '2026-01-01 00:00:00');
INSERT INTO mcp_agent_grants
    (id, user_id, client_id, client_name, scopes, status, created_at)
    VALUES ('grant-legacy', 1, 'client-legacy', 'Legacy Agent', 'mcp:read mcp:write', 'ACTIVE',
            '2026-01-01 00:00:00');
INSERT INTO mcp_oauth_codes
    (code_hash, grant_id, client_id, subject, scopes, code_challenge, redirect_uri,
     expires_at)
    VALUES ('code-legacy', 'grant-legacy', 'client-legacy', '1', 'mcp:read', 'challenge',
            'https://app.example.com/cb', '2026-01-01 00:10:00');
INSERT INTO mcp_oauth_tokens
    (token_hash, grant_id, client_id, subject, kind, scopes, expires_at, created_at)
    VALUES ('token-legacy', 'grant-legacy', 'client-legacy', '1', 'access', 'mcp:read',
            '2026-01-01 01:00:00', '2026-01-01 00:00:00');
"""


def _config(db_path: Path) -> Config:
    """Build the production Alembic config but point it at a temp SQLite file."""
    config = build_alembic_config()
    config.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{db_path}")
    return config


def _upgrade(db_path: Path) -> None:
    command.upgrade(_config(db_path), "head")


def _create_legacy_database(db_path: Path) -> None:
    with sqlite3.connect(db_path) as connection:
        connection.executescript(_LEGACY_USERS_DDL)
        connection.executescript(_LEGACY_API_KEYS_DDL)
        connection.executescript(_LEGACY_MCP_DDL)
        connection.executescript(_LEGACY_SEED)


def _sync_engine(db_path: Path) -> sa.Engine:
    return create_engine(f"sqlite:///{db_path}")


def _columns(inspector: sa.Inspector, table: str) -> set[str]:
    return {column["name"] for column in inspector.get_columns(table)}


def _indexed_column_sets(
    inspector: sa.Inspector, table: str
) -> set[tuple[tuple[str | None, ...], bool]]:
    """Index signatures by ``(columns, unique)`` so renamed ``ix_mcp_*`` indexes still count."""
    return {
        (tuple(index["column_names"]), index["unique"])
        for index in inspector.get_indexes(table)
        if index.get("column_names")
    }


def _revision(db_path: Path) -> str:
    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT version_num FROM identity_alembic_version"
        ).fetchone()
    assert row is not None
    return row[0]


def test_identity_uses_its_own_version_table(tmp_path: Path) -> None:
    """A shared database must be able to hold transform's chain too.

    Both services write their revision into ``alembic_version`` by default. On
    the shared Postgres the two chains collide: each aborts with "Can't locate
    revision" because the other's ids are not in its script directory.
    """
    db_path = tmp_path / "shared.db"

    # Simulate transform having already stamped its own chain.
    with sqlite3.connect(db_path) as connection:
        connection.execute("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)")
        connection.execute(
            "INSERT INTO alembic_version (version_num) VALUES ("
            "'0034_drop_cross_service_user_fks')"
        )

    _upgrade(db_path)

    with sqlite3.connect(db_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        transform_revision = connection.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()
    assert "identity_alembic_version" in tables
    # Identity never rewrote the other chain's state.
    assert transform_revision == ("0034_drop_cross_service_user_fks",)


def test_fresh_database_creates_identity_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "fresh.db"

    _upgrade(db_path)

    engine = _sync_engine(db_path)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert set(IDENTITY_TABLES) <= tables
        assert "key_prefix" in _columns(inspector, "api_keys")
        assert _revision(db_path) == HEAD_REVISION
    finally:
        engine.dispose()


def test_adopts_existing_transform_database(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    _create_legacy_database(db_path)

    _upgrade(db_path)

    engine = _sync_engine(db_path)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())

        # All four MCP tables were renamed, none left behind.
        assert set(IDENTITY_TABLES) <= tables
        assert not set(LEGACY_MCP_TABLES) & tables

        with engine.connect() as connection:
            # Grant consent survives the rename intact.
            grant = connection.execute(
                sa.text(
                    "SELECT user_id, client_name, scopes, status "
                    "FROM oauth_grants WHERE id = :id"
                ),
                {"id": "grant-legacy"},
            ).one()
            assert grant == (1, "Legacy Agent", "mcp:read mcp:write", "ACTIVE")

            # Legacy API keys are not prefix-backfilled; the indexed full-key digest keeps
            # working until the prefix is lazily filled in.
            key = connection.execute(
                sa.text("SELECT key_prefix, status, name FROM api_keys WHERE id = :id"),
                {"id": "key-legacy"},
            ).one()
            assert key.key_prefix is None
            assert key.status == "ACTIVE"
            assert key.name == "Legacy key"

            # The other renamed tables keep their rows and gain the new defaults.
            client = connection.execute(
                sa.text(
                    "SELECT client_name, is_first_party FROM oauth_clients "
                    "WHERE client_id = :id"
                ),
                {"id": "client-legacy"},
            ).one()
            assert client.client_name == "Legacy App"
            assert bool(client.is_first_party) is False

            code = connection.execute(
                sa.text(
                    "SELECT grant_id, code_challenge_method, nonce FROM oauth_authorization_codes "
                    "WHERE code_hash = :id"
                ),
                {"id": "code-legacy"},
            ).one()
            assert code.grant_id == "grant-legacy"
            assert code.code_challenge_method == "S256"
            assert code.nonce is None

            token = connection.execute(
                sa.text(
                    "SELECT grant_id, family_id, rotated_at FROM oauth_tokens "
                    "WHERE token_hash = :id"
                ),
                {"id": "token-legacy"},
            ).one()
            assert token.grant_id == "grant-legacy"
            assert token.family_id is None
            assert token.rotated_at is None

            # New lifecycle columns exist and are backfilled with sane values.
            user_columns = _columns(inspector, "users")
            assert {"token_version", "deletion_requested_at", "updated_at"} <= user_columns

            user = connection.execute(
                sa.text(
                    "SELECT username, email, is_active, token_version, "
                    "deletion_requested_at, updated_at FROM users WHERE id = 1"
                )
            ).one()
            assert user.username == "legacy"
            assert user.email == "legacy@example.com"
            assert bool(user.is_active) is True
            assert user.token_version == 1
            assert user.deletion_requested_at is None
            assert user.updated_at is None
    finally:
        engine.dispose()


def test_adopted_schema_covers_fresh_schema(tmp_path: Path) -> None:
    """Adoption must converge on the same columns/indexes a fresh install creates.

    Extra legacy columns (for example ``mcp_oauth_clients.client_secret``) are allowed because
    adoption is non-destructive, but nothing a fresh install has may be missing.
    """
    fresh_path = tmp_path / "fresh.db"
    legacy_path = tmp_path / "legacy.db"
    _upgrade(fresh_path)
    _create_legacy_database(legacy_path)
    _upgrade(legacy_path)

    fresh_engine = _sync_engine(fresh_path)
    legacy_engine = _sync_engine(legacy_path)
    try:
        fresh = inspect(fresh_engine)
        legacy = inspect(legacy_engine)
        for table in IDENTITY_TABLES:
            missing_columns = _columns(fresh, table) - _columns(legacy, table)
            assert not missing_columns, f"{table} is missing columns {sorted(missing_columns)}"

            missing_indexes = _indexed_column_sets(fresh, table) - _indexed_column_sets(
                legacy, table
            )
            assert not missing_indexes, (
                f"{table} is missing indexes {sorted(missing_indexes)}"
            )
    finally:
        fresh_engine.dispose()
        legacy_engine.dispose()


def test_repeated_upgrade_head_is_a_noop(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    _create_legacy_database(db_path)
    _upgrade(db_path)

    def snapshot() -> dict[str, int]:
        with sqlite3.connect(db_path) as connection:
            return {
                table: connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                for table in (*IDENTITY_TABLES, "identity_alembic_version")
            }

    before = snapshot()
    _upgrade(db_path)

    assert snapshot() == before
    assert _revision(db_path) == HEAD_REVISION
