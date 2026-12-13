from __future__ import annotations

import asyncio
import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.ext.asyncio import async_engine_from_config
from transform_identity import models  # noqa: F401
from transform_identity.db import Base, normalize_database_url, resolve_database_url

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata

#: Alembic records applied revisions in one table per chain. When identity and
#: transform share a database — the configuration Render documents, where
#: identity adopts transform's existing ``users``/``api_keys`` rows — a shared
#: ``alembic_version`` cannot hold both chains: each service would read the
#: other's revision id and abort with "Can't locate revision". Identity
#: therefore keeps its own row in its own table and never touches transform's.
VERSION_TABLE = "identity_alembic_version"


def _database_url() -> str:
    configured = config.get_main_option("sqlalchemy.url")
    usable_configured = (
        configured if configured and not configured.startswith("driver://") else None
    )

    # A ``Config`` built in code (``config_file_name is None``) carries the authoritative
    # URL: callers such as ``migrations_runner`` and the migration tests set
    # ``sqlalchemy.url`` explicitly. This must win over ``DATABASE_URL`` so a test (or a
    # one-shot job) can target a specific database. CLI runs load ``alembic.ini`` -- whose
    # ``sqlalchemy.url`` is only a placeholder -- so there the environment remains the
    # source of truth.
    if config.config_file_name is None and usable_configured is not None:
        return normalize_database_url(usable_configured)

    if os.getenv("DATABASE_URL"):
        return normalize_database_url(os.environ["DATABASE_URL"])
    if usable_configured is not None:
        return normalize_database_url(usable_configured)
    return resolve_database_url()


def run_migrations_offline() -> None:
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        render_as_batch=True,
        version_table=VERSION_TABLE,
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        render_as_batch=True,
        version_table=VERSION_TABLE,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = _database_url()
    connectable = async_engine_from_config(
        configuration, prefix="sqlalchemy.", poolclass=pool.NullPool
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


def run_migrations_online() -> None:
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
