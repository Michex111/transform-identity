"""Run Alembic migrations programmatically (container friendly)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from alembic import command
from alembic.config import Config

from transform_identity.db import resolve_database_url


def build_alembic_config() -> Config:
    package_root = Path(__file__).resolve().parents[2]
    config = Config()
    config.set_main_option("script_location", str(package_root / "migrations"))
    config.set_main_option("sqlalchemy.url", resolve_database_url())
    config.set_main_option("prepend_sys_path", str(package_root))
    config.set_main_option("path_separator", "os")
    return config


def _upgrade() -> None:
    command.upgrade(build_alembic_config(), "head")


async def initialize_database() -> None:
    await asyncio.to_thread(_upgrade)
