"""Async SQLAlchemy engine, session factory, and declarative base."""

from __future__ import annotations

import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from functools import lru_cache

from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from transform_identity.config import get_settings


class Base(DeclarativeBase):
    pass


def normalize_database_url(database_url: str) -> str:
    url = make_url(database_url)
    if url.drivername == "postgresql":
        url = url.set(drivername="postgresql+asyncpg")
    if url.drivername == "postgres":
        url = url.set(drivername="postgresql+asyncpg")
    if url.drivername == "sqlite":
        url = url.set(drivername="sqlite+aiosqlite")
    if url.drivername == "postgresql+asyncpg":
        query = dict(url.query)
        sslmode = query.pop("sslmode", None)
        query.pop("channel_binding", None)
        if sslmode and "ssl" not in query:
            query["ssl"] = sslmode
        url = url.set(query=query)
    return url.render_as_string(hide_password=False)


def resolve_database_url() -> str:
    explicit = os.getenv("DATABASE_URL")
    if explicit:
        return normalize_database_url(explicit)
    return normalize_database_url(get_settings().DATABASE_URL.get_secret_value())


@lru_cache
def get_engine():
    url = resolve_database_url()
    is_pooler = "pooler" in url or "neon.tech" in url
    kwargs: dict = {"echo": os.getenv("SQL_ECHO", "0") == "1", "pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs.pop("pool_pre_ping", None)
    elif is_pooler:
        kwargs.update(
            {
                "pool_recycle": 300,
                "pool_timeout": 30,
                "connect_args": {"prepared_statement_cache_size": 0},
            }
        )
    else:
        kwargs["pool_recycle"] = 1800
    return create_async_engine(url, **kwargs)


@lru_cache
def get_session_factory() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(bind=get_engine(), expire_on_commit=False)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with get_session_factory()() as session:
        yield session


@asynccontextmanager
async def session_scope() -> AsyncGenerator[AsyncSession, None]:
    async with get_session_factory()() as session:
        yield session


def reset_engine_cache() -> None:
    get_engine.cache_clear()
    get_session_factory.cache_clear()
