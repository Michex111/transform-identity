#!/usr/bin/env python3
"""Block until ``DATABASE_URL`` accepts a connection (container startup helper).

Used by ``deployment/docker/entrypoint.sh`` when ``WAIT_FOR_DB=1``. Default is
off, so container startup behaviour only changes when explicitly requested.

This intentionally reuses SQLAlchemy's async engine (the same machinery the app
uses) so URL normalisation — e.g. ``postgresql://`` -> ``postgresql+asyncpg://``
and Neon ``sslmode`` -> ``ssl`` — matches the service exactly.

    python scripts/wait_for_db.py --timeout 60
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time


def _normalize(url: str) -> str:
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    if parsed.drivername == "postgresql":
        parsed = parsed.set(drivername="postgresql+asyncpg")
    elif parsed.drivername == "postgres":
        parsed = parsed.set(drivername="postgresql+asyncpg")
    elif parsed.drivername == "sqlite":
        parsed = parsed.set(drivername="sqlite+aiosqlite")
    elif parsed.drivername == "postgresql+asyncpg":
        query = dict(parsed.query)
        sslmode = query.pop("sslmode", None)
        query.pop("channel_binding", None)
        if sslmode and "ssl" not in query:
            query["ssl"] = sslmode
        parsed = parsed.set(query=query)
    return parsed.render_as_string(hide_password=False)


async def _wait(url: str, timeout: float) -> bool:
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    kwargs: dict = {"pool_pre_ping": True}
    if not url.startswith("sqlite"):
        kwargs["connect_args"] = {"timeout": 5}
    engine = create_async_engine(url, **kwargs)
    deadline = time.monotonic() + timeout
    delay = 0.5
    attempt = 0
    try:
        while True:
            attempt += 1
            try:
                async with engine.connect() as connection:
                    await connection.execute(text("SELECT 1"))
                return True
            except Exception as exc:  # noqa: BLE001 - startup probe, any error retries
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    sys.stderr.write(
                        f"wait_for_db: giving up after {attempt} attempts: {exc}\n"
                    )
                    return False
                sys.stderr.write(
                    f"wait_for_db: attempt {attempt} failed ({exc}); "
                    f"retrying in {delay:.1f}s\n"
                )
                await asyncio.sleep(min(delay, remaining))
                delay = min(delay * 2, 5.0)
    finally:
        await engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--timeout",
        type=float,
        default=float(os.getenv("WAIT_FOR_DB_TIMEOUT", "60")),
        help="Seconds to wait before giving up (default: 60).",
    )
    args = parser.parse_args(argv)

    raw = os.getenv("DATABASE_URL")
    if not raw:
        sys.stderr.write("wait_for_db: DATABASE_URL is not set; skipping wait.\n")
        return 0

    url = _normalize(raw)
    if url.startswith("sqlite"):
        # SQLite needs no network readiness check (the app creates the schema).
        return 0

    ok = asyncio.run(_wait(url, args.timeout))
    if not ok:
        return 1
    sys.stderr.write("wait_for_db: database is accepting connections\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
