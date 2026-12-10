#!/usr/bin/env sh
# Entrypoint for the transform-identity container.
#
# Keeps the image's CMD (`uv run uvicorn ...`) as the process, so signals
# (SIGTERM from `docker stop` / Render) reach uvicorn directly via `exec`.
#
# Optional behaviour, opt-in via environment:
#   WAIT_FOR_DB=1  Block until the configured DATABASE_URL accepts a connection
#                  (bounded by WAIT_FOR_DB_TIMEOUT, default 60s) before starting
#                  the app. Compose already gates on a Postgres healthcheck, but
#                  a managed database (Neon/Render) can be slow to accept the
#                  first connection during a deploy. Default off so startup
#                  behaviour is unchanged unless explicitly requested.
set -eu

if [ "${WAIT_FOR_DB:-0}" = "1" ]; then
    echo "entrypoint: waiting for database (timeout ${WAIT_FOR_DB_TIMEOUT:-60}s)"
    # Use the baked virtualenv (UV_NO_SYNC=1) — no network access at runtime.
    uv run --no-sync python scripts/wait_for_db.py \
        --timeout "${WAIT_FOR_DB_TIMEOUT:-60}"
fi

exec "$@"
