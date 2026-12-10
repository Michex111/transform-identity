# syntax=docker/dockerfile:1.7
# =============================================================================
# transform-identity runtime image.
#
# Scope: the FastAPI identity service only (`transform_identity.main:app`).
# There is deliberately no LibreOffice / document converter toolchain and no
# frontend build here — the SPA is a separate Render static site and the
# converter workers live in the sibling `transform` repository.
#
# Build (from the repository root):
#   docker build -f deployment/docker/Dockerfile -t transform-identity .
#
# Reproducibility notes:
#   * `python:3.14-slim` is a floating tag. Pin by digest
#     (`python:3.14-slim@sha256:...`) in environments that require byte-for-byte
#     reproducible images.
#   * `uv` is copied from the official image at an exact version tag rather than
#     `pip install uv` (which is unpinned).
#   * `uv sync --frozen` fails the build if `uv.lock` is out of date instead of
#     silently re-resolving.
#   * `UV_NO_SYNC=1` makes the runtime `uv run` use the baked virtualenv instead
#     of re-syncing from the network on every container start.
# =============================================================================
FROM python:3.14-slim

# --- uv (pinned) -------------------------------------------------------------
# Copying the static binaries is faster and smaller than `pip install uv`, and
# avoids adding pip/tooling to the final image.
COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /uvx /bin/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_FROZEN=1 \
    UV_NO_SYNC=1 \
    UV_PYTHON_DOWNLOADS=never \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

# --- Dependency layer --------------------------------------------------------
# Copy only the workspace manifests first so this (slow) layer is reused when
# only application source changes. `--no-install-package` keeps the editable
# workspace members out of this cache layer; they are installed after the source
# is copied.
COPY pyproject.toml uv.lock ./
COPY packages/identity/pyproject.toml packages/identity/pyproject.toml
COPY packages/client/pyproject.toml packages/client/pyproject.toml

RUN uv sync --frozen --no-dev --package transform-identity \
        --no-install-package transform-identity \
        --no-install-package transform-identity-client

# --- Application source ------------------------------------------------------
# Copy the packages (source + Alembic migrations) and the helper scripts used
# by the optional entrypoint (database wait).
COPY packages ./packages
COPY scripts ./scripts

RUN uv sync --frozen --no-dev --package transform-identity

# --- Runtime hardening -------------------------------------------------------
COPY deployment/docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8100

# Liveness probe against the unauthenticated /health route. Uses the stock
# Python (no curl in the slim image). `--start-period` covers the one-time
# migration/first JWKS load during startup.
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8100/health', timeout=4)"]

# Optional pre-start database wait; disabled unless WAIT_FOR_DB=1.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

CMD ["uv", "run", "uvicorn", "transform_identity.main:app", "--host", "0.0.0.0", "--port", "8100"]
