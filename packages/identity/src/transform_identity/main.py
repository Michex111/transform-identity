"""Transform identity service."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text
from starlette.exceptions import HTTPException as StarletteHTTPException

from transform_identity.api.routers import (
    api_keys,
    connected_apps,
    consent_api,
    internal,
    oidc,
    pages,
    users,
    well_known,
)
from transform_identity.api.validation_errors import validation_error_detail
from transform_identity.config import get_settings
from transform_identity.db import session_scope
from transform_identity.migrations_runner import initialize_database
from transform_identity.security.jwt import get_jwt_service
from transform_identity.services.errors import ServiceError

settings = get_settings()
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings.validate_settings()
    get_jwt_service()
    if settings.RUN_MIGRATIONS:
        await initialize_database()
        logger.info("Identity database migrations applied")
    logger.warning(
        "Identity issuer=%s email=%s sms=%s",
        settings.IDENTITY_ISSUER,
        settings.resolve_email_backend(),
        settings.resolve_sms_backend(),
    )
    yield


app = FastAPI(
    title="Transform Identity",
    description="Authentication, profile, API-key, and OAuth 2.1/OIDC service",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Internal-Token"],
    expose_headers=["WWW-Authenticate"],
)


@app.exception_handler(RequestValidationError)
async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
    """Human-readable field messages, without echoing submitted values.

    Pydantic's raw records put the submitted value in ``input`` (so a rejected
    password appears in the response) and say things like "String should have at
    least 3 characters". The rewritten detail names the field and drops the
    echo.
    """
    return JSONResponse(status_code=422, content={"detail": validation_error_detail(exc)})


@app.exception_handler(ServiceError)
async def service_error(_: Request, exc: ServiceError) -> JSONResponse:
    """Translate typed application errors into the compatibility error shape.

    Endpoints that need HTML or the OAuth protocol envelope catch the error
    themselves; everything else gets one consistent mapping.
    """
    detail: dict[str, object] = {"code": exc.code, "message": exc.message}
    detail.update(exc.extra)
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": detail},
        headers=dict(exc.headers or {}),
    )


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """Keep HTTP errors JSON, matching the compatibility error shape.

    OAuth and discovery endpoints have their own protocol error shape and their
    handlers return it directly; this only normalises a bare 404/405 whose
    detail is a string.
    """
    detail = exc.detail
    if isinstance(detail, str) and not (
        request.url.path.startswith("/oauth/")
        or request.url.path.startswith("/.well-known/")
    ):
        detail = {"code": "HTTP_ERROR", "message": detail}
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": detail},
        headers=dict(exc.headers or {}),
    )


@app.exception_handler(Exception)
async def unhandled_exception(_: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled identity error", exc_info=exc)
    return JSONResponse(
        status_code=500,
        content={"detail": {"code": "INTERNAL_ERROR", "message": "Internal server error"}},
    )


app.include_router(users.router)
app.include_router(users.user_alias_router)
app.include_router(api_keys.router)
app.include_router(oidc.router)
app.include_router(well_known.router)
app.include_router(pages.router)
app.include_router(connected_apps.oauth_router)
app.include_router(connected_apps.compat_router)
app.include_router(consent_api.router)
app.include_router(internal.router)


@app.get("/health", include_in_schema=False)
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/ready", include_in_schema=False)
async def ready() -> JSONResponse:
    try:
        async with session_scope() as session:
            await session.execute(text("SELECT 1"))
    except Exception:
        logger.exception("Readiness check failed")
        return JSONResponse(status_code=503, content={"status": "unavailable"})
    return JSONResponse(content={"status": "ready"})


@app.get("/metrics", include_in_schema=False)
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
