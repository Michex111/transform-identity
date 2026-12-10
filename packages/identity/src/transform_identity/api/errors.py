"""Structured API errors compatible with the existing SPA."""

from __future__ import annotations

from fastapi import HTTPException, status


def error_detail(code: str, message: str, **extra: object) -> dict[str, object]:
    return {"code": code, "message": message, **extra}


def api_error(
    status_code: int,
    code: str,
    message: str,
    *,
    headers: dict[str, str] | None = None,
    **extra: object,
) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail=error_detail(code, message, **extra),
        headers=headers,
    )


def unauthorized(detail: str = "Not authenticated", scheme: str = "Bearer") -> HTTPException:
    return api_error(
        status.HTTP_401_UNAUTHORIZED,
        "UNAUTHORIZED",
        detail,
        headers={"WWW-Authenticate": scheme},
    )
