"""FastAPI dependencies: database session, authentication, and internal trust."""

from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import Cookie, Depends, Header, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.api.errors import unauthorized
from transform_identity.config import get_settings
from transform_identity.db import get_db
from transform_identity.models import UserModel
from transform_identity.security.exceptions import InvalidTokenError
from transform_identity.security.jwt import get_jwt_service
from transform_identity.security.session import SessionSigner

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/users/token", auto_error=False)

DBSession = Annotated[AsyncSession, Depends(get_db)]


async def _user_from_subject(db: AsyncSession, subject: str) -> UserModel | None:
    try:
        user_id = int(subject)
    except (TypeError, ValueError):
        return None
    return await db.get(UserModel, user_id)


async def get_current_user(
    token: Annotated[str | None, Depends(oauth2_scheme)],
    db: DBSession,
) -> UserModel:
    if not token:
        raise unauthorized()
    try:
        claims = get_jwt_service().decode(token, token_use="access")
    except InvalidTokenError:
        raise unauthorized("Invalid or expired token") from None
    user = await _user_from_subject(db, str(claims.get("sub", "")))
    if user is None or not user.is_active:
        raise unauthorized("Invalid or inactive user")
    token_version = claims.get("tv")
    if token_version is not None and int(token_version) != user.token_version:
        raise unauthorized("Session has been revoked")
    return user


CurrentUser = Annotated[UserModel, Depends(get_current_user)]


def get_session_signer() -> SessionSigner:
    return SessionSigner.from_settings()


SessionSignerDep = Annotated[SessionSigner, Depends(get_session_signer)]


async def get_optional_user(
    request: Request,
    db: DBSession,
    token: Annotated[str | None, Depends(oauth2_scheme)] = None,
) -> UserModel | None:
    """Resolve either a bearer token or the hosted-login session cookie."""
    claims: dict | None = None
    if token:
        try:
            claims = get_jwt_service().decode(token, token_use="access")
        except InvalidTokenError:
            claims = None
    session_cookie = request.cookies.get(get_settings().SESSION_COOKIE_NAME)
    if claims is None and session_cookie:
        session = get_session_signer().loads(session_cookie)
        if session is not None:
            claims = {"sub": str(session.user_id)}
    if claims is None:
        return None
    user = await _user_from_subject(db, str(claims.get("sub", "")))
    if user is None or not user.is_active:
        return None
    return user


OptionalUser = Annotated[UserModel | None, Depends(get_optional_user)]


async def require_internal_token(
    x_internal_token: Annotated[str | None, Header(alias="X-Internal-Token")] = None,
) -> None:
    expected = get_settings().INTERNAL_TOKEN
    if expected is None:
        raise unauthorized("Internal API is not configured")
    if not x_internal_token or not hmac.compare_digest(
        x_internal_token, expected.get_secret_value()
    ):
        raise unauthorized("Invalid internal token")
