"""User application service: lookup, registration, authentication, tokens.

Business rules live here rather than in the router so they can be exercised
without HTTP. The router translates the typed errors below into status codes.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

import httpx
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.config import Settings, get_settings
from transform_identity.db import session_scope
from transform_identity.models.user import UserModel
from transform_identity.schemas.auth import TokenResponse, UserResponse
from transform_identity.security.jwt import get_jwt_service
from transform_identity.security.passwords import (
    burn_password_check,
    hash_password_async,
    verify_password_async,
)
from transform_identity.services import refresh_tokens
from transform_identity.services.errors import (
    AccountInactiveError,
    AccountPurgeError,
    ConflictError,
    EmailNotVerifiedError,
    InvalidConfirmationError,
    InvalidCredentialsError,
    InvalidPasswordError,
)
from transform_identity.services.profile import to_user_response

logger = logging.getLogger("transform_identity.users")
audit_logger = logging.getLogger("transform_identity.audit")

#: The exact word a user must type (and the API compares) before an account is
#: destroyed. A live session plus one stray click must not be enough.
DELETE_ACCOUNT_CONFIRMATION = "DELETE"


def _clean_optional_name(value: str | None) -> str | None:
    """Trim a submitted name, mapping empty/whitespace to ``None``."""
    if value is None:
        return None
    trimmed = value.strip()
    return trimmed or None


async def get_user_by_id(db: AsyncSession, user_id: int) -> UserModel | None:
    return await db.get(UserModel, user_id)


async def resolve_login_user(db: AsyncSession, identifier: str) -> tuple[UserModel | None, str]:
    """Resolve what the user typed at sign-in to exactly one account.

    Two stages, matching the compatibility behaviour:

    1. An exact username match first, so an identifier that is one account's
       username and another's address stays deterministic.
    2. Otherwise a case-insensitive match across username *and* email. Two or
       more candidates are refused rather than guessed at, because the database
       can genuinely hold ``michael`` and ``Michael`` as separate accounts.

    Returns ``(user, method)`` where ``method`` is ``"username"``, ``"email"``,
    ``"ambiguous"`` or ``"not_found"``. A miss attempts no password check here;
    the caller equalises timing with the dummy hash.
    """
    exact = (
        await db.execute(select(UserModel).where(UserModel.username == identifier))
    ).scalars().first()
    if exact is not None:
        return exact, "username"

    lowered = identifier.strip().lower()
    candidates = (
        await db.execute(
            select(UserModel).where(
                or_(
                    func.lower(UserModel.username) == lowered,
                    func.lower(UserModel.email) == lowered,
                )
            )
        )
    ).scalars().all()

    if len(candidates) != 1:
        return None, "ambiguous" if len(candidates) > 1 else "not_found"

    matched = candidates[0]
    method = "email" if (matched.email or "").lower() == lowered else "username"
    return matched, method


async def create_user(
    db: AsyncSession,
    *,
    username: str,
    email: str,
    password: str,
    first_name: str | None = None,
    last_name: str | None = None,
) -> UserModel:
    """Create an unverified active account. Raises ``ConflictError`` on a clash."""
    existing = (
        await db.execute(
            select(UserModel).where(
                or_(UserModel.username == username, UserModel.email == email)
            )
        )
    ).scalars().first()
    if existing is not None:
        raise ConflictError("Username or email already exists")

    user = UserModel(
        username=username,
        email=email,
        hashed_password=await hash_password_async(password),
        is_active=True,
        email_verified=False,
        first_name=_clean_optional_name(first_name),
        last_name=_clean_optional_name(last_name),
    )
    db.add(user)
    try:
        await db.commit()
    except IntegrityError:
        # A concurrent registration can slip past the pre-check; surface it as
        # a clean conflict instead of a 500.
        await db.rollback()
        raise ConflictError("Username or email already exists") from None
    return user


async def authenticate_credentials(
    db: AsyncSession, identifier: str, password: str
) -> UserModel:
    """Verify sign-in credentials.

    Raises ``InvalidCredentialsError`` (unknown account, ambiguous identifier or
    wrong password — all indistinguishable), ``AccountInactiveError``, or
    ``EmailNotVerifiedError``. The dummy-hash burn keeps a miss as expensive as
    a hit so response timing cannot reveal which accounts exist.
    """
    user, matched_by = await resolve_login_user(db, identifier)

    if user is None:
        await burn_password_check(password)
        if matched_by == "ambiguous":
            # Worth a line — the credentials may be right — but never log the
            # identifier itself.
            logger.warning(
                "Sign-in identifier matched more than one account "
                "(case-insensitive collision); refusing to guess."
            )
        raise InvalidCredentialsError("Incorrect username or password")

    if not await verify_password_async(password, user.hashed_password):
        raise InvalidCredentialsError("Incorrect username or password")

    # Checked after the password so neither gate can be used to discover which
    # accounts exist.
    if not user.is_active:
        raise AccountInactiveError("This account has been deactivated")

    settings = get_settings()
    if settings.email_verification_is_enforced and not user.email_verified:
        raise EmailNotVerifiedError(user.email)

    return user


async def update_password(db: AsyncSession, user: UserModel, new_password: str) -> None:
    user.hashed_password = await hash_password_async(new_password)
    await db.commit()


def user_response(user: UserModel) -> UserResponse:
    return to_user_response(user)


async def issue_token_response(
    user: UserModel,
    *,
    client_id: str = "transform-web",
    scope: str = "openid profile email api:full",
    db: AsyncSession | None = None,
) -> TokenResponse:
    """Sign a short-lived RS256 access token and mint a rotating refresh token.

    ``db`` is optional only so the documented signature still works from code
    that has no session; the routes pass their request session so the refresh
    token is persisted in the same transaction scope as the request.
    """
    settings = get_settings()
    access = get_jwt_service().sign_access_token(
        user_id=user.id,
        username=user.username,
        email=user.email,
        email_verified=user.email_verified,
        scope=scope,
        client_id=client_id,
        token_version=user.token_version,
    )

    if db is not None:
        refresh_raw = await refresh_tokens.issue_refresh_token(
            db, user=user, client_id=client_id, scopes=scope
        )
    else:
        async with session_scope() as session:
            refresh_raw = await refresh_tokens.issue_refresh_token(
                session, user=user, client_id=client_id, scopes=scope
            )

    return TokenResponse(
        access_token=access.token,
        token_type="bearer",
        refresh_token=refresh_raw,
        expires_in=settings.ACCESS_TOKEN_TTL_SECONDS,
    )


async def refresh_token_response(
    db: AsyncSession, raw_token: str, *, client_id: str = "transform-web"
) -> TokenResponse:
    """Rotate a refresh token and issue a matching access token.

    Raises ``InvalidCredentialsError`` for a dead/reused/family-revoked token or
    a vanished/inactive user.
    """
    settings = get_settings()
    token, new_raw = await refresh_tokens.rotate_refresh_token(
        db, raw_token, client_id=client_id
    )

    try:
        user = await get_user_by_id(db, int(token.subject))
    except (TypeError, ValueError):
        user = None

    if user is None or not user.is_active:
        # Do not leave a freshly minted token usable for an account that can no
        # longer sign in.
        await refresh_tokens.revoke_refresh_token(db, new_raw)
        raise InvalidCredentialsError("Invalid or inactive user")

    access = get_jwt_service().sign_access_token(
        user_id=user.id,
        username=user.username,
        email=user.email,
        email_verified=user.email_verified,
        scope=token.scopes,
        client_id=token.client_id,
        token_version=user.token_version,
    )
    return TokenResponse(
        access_token=access.token,
        token_type="bearer",
        refresh_token=new_raw,
        expires_in=settings.ACCESS_TOKEN_TTL_SECONDS,
    )


# ---------------------------------------------------------------------------
# Account deletion
# ---------------------------------------------------------------------------


async def request_account_purge(user_id: int, *, settings: Settings | None = None) -> None:
    """Ask the resource service to idempotently purge transform-owned rows.

    A missing ``INTERNAL_TOKEN`` is tolerated in development (the call is
    skipped with a warning) but is a hard failure in production. The token is
    never logged.
    """
    settings = settings or get_settings()
    token = settings.INTERNAL_TOKEN
    if token is None or not token.get_secret_value().strip():
        if settings.is_production:
            raise AccountPurgeError("INTERNAL_TOKEN is not configured")
        logger.warning(
            "INTERNAL_TOKEN unset; skipping transform account purge for user %s", user_id
        )
        return

    base = settings.TRANSFORM_INTERNAL_BASE_URL.rstrip("/")
    url = f"{base}/internal/accounts/{user_id}/purge"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                url, headers={"X-Internal-Token": token.get_secret_value()}
            )
    except httpx.HTTPError as exc:
        raise AccountPurgeError("account purge request failed") from exc

    if response.status_code >= 400:
        raise AccountPurgeError(f"account purge returned HTTP {response.status_code}")


async def delete_user_account(
    db: AsyncSession,
    user: UserModel,
    *,
    password: str,
    confirm: str,
    settings: Settings | None = None,
) -> None:
    """Delete ``user`` after re-authenticating and purging resource data.

    The row is marked ``deletion_requested_at`` and committed *before* the
    purge, so a failed purge leaves a retryable state (the account still exists
    and can be deleted again) rather than a half-deleted one.
    """
    settings = settings or get_settings()

    if confirm != DELETE_ACCOUNT_CONFIRMATION:
        raise InvalidConfirmationError(
            f'Type "{DELETE_ACCOUNT_CONFIRMATION}" to confirm deleting your account.'
        )

    if not await verify_password_async(password, user.hashed_password):
        raise InvalidPasswordError("Password is incorrect")

    user_id = user.id
    user.deletion_requested_at = datetime.now(UTC)
    await db.commit()

    await request_account_purge(user_id, settings=settings)

    await db.delete(user)
    await db.commit()

    audit_logger.info(
        "user_account_deleted",
        extra={"user_id": user_id, "action": "delete", "resource": "user_account"},
    )
