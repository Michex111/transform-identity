"""Password-reset flow: issue, send, and consume one-time reset tokens.

Same primitives and single-use conditional-UPDATE consumption as email
verification. A completed reset also marks the address verified: reaching the
link proves control of the mailbox, which is exactly what verification proves.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.config import Settings
from transform_identity.models.user import UserModel
from transform_identity.ports import EmailPort
from transform_identity.schemas.auth import ResetPasswordResponse
from transform_identity.security.exceptions import InvalidTokenError
from transform_identity.security.passwords import hash_password_async
from transform_identity.security.tokens import (
    cooldown_elapsed,
    hash_token,
    issue_password_reset_token,
    token_is_expired,
)
from transform_identity.services.notifications import (
    build_password_reset_email,
    build_password_reset_url,
)

logger = logging.getLogger("transform_identity.password_reset")
audit_logger = logging.getLogger("transform_identity.audit")

INVALID_TOKEN_MESSAGE = (
    "This password reset link is invalid or has expired. Request a new one and try again."
)

FORGOT_PASSWORD_ACCEPTED_MESSAGE = (
    "If an account with that email address exists, we've sent instructions for "
    "resetting your password."
)

PASSWORD_UPDATED_MESSAGE = "Your password has been updated. Sign in with your new password."


async def issue_and_send_password_reset_email(
    *,
    user: UserModel,
    db: AsyncSession,
    settings: Settings,
    email_sender: EmailPort,
    respect_cooldown: bool = True,
    app: str | None = None,
) -> bool:
    """Mint a reset token and email it. Returns True when handed off.

    The new hash invalidates any previous reset link, so an earlier (possibly
    attacker-triggered) request cannot race the user to the newer one.
    """
    if respect_cooldown and not cooldown_elapsed(
        user.password_reset_sent_at,
        cooldown_seconds=settings.PASSWORD_RESET_RESEND_COOLDOWN_SECONDS,
    ):
        logger.info("Password reset email suppressed by cooldown for user %s", user.id)
        return False

    token = issue_password_reset_token(ttl_minutes=settings.PASSWORD_RESET_TTL_MINUTES)
    user.password_reset_token_hash = token.hashed
    user.password_reset_expires_at = token.expires_at
    await db.commit()

    base_url = settings.app_base_url_for(app)
    message = build_password_reset_email(
        to=user.email,
        username=user.username,
        reset_url=build_password_reset_url(base_url, token.raw),
        ttl_minutes=settings.PASSWORD_RESET_TTL_MINUTES,
        app_base_url=base_url,
        from_name=settings.EMAIL_FROM_NAME,
    )

    try:
        await email_sender.send(message)
    except Exception as exc:  # noqa: BLE001 - delivery must not fail the request
        logger.error("Failed to send the password reset email to user %s: %s", user.id, exc)
        return False

    user.password_reset_sent_at = datetime.now(UTC)
    await db.commit()
    return True


async def request_password_reset(
    db: AsyncSession,
    *,
    email: str,
    settings: Settings,
    email_sender: EmailPort,
    app: str | None = None,
) -> None:
    """Email a reset link if an eligible account exists — and say nothing else.

    Enumerable-safe: an unknown, inactive or cooldown-suppressed address gets the
    identical 202. Inactive accounts are not sent a link; that is invisible in
    the response.
    """
    user = (
        await db.execute(
            select(UserModel).where(func.lower(UserModel.email) == email.strip().lower())
        )
    ).scalars().first()

    if user is not None and user.is_active:
        await issue_and_send_password_reset_email(
            user=user,
            db=db,
            settings=settings,
            email_sender=email_sender,
            respect_cooldown=True,
            app=app,
        )


async def reset_password_with_token(
    db: AsyncSession, raw_token: str, new_password: str
) -> ResetPasswordResponse:
    """Consume a reset token, set the new password, and mark the email verified.

    Raises ``InvalidTokenError`` for an unknown or expired token. The change is
    a single conditional ``UPDATE ... RETURNING`` so two concurrent submissions
    of the same link cannot both succeed.
    """
    token_hash = hash_token(raw_token)
    now = datetime.now(UTC)

    user = (
        await db.execute(
            select(UserModel).where(UserModel.password_reset_token_hash == token_hash)
        )
    ).scalars().first()
    if user is None:
        raise InvalidTokenError("unknown reset token")

    if token_is_expired(user.password_reset_expires_at, now=now):
        user.password_reset_token_hash = None
        user.password_reset_expires_at = None
        await db.commit()
        raise InvalidTokenError("expired reset token")

    # Argon2 is CPU-heavy; hash off the loop *before* the statement so the
    # conditional UPDATE stays a single atomic step.
    new_password_hash = await hash_password_async(new_password)

    consumed = await db.execute(
        update(UserModel)
        .where(
            UserModel.id == user.id,
            UserModel.password_reset_token_hash == token_hash,
            UserModel.password_reset_expires_at > now,
        )
        .values(
            hashed_password=new_password_hash,
            password_reset_token_hash=None,
            password_reset_expires_at=None,
            email_verified=True,
            email_verified_at=func.coalesce(UserModel.email_verified_at, now),
        )
        .returning(UserModel.id)
        .execution_options(synchronize_session=False)
    )
    if consumed.first() is None:
        await db.rollback()
        raise InvalidTokenError("reset token race")

    await db.commit()
    audit_logger.info(
        "user_password_reset",
        extra={"user_id": user.id, "action": "update", "resource": "user_password"},
    )
    return ResetPasswordResponse(
        ok=True,
        username=user.username,
        message=PASSWORD_UPDATED_MESSAGE,
    )
