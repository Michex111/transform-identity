"""Email-verification flow: issue, send, and consume one-time tokens.

The token is persisted *before* the send so a crash between the two cannot
leave a link in the user's inbox the database has never heard of. Consumption is
a single conditional ``UPDATE ... RETURNING``, so two concurrent clicks of the
same link cannot both succeed.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.config import Settings
from transform_identity.models.user import UserModel
from transform_identity.ports import EmailPort
from transform_identity.schemas.auth import VerifyEmailResponse
from transform_identity.security.exceptions import InvalidTokenError
from transform_identity.security.tokens import (
    cooldown_elapsed,
    hash_token,
    issue_verification_token,
    token_is_expired,
)
from transform_identity.services.notifications import (
    build_verification_email,
    build_verification_url,
)

logger = logging.getLogger("transform_identity.email_verification")

#: Identical for "no such token", "already used" and "expired": distinguishing
#: them would reveal which guessed tokens were structurally valid.
INVALID_TOKEN_MESSAGE = (
    "This verification link is invalid or has expired. Request a new one and try again."
)

RESEND_ACCEPTED_MESSAGE = (
    "If an account with that email address needs verification, a new link is on its way."
)


async def issue_and_send_verification_email(
    *,
    user: UserModel,
    db: AsyncSession,
    settings: Settings,
    email_sender: EmailPort,
    respect_cooldown: bool,
    app: str | None = None,
) -> bool:
    """Mint a verification token and email it. Returns True when handed off.

    ``respect_cooldown`` is False for the initial registration email and True
    for explicit resends. A delivery failure is logged and swallowed: the
    account already exists, and the resend affordance is driven by
    ``email_verified: false``.
    """
    if respect_cooldown and not cooldown_elapsed(
        user.email_verification_sent_at,
        cooldown_seconds=settings.EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS,
    ):
        logger.info("Verification resend suppressed by cooldown for user %s", user.id)
        return False

    token = issue_verification_token(ttl_hours=settings.EMAIL_VERIFICATION_TTL_HOURS)
    user.email_verification_token_hash = token.hashed
    user.email_verification_expires_at = token.expires_at
    await db.commit()

    base_url = settings.app_base_url_for(app)
    message = build_verification_email(
        to=user.email,
        username=user.username,
        verification_url=build_verification_url(base_url, token.raw),
        ttl_hours=settings.EMAIL_VERIFICATION_TTL_HOURS,
        app_base_url=base_url,
        from_name=settings.EMAIL_FROM_NAME,
    )

    try:
        await email_sender.send(message)
    except Exception as exc:  # noqa: BLE001 - delivery must not fail registration
        logger.error("Failed to send the verification email to user %s: %s", user.id, exc)
        return False

    user.email_verification_sent_at = datetime.now(UTC)
    await db.commit()
    return True


async def resend_verification(
    db: AsyncSession,
    *,
    email: str,
    settings: Settings,
    email_sender: EmailPort,
    app: str | None = None,
) -> None:
    """Send a fresh link if an eligible account exists — and say nothing either way.

    Enumerable-safe: the caller always answers 202 with the same body, whether
    the address is unknown, already verified, inactive, or suppressed by the
    resend cooldown.
    """
    user = (
        await db.execute(
            select(UserModel).where(func.lower(UserModel.email) == email.strip().lower())
        )
    ).scalars().first()

    if user is not None and user.is_active and not user.email_verified:
        await issue_and_send_verification_email(
            user=user,
            db=db,
            settings=settings,
            email_sender=email_sender,
            respect_cooldown=True,
            app=app,
        )


async def verify_email_token(db: AsyncSession, raw_token: str) -> VerifyEmailResponse:
    """Consume a verification token and activate the account.

    Raises ``InvalidTokenError`` for an unknown or expired token. Returns
    ``already_verified=True`` when the account was verified by another path
    (e.g. a completed password reset) after the link was sent.
    """
    token_hash = hash_token(raw_token)
    now = datetime.now(UTC)

    user = (
        await db.execute(
            select(UserModel).where(UserModel.email_verification_token_hash == token_hash)
        )
    ).scalars().first()
    if user is None:
        raise InvalidTokenError("unknown verification token")

    if user.email_verified:
        user.email_verification_token_hash = None
        user.email_verification_expires_at = None
        await db.commit()
        return VerifyEmailResponse(
            ok=True,
            already_verified=True,
            username=user.username,
            message="Your email address is already verified. You can sign in.",
        )

    if token_is_expired(user.email_verification_expires_at, now=now):
        user.email_verification_token_hash = None
        user.email_verification_expires_at = None
        await db.commit()
        raise InvalidTokenError("expired verification token")

    consumed = await db.execute(
        update(UserModel)
        .where(
            UserModel.id == user.id,
            UserModel.email_verification_token_hash == token_hash,
            # `>` against a nullable column excludes NULL (fail closed).
            UserModel.email_verification_expires_at > now,
        )
        .values(
            email_verified=True,
            email_verified_at=now,
            email_verification_token_hash=None,
            email_verification_expires_at=None,
        )
        .returning(UserModel.id)
        .execution_options(synchronize_session=False)
    )
    if consumed.first() is None:
        # Lost a race with a concurrent click, or the token expired between the
        # read and the write. Nothing was activated.
        await db.rollback()
        raise InvalidTokenError("verification token race")

    await db.commit()
    return VerifyEmailResponse(
        ok=True,
        username=user.username,
        message="Your email address is verified. You can now sign in.",
    )
