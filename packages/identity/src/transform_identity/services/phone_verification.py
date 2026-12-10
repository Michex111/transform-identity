"""Phone-verification flow: request, resend, verify, remove.

A 6-digit code has ~20 bits of entropy, so the digest is HMAC-SHA256 keyed with
``PHONE_CODE_SECRET`` and bound to the user id. Online controls are a hard
attempt ceiling and a silent resend cooldown. The hash is persisted before the
send; ``sent_at`` is written only after a successful send so a delivery failure
does not block the immediate retry.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.config import Settings
from transform_identity.models.user import UserModel
from transform_identity.ports import SmsPort
from transform_identity.schemas.auth import PhoneVerificationStatusResponse
from transform_identity.security.exceptions import InvalidPhoneNumber
from transform_identity.security.phone import (
    attempts_exhausted,
    code_is_expired,
    code_matches,
    cooldown_elapsed,
    hash_verification_code,
    issue_phone_code,
    normalize_phone_number,
    seconds_until_resend_allowed,
)
from transform_identity.services.errors import (
    PhoneCodeAttemptsExceededError,
    PhoneCodeExpiredError,
    PhoneCodeInvalidError,
    PhoneDeliveryError,
    PhoneNumberConflictError,
)
from transform_identity.services.notifications import build_phone_verification_sms

logger = logging.getLogger("transform_identity.phone_verification")
audit_logger = logging.getLogger("transform_identity.audit")

PHONE_CODE_INVALID_MESSAGE = "That code is not correct. Check the message and try again."


def phone_status(
    user: UserModel,
    settings: Settings,
    *,
    sent: bool = False,
    now: datetime | None = None,
) -> PhoneVerificationStatusResponse:
    """Build the single status shape every phone endpoint answers with."""
    reference = now or datetime.now(UTC)
    expires_in: int | None = None

    if sent:
        expires_in = settings.PHONE_VERIFICATION_TTL_MINUTES * 60
    elif user.phone_verification_expires_at is not None and not code_is_expired(
        user.phone_verification_expires_at, now=reference
    ):
        expires_at = user.phone_verification_expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        expires_in = max(0, int(expires_at.timestamp() - reference.timestamp()))

    return PhoneVerificationStatusResponse(
        phone_number=user.phone_number,
        phone_verified=user.phone_verified,
        expires_in_seconds=expires_in,
        resend_available_in_seconds=seconds_until_resend_allowed(
            user.phone_verification_sent_at,
            now=reference,
            cooldown_seconds=settings.PHONE_VERIFICATION_RESEND_COOLDOWN_SECONDS,
        ),
    )


async def _send_phone_code(
    *,
    user: UserModel,
    db: AsyncSession,
    settings: Settings,
    sms_sender: SmsPort,
    phone_number: str,
) -> None:
    issued = issue_phone_code(
        secret=settings.PHONE_CODE_SECRET.get_secret_value(),
        user_id=user.id,
        ttl_minutes=settings.PHONE_VERIFICATION_TTL_MINUTES,
    )
    user.phone_number = phone_number
    user.phone_verified = False
    user.phone_verified_at = None
    user.phone_verification_code_hash = issued.code_hash
    user.phone_verification_expires_at = issued.expires_at
    # A new code restarts the guess budget.
    user.phone_verification_attempts = 0
    await db.commit()

    message = build_phone_verification_sms(
        to=phone_number,
        code=issued.code,
        ttl_minutes=settings.PHONE_VERIFICATION_TTL_MINUTES,
    )
    try:
        await sms_sender.send(message)
    except Exception as exc:  # noqa: BLE001 - mapped to a 503 by the caller
        logger.error("Failed to send the phone-verification SMS to user %s: %s", user.id, exc)
        raise PhoneDeliveryError("SMS delivery failed") from exc

    user.phone_verification_sent_at = issued.sent_at
    await db.commit()


async def request_code(
    db: AsyncSession,
    user: UserModel,
    phone_number: str,
    *,
    settings: Settings,
    sms_sender: SmsPort,
) -> PhoneVerificationStatusResponse:
    """Send a code to ``phone_number`` (or resend to the same one)."""
    now = datetime.now(UTC)

    normalized = normalize_phone_number(phone_number)

    conflict = (
        await db.execute(
            select(UserModel).where(
                UserModel.phone_number == normalized,
                UserModel.id != user.id,
            )
        )
    ).scalars().first()
    if conflict is not None:
        raise PhoneNumberConflictError(
            "That phone number is already linked to another account."
        )

    # Silent suppression: the answer is 202 and nothing is sent, so the endpoint
    # cannot be used as a probe or an SMS bomb.
    if not cooldown_elapsed(
        user.phone_verification_sent_at,
        now=now,
        cooldown_seconds=settings.PHONE_VERIFICATION_RESEND_COOLDOWN_SECONDS,
    ):
        logger.info("Phone verification send suppressed by cooldown for user %s", user.id)
        return phone_status(user, settings, now=now)

    try:
        await _send_phone_code(
            user=user,
            db=db,
            settings=settings,
            sms_sender=sms_sender,
            phone_number=normalized,
        )
    except IntegrityError:
        await db.rollback()
        raise PhoneNumberConflictError(
            "That phone number is already linked to another account."
        ) from None

    audit_logger.info(
        "phone_verification_requested",
        extra={"user_id": user.id, "action": "create", "resource": "phone_verification"},
    )
    return phone_status(user, settings, sent=True)


async def resend_code(
    db: AsyncSession,
    user: UserModel,
    *,
    settings: Settings,
    sms_sender: SmsPort,
) -> PhoneVerificationStatusResponse:
    """Send a fresh code to the number already on file."""
    now = datetime.now(UTC)

    if not user.phone_number:
        raise InvalidPhoneNumber("Add a phone number before requesting a code.")

    if user.phone_verified:
        # Nothing to verify; answer with the same shape rather than an error.
        return phone_status(user, settings, now=now)

    if not cooldown_elapsed(
        user.phone_verification_sent_at,
        now=now,
        cooldown_seconds=settings.PHONE_VERIFICATION_RESEND_COOLDOWN_SECONDS,
    ):
        logger.info("Phone verification resend suppressed by cooldown for user %s", user.id)
        return phone_status(user, settings, now=now)

    await _send_phone_code(
        user=user,
        db=db,
        settings=settings,
        sms_sender=sms_sender,
        phone_number=user.phone_number,
    )
    audit_logger.info(
        "phone_verification_resent",
        extra={"user_id": user.id, "action": "create", "resource": "phone_verification"},
    )
    return phone_status(user, settings, sent=True)


async def verify_code(
    db: AsyncSession, user: UserModel, code: str, *, settings: Settings
) -> PhoneVerificationStatusResponse:
    """Consume the outstanding code and mark the number verified."""
    now = datetime.now(UTC)
    max_attempts = settings.PHONE_VERIFICATION_MAX_ATTEMPTS

    if user.phone_verification_code_hash is None or code_is_expired(
        user.phone_verification_expires_at, now=now
    ):
        raise PhoneCodeExpiredError("That code has expired. Request a new one.")

    if attempts_exhausted(user.phone_verification_attempts, max_attempts=max_attempts):
        raise PhoneCodeAttemptsExceededError("Too many incorrect codes. Request a new one.")

    secret = settings.PHONE_CODE_SECRET.get_secret_value()
    if not code_matches(
        code,
        user.phone_verification_code_hash,
        secret=secret,
        user_id=user.id,
    ):
        # Counted in SQL so concurrent guesses cannot overwrite each other's
        # increment (a lost update would make the ceiling evadable).
        await db.execute(
            update(UserModel)
            .where(UserModel.id == user.id)
            .values(phone_verification_attempts=UserModel.phone_verification_attempts + 1)
            .execution_options(synchronize_session=False)
        )
        await db.commit()
        user.phone_verification_attempts += 1
        raise PhoneCodeInvalidError(PHONE_CODE_INVALID_MESSAGE)

    expected_hash = hash_verification_code(code, secret=secret, user_id=user.id)
    consumed = await db.execute(
        update(UserModel)
        .where(
            UserModel.id == user.id,
            UserModel.phone_verification_code_hash == expected_hash,
            UserModel.phone_verification_expires_at > now,
        )
        .values(
            phone_verified=True,
            phone_verified_at=now,
            phone_verification_code_hash=None,
            phone_verification_expires_at=None,
            phone_verification_attempts=0,
        )
        .returning(UserModel.id)
        .execution_options(synchronize_session=False)
    )
    if consumed.first() is None:
        await db.rollback()
        raise PhoneCodeExpiredError("That code has expired. Request a new one.")

    await db.commit()
    # The conditional UPDATE wrote the row directly; reload so the in-memory
    # instance matches the database (otherwise a later mutation on this object
    # would compare against stale values and silently skip the column).
    await db.refresh(user)
    audit_logger.info(
        "phone_verified",
        extra={"user_id": user.id, "action": "update", "resource": "phone_verification"},
    )
    return PhoneVerificationStatusResponse(
        phone_number=user.phone_number,
        phone_verified=True,
        expires_in_seconds=None,
        resend_available_in_seconds=None,
    )


async def remove_phone(db: AsyncSession, user: UserModel) -> None:
    """Unlink the number and clear every verification column.

    Every column goes, not just the number: a live hash would let a code sent to
    a previous number verify the account after the user believed it removed.
    """
    user.phone_number = None
    user.phone_verified = False
    user.phone_verified_at = None
    user.phone_verification_code_hash = None
    user.phone_verification_sent_at = None
    user.phone_verification_expires_at = None
    user.phone_verification_attempts = 0
    await db.commit()
    audit_logger.info(
        "phone_number_removed",
        extra={"user_id": user.id, "action": "delete", "resource": "phone_number"},
    )
