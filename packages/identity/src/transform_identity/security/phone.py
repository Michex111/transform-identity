"""Phone-verification code rules.

Unlike a 43-character email token, a 6-digit SMS code has ~20 bits of entropy. The digest is
therefore HMAC-SHA256 keyed with ``PHONE_CODE_SECRET`` and bound to the user id, so a database
leak cannot be brute-forced offline and a digest from one account cannot be replayed against
another. A hard attempt ceiling and a silent resend cooldown are the online controls.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from transform_identity.security.exceptions import InvalidPhoneNumber
from transform_identity.security.tokens import as_aware

PHONE_CODE_DIGITS = 6
DEFAULT_TTL_MINUTES = 10
DEFAULT_RESEND_COOLDOWN_SECONDS = 60
MAX_VERIFICATION_ATTEMPTS = 5

_E164_RE = re.compile(r"^\+[1-9]\d{7,14}$")
_STRIP_CHARS = str.maketrans({c: None for c in " -().\t"})


def normalize_phone_number(raw: str) -> str:
    """Return ``raw`` as E.164, or raise ``InvalidPhoneNumber``.

    Separators humans type are removed and ``00`` is translated to ``+`` before the strict
    shape check. Anything else is rejected rather than guessed at, because a wrong guess sends
    a paid SMS to a stranger.
    """
    if raw is None:
        raise InvalidPhoneNumber("A phone number is required.")
    cleaned = raw.strip().translate(_STRIP_CHARS)
    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]
    if not _E164_RE.match(cleaned):
        raise InvalidPhoneNumber(
            "Enter a phone number in international format, e.g. +14155552671."
        )
    return cleaned


def is_e164(value: str) -> bool:
    return bool(value) and _E164_RE.match(value) is not None


def generate_verification_code() -> str:
    return f"{secrets.randbelow(10**PHONE_CODE_DIGITS):0{PHONE_CODE_DIGITS}d}"


def hash_verification_code(code: str, *, secret: str, user_id: int) -> str:
    message = f"{user_id}:{code}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def code_matches(code: str, code_hash: str | None, *, secret: str, user_id: int) -> bool:
    if not code_hash:
        return False
    candidate = hash_verification_code(code, secret=secret, user_id=user_id)
    return hmac.compare_digest(candidate, code_hash)


def code_is_expired(expires_at: datetime | None, *, now: datetime | None = None) -> bool:
    if expires_at is None:
        return True
    reference = now or datetime.now(UTC)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=UTC)
    return as_aware(expires_at) <= reference


def cooldown_elapsed(
    sent_at: datetime | None,
    *,
    now: datetime | None = None,
    cooldown_seconds: int = DEFAULT_RESEND_COOLDOWN_SECONDS,
) -> bool:
    if sent_at is None or cooldown_seconds <= 0:
        return True
    reference = now or datetime.now(UTC)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=UTC)
    return reference >= as_aware(sent_at) + timedelta(seconds=cooldown_seconds)


def seconds_until_resend_allowed(
    sent_at: datetime | None,
    *,
    now: datetime | None = None,
    cooldown_seconds: int = DEFAULT_RESEND_COOLDOWN_SECONDS,
) -> int | None:
    if sent_at is None:
        return None
    if cooldown_elapsed(sent_at, now=now, cooldown_seconds=cooldown_seconds):
        return None
    reference = now or datetime.now(UTC)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=UTC)
    remaining = (as_aware(sent_at) + timedelta(seconds=cooldown_seconds)) - reference
    return max(0, int(remaining.total_seconds()))


def attempts_exhausted(
    attempts: int | None, *, max_attempts: int = MAX_VERIFICATION_ATTEMPTS
) -> bool:
    return (attempts or 0) >= max_attempts


@dataclass(frozen=True)
class IssuedPhoneCode:
    code: str
    code_hash: str
    sent_at: datetime
    expires_at: datetime


def issue_phone_code(
    *,
    secret: str,
    user_id: int,
    ttl_minutes: int = DEFAULT_TTL_MINUTES,
    now: datetime | None = None,
) -> IssuedPhoneCode:
    reference = now or datetime.now(UTC)
    if reference.tzinfo is None:
        raise ValueError("issue_phone_code requires a timezone-aware 'now'")
    code = generate_verification_code()
    return IssuedPhoneCode(
        code=code,
        code_hash=hash_verification_code(code, secret=secret, user_id=user_id),
        sent_at=reference,
        expires_at=reference + timedelta(minutes=ttl_minutes),
    )
