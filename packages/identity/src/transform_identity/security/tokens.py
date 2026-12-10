"""One-time token primitives shared by email verification and password reset.

A token in an email link is the only thing between "I typed someone else's address" and "I
control that mailbox" — and, for a reset, full account takeover. The properties are identical
for both flows, so they are implemented once:

* 32 CSPRNG bytes (``token_urlsafe``), because the link has no second factor.
* Only the SHA-256 digest is persisted, so a database leak cannot be replayed.
* SHA-256 rather than Argon2: a 256-bit random token is not guessable, and lookup is by digest.
* Single-use (consuming clears the hash) and time-boxed.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

TOKEN_BYTES = 32


@dataclass(frozen=True)
class IssuedToken:
    raw: str
    hashed: str
    expires_at: datetime


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def issue_token(*, ttl: timedelta, now: datetime | None = None) -> IssuedToken:
    reference = now or datetime.now(UTC)
    if reference.tzinfo is None:
        raise ValueError("issue_token requires a timezone-aware 'now'")
    raw = secrets.token_urlsafe(TOKEN_BYTES)
    return IssuedToken(raw=raw, hashed=hash_token(raw), expires_at=reference + ttl)


def issue_verification_token(*, ttl_hours: int, now: datetime | None = None) -> IssuedToken:
    return issue_token(ttl=timedelta(hours=ttl_hours), now=now)


def issue_password_reset_token(*, ttl_minutes: int, now: datetime | None = None) -> IssuedToken:
    if ttl_minutes <= 0:
        raise ValueError("issue_password_reset_token requires a positive ttl_minutes")
    return issue_token(ttl=timedelta(minutes=ttl_minutes), now=now)


def as_aware(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def token_is_expired(expires_at: datetime | None, *, now: datetime | None = None) -> bool:
    """True when ``expires_at`` is reached or missing (fail closed)."""
    if expires_at is None:
        return True
    reference = now or datetime.now(UTC)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=UTC)
    return reference >= as_aware(expires_at)


def cooldown_elapsed(
    sent_at: datetime | None,
    *,
    cooldown_seconds: int,
    now: datetime | None = None,
) -> bool:
    if sent_at is None or cooldown_seconds <= 0:
        return True
    reference = now or datetime.now(UTC)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=UTC)
    return reference >= as_aware(sent_at) + timedelta(seconds=cooldown_seconds)
