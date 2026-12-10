"""Opaque, rotating refresh tokens stored in ``oauth_tokens``.

Only the SHA-256 digest of the raw token is persisted, so a database leak
cannot be replayed. Tokens rotate on every use and a token that is presented
after it has already been rotated is treated as theft: the whole family it
belongs to is revoked, invalidating the attacker's copy and the legitimate
user's alike (who simply signs in again).
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.config import get_settings
from transform_identity.models.oauth import OAuthTokenModel
from transform_identity.models.user import UserModel
from transform_identity.security.exceptions import InvalidTokenError
from transform_identity.security.tokens import as_aware

TOKEN_BYTES = 32
KIND = "refresh"

#: ``oauth_tokens.grant_id`` is non-null. Compatibility (non-OIDC) tokens have
#: no grant, so they carry this sentinel; OIDC-issued rows keep their grant id
#: through rotation.
COMPAT_GRANT_ID = "compat"


def hash_refresh_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _expiry(now: datetime) -> datetime:
    return now + timedelta(days=get_settings().REFRESH_TOKEN_TTL_DAYS)


def _new_raw() -> str:
    return secrets.token_urlsafe(TOKEN_BYTES)


async def issue_refresh_token(
    db: AsyncSession,
    *,
    user: UserModel,
    client_id: str,
    scopes: str,
    resource: str | None = None,
    family_id: str | None = None,
) -> str:
    """Create and persist a new refresh token, returning the raw value once."""
    now = datetime.now(UTC)
    raw = _new_raw()
    row = OAuthTokenModel(
        token_hash=hash_refresh_token(raw),
        grant_id=COMPAT_GRANT_ID,
        client_id=client_id,
        subject=str(user.id),
        kind=KIND,
        scopes=scopes,
        resource=resource,
        expires_at=_expiry(now),
        family_id=family_id or str(uuid.uuid4()),
    )
    db.add(row)
    await db.commit()
    return raw


async def _revoke_family(db: AsyncSession, family_id: str | None, *, now: datetime) -> None:
    if family_id is None:
        return
    await db.execute(
        update(OAuthTokenModel)
        .where(
            OAuthTokenModel.family_id == family_id,
            OAuthTokenModel.revoked_at.is_(None),
        )
        .values(revoked_at=now)
        .execution_options(synchronize_session=False)
    )


async def rotate_refresh_token(
    db: AsyncSession, raw_token: str, *, client_id: str
) -> tuple[OAuthTokenModel, str]:
    """Consume ``raw_token`` and return ``(new_row, new_raw)``.

    Raises ``InvalidTokenError`` for an unknown, expired, revoked or reused
    token; a reused token also revokes its whole family.
    """
    if not raw_token:
        raise InvalidTokenError("missing refresh token")

    token_hash = hash_refresh_token(raw_token)
    token = (
        await db.execute(
            select(OAuthTokenModel).where(OAuthTokenModel.token_hash == token_hash)
        )
    ).scalars().first()

    if token is None or token.kind != KIND:
        raise InvalidTokenError("unknown refresh token")

    now = datetime.now(UTC)

    if token.revoked_at is not None:
        await _revoke_family(db, token.family_id, now=now)
        await db.commit()
        raise InvalidTokenError("revoked refresh token")

    if token.rotated_at is not None:
        # Presenting an already-rotated token means a copy leaked; kill the
        # family so neither the attacker nor the legitimate holder can continue.
        await _revoke_family(db, token.family_id, now=now)
        await db.commit()
        raise InvalidTokenError("reused refresh token")

    if as_aware(token.expires_at) <= now:
        token.revoked_at = now
        await db.commit()
        raise InvalidTokenError("expired refresh token")

    if token.client_id != client_id:
        raise InvalidTokenError("client mismatch")

    token.rotated_at = now
    raw = _new_raw()
    new_row = OAuthTokenModel(
        token_hash=hash_refresh_token(raw),
        grant_id=token.grant_id,
        client_id=token.client_id,
        subject=token.subject,
        kind=KIND,
        scopes=token.scopes,
        resource=token.resource,
        expires_at=_expiry(now),
        family_id=token.family_id or str(uuid.uuid4()),
    )
    db.add(new_row)
    await db.commit()
    return new_row, raw


async def revoke_refresh_token(db: AsyncSession, raw_token: str) -> None:
    """Revoke a single token by value. Unknown values are a silent no-op."""
    if not raw_token:
        return
    token_hash = hash_refresh_token(raw_token)
    token = (
        await db.execute(
            select(OAuthTokenModel).where(OAuthTokenModel.token_hash == token_hash)
        )
    ).scalars().first()
    if token is None or token.revoked_at is not None:
        return
    token.revoked_at = datetime.now(UTC)
    await db.commit()
