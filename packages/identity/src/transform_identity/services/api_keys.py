"""API-key lifecycle: create, list, revoke, authenticate, introspect.

Storage is the hybrid the contract asks for: a non-secret ``key_prefix`` (indexed)
narrows the lookup for new keys, and the full plaintext is stored only as a
SHA-256 digest on the unique ``key`` index. Legacy rows without a prefix are
found through that unique index and get the prefix backfilled on first success.

Validation is cached (positive 60 s, negative 5 s) because introspection sits on
the gateway's hot path; an optional Redis backend makes the cache shared.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.config import get_settings
from transform_identity.models.api_key import APIKeyModel
from transform_identity.models.user import UserModel
from transform_identity.security.api_keys import (
    generate_api_key,
    hash_api_key,
    parse_api_key,
)
from transform_identity.security.tokens import as_aware

logger = logging.getLogger("transform_identity.api_keys")

ACTIVE_STATUS = "ACTIVE"
REVOKED_STATUS = "REVOKED"

# ---------------------------------------------------------------------------
# Validation cache
# ---------------------------------------------------------------------------

#: In-process cache keyed by the SHA-256 digest (never the plaintext):
#: ``{key_hash: (expires_at_monotonic, payload)}``.
_MEMORY_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}

_redis_client: Any | None = None
_redis_disabled = False


def _redis_url() -> str | None:
    value = get_settings().REDIS_URL
    if value is None:
        return None
    url = value.get_secret_value().strip()
    return url or None


async def _redis():
    global _redis_client, _redis_disabled
    if _redis_disabled:
        return None
    url = _redis_url()
    if not url:
        return None
    if _redis_client is not None:
        return _redis_client
    try:
        import redis.asyncio as redis_asyncio

        _redis_client = redis_asyncio.from_url(url, decode_responses=True)
        return _redis_client
    except Exception as exc:  # noqa: BLE001 - cache is best-effort
        _redis_disabled = True
        logger.warning("API-key Redis cache unavailable (%s); using in-process", exc)
        return None


async def _cache_get(cache_key: str) -> dict[str, Any] | None:
    client = await _redis()
    if client is not None:
        try:
            raw = await client.get(cache_key)
            if raw is not None:
                return json.loads(raw)
            return None
        except Exception as exc:  # noqa: BLE001 - fall back to memory
            logger.warning("API-key Redis read failed (%s); using in-process", exc)

    entry = _MEMORY_CACHE.get(cache_key)
    if entry is None:
        return None
    expires_at, payload = entry
    if expires_at < time.monotonic():
        _MEMORY_CACHE.pop(cache_key, None)
        return None
    return payload


async def _cache_set(cache_key: str, payload: dict[str, Any], *, ttl: int) -> None:
    client = await _redis()
    if client is not None:
        try:
            await client.setex(cache_key, ttl, json.dumps(payload))
            return
        except Exception as exc:  # noqa: BLE001 - fall back to memory
            logger.warning("API-key Redis write failed (%s); using in-process", exc)

    _MEMORY_CACHE[cache_key] = (time.monotonic() + ttl, payload)


async def _cache_delete(cache_key: str) -> None:
    _MEMORY_CACHE.pop(cache_key, None)
    client = await _redis()
    if client is not None:
        try:
            await client.delete(cache_key)
        except Exception as exc:  # noqa: BLE001 - best-effort invalidation
            logger.warning("API-key Redis delete failed (%s)", exc)


def reset_api_key_cache() -> None:
    _MEMORY_CACHE.clear()


def _cache_key(key_hash: str) -> str:
    return f"apikey:{key_hash}"


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _last_used_is_stale(last_used_at: datetime | None, *, now: datetime, threshold: int) -> bool:
    if last_used_at is None:
        return True
    return now - as_aware(last_used_at) > timedelta(seconds=threshold)


def _is_valid(key: APIKeyModel, user: UserModel | None, *, now: datetime) -> bool:
    if user is None or not user.is_active:
        return False
    if key.status != ACTIVE_STATUS or key.revoked_at is not None:
        return False
    if key.expires_at is not None and as_aware(key.expires_at) <= now:
        return False
    return True


def _payload(key: APIKeyModel, user: UserModel) -> dict[str, Any]:
    """The exact RFC 7662 body for an active API key (section 6 of the contract)."""
    payload: dict[str, Any] = {
        "active": True,
        "token_type": "api_key",
        "sub": str(user.id),
        "user_id": user.id,
        "username": user.username,
        "key_id": key.id,
        "client_id": get_settings().INTROSPECTION_CLIENT_ID,
        "scope": "api:full",
        "rate_limit_per_minute": key.rate_limit_per_usage,
    }
    if key.expires_at is not None:
        payload["exp"] = int(as_aware(key.expires_at).timestamp())
    return payload


async def _load_key(
    db: AsyncSession, prefix: str | None, key_hash: str
) -> tuple[APIKeyModel | None, UserModel | None]:
    stmt = select(APIKeyModel, UserModel).join(UserModel, UserModel.id == APIKeyModel.user_id)
    if prefix:
        stmt = stmt.where(APIKeyModel.key_prefix == prefix, APIKeyModel.key == key_hash)
    else:
        # Legacy keys have no prefix; the unique digest index is the fallback.
        stmt = stmt.where(APIKeyModel.key == key_hash)
    row = (await db.execute(stmt)).first()
    if row is None:
        return None, None
    return row[0], row[1]


async def _record_use(
    db: AsyncSession, key: APIKeyModel, prefix: str | None, *, now: datetime
) -> None:
    """Throttle ``last_used_at`` and lazily backfill a missing prefix."""
    settings = get_settings()
    changed = False

    if _last_used_is_stale(
        key.last_used_at, now=now, threshold=settings.API_KEY_LAST_USED_REFRESH_SECONDS
    ):
        key.last_used_at = now
        changed = True

    if key.key_prefix is None:
        # A legacy row: record the non-secret prefix so it is usable by the
        # indexed path from now on. Legacy keys have no prefix segment, so the
        # base key prefix is what the UI already displays.
        key.key_prefix = prefix or settings.API_KEY_PREFIX
        changed = True

    if changed:
        await db.commit()


# ---------------------------------------------------------------------------
# Public service API
# ---------------------------------------------------------------------------


async def create_api_key(
    db: AsyncSession,
    *,
    user_id: int,
    name: str,
    expires_in_days: int | None,
    rate_limit_per_minute: int,
) -> tuple[str, APIKeyModel]:
    """Create a key, returning the plaintext exactly once and the stored row."""
    settings = get_settings()
    generated = generate_api_key(settings.API_KEY_PREFIX)
    now = datetime.now(UTC)

    key = APIKeyModel(
        id=str(uuid.uuid4()),
        key=generated.key_hash,
        key_prefix=generated.key_prefix,
        user_id=user_id,
        name=name,
        status=ACTIVE_STATUS,
        created_at=now,
        expires_at=(now + timedelta(days=expires_in_days)) if expires_in_days else None,
        rate_limit_per_usage=rate_limit_per_minute,
    )
    db.add(key)
    await db.commit()
    return generated.plaintext, key


async def list_api_keys(db: AsyncSession, user_id: int) -> list[APIKeyModel]:
    return list(
        (
            await db.execute(
                select(APIKeyModel)
                .where(APIKeyModel.user_id == user_id)
                .order_by(APIKeyModel.created_at.desc())
            )
        ).scalars().all()
    )


async def revoke_api_key(db: AsyncSession, key_id: str, user_id: int) -> APIKeyModel | None:
    """Revoke a key owned by ``user_id``. Returns None when absent or not owned."""
    key = await db.get(APIKeyModel, key_id)
    if key is None or key.user_id != user_id:
        return None

    if key.status != REVOKED_STATUS:
        key.status = REVOKED_STATUS
        key.revoked_at = datetime.now(UTC)
        await db.commit()

    # The stored digest is the cache key, so a revoked key stops validating as
    # soon as the cache entry is cleared rather than after the positive TTL.
    await _cache_delete(_cache_key(key.key))
    return key


async def authenticate_api_key(db: AsyncSession, raw_key: str) -> APIKeyModel | None:
    """Resolve and validate a plaintext key, or return None."""
    parsed = parse_api_key(raw_key)
    if parsed is None:
        return None
    prefix, full = parsed
    key_hash = hash_api_key(full)

    cached = await _cache_get(_cache_key(key_hash))
    if cached is not None and not cached.get("active", False):
        return None

    key, user = await _load_key(db, prefix, key_hash)
    now = datetime.now(UTC)
    settings = get_settings()

    if key is None or user is None or not _is_valid(key, user, now=now):
        await _cache_set(
            _cache_key(key_hash),
            {"active": False},
            ttl=settings.API_KEY_NEGATIVE_CACHE_TTL_SECONDS,
        )
        return None

    await _record_use(db, key, prefix, now=now)
    await _cache_set(
        _cache_key(key_hash),
        _payload(key, user),
        ttl=settings.API_KEY_CACHE_TTL_SECONDS,
    )
    return key


async def introspect_api_key(db: AsyncSession, raw_key: str) -> dict[str, Any]:
    """Return the RFC 7662 payload for ``raw_key``; never raises for an unknown key."""
    parsed = parse_api_key(raw_key)
    if parsed is None:
        return {"active": False}
    prefix, full = parsed
    key_hash = hash_api_key(full)

    cached = await _cache_get(_cache_key(key_hash))
    if cached is not None:
        return cached

    key, user = await _load_key(db, prefix, key_hash)
    now = datetime.now(UTC)
    settings = get_settings()

    if key is None or user is None or not _is_valid(key, user, now=now):
        await _cache_set(
            _cache_key(key_hash),
            {"active": False},
            ttl=settings.API_KEY_NEGATIVE_CACHE_TTL_SECONDS,
        )
        return {"active": False}

    await _record_use(db, key, prefix, now=now)
    payload = _payload(key, user)
    await _cache_set(_cache_key(key_hash), payload, ttl=settings.API_KEY_CACHE_TTL_SECONDS)
    return payload
