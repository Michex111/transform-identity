"""API-key lifecycle, legacy fallback, cache and introspection tests."""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession
from transform_identity.config import get_settings
from transform_identity.models import APIKeyModel
from transform_identity.security.api_keys import hash_api_key
from transform_identity.services import api_keys

PASSWORD = "password123"
KEY_RE = re.compile(r"^tr_[A-Z2-7]{8}_[A-Za-z0-9_-]{43}$")


async def _login(client: AsyncClient) -> tuple[int, str]:
    register = await client.post(
        "/api/users/register",
        json={"username": "ada", "email": "ada@example.com", "password": PASSWORD},
    )
    assert register.status_code == 201, register.text
    user_id = register.json()["id"]
    login = await client.post(
        "/api/users/token", data={"username": "ada", "password": PASSWORD}
    )
    assert login.status_code == 200, login.text
    return user_id, login.json()["access_token"]


async def _create_key(client: AsyncClient, token: str, **overrides) -> dict:
    body = {"name": "CI runner"}
    body.update(overrides)
    response = await client.post(
        "/api/v1/api-keys", headers={"Authorization": f"Bearer {token}"}, json=body
    )
    assert response.status_code == 201, response.text
    return response.json()


async def test_create_key_format_and_listing(client: AsyncClient):
    _user_id, token = await _login(client)
    created = await _create_key(client, token)
    api_keys.reset_api_key_cache()

    assert KEY_RE.match(created["key"]), created["key"]
    assert created["prefix"].startswith("tr_")
    assert created["message"]

    listing = await client.get(
        "/api/v1/api-keys", headers={"Authorization": f"Bearer {token}"}
    )
    assert listing.status_code == 200
    keys = listing.json()["keys"]
    assert [key["id"] for key in keys] == [created["id"]]
    assert keys[0]["status"] == "ACTIVE"
    assert keys[0]["prefix"] == created["prefix"]


async def test_authenticate_and_introspect_payload(
    client: AsyncClient, session: AsyncSession
):
    user_id, token = await _login(client)
    created = await _create_key(client, token)
    api_keys.reset_api_key_cache()

    model = await api_keys.authenticate_api_key(session, created["key"])
    assert model is not None
    assert model.user_id == user_id
    assert model.last_used_at is not None

    assert await api_keys.authenticate_api_key(session, "tr_not-a-real-key") is None

    payload = await api_keys.introspect_api_key(session, created["key"])
    assert payload["active"] is True
    assert payload["token_type"] == "api_key"
    assert payload["sub"] == str(user_id)
    assert payload["user_id"] == user_id
    assert payload["username"] == "ada"
    assert payload["key_id"] == created["id"]
    assert payload["client_id"] == "gateway"
    assert payload["scope"] == "api:full"
    assert payload["rate_limit_per_minute"] == 100
    assert isinstance(payload["exp"], int)


async def test_introspection_inactive_for_unknown_and_malformed(session: AsyncSession):
    api_keys.reset_api_key_cache()
    # Well-formed but unknown.
    unknown = "tr_AAAAAAA_" + secrets.token_urlsafe(32)
    assert await api_keys.introspect_api_key(session, unknown) == {"active": False}
    # Malformed never reaches the database.
    assert await api_keys.introspect_api_key(session, "garbage") == {"active": False}


async def test_revoke_blocks_auth_and_invalidates_cache(
    client: AsyncClient, session: AsyncSession
):
    _user_id, token = await _login(client)
    created = await _create_key(client, token)
    api_keys.reset_api_key_cache()

    # Populate the positive cache before revoking.
    assert (await api_keys.introspect_api_key(session, created["key"]))["active"] is True

    revoked = await client.delete(
        f"/api/v1/api-keys/{created['id']}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert revoked.status_code == 204

    assert await api_keys.authenticate_api_key(session, created["key"]) is None
    assert await api_keys.introspect_api_key(session, created["key"]) == {"active": False}

    listing = await client.get(
        "/api/v1/api-keys", headers={"Authorization": f"Bearer {token}"}
    )
    assert listing.json()["keys"][0]["status"] == "REVOKED"

    missing = await client.delete(
        "/api/v1/api-keys/does-not-exist",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert missing.status_code == 404


async def test_legacy_key_backfills_prefix(client: AsyncClient, session: AsyncSession):
    user_id, _token = await _login(client)
    api_keys.reset_api_key_cache()

    plaintext = "tr_" + secrets.token_urlsafe(32)
    legacy = APIKeyModel(
        id="legacy-key",
        key=hash_api_key(plaintext),
        key_prefix=None,
        user_id=user_id,
        name="legacy",
        status="ACTIVE",
        created_at=datetime.now(UTC),
        rate_limit_per_usage=100,
    )
    session.add(legacy)
    await session.commit()

    model = await api_keys.authenticate_api_key(session, plaintext)
    assert model is not None
    await session.refresh(legacy)
    assert legacy.key_prefix == get_settings().API_KEY_PREFIX


async def test_positive_cache_serves_without_database(
    client: AsyncClient, session: AsyncSession
):
    _user_id, token = await _login(client)
    created = await _create_key(client, token)
    api_keys.reset_api_key_cache()

    assert (await api_keys.introspect_api_key(session, created["key"]))["active"] is True

    # Remove the row: a cache hit must still report active.
    row = await session.get(APIKeyModel, created["id"])
    assert row is not None
    await session.delete(row)
    await session.commit()

    assert (await api_keys.introspect_api_key(session, created["key"]))["active"] is True

    api_keys.reset_api_key_cache()
    assert await api_keys.introspect_api_key(session, created["key"]) == {"active": False}


async def test_last_used_is_throttled(client: AsyncClient, session: AsyncSession):
    _user_id, token = await _login(client)
    created = await _create_key(client, token)
    api_keys.reset_api_key_cache()

    first = await api_keys.authenticate_api_key(session, created["key"])
    assert first is not None
    first_used = first.last_used_at
    assert first_used is not None

    second = await api_keys.authenticate_api_key(session, created["key"])
    assert second is not None
    assert second.last_used_at == first_used
