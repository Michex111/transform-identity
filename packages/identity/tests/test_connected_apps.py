"""Connected-apps, internal API, and grant-claim contract tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.models import APIKeyModel, OAuthGrantModel, UserModel
from transform_identity.security.jwt import get_jwt_service
from transform_identity.security.passwords import hash_password


async def _user(session: AsyncSession, username: str = "ada") -> UserModel:
    user = UserModel(
        username=username,
        email=f"{username}@example.com",
        hashed_password=hash_password("correct horse battery staple"),
        is_active=True,
        email_verified=True,
    )
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return user


def _token(user: UserModel) -> str:
    return get_jwt_service().sign_access_token(
        user_id=user.id,
        username=user.username,
        email=user.email,
        email_verified=True,
        scope="openid profile email api:full",
        client_id="transform-web",
        grant_id="grant-1",
    ).token


@pytest.mark.asyncio
async def test_grant_id_is_signed_and_introspectable(session: AsyncSession) -> None:
    claims = get_jwt_service().decode(_token(await _user(session)))
    assert claims["grant_id"] == "grant-1"
    assert claims["token_use"] == "access"


@pytest.mark.asyncio
async def test_connected_apps_list_pause_and_revoke(
    client: AsyncClient, session: AsyncSession
) -> None:
    user = await _user(session)
    session.add(
        OAuthGrantModel(
            id="grant-1",
            user_id=user.id,
            client_id="claude",
            client_name="Claude",
            scopes="documents.read documents.convert",
            status="ACTIVE",
            created_at=datetime.now(UTC),
        )
    )
    await session.commit()
    headers = {"Authorization": f"Bearer {_token(user)}"}

    listed = await client.get("/api/v1/oauth/connected-apps", headers=headers)
    assert listed.status_code == 200
    apps = listed.json()["apps"]
    assert apps[0]["client_name"] == "Claude"
    assert apps[0]["scopes"] == ["documents.read", "documents.convert"]

    paused = await client.patch(
        "/api/v1/oauth/connected-apps/grant-1",
        json={"status": "PAUSED"},
        headers=headers,
    )
    assert paused.status_code == 200
    assert paused.json()["status"] == "PAUSED"

    revoked = await client.delete("/api/v1/oauth/connected-apps/grant-1", headers=headers)
    assert revoked.status_code == 204


@pytest.mark.asyncio
async def test_internal_api_key_count_ignores_expired_and_revoked(
    client: AsyncClient, session: AsyncSession
) -> None:
    user = await _user(session)
    now = datetime.now(UTC)
    for key_id, status, expires_at in (
        ("active", "ACTIVE", None),
        ("expired", "ACTIVE", now - timedelta(minutes=1)),
        ("revoked", "REVOKED", None),
    ):
        session.add(
            APIKeyModel(
                id=key_id,
                key=f"hash-{key_id}",
                user_id=user.id,
                name=key_id,
                status=status,
                expires_at=expires_at,
                rate_limit_per_usage=100,
            )
        )
    await session.commit()

    denied = await client.get(f"/internal/users/{user.id}/api-key-count")
    assert denied.status_code == 401

    response = await client.get(
        f"/internal/users/{user.id}/api-key-count",
        headers={"X-Internal-Token": "test-internal-token"},
    )
    assert response.status_code == 200
    assert response.json() == {"active": 1}
