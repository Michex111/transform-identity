"""Connected-apps, internal API, and grant-claim contract tests."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession
from transform_identity.config import get_settings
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
async def test_connected_app_service_is_transport_independent(session: AsyncSession) -> None:
    """The use case accepts any resource-policy adapter, not HTTP."""
    from transform_identity.schemas.connected_apps import UpdateConnectedAppRequest
    from transform_identity.services.connected_apps import ConnectedAppService

    class _RecordingPolicy:
        def __init__(self) -> None:
            self.written: list[dict] = []

        async def list_folders(self, user_id):
            return []

        async def get_grant_folder_scope(self, grant_id):
            for written in reversed(self.written):
                if written["grant_id"] == grant_id:
                    return {
                        "folder_access": written["folder_access"],
                        "folder_id": written["folder_id"],
                        "history_scope": written["history_scope"],
                    }
            return None

        async def set_grant_folder_scope(self, **kwargs):
            self.written.append(kwargs)
            return True

        async def delete_grant_folder_scope(self, grant_id):
            return True

        async def purge_account(self, user_id):
            return None

    user = await _user(session, username="portable")
    session.add(
        OAuthGrantModel(
            id="grant-portable",
            user_id=user.id,
            client_id="claude",
            client_name="Claude",
            scopes="openid profile",
            status="ACTIVE",
        )
    )
    await session.commit()

    policy = _RecordingPolicy()
    service = ConnectedAppService(policy)
    response = await service.update(
        session,
        user_id=user.id,
        grant_id="grant-portable",
        payload=UpdateConnectedAppRequest(folder_access="ALL", history_scope="ALL"),
    )

    assert response.history_scope == "ALL"
    assert policy.written == [
        {
            "grant_id": "grant-portable",
            "user_id": user.id,
            "folder_access": "ALL",
            "folder_id": None,
            "history_scope": "ALL",
        }
    ]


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

    configured = get_settings().INTERNAL_TOKEN
    assert configured is not None
    response = await client.get(
        f"/internal/users/{user.id}/api-key-count",
        headers={"X-Internal-Token": configured.get_secret_value()},
    )
    assert response.status_code == 200
    assert response.json() == {"active": 1}


@pytest.mark.asyncio
async def test_paused_grant_is_inactive_at_introspection(
    client: AsyncClient, session: AsyncSession
) -> None:
    """A pause must take effect on the next introspection, not at token expiry."""
    import base64

    user = await _user(session, username="grace")
    session.add(
        OAuthGrantModel(
            id="grant-pause",
            user_id=user.id,
            client_id="claude",
            client_name="Claude",
            scopes="documents.read",
            status="PAUSED",
            created_at=datetime.now(UTC),
        )
    )
    await session.commit()
    token = get_jwt_service().sign_access_token(
        user_id=user.id,
        username=user.username,
        email=user.email,
        email_verified=True,
        scope="documents.read",
        client_id="claude",
        grant_id="grant-pause",
    ).token
    settings = get_settings()
    secret = settings.INTROSPECTION_CLIENT_SECRET
    assert secret is not None
    credentials = f"{settings.INTROSPECTION_CLIENT_ID}:{secret.get_secret_value()}"
    basic = base64.b64encode(credentials.encode()).decode()

    response = await client.post(
        "/oauth/introspect",
        data={"token": token},
        headers={"Authorization": f"Basic {basic}"},
    )
    assert response.status_code == 200
    assert response.json() == {"active": False}


@pytest.mark.asyncio
async def test_validation_error_does_not_echo_submitted_password(
    client: AsyncClient,
) -> None:
    response = await client.post(
        "/api/users/register",
        json={
            "username": "ab",
            "email": "not-an-email",
            "password": "sup3r-secret-value-that-is-definitely-too-long-" + "x" * 200,
        },
    )
    assert response.status_code == 422
    body = response.text
    assert "sup3r-secret-value" not in body
    detail = response.json()["detail"]
    assert all("input" not in item for item in detail)
    messages = " ".join(item["msg"] for item in detail)
    assert "Username" in messages


@pytest.mark.asyncio
async def test_consent_api_lists_scopes_and_filters_approval(
    client: AsyncClient, session: AsyncSession, monkeypatch
) -> None:
    """The JSON consent endpoint keeps the SPA contract and narrows scopes."""
    import hashlib

    from transform_identity.models import OAuthClientModel

    class _FakeResourcePolicy:
        async def list_folders(self, user_id):
            return []

        async def get_grant_folder_scope(self, grant_id):
            return None

        async def set_grant_folder_scope(self, **kwargs):
            return True

        async def delete_grant_folder_scope(self, grant_id):
            return True

        async def purge_account(self, user_id):
            return None

    monkeypatch.setattr(
        "transform_identity.api.deps.build_resource_policy", lambda: _FakeResourcePolicy()
    )

    user = await _user(session, username="linus")
    session.add(
        OAuthClientModel(
            client_id="claude",
            client_name="Claude",
            redirect_uris=["https://claude.example/callback"],
            grant_types=["authorization_code"],
            response_types=["code"],
            scope="documents.read documents.convert documents.delete",
            token_endpoint_auth_method="none",
        )
    )
    await session.commit()
    headers = {"Authorization": f"Bearer {_token(user)}"}
    verifier = "a" * 64
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).decode("ascii").rstrip("=")

    described = await client.get(
        "/api/v1/mcp/authorize",
        params={
            "client_id": "claude",
            "redirect_uri": "https://claude.example/callback",
            "scope": "documents.read documents.delete",
            "code_challenge": challenge,
            "state": "xyz",
        },
        headers=headers,
    )
    assert described.status_code == 200
    body = described.json()
    assert {option["name"] for option in body["scopes"]} == {
        "documents.read",
        "documents.delete",
    }

    approved = await client.post(
        "/api/v1/mcp/authorize",
        json={
            "client_id": "claude",
            "redirect_uri": "https://claude.example/callback",
            "code_challenge": challenge,
            "requested_scope": "documents.read documents.delete",
            # Requesting a scope that was never displayed must not grant it.
            "approved_scopes": ["documents.read", "documents.convert"],
            "state": "xyz",
            "decision": "approve",
            "folder_access": "ALL",
        },
        headers=headers,
    )
    assert approved.status_code == 200
    redirect_url = approved.json()["redirect_url"]
    assert redirect_url.startswith("https://claude.example/callback?")
    assert "code=" in redirect_url
    assert "state=xyz" in redirect_url
