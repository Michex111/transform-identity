"""User registration, login, refresh, profile and account-lifecycle tests."""

from __future__ import annotations

import io
from typing import Any

import pytest
from httpx import AsyncClient
from PIL import Image
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from transform_identity.config import Settings, get_settings
from transform_identity.models import UserModel
from transform_identity.security.jwt import get_jwt_service
from transform_identity.services import users
from transform_identity.services.errors import (
    AccountInactiveError,
    EmailNotVerifiedError,
    InvalidCredentialsError,
)

PASSWORD = "password123"


async def _register(
    client: AsyncClient,
    *,
    username: str = "ada",
    email: str = "ada@example.com",
    password: str = PASSWORD,
    first_name: str | None = None,
    last_name: str | None = None,
):
    body: dict[str, object] = {"username": username, "email": email, "password": password}
    if first_name is not None:
        body["first_name"] = first_name
    if last_name is not None:
        body["last_name"] = last_name
    return await client.post("/api/users/register", json=body)


async def _login(client: AsyncClient, username: str, password: str = PASSWORD):
    return await client.post(
        "/api/users/token", data={"username": username, "password": password}
    )


async def _access_token(client: AsyncClient, username: str = "ada") -> str:
    response = await _login(client, username)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _png_bytes() -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", (16, 16), (10, 20, 30)).save(buffer, format="PNG")
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


async def test_register_returns_computed_profile(client: AsyncClient):
    response = await _register(client, first_name="Ada", last_name="Lovelace")
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["username"] == "ada"
    assert body["display_name"] == "Ada Lovelace"
    assert body["initials"] == "AL"
    assert body["email_verified"] is False
    assert body["is_active"] is True
    assert body["avatar_url"] is None
    assert body["phone_verified"] is False


async def test_register_duplicate_is_conflict(client: AsyncClient):
    assert (await _register(client)).status_code == 201
    same_username = await _register(client, username="ada", email="other@example.com")
    assert same_username.status_code == 409
    same_email = await _register(client, username="other", email="ada@example.com")
    assert same_email.status_code == 409


async def test_register_blank_names_fall_back_to_username(client: AsyncClient):
    response = await _register(client, first_name="   ", last_name="")
    assert response.status_code == 201
    body = response.json()
    assert body["display_name"] == "ada"
    assert body["initials"] == "AD"


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------


async def test_login_issues_access_and_refresh_tokens(client: AsyncClient):
    assert (await _register(client)).status_code == 201
    response = await _login(client, "ada")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["refresh_token"]
    assert body["expires_in"] and body["expires_in"] > 0

    claims = get_jwt_service().decode(body["access_token"], token_use="access")
    assert claims["token_use"] == "access"
    assert claims["scope"] == "openid profile email api:full"
    assert claims["username"] == "ada"
    assert claims["email_verified"] is False


async def test_login_wrong_password_and_unknown_are_401(client: AsyncClient):
    assert (await _register(client)).status_code == 201
    wrong = await _login(client, "ada", "wrong-password")
    assert wrong.status_code == 401
    assert wrong.json()["detail"]["code"] == "INVALID_CREDENTIALS"

    unknown = await _login(client, "nobody", PASSWORD)
    assert unknown.status_code == 401
    assert unknown.json()["detail"]["code"] == "INVALID_CREDENTIALS"


async def test_login_accepts_case_insensitive_email(client: AsyncClient):
    assert (await _register(client)).status_code == 201
    response = await _login(client, "ADA@EXAMPLE.COM")
    assert response.status_code == 200, response.text


async def test_login_refuses_ambiguous_case_insensitive_identifier(client: AsyncClient):
    assert (await _register(client, username="michael", email="m1@example.com")).status_code == 201
    assert (await _register(client, username="Michael", email="m2@example.com")).status_code == 201

    # Exact match still resolves deterministically.
    assert (await _login(client, "michael")).status_code == 200

    # A case-insensitive match hits two accounts and must be refused.
    ambiguous = await _login(client, "MICHAEL")
    assert ambiguous.status_code == 401


async def test_login_inactive_account_is_403(
    client: AsyncClient, session: AsyncSession
):
    assert (await _register(client)).status_code == 201
    user = (await session.execute(select(UserModel))).scalars().first()
    assert user is not None
    user.is_active = False
    await session.commit()

    response = await _login(client, "ada")
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "ACCOUNT_INACTIVE"


async def test_login_requires_verified_email_when_enforced(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(
        Settings, "email_verification_is_enforced", property(lambda self: True)
    )
    assert (await _register(client)).status_code == 201

    response = await _login(client, "ada")
    assert response.status_code == 403
    detail = response.json()["detail"]
    assert detail["code"] == "EMAIL_NOT_VERIFIED"
    assert detail["email"] == "ada@example.com"


async def test_service_authenticate_raises_typed_errors(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
):
    assert (await _register(client)).status_code == 201
    with pytest.raises(InvalidCredentialsError):
        await users.authenticate_credentials(session, "ada", "nope")

    monkeypatch.setattr(
        Settings, "email_verification_is_enforced", property(lambda self: True)
    )
    with pytest.raises(EmailNotVerifiedError):
        await users.authenticate_credentials(session, "ada", PASSWORD)

    monkeypatch.setattr(
        Settings, "email_verification_is_enforced", property(lambda self: False)
    )
    user = (await session.execute(select(UserModel))).scalars().first()
    assert user is not None
    user.is_active = False
    await session.commit()
    with pytest.raises(AccountInactiveError):
        await users.authenticate_credentials(session, "ada", PASSWORD)


# ---------------------------------------------------------------------------
# Refresh rotation
# ---------------------------------------------------------------------------


async def test_refresh_rotates_and_reuse_revokes_family(client: AsyncClient):
    assert (await _register(client)).status_code == 201
    login = (await _login(client, "ada")).json()
    refresh_1 = login["refresh_token"]

    first = await client.post("/api/users/refresh", json={"refresh_token": refresh_1})
    assert first.status_code == 200, first.text
    refresh_2 = first.json()["refresh_token"]
    assert refresh_2 != refresh_1

    # Replaying the already-rotated token is theft detection: 401 and the whole
    # family is revoked.
    replay = await client.post("/api/users/refresh", json={"refresh_token": refresh_1})
    assert replay.status_code == 401

    after_family_revoked = await client.post(
        "/api/users/refresh", json={"refresh_token": refresh_2}
    )
    assert after_family_revoked.status_code == 401


async def test_refresh_rejects_invalid_token(client: AsyncClient):
    response = await client.post("/api/users/refresh", json={"refresh_token": "not-a-token"})
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# Avatar
# ---------------------------------------------------------------------------


async def test_avatar_upload_reencodes_and_delete(client: AsyncClient):
    assert (await _register(client)).status_code == 201
    token = await _access_token(client)
    headers = {"Authorization": f"Bearer {token}"}

    upload = await client.post(
        "/api/users/me/avatar",
        headers=headers,
        files={"file": ("avatar.png", _png_bytes(), "image/png")},
    )
    assert upload.status_code == 200, upload.text
    avatar_url = upload.json()["avatar_url"]
    assert avatar_url is not None and avatar_url.startswith("data:image/webp;base64,")

    removed = await client.delete("/api/users/me/avatar", headers=headers)
    assert removed.status_code == 200
    assert removed.json()["avatar_url"] is None


async def test_avatar_rejects_oversized_upload(client: AsyncClient):
    assert (await _register(client)).status_code == 201
    token = await _access_token(client)
    oversized = b"\x00" * (2 * 1024 * 1024 + 10)
    response = await client.post(
        "/api/users/me/avatar",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("big.png", oversized, "image/png")},
    )
    assert response.status_code == 413
    assert response.json()["detail"]["code"] == "AVATAR_TOO_LARGE"


async def test_avatar_rejects_non_image_content(client: AsyncClient):
    assert (await _register(client)).status_code == 201
    token = await _access_token(client)
    response = await client.post(
        "/api/users/me/avatar",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("fake.png", b"not an image at all", "image/png")},
    )
    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "AVATAR_INVALID"


async def test_avatar_service_uses_injected_transcoder(session: AsyncSession):
    """The use case is reusable without Pillow or HTTP."""
    from transform_identity.models import UserModel
    from transform_identity.services.avatars import AvatarService

    class _Recorder:
        def __init__(self) -> None:
            self.received: bytes | None = None

        async def to_webp(self, data: bytes) -> bytes:
            self.received = data
            return b"webp-bytes"

    user = UserModel(
        username="avatar",
        email="avatar@example.com",
        hashed_password="not-used",
        is_active=True,
    )
    session.add(user)
    await session.commit()
    await session.refresh(user)

    data = _png_bytes()
    recorder = _Recorder()
    await AvatarService(recorder).upload(session, user, filename="avatar.png", data=data)

    assert recorder.received == data
    assert user.avatar_data == b"webp-bytes"
    assert user.avatar_content_type == "image/webp"


# ---------------------------------------------------------------------------
# Profile patch
# ---------------------------------------------------------------------------


async def test_update_profile_is_partial(client: AsyncClient):
    assert (await _register(client, first_name="Ada", last_name="Lovelace")).status_code == 201
    token = await _access_token(client)
    response = await client.patch(
        "/api/users/me",
        headers={"Authorization": f"Bearer {token}"},
        json={"first_name": "Augusta"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["first_name"] == "Augusta"
    assert body["last_name"] == "Lovelace"  # untouched
    assert body["display_name"] == "Augusta Lovelace"


# ---------------------------------------------------------------------------
# Account deletion
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


class _FakeAsyncClient:
    status_code = 200
    calls: list[dict[str, Any]] = []

    def __init__(self, *args, **kwargs) -> None:
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc) -> bool:
        return False

    async def post(self, url, headers=None):
        _FakeAsyncClient.calls.append({"url": url, "headers": headers})
        return _FakeResponse(_FakeAsyncClient.status_code)


async def test_delete_account_success_purges_then_removes_row(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
):
    _FakeAsyncClient.status_code = 200
    _FakeAsyncClient.calls = []
    monkeypatch.setattr(
        "transform_identity.adapters.transform_http.httpx.AsyncClient", _FakeAsyncClient
    )

    assert (await _register(client)).status_code == 201
    token = await _access_token(client)

    response = await client.request(
        "DELETE",
        "/api/users/me",
        headers={"Authorization": f"Bearer {token}"},
        json={"password": PASSWORD, "confirm": "DELETE"},
    )
    assert response.status_code == 204, response.text

    remaining = (await session.execute(select(UserModel))).scalars().all()
    assert remaining == []
    assert _FakeAsyncClient.calls
    assert _FakeAsyncClient.calls[0]["url"].endswith("/internal/accounts/1/purge")
    configured = get_settings().INTERNAL_TOKEN
    assert configured is not None
    assert _FakeAsyncClient.calls[0]["headers"]["X-Internal-Token"] == (
        configured.get_secret_value()
    )


async def test_delete_account_purge_failure_is_503_and_keeps_row(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
):
    _FakeAsyncClient.status_code = 500
    _FakeAsyncClient.calls = []
    monkeypatch.setattr(
        "transform_identity.adapters.transform_http.httpx.AsyncClient", _FakeAsyncClient
    )

    assert (await _register(client)).status_code == 201
    token = await _access_token(client)

    response = await client.request(
        "DELETE",
        "/api/users/me",
        headers={"Authorization": f"Bearer {token}"},
        json={"password": PASSWORD, "confirm": "DELETE"},
    )
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "ACCOUNT_PURGE_FAILED"

    user = (await session.execute(select(UserModel))).scalars().first()
    assert user is not None
    assert user.deletion_requested_at is not None


async def test_delete_account_requires_confirmation_and_password(client: AsyncClient):
    assert (await _register(client)).status_code == 201
    token = await _access_token(client)
    headers = {"Authorization": f"Bearer {token}"}

    bad_confirm = await client.request(
        "DELETE",
        "/api/users/me",
        headers=headers,
        json={"password": PASSWORD, "confirm": "delete"},
    )
    assert bad_confirm.status_code == 400
    assert bad_confirm.json()["detail"]["code"] == "INVALID_CONFIRMATION"

    bad_password = await client.request(
        "DELETE",
        "/api/users/me",
        headers=headers,
        json={"password": "wrong-password", "confirm": "DELETE"},
    )
    assert bad_password.status_code == 400
    assert bad_password.json()["detail"]["code"] == "INVALID_PASSWORD"
