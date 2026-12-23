"""Email verification, password reset and phone verification flows."""

from __future__ import annotations

import re

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from transform_identity.adapters.email import get_email_sender
from transform_identity.adapters.sms import get_sms_sender
from transform_identity.config import Settings, get_settings
from transform_identity.main import app
from transform_identity.models import UserModel

PASSWORD = "password123"
_TOKEN_RE = re.compile(r"token=([A-Za-z0-9_\-]+)")
_CODE_RE = re.compile(r"code is (\d{6})")


class RecordingEmailSender:
    def __init__(self) -> None:
        self.messages = []

    async def send(self, message) -> None:
        self.messages.append(message)


class RecordingSmsSender:
    def __init__(self) -> None:
        self.messages = []

    async def send(self, message) -> None:
        self.messages.append(message)


@pytest.fixture
def email_sender(client: AsyncClient) -> RecordingEmailSender:
    sender = RecordingEmailSender()
    app.dependency_overrides[get_email_sender] = lambda: sender
    return sender


@pytest.fixture
def sms_sender(client: AsyncClient) -> RecordingSmsSender:
    sender = RecordingSmsSender()
    app.dependency_overrides[get_sms_sender] = lambda: sender
    return sender


async def _register(client: AsyncClient, username: str = "ada") -> None:
    response = await client.post(
        "/api/users/register",
        json={"username": username, "email": f"{username}@example.com", "password": PASSWORD},
    )
    assert response.status_code == 201, response.text


async def _login(client: AsyncClient, username: str = "ada") -> str:
    response = await client.post(
        "/api/users/token", data={"username": username, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _token_from(text: str) -> str:
    match = _TOKEN_RE.search(text)
    assert match is not None, text
    return match.group(1)


def _code_from(text: str) -> str:
    match = _CODE_RE.search(text)
    assert match is not None, text
    return match.group(1)


def _wrong_code(actual: str) -> str:
    return "000000" if actual != "000000" else "111111"


async def _user(session: AsyncSession, username: str = "ada") -> UserModel:
    user = (
        await session.execute(select(UserModel).where(UserModel.username == username))
    ).scalars().first()
    assert user is not None
    return user


# ---------------------------------------------------------------------------
# Email verification
# ---------------------------------------------------------------------------


async def test_verification_link_is_single_use(
    client: AsyncClient, session: AsyncSession, email_sender: RecordingEmailSender
):
    await _register(client)
    assert len(email_sender.messages) == 1
    message = email_sender.messages[0]
    assert "Verify" in message.subject
    token = _token_from(message.text)

    first = await client.post("/api/users/verify-email", json={"token": token})
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["ok"] is True
    assert body["already_verified"] is False
    assert body["username"] == "ada"

    session.expire_all()
    assert (await _user(session)).email_verified is True

    replay = await client.post("/api/users/verify-email", json={"token": token})
    assert replay.status_code == 400
    assert replay.json()["detail"]["code"] == "INVALID_TOKEN"


async def test_verification_reports_already_verified(
    client: AsyncClient, session: AsyncSession, email_sender: RecordingEmailSender
):
    await _register(client)
    token = _token_from(email_sender.messages[0].text)

    user = await _user(session)
    user.email_verified = True
    await session.commit()

    response = await client.post("/api/users/verify-email", json={"token": token})
    assert response.status_code == 200, response.text
    assert response.json()["already_verified"] is True


async def test_resend_verification_is_enumeration_safe(
    client: AsyncClient, session: AsyncSession, email_sender: RecordingEmailSender
):
    await _register(client)
    assert len(email_sender.messages) == 1

    # Registration's send started the cooldown; clear it to prove a real resend
    # happens for a known address.
    user = await _user(session)
    user.email_verification_sent_at = None
    await session.commit()

    known = await client.post(
        "/api/users/resend-verification", json={"email": "ada@example.com"}
    )
    unknown = await client.post(
        "/api/users/resend-verification", json={"email": "nobody@example.com"}
    )
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()
    assert len(email_sender.messages) == 2


# ---------------------------------------------------------------------------
# Password reset
# ---------------------------------------------------------------------------


async def test_password_reset_flow(
    client: AsyncClient, session: AsyncSession, email_sender: RecordingEmailSender
):
    await _register(client)
    await client.post("/api/users/forgot-password", json={"email": "ada@example.com"})
    assert len(email_sender.messages) == 2
    reset_token = _token_from(email_sender.messages[-1].text)

    response = await client.post(
        "/api/users/reset-password",
        json={"token": reset_token, "new_password": "brand-new-password"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["ok"] is True

    session.expire_all()
    assert (await _user(session)).email_verified is True

    assert (await client.post(
        "/api/users/token", data={"username": "ada", "password": PASSWORD}
    )).status_code == 401
    assert (await client.post(
        "/api/users/token",
        data={"username": "ada", "password": "brand-new-password"},
    )).status_code == 200

    replay = await client.post(
        "/api/users/reset-password",
        json={"token": reset_token, "new_password": "another-password"},
    )
    assert replay.status_code == 400
    assert replay.json()["detail"]["code"] == "INVALID_TOKEN"


async def test_forgot_password_is_enumeration_safe(client: AsyncClient):
    known = await client.post("/api/users/forgot-password", json={"email": "a@example.com"})
    unknown = await client.post("/api/users/forgot-password", json={"email": "b@example.com"})
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()


# ---------------------------------------------------------------------------
# Phone verification
# ---------------------------------------------------------------------------


async def test_phone_verification_flow(
    client: AsyncClient, session: AsyncSession, sms_sender: RecordingSmsSender
):
    await _register(client)
    token = await _login(client)
    headers = {"Authorization": f"Bearer {token}"}

    requested = await client.post(
        "/api/users/me/phone", headers=headers, json={"phone_number": "+14155552671"}
    )
    assert requested.status_code == 202, requested.text
    assert requested.json()["phone_verified"] is False
    assert len(sms_sender.messages) == 1
    code = _code_from(sms_sender.messages[0].body)

    wrong = await client.post(
        "/api/users/me/phone/verify",
        headers=headers,
        json={"code": _wrong_code(code)},
    )
    assert wrong.status_code == 400
    assert wrong.json()["detail"]["code"] == "PHONE_CODE_INVALID"

    verified = await client.post(
        "/api/users/me/phone/verify", headers=headers, json={"code": code}
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["phone_verified"] is True

    removed = await client.delete("/api/users/me/phone", headers=headers)
    assert removed.status_code == 204
    session.expire_all()
    user = await _user(session)
    assert user.phone_number is None
    assert user.phone_verified is False


async def test_phone_resend_cooldown_sends_once(
    client: AsyncClient, sms_sender: RecordingSmsSender
):
    await _register(client)
    token = await _login(client)
    headers = {"Authorization": f"Bearer {token}"}

    first = await client.post(
        "/api/users/me/phone", headers=headers, json={"phone_number": "+14155552671"}
    )
    assert first.status_code == 202
    # Immediate resend is silently suppressed: same success shape, no new SMS.
    second = await client.post("/api/users/me/phone/resend", headers=headers)
    assert second.status_code == 202
    assert len(sms_sender.messages) == 1


async def test_phone_attempt_ceiling(client: AsyncClient, sms_sender: RecordingSmsSender):
    await _register(client)
    token = await _login(client)
    headers = {"Authorization": f"Bearer {token}"}

    await client.post(
        "/api/users/me/phone", headers=headers, json={"phone_number": "+14155552671"}
    )
    code = _code_from(sms_sender.messages[0].body)
    wrong = _wrong_code(code)

    for _ in range(5):
        response = await client.post(
            "/api/users/me/phone/verify", headers=headers, json={"code": wrong}
        )
        assert response.status_code == 400

    blocked = await client.post(
        "/api/users/me/phone/verify", headers=headers, json={"code": code}
    )
    assert blocked.status_code == 429
    assert blocked.json()["detail"]["code"] == "PHONE_CODE_ATTEMPTS_EXCEEDED"


async def test_phone_number_conflict(client: AsyncClient, sms_sender: RecordingSmsSender):
    await _register(client, username="ada")
    await _register(client, username="bob")

    ada_token = await _login(client, "ada")
    await client.post(
        "/api/users/me/phone",
        headers={"Authorization": f"Bearer {ada_token}"},
        json={"phone_number": "+14155552671"},
    )

    bob_token = await _login(client, "bob")
    conflict = await client.post(
        "/api/users/me/phone",
        headers={"Authorization": f"Bearer {bob_token}"},
        json={"phone_number": "+14155552671"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["detail"]["code"] == "PHONE_IN_USE"


async def test_phone_rejects_invalid_number(client: AsyncClient):
    await _register(client)
    token = await _login(client)
    response = await client.post(
        "/api/users/me/phone",
        headers={"Authorization": f"Bearer {token}"},
        json={"phone_number": "1234567"},
    )
    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "INVALID_PHONE_NUMBER"


@pytest.mark.anyio
async def test_email_links_open_the_app_that_asked_and_nothing_else(
    client: AsyncClient, email_sender: RecordingEmailSender, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "APP_LINK_URLS", {"deploy": "https://deploy.test"})

    async def ask(path: str, email: str, app: str) -> str:
        response = await client.post(path, json={"email": email, "app": app})
        assert response.status_code == 202, response.text
        return email_sender.messages[-1].text

    response = await client.post(
        "/api/users/register",
        json={"username": "ada", "email": "ada@example.com", "password": PASSWORD, "app": "deploy"},
    )
    assert response.status_code == 201, response.text
    assert "https://deploy.test/verify-email?token=" in email_sender.messages[-1].text

    reset = await ask("/api/users/forgot-password", "ada@example.com", "deploy")
    assert "https://deploy.test/reset-password?token=" in reset

    await _register(client, "bob")
    other = await ask("/api/users/forgot-password", "bob@example.com", "https://evil.test")
    assert f"{get_settings().APP_BASE_URL}/reset-password" in other
    assert "evil.test" not in other


def test_the_session_cookie_keeps_its_host_prefix_only_over_https() -> None:
    https = Settings(IDENTITY_ISSUER="https://id.test")
    http = Settings(IDENTITY_ISSUER="http://localhost:8100")
    assert https.SESSION_COOKIE_NAME == "__Host-identity_session"
    assert http.SESSION_COOKIE_NAME == "identity_session"
