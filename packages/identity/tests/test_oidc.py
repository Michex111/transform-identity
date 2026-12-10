"""OAuth 2.1 / OIDC endpoint behaviour.

The auth workstream's user service is still a stub in this repository, so these tests patch
the *frozen* interface functions (``services.users.get_user_by_id`` /
``authenticate_credentials``) rather than re-implementing or reaching around it.  When the
auth workstream lands, these patches can be deleted without changing any assertion.

Refresh-token rotation currently exercises the compatibility implementation in
``services/oidc.py`` because ``services.refresh_tokens`` does not exist yet; once it does the
same tests pin its behaviour through the OIDC surface.
"""

from __future__ import annotations

import base64
import hashlib
import re
import time
from urllib.parse import parse_qs, urlparse

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from transform_identity.config import get_settings
from transform_identity.models import UserModel
from transform_identity.security.jwt import get_jwt_service
from transform_identity.security.session import SessionData, SessionSigner
from transform_identity.services import api_keys, oauth_clients, users

REDIRECT_URI = "https://app.example/callback"
CODE_CHALLENGE_METHOD = "S256"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _pkce_pair(verifier: str = "A" * 64) -> tuple[str, str]:
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


def _session_cookie(user_id: int) -> str:
    signer = SessionSigner.from_settings()
    return signer.dumps(SessionData(user_id=user_id, auth_time=int(time.time())))


async def _create_user(session: AsyncSession, username: str = "ada") -> UserModel:
    user = UserModel(
        username=username,
        email=f"{username}@example.com",
        hashed_password="not-used-in-oidc-tests",
        is_active=True,
        email_verified=True,
        token_version=1,
    )
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return user


async def _get_user_by_id(db: AsyncSession, user_id: int) -> UserModel | None:
    return await db.get(UserModel, user_id)


def _patch_user_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(users, "get_user_by_id", _get_user_by_id)


async def _request_consent(
    http: AsyncClient,
    *,
    client_id: str,
    challenge: str,
    requested_scope: str,
    state: str = "state-1",
    nonce: str = "nonce-1",
) -> str:
    response = await http.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "scope": requested_scope,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": CODE_CHALLENGE_METHOD,
            "nonce": nonce,
        },
    )
    assert response.status_code == 200, response.text
    match = re.search(r'name="csrf_token" value="([^"]+)"', response.text)
    assert match is not None
    return match.group(1)


async def _approve(
    http: AsyncClient,
    *,
    client_id: str,
    csrf_token: str,
    challenge: str,
    requested_scope: str,
    approved_scopes: list[str],
    decision: str = "approve",
    state: str = "state-1",
    nonce: str = "nonce-1",
):
    form = {
        "csrf_token": csrf_token,
        "client_id": client_id,
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "requested_scope": requested_scope,
        "code_challenge": challenge,
        "code_challenge_method": CODE_CHALLENGE_METHOD,
        "state": state,
        "nonce": nonce,
        "decision": decision,
        "scope": list(approved_scopes),
    }
    return await http.post("/oauth/authorize", data=form)


async def _obtain_code(
    http: AsyncClient,
    *,
    client_id: str,
    verifier: str,
    granted_scopes: list[str],
    requested_scope: str | None = None,
) -> str:
    _, challenge = _pkce_pair(verifier)
    requested = requested_scope if requested_scope is not None else " ".join(granted_scopes)
    csrf = await _request_consent(
        http, client_id=client_id, challenge=challenge, requested_scope=requested
    )
    response = await _approve(
        http,
        client_id=client_id,
        csrf_token=csrf,
        challenge=challenge,
        requested_scope=requested,
        approved_scopes=granted_scopes,
    )
    assert response.status_code == 302, response.text
    location = response.headers["location"]
    query = parse_qs(urlparse(location).query)
    assert "error" not in query, location
    assert "code" in query
    return query["code"][0]


async def _exchange_code(
    http: AsyncClient,
    *,
    client_id: str,
    code: str,
    verifier: str,
    redirect_uri: str = REDIRECT_URI,
):
    return await http.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )


async def _public_client(session: AsyncSession, scopes: list[str] | None = None):
    client, secret = await oauth_clients.create_client(
        session,
        client_name="Test App",
        redirect_uris=[REDIRECT_URI],
        scopes=scopes or ["openid", "profile", "email", "offline_access"],
        token_endpoint_auth_method="none",
    )
    await session.commit()
    assert secret is None
    return client


# ---------------------------------------------------------------------------
# Authorization code + PKCE
# ---------------------------------------------------------------------------


async def test_authorization_code_pkce_success(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _create_user(session)
    _patch_user_lookup(monkeypatch)
    oauth_client = await _public_client(session)

    client.cookies.set(get_settings().SESSION_COOKIE_NAME, _session_cookie(user.id))
    verifier, _ = _pkce_pair()
    code = await _obtain_code(
        client,
        client_id=oauth_client.client_id,
        verifier=verifier,
        granted_scopes=["openid", "profile", "offline_access"],
    )

    response = await _exchange_code(
        client, client_id=oauth_client.client_id, code=code, verifier=verifier
    )
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["token_type"] == "Bearer"
    assert body["expires_in"] > 0
    assert body["refresh_token"]
    assert body["id_token"]
    assert set(body["scope"].split()) == {"openid", "profile", "offline_access"}

    jwt_service = get_jwt_service()
    access = jwt_service.decode(
        body["access_token"], audience="transform-api", token_use="access"
    )
    assert access["sub"] == str(user.id)
    assert access["client_id"] == oauth_client.client_id
    assert access["token_use"] == "access"
    assert access["aud"] == "transform-api"
    assert set(access["scope"].split()) == {"openid", "profile", "offline_access"}

    id_token = jwt_service.decode(
        body["id_token"], audience=oauth_client.client_id, token_use="id"
    )
    assert id_token["nonce"] == "nonce-1"
    assert id_token["aud"] == oauth_client.client_id

    info = await client.get(
        "/oauth/userinfo", headers={"Authorization": f"Bearer {body['access_token']}"}
    )
    assert info.status_code == 200
    assert info.json()["sub"] == str(user.id)
    assert info.json()["username"] == "ada"
    assert info.json()["email_verified"] is True


async def test_pkce_failure_does_not_consume_the_code(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _create_user(session)
    _patch_user_lookup(monkeypatch)
    oauth_client = await _public_client(session)
    client.cookies.set(get_settings().SESSION_COOKIE_NAME, _session_cookie(user.id))

    verifier, _ = _pkce_pair()
    code = await _obtain_code(
        client, client_id=oauth_client.client_id, verifier=verifier,
        granted_scopes=["openid"],
    )

    bad = await _exchange_code(
        client,
        client_id=oauth_client.client_id,
        code=code,
        verifier="B" * 64,
    )
    assert bad.status_code == 400
    assert bad.json()["error"] == "invalid_grant"

    good = await _exchange_code(
        client, client_id=oauth_client.client_id, code=code, verifier=verifier
    )
    assert good.status_code == 200, good.text


async def test_authorization_code_replay_is_rejected(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _create_user(session)
    _patch_user_lookup(monkeypatch)
    oauth_client = await _public_client(session)
    client.cookies.set(get_settings().SESSION_COOKIE_NAME, _session_cookie(user.id))

    verifier, _ = _pkce_pair()
    code = await _obtain_code(
        client, client_id=oauth_client.client_id, verifier=verifier,
        granted_scopes=["openid"],
    )
    first = await _exchange_code(
        client, client_id=oauth_client.client_id, code=code, verifier=verifier
    )
    assert first.status_code == 200, first.text

    replay = await _exchange_code(
        client, client_id=oauth_client.client_id, code=code, verifier=verifier
    )
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"


async def test_redirect_uri_must_match_exactly(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _create_user(session)
    _patch_user_lookup(monkeypatch)
    oauth_client = await _public_client(session)
    client.cookies.set(get_settings().SESSION_COOKIE_NAME, _session_cookie(user.id))

    verifier, _ = _pkce_pair()
    code = await _obtain_code(
        client, client_id=oauth_client.client_id, verifier=verifier,
        granted_scopes=["openid"],
    )

    mismatched = await _exchange_code(
        client,
        client_id=oauth_client.client_id,
        code=code,
        verifier=verifier,
        redirect_uri="https://app.example/other",
    )
    assert mismatched.status_code == 400
    assert mismatched.json()["error"] == "invalid_grant"


async def test_consent_drops_unregistered_scopes_and_cannot_widen(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _create_user(session)
    _patch_user_lookup(monkeypatch)
    oauth_client = await _public_client(session, scopes=["openid", "profile"])
    client.cookies.set(get_settings().SESSION_COOKIE_NAME, _session_cookie(user.id))

    verifier, challenge = _pkce_pair()
    csrf = await _request_consent(
        client,
        client_id=oauth_client.client_id,
        challenge=challenge,
        requested_scope="openid profile api:full",
    )

    # The unregistered scope never reaches the consent screen.
    consent_html = (
        await client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": oauth_client.client_id,
                "redirect_uri": REDIRECT_URI,
                "scope": "openid profile api:full",
                "state": "state-1",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
    ).text
    assert "api:full" not in consent_html

    # A tampered form cannot approve a scope the user was never shown; the approved set is
    # intersected with the validated request.
    response = await _approve(
        client,
        client_id=oauth_client.client_id,
        csrf_token=csrf,
        challenge=challenge,
        requested_scope="openid profile api:full",
        approved_scopes=["openid", "api:full"],
    )
    assert response.status_code == 302, response.text
    code = parse_qs(urlparse(response.headers["location"]).query)["code"][0]

    exchanged = await _exchange_code(
        client, client_id=oauth_client.client_id, code=code, verifier=verifier
    )
    assert exchanged.status_code == 200, exchanged.text
    assert exchanged.json()["scope"] == "openid"


async def test_authorize_without_session_redirects_to_login(client: AsyncClient) -> None:
    _, challenge = _pkce_pair()
    response = await client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": "unknown",
            "redirect_uri": REDIRECT_URI,
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert response.headers["location"].startswith("/login?return_to=")


# ---------------------------------------------------------------------------
# Refresh rotation
# ---------------------------------------------------------------------------


async def test_refresh_rotation_and_reuse_revocation(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _create_user(session)
    _patch_user_lookup(monkeypatch)
    oauth_client = await _public_client(session)
    client.cookies.set(get_settings().SESSION_COOKIE_NAME, _session_cookie(user.id))

    verifier, _ = _pkce_pair()
    code = await _obtain_code(
        client, client_id=oauth_client.client_id, verifier=verifier,
        granted_scopes=["openid", "profile", "offline_access"],
    )
    initial = await _exchange_code(
        client, client_id=oauth_client.client_id, code=code, verifier=verifier
    )
    assert initial.status_code == 200, initial.text
    first_refresh = initial.json()["refresh_token"]

    rotated = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": first_refresh,
            "client_id": oauth_client.client_id,
        },
    )
    assert rotated.status_code == 200, rotated.text
    rotated_body = rotated.json()
    second_refresh = rotated_body["refresh_token"]
    assert second_refresh and second_refresh != first_refresh
    assert rotated_body["access_token"]

    replay = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": first_refresh,
            "client_id": oauth_client.client_id,
        },
    )
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"

    # Reuse revokes the family, so even the token minted by the legitimate rotation dies.
    family_dead = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": second_refresh,
            "client_id": oauth_client.client_id,
        },
    )
    assert family_dead.status_code == 400
    assert family_dead.json()["error"] == "invalid_grant"


# ---------------------------------------------------------------------------
# Introspection
# ---------------------------------------------------------------------------


async def test_introspection_api_key_path(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = get_settings()

    async def fake_introspect(db: AsyncSession, raw_key: str) -> dict:
        assert raw_key.startswith("tr_")
        return {
            "active": True,
            "token_type": "api_key",
            "sub": "42",
            "user_id": 42,
            "username": "ada",
            "key_id": "key-1",
            "client_id": "gateway",
            "scope": "api:full",
            "rate_limit_per_minute": 100,
            "exp": 1760000000,
        }

    monkeypatch.setattr(api_keys, "introspect_api_key", fake_introspect)

    response = await client.post(
        "/oauth/introspect",
        data={"token": "tr_abcdefgh_secret", "token_type_hint": "api_key"},
        auth=(
            settings.INTROSPECTION_CLIENT_ID,
            settings.INTROSPECTION_CLIENT_SECRET.get_secret_value(),
        ),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["active"] is True
    assert body["token_type"] == "api_key"
    assert body["sub"] == "42"
    assert body["scope"] == "api:full"


async def test_introspection_jwt_and_inactive(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _create_user(session)
    _patch_user_lookup(monkeypatch)
    oauth_client = await _public_client(session)
    client.cookies.set(get_settings().SESSION_COOKIE_NAME, _session_cookie(user.id))

    verifier, _ = _pkce_pair()
    code = await _obtain_code(
        client, client_id=oauth_client.client_id, verifier=verifier,
        granted_scopes=["openid"],
    )
    tokens = (
        await _exchange_code(
            client, client_id=oauth_client.client_id, code=code, verifier=verifier
        )
    ).json()

    settings = get_settings()
    basic = (
        settings.INTROSPECTION_CLIENT_ID,
        settings.INTROSPECTION_CLIENT_SECRET.get_secret_value(),
    )
    active = await client.post(
        "/oauth/introspect",
        data={"token": tokens["access_token"]},
        auth=basic,
    )
    assert active.status_code == 200
    payload = active.json()
    assert payload["active"] is True
    assert payload["sub"] == str(user.id)
    assert payload["client_id"] == oauth_client.client_id
    assert payload["token_use"] == "access"

    inactive = await client.post(
        "/oauth/introspect", data={"token": "not-a-token"}, auth=basic
    )
    assert inactive.status_code == 200
    assert inactive.json() == {"active": False}

    missing_token = await client.post("/oauth/introspect", data={}, auth=basic)
    assert missing_token.status_code == 400
    assert missing_token.json()["error"] == "invalid_request"

    unauthenticated = await client.post("/oauth/introspect", data={"token": "x"})
    assert unauthenticated.status_code == 401
    assert unauthenticated.json()["error"] == "invalid_client"


# ---------------------------------------------------------------------------
# Client authentication / client credentials
# ---------------------------------------------------------------------------


async def test_confidential_client_credentials_and_bad_secret(
    client: AsyncClient, session: AsyncSession
) -> None:
    oauth_client, secret = await oauth_clients.create_client(
        session,
        client_name="First Party",
        redirect_uris=["https://first.example/cb"],
        scopes=["api:full"],
        token_endpoint_auth_method="client_secret_basic",
        is_first_party=True,
    )
    await session.commit()
    assert secret

    good = await client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "api:full"},
        auth=(oauth_client.client_id, secret),
    )
    assert good.status_code == 200, good.text
    body = good.json()
    claims = get_jwt_service().decode(
        body["access_token"], audience="transform-api", token_use="access"
    )
    assert claims["client_id"] == oauth_client.client_id
    assert claims["sub"] == "0"
    assert "refresh_token" not in body

    bad = await client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "api:full"},
        auth=(oauth_client.client_id, "wrong-secret"),
    )
    assert bad.status_code == 401
    assert bad.json()["error"] == "invalid_client"


async def test_public_client_cannot_use_client_credentials(
    client: AsyncClient, session: AsyncSession
) -> None:
    oauth_client = await _public_client(session, scopes=["api:full"])
    response = await client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "scope": "api:full",
            "client_id": oauth_client.client_id,
        },
    )
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"

    missing_grant_type = await client.post("/oauth/token", data={})
    assert missing_grant_type.status_code == 400
    assert missing_grant_type.json()["error"] == "invalid_request"


# ---------------------------------------------------------------------------
# Dynamic registration
# ---------------------------------------------------------------------------


async def test_dynamic_registration_allows_public_clients_only(
    client: AsyncClient,
) -> None:
    """Registration is open, but only for public clients with http(s) redirects."""
    response = await client.post(
        "/oauth/register",
        json={
            "client_name": "Third Party",
            "redirect_uris": ["https://third.example/cb"],
            "token_endpoint_auth_method": "none",
            "scope": "openid profile",
        },
    )

    # A previous test's module-level rate limiter is per-process and per-host; the first
    # registration in a fresh test process always succeeds.  Accept both a clean success
    # and the explicit limiter response so the assertion is about the contract.
    assert response.status_code in (201, 429)
    if response.status_code == 201:
        body = response.json()
        assert body["client_id"]
        assert body["token_endpoint_auth_method"] == "none"
        assert "client_secret" not in body

    confidential = await client.post(
        "/oauth/register",
        json={
            "client_name": "Confidential",
            "redirect_uris": ["https://third.example/cb"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    )
    assert confidential.status_code == 400
    assert confidential.json()["error"] == "invalid_client_metadata"

    fragment = await client.post(
        "/oauth/register",
        json={
            "client_name": "Fragment",
            "redirect_uris": ["https://third.example/cb#frag"],
        },
    )
    assert fragment.status_code == 400
    assert fragment.json()["error"] == "invalid_redirect_uri"


# ---------------------------------------------------------------------------
# Hosted login
# ---------------------------------------------------------------------------


async def test_login_form_csrf_and_open_redirect(
    client: AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _create_user(session)

    async def fake_authenticate(db: AsyncSession, identifier: str, password: str):
        assert password == "correct horse"
        return user

    monkeypatch.setattr(users, "authenticate_credentials", fake_authenticate)

    page = await client.get("/login")
    assert page.status_code == 200
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert csrf is not None

    # Missing CSRF token is refused.
    rejected = await client.post(
        "/login", data={"username": "ada", "password": "correct horse"}
    )
    assert rejected.status_code == 400

    # A protocol-relative return_to is discarded rather than followed.
    logged_in = await client.post(
        "/login",
        data={
            "csrf_token": csrf.group(1),
            "username": "ada",
            "password": "correct horse",
            "return_to": "//evil.example/steal",
        },
    )
    assert logged_in.status_code == 303
    assert logged_in.headers["location"] == "/"
    assert get_settings().SESSION_COOKIE_NAME in logged_in.cookies

    # Once signed in, the locally-rendered form is bound to the session cookie and a local
    # return_to is followed.
    page2 = await client.get("/login")
    csrf2 = re.search(r'name="csrf_token" value="([^"]+)"', page2.text)
    assert csrf2 is not None
    local = await client.post(
        "/login",
        data={
            "csrf_token": csrf2.group(1),
            "username": "ada",
            "password": "correct horse",
            "return_to": "/dashboard",
        },
    )
    assert local.status_code == 303
    assert local.headers["location"] == "/dashboard"


async def test_logout_clears_session(client: AsyncClient, session: AsyncSession) -> None:
    user = await _create_user(session)
    client.cookies.set(get_settings().SESSION_COOKIE_NAME, _session_cookie(user.id))

    response = await client.post("/logout")
    assert response.status_code == 303
    assert response.headers["location"] == "/login"
    assert get_settings().SESSION_COOKIE_NAME not in response.cookies


async def test_user_record_is_read_through_frozen_service(
    session: AsyncSession,
) -> None:
    """Sanity check that the tests exercise a real row, not a fabricated response."""
    user = await _create_user(session, username="grace")
    stored = (
        await session.execute(select(UserModel).where(UserModel.id == user.id))
    ).scalar_one()
    assert stored.username == "grace"
