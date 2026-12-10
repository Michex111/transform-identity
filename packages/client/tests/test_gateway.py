"""Gateway header trust and FastAPI dependency behaviour."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import httpx
import pytest
from fastapi import Depends, FastAPI
from transform_identity_client import (
    InvalidTokenError,
    JWKSCache,
    Principal,
    TokenVerifier,
    current_principal,
    current_user,
    gateway_principal,
)
from transform_identity_client import fastapi as client_fastapi

SHARED_SECRET = "gateway-shared-secret"


def _gateway_headers(**overrides) -> dict[str, str]:
    headers = {
        "X-Auth-Subject": "42",
        "X-Auth-Key-Id": "key-uuid",
        "X-Auth-Method": "api_key",
        "X-Auth-Scopes": "api:full documents.read",
        "X-Gateway-Auth": SHARED_SECRET,
    }
    headers.update(overrides)
    return headers


def test_valid_assertion_returns_api_key_principal(make_request):
    request = make_request(_gateway_headers())

    principal = gateway_principal(request, SHARED_SECRET)

    assert principal is not None
    assert principal.id == 42
    assert principal.method == "api_key"
    assert principal.scopes == frozenset({"api:full", "documents.read"})
    assert principal.raw_claims["key_id"] == "key-uuid"


def test_plain_lowercase_header_mapping_is_supported():
    headers = {key.lower(): value for key, value in _gateway_headers().items()}
    request = cast(Any, SimpleNamespace(headers=headers))
    principal = gateway_principal(request, SHARED_SECRET)
    assert principal is not None
    assert principal.id == 42


def test_absent_headers_return_none(make_request):
    assert gateway_principal(make_request({}), SHARED_SECRET) is None
    assert gateway_principal(make_request({"Authorization": "Bearer abc"}), SHARED_SECRET) is None


def test_secret_mismatch_raises(make_request):
    request = make_request(_gateway_headers(**{"X-Gateway-Auth": "wrong"}))
    with pytest.raises(InvalidTokenError, match="invalid"):
        gateway_principal(request, SHARED_SECRET)


def test_missing_secret_header_raises_instead_of_falling_back(make_request):
    headers = _gateway_headers()
    del headers["X-Gateway-Auth"]
    with pytest.raises(InvalidTokenError, match="missing"):
        gateway_principal(make_request(headers), SHARED_SECRET)


def test_unconfigured_shared_secret_raises_when_headers_present(make_request):
    with pytest.raises(InvalidTokenError):
        gateway_principal(make_request(_gateway_headers()), None)


def test_non_ascii_assertion_does_not_crash(make_request):
    request = make_request(_gateway_headers(**{"X-Gateway-Auth": "sécret"}))
    with pytest.raises(InvalidTokenError):
        gateway_principal(request, SHARED_SECRET)


@pytest.mark.parametrize("method", ["jwt", "bearer", "", "api-key"])
def test_invalid_method_is_rejected(make_request, method):
    request = make_request(_gateway_headers(**{"X-Auth-Method": method}))
    with pytest.raises(InvalidTokenError, match="method"):
        gateway_principal(request, SHARED_SECRET)


def test_missing_method_is_rejected(make_request):
    headers = _gateway_headers()
    del headers["X-Auth-Method"]
    with pytest.raises(InvalidTokenError, match="method"):
        gateway_principal(make_request(headers), SHARED_SECRET)


@pytest.mark.parametrize("subject", ["", "abc", "0", "-1", "42.5"])
def test_invalid_subject_is_rejected(make_request, subject):
    request = make_request(_gateway_headers(**{"X-Auth-Subject": subject}))
    with pytest.raises(InvalidTokenError, match="subject"):
        gateway_principal(request, SHARED_SECRET)


def test_missing_subject_is_rejected(make_request):
    headers = _gateway_headers()
    del headers["X-Auth-Subject"]
    with pytest.raises(InvalidTokenError, match="subject"):
        gateway_principal(make_request(headers), SHARED_SECRET)


def test_profile_headers_are_not_trusted(make_request):
    headers = _gateway_headers(
        **{
            "X-Auth-Email": "attacker@example.com",
            "X-Auth-Username": "attacker",
            "X-Auth-Scopes": "documents.delete",
        }
    )
    principal = gateway_principal(make_request(headers), SHARED_SECRET)

    assert principal is not None
    assert principal.email is None
    assert principal.username is None
    assert principal.email_verified is False
    assert principal.scopes == frozenset({"documents.delete"})


def test_require_secret_false_disables_gateway_trust(make_request):
    request = make_request(_gateway_headers())
    assert gateway_principal(request, SHARED_SECRET, require_secret=False) is None


def test_scope_header_normalization(make_request):
    request = make_request(_gateway_headers(**{"X-Auth-Scopes": "documents.write,api:full"}))
    principal = gateway_principal(request, SHARED_SECRET)
    assert principal is not None
    assert principal.scopes == frozenset({"api:full", "documents.write"})


class _App:
    def __init__(self, identity_config, jwks_stub):
        self.http = httpx.AsyncClient(transport=jwks_stub.transport)
        self.verifier = TokenVerifier(identity_config, JWKSCache(identity_config, client=self.http))
        self.app = FastAPI()

        @self.app.get("/me")
        async def me(principal: Principal = Depends(current_principal)):
            return {"id": principal.id, "method": principal.method}

        @self.app.get("/legacy")
        async def legacy(user: Principal = Depends(current_user)):
            return {"id": user.id}

    async def client(self):
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://testserver"
        )


@pytest.fixture
def gateway_app(identity_config, jwks_stub, make_token):
    client_fastapi.reset_configuration()
    app = _App(identity_config, jwks_stub)
    client_fastapi.configure(
        config=identity_config,
        verifier=app.verifier,
        gateway_shared_secret=SHARED_SECRET,
    )
    yield app, make_token
    client_fastapi.reset_configuration()


async def test_dependency_accepts_gateway_headers(gateway_app):
    app, _ = gateway_app
    async with app.http, await app.client() as http:
        response = await http.get("/me", headers=_gateway_headers())

    assert response.status_code == 200
    assert response.json() == {"id": 42, "method": "api_key"}


async def test_dependency_accepts_bearer_token(gateway_app):
    app, make_token = gateway_app
    async with app.http, await app.client() as http:
        response = await http.get("/me", headers={"Authorization": f"Bearer {make_token()}"})

    assert response.status_code == 200
    assert response.json() == {"id": 42, "method": "jwt"}


async def test_spoofed_gateway_header_does_not_fall_back_to_valid_bearer(gateway_app):
    app, make_token = gateway_app
    headers = {"Authorization": f"Bearer {make_token()}", "X-Auth-Subject": "999"}
    async with app.http, await app.client() as http:
        response = await http.get("/me", headers=headers)

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


async def test_bad_assertion_is_rejected_even_with_valid_bearer(gateway_app):
    app, make_token = gateway_app
    headers = _gateway_headers(
        **{"Authorization": f"Bearer {make_token()}", "X-Gateway-Auth": "wrong"}
    )
    async with app.http, await app.client() as http:
        response = await http.get("/me", headers=headers)

    assert response.status_code == 401


async def test_missing_credentials_are_401(gateway_app):
    app, _ = gateway_app
    async with app.http, await app.client() as http:
        response = await http.get("/me")

    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "invalid_token"


async def test_invalid_bearer_is_401(gateway_app):
    app, _ = gateway_app
    async with app.http, await app.client() as http:
        response = await http.get("/me", headers={"Authorization": "Bearer not-a-jwt"})

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


async def test_current_user_alias_exposes_id(gateway_app):
    app, _ = gateway_app
    async with app.http, await app.client() as http:
        response = await http.get("/legacy", headers=_gateway_headers())

    assert response.status_code == 200
    assert response.json() == {"id": 42}
