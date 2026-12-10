from __future__ import annotations

import asyncio
import json
import time
from typing import Any, cast
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from transform_identity_client import IdentityConfig


@pytest.fixture(scope="session")
def rsa_key_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


@pytest.fixture(scope="session")
def jwks(rsa_key_pem: str) -> dict:
    from jwt.algorithms import RSAAlgorithm

    public = serialization.load_pem_private_key(
        rsa_key_pem.encode("utf-8"), password=None
    ).public_key()
    jwk = json.loads(RSAAlgorithm.to_jwk(cast(Any, public)))
    jwk.update({"kid": "test-key", "use": "sig", "alg": "RS256"})
    return {"keys": [jwk]}


# ---------------------------------------------------------------------------
# Client-library fixtures
# ---------------------------------------------------------------------------

ISSUER = "https://identity.test"
AUDIENCE = "transform-api"

_OMIT = object()


class JWKSStub:
    """Fake JWKS endpoint that counts requests and can be gated for concurrency."""

    def __init__(self, payload: dict) -> None:
        self.payload = payload
        self.calls = 0
        self.status_code = 200
        self.body: bytes | None = None
        self.gate: asyncio.Event | None = None

    async def __call__(self, request) -> httpx.Response:
        self.calls += 1
        if self.gate is not None:
            await self.gate.wait()
        if self.body is not None:
            return httpx.Response(self.status_code, content=self.body)
        return httpx.Response(self.status_code, json=self.payload)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


class IntrospectionStub:
    """Fake introspection endpoint keyed by submitted token."""

    def __init__(self) -> None:
        self.calls = 0
        self.requests: list[httpx.Request] = []
        self.forms: list[dict[str, str]] = []
        self.status_code = 200
        self.payloads: dict[str, dict] = {}
        self.default_payload: dict = {"active": False}
        self.body: bytes | None = None

    async def __call__(self, request) -> httpx.Response:
        self.calls += 1
        self.requests.append(request)
        raw = (await request.aread()).decode("utf-8")
        form = {key: values[0] for key, values in parse_qs(raw).items()}
        self.forms.append(form)
        if self.body is not None:
            return httpx.Response(self.status_code, content=self.body)
        if self.status_code != 200:
            return httpx.Response(self.status_code, json={"error": "invalid_client"})
        payload = self.payloads.get(form.get("token", ""), self.default_payload)
        return httpx.Response(200, json=payload)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


@pytest.fixture
def identity_config() -> IdentityConfig:
    return IdentityConfig(issuer=ISSUER, audiences=(AUDIENCE,))


@pytest.fixture
def omit() -> object:
    return _OMIT


@pytest.fixture
def make_token(rsa_key_pem: str):
    def _make(*, key: str | None = None, kid: str = "test-key", algorithm: str = "RS256", **claims):
        now = int(time.time())
        payload: dict = {
            "iss": ISSUER,
            "sub": "42",
            "aud": AUDIENCE,
            "exp": now + 300,
            "iat": now,
            "nbf": now,
            "token_use": "access",
            "scope": "openid profile api:full",
            "client_id": "transform-web",
            "username": "ada",
            "email": "ada@example.com",
            "email_verified": True,
        }
        for name, value in claims.items():
            if value is _OMIT:
                payload.pop(name, None)
            else:
                payload[name] = value
        return jwt.encode(payload, key or rsa_key_pem, algorithm=algorithm, headers={"kid": kid})

    return _make


@pytest.fixture
def jwks_stub(jwks: dict) -> JWKSStub:
    return JWKSStub(jwks)


@pytest.fixture
def introspection_stub() -> IntrospectionStub:
    return IntrospectionStub()


@pytest.fixture
def make_request():
    from starlette.requests import Request

    def _make(headers: dict[str, str]) -> Request:
        raw_headers = [
            (name.lower().encode("latin-1"), value.encode("utf-8"))
            for name, value in headers.items()
        ]
        scope = {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "headers": raw_headers,
            "client": ("127.0.0.1", 1234),
            "server": ("testserver", 80),
            "root_path": "",
        }
        return Request(scope)

    return _make
