"""Shared pytest fixtures for the identity service."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncGenerator

import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


def _dev_key() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("IDENTITY_ISSUER", "http://testserver")
os.environ.setdefault("IDENTITY_AUDIENCES", '["transform-api"]')
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./test_identity.db")
os.environ.setdefault("SESSION_SECRET", "test-session-secret")
os.environ.setdefault("PHONE_CODE_SECRET", "test-phone-code-secret")
os.environ.setdefault("INTROSPECTION_CLIENT_SECRET", "test-introspection-secret")
os.environ.setdefault("GATEWAY_SHARED_SECRET", "test-gateway-secret")
os.environ.setdefault("INTERNAL_TOKEN", "test-internal-token")
os.environ.setdefault(
    "JWT_KEYS",
    json.dumps(
        [
            {
                "kid": "test-key",
                "alg": "RS256",
                "private_key_pem": _dev_key(),
                "active": True,
            }
        ]
    ),
)

from transform_identity.db import Base, get_db  # noqa: E402
from transform_identity.main import app  # noqa: E402
from transform_identity.security.jwt import reset_jwt_cache  # noqa: E402


@pytest_asyncio.fixture
async def engine(tmp_path):
    database_path = tmp_path / "identity.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{database_path}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def session(engine) -> AsyncGenerator[AsyncSession, None]:
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with factory() as session:
        yield session


@pytest_asyncio.fixture
async def client(session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    async def override_db():
        yield session

    reset_jwt_cache()
    app.dependency_overrides[get_db] = override_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
    app.dependency_overrides.clear()


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
