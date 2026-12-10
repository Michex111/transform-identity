"""JWKS cache behaviour: TTL, single-flight, unknown kid, failures."""

from __future__ import annotations

import asyncio

import httpx
import jwt
import pytest
from transform_identity_client import InvalidTokenError, JWKSCache


async def test_construction_does_not_fetch_and_parses_keys(identity_config, jwks_stub):
    async with httpx.AsyncClient(transport=jwks_stub.transport) as http:
        cache = JWKSCache(identity_config, client=http)
        assert jwks_stub.calls == 0

        key = await cache.get_key("test-key")

        assert isinstance(key, jwt.PyJWK)
        assert jwks_stub.calls == 1
        assert cache.cached_kids() == ("test-key",)
        assert len(cache) == 1


async def test_cached_key_does_not_refetch(identity_config, jwks_stub):
    async with httpx.AsyncClient(transport=jwks_stub.transport) as http:
        cache = JWKSCache(identity_config, client=http)
        first = await cache.get_key("test-key")
        second = await cache.get_key("test-key")

        assert first is second
        assert jwks_stub.calls == 1


async def test_ttl_expiry_triggers_refresh(identity_config, jwks_stub):
    now = [1000.0]
    async with httpx.AsyncClient(transport=jwks_stub.transport) as http:
        cache = JWKSCache(identity_config, client=http, clock=lambda: now[0])

        await cache.get_key("test-key")
        assert jwks_stub.calls == 1

        now[0] += identity_config.jwks_cache_ttl_seconds - 1
        await cache.get_key("test-key")
        assert jwks_stub.calls == 1

        now[0] += 2
        await cache.get_key("test-key")
        assert jwks_stub.calls == 2


async def test_unknown_kid_refreshes_once_per_minimum_interval(identity_config, jwks_stub):
    now = [1000.0]
    async with httpx.AsyncClient(transport=jwks_stub.transport) as http:
        cache = JWKSCache(identity_config, client=http, clock=lambda: now[0])

        await cache.get_key("test-key")
        assert jwks_stub.calls == 1

        with pytest.raises(InvalidTokenError):
            await cache.get_key("missing-key")
        assert jwks_stub.calls == 2

        # Within the minimum refresh interval: no second outbound request.
        now[0] += identity_config.jwks_min_refresh_seconds - 1
        with pytest.raises(InvalidTokenError):
            await cache.get_key("missing-key")
        assert jwks_stub.calls == 2

        now[0] += 2
        with pytest.raises(InvalidTokenError):
            await cache.get_key("missing-key")
        assert jwks_stub.calls == 3


async def test_concurrent_misses_are_single_flight(identity_config, jwks_stub):
    jwks_stub.gate = asyncio.Event()
    async with httpx.AsyncClient(transport=jwks_stub.transport) as http:
        cache = JWKSCache(identity_config, client=http)
        tasks = [asyncio.create_task(cache.get_key("test-key")) for _ in range(5)]
        await asyncio.sleep(0)
        jwks_stub.gate.set()

        keys = await asyncio.gather(*tasks)

        assert all(key is keys[0] for key in keys)
        assert jwks_stub.calls == 1


async def test_non_200_is_invalid_token(identity_config, jwks_stub):
    jwks_stub.status_code = 503
    async with httpx.AsyncClient(transport=jwks_stub.transport) as http:
        cache = JWKSCache(identity_config, client=http)
        with pytest.raises(InvalidTokenError):
            await cache.get_key("test-key")


async def test_malformed_json_is_invalid_token(identity_config, jwks_stub):
    jwks_stub.body = b"<html>not json</html>"
    async with httpx.AsyncClient(transport=jwks_stub.transport) as http:
        cache = JWKSCache(identity_config, client=http)
        with pytest.raises(InvalidTokenError):
            await cache.get_key("test-key")


@pytest.mark.parametrize("payload", [{}, {"keys": "nope"}, {"keys": []}, []])
async def test_document_without_keys_is_invalid_token(identity_config, jwks_stub, payload):
    jwks_stub.payload = payload
    async with httpx.AsyncClient(transport=jwks_stub.transport) as http:
        cache = JWKSCache(identity_config, client=http)
        with pytest.raises(InvalidTokenError):
            await cache.get_key("test-key")


async def test_cache_is_bounded(identity_config, jwks: dict, jwks_stub):
    base = jwks["keys"][0]
    jwks_stub.payload = {"keys": [{**base, "kid": f"key-{index}"} for index in range(40)]}
    async with httpx.AsyncClient(transport=jwks_stub.transport) as http:
        cache = JWKSCache(identity_config, client=http, max_keys=8)

        await cache.get_key("key-0")

        assert len(cache) == 8
        assert cache.cached_kids() == tuple(f"key-{index}" for index in range(8))


async def test_aclose_only_closes_owned_clients(jwks_stub):
    from transform_identity_client import IdentityConfig

    config = IdentityConfig(issuer="https://identity.test")
    async with httpx.AsyncClient(transport=jwks_stub.transport) as http:
        cache = JWKSCache(config, client=http)
        await cache.aclose()
        assert not http.is_closed
