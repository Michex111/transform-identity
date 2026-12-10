"""Introspection client: parsing, caching, and failure handling."""

from __future__ import annotations

import base64

import pytest
from transform_identity_client import IntrospectionClient, InvalidTokenError

ACTIVE_KEY = "tr_abcd1234_" + "s" * 43


def _client(identity_config, stub, *, cache_ttl=60, clock=None, **kwargs):
    return IntrospectionClient(
        identity_config,
        "gateway",
        "super-secret",
        cache_ttl,
        transport=stub.transport,
        clock=clock,
        **kwargs,
    )


async def test_active_api_key_is_parsed(identity_config, introspection_stub):
    introspection_stub.payloads[ACTIVE_KEY] = {
        "active": True,
        "token_type": "api_key",
        "sub": "42",
        "user_id": 42,
        "username": "ada",
        "key_id": "key-uuid",
        "client_id": "gateway",
        "scope": "api:full documents.read",
        "rate_limit_per_minute": 100,
        "exp": 1760000000,
    }
    async with _client(identity_config, introspection_stub) as client:
        result = await client.introspect_api_key(ACTIVE_KEY)

    assert result.active is True
    assert result.subject == "42"
    assert result.user_id == 42
    assert result.key_id == "key-uuid"
    assert result.scopes == frozenset({"api:full", "documents.read"})
    assert result.rate_limit_per_minute == 100
    assert result.expires_at == 1760000000


async def test_request_uses_basic_auth_and_form_encoding(identity_config, introspection_stub):
    introspection_stub.payloads[ACTIVE_KEY] = {"active": True, "sub": "42"}
    async with _client(identity_config, introspection_stub) as client:
        await client.introspect_api_key(ACTIVE_KEY)

    request = introspection_stub.requests[0]
    scheme, _, encoded = request.headers["authorization"].partition(" ")
    assert scheme.lower() == "basic"
    assert base64.b64decode(encoded).decode() == "gateway:super-secret"
    assert request.headers["content-type"].startswith("application/x-www-form-urlencoded")
    assert "multipart" not in request.headers["content-type"]
    assert introspection_stub.forms[0] == {
        "token": ACTIVE_KEY,
        "token_type_hint": "api_key",
    }


async def test_introspect_token_uses_access_token_hint(identity_config, introspection_stub):
    introspection_stub.payloads["opaque-token"] = {"active": True, "sub": "7"}
    async with _client(identity_config, introspection_stub) as client:
        result = await client.introspect_token("opaque-token")

    assert result.active is True
    assert introspection_stub.forms[0]["token_type_hint"] == "access_token"


async def test_inactive_result_is_not_an_exception(identity_config, introspection_stub):
    introspection_stub.payloads[ACTIVE_KEY] = {"active": False}
    async with _client(identity_config, introspection_stub) as client:
        result = await client.introspect_api_key(ACTIVE_KEY)

    assert result.active is False
    assert result.subject is None
    assert result.user_id is None
    assert result.scopes == frozenset()
    assert introspection_stub.calls == 1


async def test_401_is_invalid_token_and_does_not_leak_secrets(identity_config, introspection_stub):
    introspection_stub.status_code = 401
    async with _client(identity_config, introspection_stub) as client:
        with pytest.raises(InvalidTokenError) as excinfo:
            await client.introspect_api_key(ACTIVE_KEY)

    message = str(excinfo.value)
    assert "super-secret" not in message
    assert ACTIVE_KEY not in message


@pytest.mark.parametrize("status", [403, 500, 503])
async def test_non_200_responses_raise(identity_config, introspection_stub, status):
    introspection_stub.status_code = status
    async with _client(identity_config, introspection_stub) as client:
        with pytest.raises(InvalidTokenError):
            await client.introspect_api_key(ACTIVE_KEY)


async def test_malformed_responses_raise(identity_config, introspection_stub):
    introspection_stub.body = b"not json"
    async with _client(identity_config, introspection_stub) as client:
        with pytest.raises(InvalidTokenError):
            await client.introspect_api_key(ACTIVE_KEY)

    introspection_stub.body = None
    introspection_stub.payloads[ACTIVE_KEY] = {"active": "yes"}
    async with _client(identity_config, introspection_stub) as client:
        with pytest.raises(InvalidTokenError):
            await client.introspect_api_key(ACTIVE_KEY)


async def test_positive_results_are_cached(identity_config, introspection_stub):
    introspection_stub.payloads[ACTIVE_KEY] = {"active": True, "sub": "42"}
    async with _client(identity_config, introspection_stub) as client:
        first = await client.introspect_api_key(ACTIVE_KEY)
        second = await client.introspect_api_key(ACTIVE_KEY)

    assert first == second
    assert introspection_stub.calls == 1


async def test_positive_cache_expires(identity_config, introspection_stub):
    now = [100.0]
    introspection_stub.payloads[ACTIVE_KEY] = {"active": True, "sub": "42"}
    async with _client(
        identity_config, introspection_stub, cache_ttl=60, clock=lambda: now[0]
    ) as client:
        await client.introspect_api_key(ACTIVE_KEY)
        now[0] += 59
        await client.introspect_api_key(ACTIVE_KEY)
        assert introspection_stub.calls == 1

        now[0] += 2
        await client.introspect_api_key(ACTIVE_KEY)
        assert introspection_stub.calls == 2


async def test_inactive_results_use_negative_ttl(identity_config, introspection_stub):
    now = [100.0]
    introspection_stub.payloads[ACTIVE_KEY] = {"active": False}
    async with _client(
        identity_config,
        introspection_stub,
        cache_ttl=60,
        negative_cache_ttl=5,
        clock=lambda: now[0],
    ) as client:
        await client.introspect_api_key(ACTIVE_KEY)
        now[0] += 4
        await client.introspect_api_key(ACTIVE_KEY)
        assert introspection_stub.calls == 1

        now[0] += 2
        await client.introspect_api_key(ACTIVE_KEY)
        assert introspection_stub.calls == 2


async def test_zero_cache_ttls_disable_caching(identity_config, introspection_stub):
    introspection_stub.payloads[ACTIVE_KEY] = {"active": False}
    async with _client(
        identity_config, introspection_stub, cache_ttl=0, negative_cache_ttl=0
    ) as client:
        await client.introspect_api_key(ACTIVE_KEY)
        await client.introspect_api_key(ACTIVE_KEY)

    assert introspection_stub.calls == 2


async def test_cache_is_bounded_and_lru(identity_config, introspection_stub):
    keys = [f"tr_key_{index:02d}_" + "x" * 43 for index in range(3)]
    for key in keys:
        introspection_stub.payloads[key] = {"active": True, "sub": "42"}

    async with _client(identity_config, introspection_stub, max_cache_entries=2) as client:
        for key in keys:
            await client.introspect_api_key(key)
        assert introspection_stub.calls == 3

        # The first entry was evicted, so it is fetched again.
        await client.introspect_api_key(keys[0])
        assert introspection_stub.calls == 4

        # The most recently used entry is still cached.
        await client.introspect_api_key(keys[0])
        assert introspection_stub.calls == 4


async def test_empty_values_are_rejected_without_network(identity_config, introspection_stub):
    async with _client(identity_config, introspection_stub) as client:
        with pytest.raises(InvalidTokenError):
            await client.introspect_api_key("")
        with pytest.raises(InvalidTokenError):
            await client.introspect_token("")

    assert introspection_stub.calls == 0


async def test_scope_list_payload_is_supported(identity_config, introspection_stub):
    introspection_stub.payloads[ACTIVE_KEY] = {
        "active": True,
        "sub": "42",
        "scopes": ["documents.read", "documents.convert"],
    }
    async with _client(identity_config, introspection_stub) as client:
        result = await client.introspect_api_key(ACTIVE_KEY)

    assert result.scopes == frozenset({"documents.read", "documents.convert"})
