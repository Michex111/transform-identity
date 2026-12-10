"""RFC 7662 token/API-key introspection with a bounded in-process cache."""

from __future__ import annotations

import hashlib
import time
from collections import OrderedDict
from collections.abc import Callable
from types import TracebackType
from typing import Any

import httpx

from .config import IdentityConfig
from .errors import InvalidTokenError
from .models import IntrospectionResult

DEFAULT_MAX_CACHE_ENTRIES = 1024
DEFAULT_NEGATIVE_CACHE_TTL = 5.0


class IntrospectionClient:
    """Calls the identity service's introspection endpoint with client credentials.

    Positive and inactive results are cached in-process (separate TTLs) with an
    LRU bound. Cache keys are SHA-256 digests so raw credentials are not held as
    dictionary keys. Failures are never cached. No secrets or tokens are logged.
    """

    def __init__(
        self,
        config: IdentityConfig,
        client_id: str,
        client_secret: str,
        cache_ttl: float = 60,
        transport: httpx.AsyncBaseTransport | None = None,
        *,
        negative_cache_ttl: float = DEFAULT_NEGATIVE_CACHE_TTL,
        max_cache_entries: int = DEFAULT_MAX_CACHE_ENTRIES,
        client: httpx.AsyncClient | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not client_id:
            raise ValueError("client_id is required")
        if max_cache_entries < 1:
            raise ValueError("max_cache_entries must be at least 1")
        self._config = config
        self._client_id = client_id
        self._cache_ttl = max(0.0, float(cache_ttl))
        self._negative_cache_ttl = max(0.0, float(negative_cache_ttl))
        self._max_cache_entries = max_cache_entries
        self._clock = clock or time.monotonic
        self._cache: OrderedDict[tuple[str, str], tuple[float, IntrospectionResult]] = OrderedDict()
        self._auth = httpx.BasicAuth(client_id, client_secret)
        self._client = client or httpx.AsyncClient(
            transport=transport, timeout=config.http_timeout_seconds
        )
        self._owns_client = client is None

    async def introspect_api_key(self, key: str) -> IntrospectionResult:
        """Introspect an API key (``token_type_hint=api_key``)."""
        if not isinstance(key, str) or not key:
            raise InvalidTokenError("missing api key")
        return await self._introspect(key, "api_key")

    async def introspect_token(
        self, token: str, token_type_hint: str = "access_token"
    ) -> IntrospectionResult:
        """Introspect an access or refresh token."""
        if not isinstance(token, str) or not token:
            raise InvalidTokenError("missing token")
        return await self._introspect(token, token_type_hint or "access_token")

    async def aclose(self) -> None:
        """Close the HTTP client if this instance created it."""
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> IntrospectionClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def _introspect(self, value: str, token_type_hint: str) -> IntrospectionResult:
        cache_key = (token_type_hint, _digest(value))
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        payload = await self._request(value, token_type_hint)
        result = IntrospectionResult.from_payload(payload)
        self._cache_put(cache_key, result)
        return result

    async def _request(self, value: str, token_type_hint: str) -> dict[str, Any]:
        try:
            response = await self._client.post(
                self._config.resolved_introspection_url,
                data={"token": value, "token_type_hint": token_type_hint},
                auth=self._auth,
                headers={"Accept": "application/json"},
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise InvalidTokenError("introspection request failed") from exc

        if response.status_code == 401:
            raise InvalidTokenError("introspection client authentication failed")
        if response.status_code != 200:
            raise InvalidTokenError("introspection request failed")

        try:
            payload = response.json()
        except ValueError as exc:
            raise InvalidTokenError("introspection response is malformed") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("active"), bool):
            raise InvalidTokenError("introspection response is malformed")
        return payload

    def _cache_get(self, key: tuple[str, str]) -> IntrospectionResult | None:
        entry = self._cache.get(key)
        if entry is None:
            return None
        stored_at, result = entry
        if (self._clock() - stored_at) >= self._ttl_for(result):
            del self._cache[key]
            return None
        self._cache.move_to_end(key)
        return result

    def _cache_put(self, key: tuple[str, str], result: IntrospectionResult) -> None:
        ttl = self._ttl_for(result)
        if ttl <= 0:
            return
        self._cache[key] = (self._clock(), result)
        self._cache.move_to_end(key)
        while len(self._cache) > self._max_cache_entries:
            self._cache.popitem(last=False)

    def _ttl_for(self, result: IntrospectionResult) -> float:
        return self._cache_ttl if result.active else self._negative_cache_ttl


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
