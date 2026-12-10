"""Cached JWKS retrieval for JWT signature verification."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from types import TracebackType
from typing import Any

import httpx
import jwt

from .config import IdentityConfig
from .errors import InvalidTokenError

DEFAULT_MAX_KEYS = 32


class JWKSCache:
    """A bounded, TTL-based, single-flight cache of JWKS signing keys.

    Construction performs no I/O. An ``httpx.AsyncClient`` may be injected
    (typically with a ``MockTransport`` in tests); otherwise one is created
    lazily on the first fetch and owned by the cache.

    Refreshes are serialized with an ``asyncio.Lock``. A stale cache is
    refreshed on demand, and an unknown ``kid`` triggers at most one extra
    refresh per ``jwks_min_refresh_seconds`` so a stream of bogus tokens cannot
    turn into a stream of outbound requests.
    """

    def __init__(
        self,
        config: IdentityConfig,
        client: httpx.AsyncClient | None = None,
        *,
        max_keys: int = DEFAULT_MAX_KEYS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_keys < 1:
            raise ValueError("max_keys must be at least 1")
        self._config = config
        self._client = client
        self._owns_client = client is None
        self._max_keys = max_keys
        self._clock = clock or time.monotonic
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at: float | None = None
        self._last_attempt: float | None = None
        self._last_unknown_refresh: float | None = None
        self._lock = asyncio.Lock()

    async def get_key(self, kid: str) -> jwt.PyJWK:
        """Return the key for ``kid``, refreshing the cache when necessary."""
        if not kid:
            raise InvalidTokenError("token is missing a key id")

        if self._is_stale():
            await self._refresh_if_allowed(unknown_kid=False)

        key = self._keys.get(kid)
        if key is not None:
            return key

        # The cache was fresh but did not contain this kid: allow one extra,
        # rate-limited refresh in case the key set rotated moments ago.
        await self._refresh_if_allowed(unknown_kid=True)
        key = self._keys.get(kid)
        if key is not None:
            return key
        raise InvalidTokenError("token was signed with an unknown key")

    async def refresh(self, *, force: bool = False) -> None:
        """Fetch the JWKS now, subject to the minimum refresh interval."""
        await self._refresh_if_allowed(unknown_kid=False, force=force)

    def __len__(self) -> int:
        return len(self._keys)

    def cached_kids(self) -> tuple[str, ...]:
        """Keys currently held in memory, in insertion order."""
        return tuple(self._keys)

    async def aclose(self) -> None:
        """Close the HTTP client if this cache created it."""
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> JWKSCache:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    def _is_stale(self) -> bool:
        if self._fetched_at is None:
            return True
        return (self._clock() - self._fetched_at) >= self._config.jwks_cache_ttl_seconds

    async def _refresh_if_allowed(self, *, unknown_kid: bool, force: bool = False) -> None:
        async with self._lock:
            now = self._clock()
            last = self._last_unknown_refresh if unknown_kid else self._last_attempt
            interval = self._config.jwks_min_refresh_seconds
            if not force and last is not None and (now - last) < interval:
                return

            if unknown_kid:
                self._last_unknown_refresh = now
            self._last_attempt = now
            await self._fetch()

    async def _fetch(self) -> None:
        client = self._ensure_client()
        try:
            response = await client.get(
                self._config.resolved_jwks_url,
                headers={"Accept": "application/json"},
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise InvalidTokenError("unable to fetch signing keys") from exc

        if response.status_code != 200:
            raise InvalidTokenError("unable to fetch signing keys")
        try:
            payload = response.json()
        except ValueError as exc:
            raise InvalidTokenError("signing key document is malformed") from exc

        self._keys = self._parse_keys(payload)
        self._fetched_at = self._clock()

    def _parse_keys(self, payload: Any) -> dict[str, jwt.PyJWK]:
        if not isinstance(payload, dict):
            raise InvalidTokenError("signing key document is malformed")
        entries = payload.get("keys")
        if not isinstance(entries, list):
            raise InvalidTokenError("signing key document is malformed")

        keys: dict[str, jwt.PyJWK] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            kid = entry.get("kid")
            if not isinstance(kid, str) or not kid or kid in keys:
                continue
            algorithm = entry.get("alg")
            try:
                keys[kid] = jwt.PyJWK(
                    entry, algorithm=algorithm if isinstance(algorithm, str) else None
                )
            except jwt.PyJWTError:
                # Unsupported or malformed entries are ignored; a kid we cannot
                # parse simply cannot verify a token.
                continue
            if len(keys) >= self._max_keys:
                break

        if not keys:
            raise InvalidTokenError("signing key document contains no usable keys")
        return keys

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._config.http_timeout_seconds)
            self._owns_client = True
        return self._client
