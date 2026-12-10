"""API-key application service (implementation owned by identity-auth)."""

from __future__ import annotations

from typing import Any


async def create_api_key(db: Any, **kwargs: Any) -> tuple[str, Any]:
    raise NotImplementedError


async def list_api_keys(db: Any, user_id: int) -> list[Any]:
    raise NotImplementedError


async def revoke_api_key(db: Any, key_id: str, user_id: int) -> Any | None:
    raise NotImplementedError


async def authenticate_api_key(db: Any, raw_key: str) -> Any | None:
    raise NotImplementedError


async def introspect_api_key(db: Any, raw_key: str) -> dict:
    raise NotImplementedError
