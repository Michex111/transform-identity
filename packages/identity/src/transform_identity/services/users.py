"""User application service (implementation owned by identity-auth)."""

from __future__ import annotations

from typing import Any


async def get_user_by_id(db: Any, user_id: int) -> Any | None:
    raise NotImplementedError


async def resolve_login_user(db: Any, identifier: str) -> tuple[Any | None, str]:
    raise NotImplementedError


async def create_user(db: Any, **kwargs: Any) -> Any:
    raise NotImplementedError


async def authenticate_credentials(db: Any, identifier: str, password: str) -> Any:
    raise NotImplementedError


async def update_password(db: Any, user: Any, new_password: str) -> None:
    raise NotImplementedError


def user_response(user: Any) -> Any:
    raise NotImplementedError


async def issue_token_response(db: Any, user: Any, **kwargs: Any) -> Any:
    raise NotImplementedError
